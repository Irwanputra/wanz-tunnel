// Package slowdns membungkus klien DNS-tunnel dnstt (CC0,
// https://www.bamsoftware.com/git/dnstt.git) menjadi pustaka Android via
// gomobile, meniru perilaku SlowDNS HTTP Custom termasuk varian "tipe NULL".
//
// Alur: TCP listener lokal → KCP (atas DNS PacketConn) → Noise_NK → smux v2
// → setiap stream diteruskan ke server lewat terowongan DNS. Aplikasi
// (mis. SSH) tinggal menyambung ke 127.0.0.1:<port>.
package slowdns

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"wanz/slowdns/internal/dns"
	"wanz/slowdns/internal/noise"
	"wanz/slowdns/internal/noise/hcauth"
)

// idleTimeout menutup sesi smux yang tidak aktif — sama dengan dnstt-client.
const idleTimeout = 2 * time.Minute

// Logger menerima baris log tunnel; diimplementasikan di sisi Java/Kotlin
// agar log muncul di tab LOG aplikasi.
type Logger interface {
	Log(msg string)
}

// sessionConn adalah satu "login" SlowDNS: transport resolver sendiri,
// DNSPacketConn (ClientID sendiri), KCP, Noise, dan sesi smux.
type sessionConn struct {
	transport net.PacketConn
	addr      net.Addr
	kcp       *kcp.UDPSession
	sess      *smux.Session
	pconn     *DNSPacketConn
	conv      uint32
}

type tunnel struct {
	mu       sync.Mutex
	ln       *net.TCPListener
	sessions []*sessionConn
	next     atomic.Uint32 // pemilihan sesi bergiliran (bonding)
	port     int
	ready    chan struct{}
	done     chan struct{}
	errOnce  sync.Once
	errMsg   atomic.Value // string
}

var (
	mu     sync.Mutex
	active *tunnel
	logger atomic.Value
)

func setLogger(l Logger) {
	if l != nil {
		logger.Store(l)
		// Teruskan logger ke handshake Noise agar echo server dan
		// alasan gagal handshake muncul di tab LOG (fix1).
		noise.SetHandshakeLogFunc(logf)
		// Teruskan logger ke decoder DNS agar RDATA service-binding
		// yang gagal cek ketat muncul di tab LOG (fix2).
		dns.SetDecodeLogFunc(logf)
	}
}

func logf(format string, args ...interface{}) {
	if l, ok := logger.Load().(Logger); ok && l != nil {
		l.Log(fmt.Sprintf(format, args...))
	}
}

// parseQType menerjemahkan nama tipe dari sisi Java: AUTO/NULL/TXT/CNAME/
// MX/NS/SRV/ST/SVCB/HTTPS/FT/RX/VX/BX/HC/LC/TU. Mengembalikan 0 untuk
// AUTO (kalibrasi). ST memakai kawat TXT (16) dengan flag mode ST di sisi
// pemanggil (lihat isShortTXTQType); TU memakai kawat NULL (10) dengan
// flag mode compact (lihat isTUQType); SVCB=64, HTTPS=65, FT=48, BX=40,
// HC=61, LC=32.
func parseQType(s string) (uint16, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "AUTO":
		return 0, true
	case "", "NULL":
		return rrTypeNULL, true
	case "TXT":
		return dns.RRTypeTXT, true
	case "CNAME":
		return rrTypeCNAME, true
	case "MX":
		return rrTypeMX, true
	case "NS":
		return rrTypeNS, true
	case "SRV":
		return rrTypeSRV, true
	case "ST", "SHORT TXT", "SHORT_TXT":
		return dns.RRTypeTXT, true
	case "SVCB", "VX":
		return dns.RRTypeSVCB, true
	case "HTTPS", "RX":
		return dns.RRTypeHTTPS, true
	case "FT":
		return dns.RRTypeDNSKEY, true
	case "BX":
		return dns.RRTypeBX, true
	case "HC":
		return dns.RRTypeHC, true
	case "LC":
		return dns.RRTypeLC, true
	case "TU":
		// TU (0xFF00) bukan RR sungguhan: dinormalisasi ke NULL (10)
		// + mode compact (isTUQType). Pemetaan wire TU ke NULL
		// adalah placeholder sampai terbukti (SLOWDNS-DEEP-DIVE.md
		// section 2.4) - jangan jadikan fakta.
		return rrTypeNULL, true
	}
	return 0, false
}

// isUnsupportedQType dipertahankan sebagai shim kompatibilitas tahap 1.
// Sejak tahap 2 semua tipe UI yang dikenal (FT/RX/VX/BX/HC/LC/TU)
// sudah didukung parseQType, jadi selalu false. Start() tidak lagi
// memakai fungsi ini; string yang tidak dikenal ditolak langsung oleh
// parseQType dengan error `tipe record tidak dikenal`.
func isUnsupportedQType(s string) bool {
	return false
}

// unsupportedQTypeError dipertahankan sebagai shim kompatibilitas tahap 1
// (supaya pemanggil lama tetap kompilasi). Sejak tahap 2 tidak ada lagi
// tipe yang ditolak dengan alasan ini; Start() tidak lagi memanggilnya.
func unsupportedQTypeError(s string) error {
	return fmt.Errorf("tipe %s sudah didukung sejak tahap 2 (penolakan tahap 1 dicabut)", strings.ToUpper(strings.TrimSpace(s)))
}

// isShortTXTQType melaporkan apakah nama tipe meminta mode Short TXT (ST).
func isShortTXTQType(s string) bool {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "ST", "SHORT TXT", "SHORT_TXT":
		return true
	}
	return false
}

// isTUQType melaporkan apakah nama tipe meminta mode TU (compact upload,
// kode internal 0xFF00 yang dinormalisasi ke kawat NULL).
func isTUQType(s string) bool {
	return strings.EqualFold(strings.TrimSpace(s), "TU")
}

// isHCQType melaporkan apakah nama tipe meminta mode HC (HC-only, RR 61).
func isHCQType(s string) bool {
	return strings.EqualFold(strings.TrimSpace(s), "HC")
}

// isLCQType melaporkan apakah nama tipe meminta mode LC (limited, RR 32).
func isLCQType(s string) bool {
	return strings.EqualFold(strings.TrimSpace(s), "LC")
}

// hcAuthMaterialHex adalah material HC-auth (string hex) untuk mode HC,
// diisi dari profil lewat SetHCAuthMaterial. Kosong = tidak ada material.
var hcAuthMaterialHex string

// SetHCAuthMaterial mendaftarkan material HC-auth (string hex) untuk mode
// HC. Kosong berarti tidak ada material — mode HC (bila kelak diaktifkan)
// akan lanjut handshake polos dengan peringatan, bukan gagal total.
func SetHCAuthMaterial(hexMaterial string) {
	hcAuthMaterialHex = hexMaterial
}

// normalizeResolver menampilkan alamat resolver dalam bentuk host:port/URL.
func normalizeResolver(resolver string) string {
	spec, err := parseResolver(resolver)
	if err != nil {
		return strings.TrimSpace(resolver)
	}
	return spec.addr
}

// Start menjalankan tunnel SlowDNS dan membuka listener TCP lokal di
// 127.0.0.1:listenPort (listenPort 0 = port acak; lihat ListenPort).
//
// resolver : alamat DNS upstream — "8.8.8.8", "udp://1.1.1.1:53",
// "https://dns.google/dns-query" (DoH), atau "tls://1.1.1.1" (DoT).
// domain   : domain tunnel, mis. "t.example.com" (harus di-host dnstt-server).
// pubkeyHex: public key server (64 karakter hex) untuk Noise_NK.
// qtype    : AUTO | NULL | TXT | CNAME | MX | NS | SRV | ST | SVCB | HTTPS |
// FT | RX | VX | BX | HC | LC | TU. FT/RX/VX/BX/HC/LC/TU didukung sejak
// tahap 2 (SLOWDNS-DEEP-DIVE.md section 1-3); format wire ST dan jalur
// compact TU/LC tetap eksperimental dan butuh runtime test melawan
// server ePro baru. HC tanpa material memakai konfirmasi 19 byte, bukan
// sertifikat ePro (jangan salin material embedded ePro).
// listenPort: port TCP lokal; 0 = pilih otomatis.
// kcpWindow: jendela KCP; 0 = default (512).
// qnameLimit: panjang maksimum nama DNS (0/default = 255).
// ednsLimit : ukuran payload UDP di OPT record (0/default = 1232,
// default server ePro baru).
// sessions  : jumlah sesi SlowDNS paralel (1–8); >1 hanya dipakai bila
// multiLogin aktif.
// multiLogin: true = tiap sesi memakai login/ClientID DNS sendiri
// (sesuai "Multi login" HTTP Custom). Saat false, hanya satu sesi
// dijalankan karena login dibagi bersama.
// autoCalibrate: uji QNAME/EDNS0 sebelum menyambung dan pilih batas
// terbesar yang lolos jaringan (nilai manual tetap tersimpan).
// logger    : penerima log (boleh nil).
// diagnostics: true = kalibrasi memakai probe dummy-data dan mencatat
// ukuran reply terbesar ("Largest reply received during calibration …");
// verifikasi ukuran penuh butuh -diagnostics aktif di server tujuan.
//
// Fungsi ini sinkron sampai listener lokal siap. Gunakan WaitReady untuk
// menunggu sesi smux ke server benar-benar terbentuk.
func Start(resolver, domain, pubkeyHex, qtype string, listenPort, kcpWindow, qnameLimit, ednsLimit, sessions int, multiLogin, autoCalibrate bool, logger Logger, diagnostics bool) error {
	mu.Lock()
	defer mu.Unlock()
	if active != nil {
		return errors.New("SlowDNS sudah berjalan")
	}

	pubkey, err := noise.DecodeKey(strings.TrimSpace(pubkeyHex))
	if err != nil {
		return fmt.Errorf("pubkey tidak valid: %v", err)
	}
	d, err := dns.ParseName(strings.TrimSpace(domain))
	if err != nil {
		return fmt.Errorf("domain tidak valid: %v", err)
	}
	qt, ok := parseQType(qtype)
	if !ok {
		return fmt.Errorf("tipe record tidak dikenal: %q", qtype)
	}
	// PERBAIKAN BUG LAMA: parseQType mengembalikan (tipe, dikenali), bukan
	// (tipe, isAuto) - kode lama meneruskan nilai kedua ini sebagai
	// "isAuto" ke run(), sehingga tipe manual apa pun (NULL/TXT/dll.)
	// selalu ditimpa kalibrasi AUTO. Mode AUTO sekarang dihitung dari
	// namanya secara eksplisit; tipe manual akhirnya benar-benar dipakai.
	isAuto := strings.EqualFold(strings.TrimSpace(qtype), "AUTO")
	stMode := isShortTXTQType(qtype)
	tuMode := isTUQType(qtype)
	hcMode := isHCQType(qtype)
	lcMode := isLCQType(qtype)
	if ednsLimit == 0 {
		ednsLimit = 1232 // default sesi = default MTU server ePro baru
	}
	if kcpWindow <= 0 {
		kcpWindow = 512 // default HC (SLOWDNS-DEEP-DIVE.md section 6.1); nilai manual > 0 dihormati
	}
	if qnameLimit > 0 && (qnameLimit < 64 || qnameLimit > 255) {
		return fmt.Errorf("batas QNAME harus 0 atau 64–255 byte")
	}
	if ednsLimit > 0 && (ednsLimit < 512 || ednsLimit > 4096) {
		return fmt.Errorf("batas EDNS0 harus 0 atau 512–4096 byte")
	}
	if sessions < 1 {
		sessions = 1
	}
	if sessions > 8 {
		sessions = 8
	}
	if !multiLogin {
		// Tanpa login terpisah, beberapa sesi DNS tidak bisa berbagi satu
		// ClientID: server dnstt memetakan ClientID ke satu jalur.
		sessions = 1
	}
	spec, err := parseResolver(resolver)
	if err != nil {
		return fmt.Errorf("resolver tidak valid: %v", err)
	}
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: listenPort})
	if err != nil {
		return fmt.Errorf("membuka listener lokal: %v", err)
	}

	t := &tunnel{
		ln:    ln,
		port:  ln.Addr().(*net.TCPAddr).Port,
		ready: make(chan struct{}),
		done:  make(chan struct{}),
	}
	active = t
	setLogger(logger)
	mode := "1 sesi"
	if sessions > 1 {
		mode = fmt.Sprintf("%d sesi • login terpisah", sessions)
	}
	logf("SlowDNS: mulai • resolver %s (%s) • domain %s • tipe %s • %s • 127.0.0.1:%d",
		normalizeResolver(resolver), spec.kind, domain, strings.ToUpper(strings.TrimSpace(qtype)), mode, t.port)
	go t.run(pubkey, d, qt, isAuto, stMode, tuMode, hcMode, lcMode, spec, kcpWindow, qnameLimit, ednsLimit, sessions, autoCalibrate, diagnostics)
	return nil
}

// WaitReady menunggu sampai sesi smux ke server terbentuk (atau gagal).
func WaitReady(timeoutMs int) error {
	mu.Lock()
	t := active
	mu.Unlock()
	if t == nil {
		return errors.New("SlowDNS tidak berjalan")
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	select {
	case <-t.ready:
		return nil
	case <-t.done:
		if msg, ok := t.errMsg.Load().(string); ok && msg != "" {
			return errors.New(msg)
		}
		return errors.New("SlowDNS berhenti sebelum siap")
	case <-time.After(timeout):
		return fmt.Errorf("menunggu sesi SlowDNS lebih dari %s", timeout)
	}
}

// ListenPort mengembalikan port TCP lokal yang terpasang (0 bila tidak aktif).
func ListenPort() int {
	mu.Lock()
	defer mu.Unlock()
	if active == nil {
		return 0
	}
	return active.port
}

// IsRunning melaporkan apakah tunnel sedang berjalan.
func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return active != nil
}

// Stop menghentikan tunnel dan menutup semua socket.
func Stop() {
	mu.Lock()
	t := active
	active = nil
	mu.Unlock()
	if t == nil {
		return
	}
	// Hentikan loop kirim/terima DNS lebih dulu supaya tidak ada paket baru
	// yang dicoba setelah socket ditutup (mencegah banjir log ErrClosed).
	t.mu.Lock()
	sessions := append([]*sessionConn(nil), t.sessions...)
	t.mu.Unlock()
	for _, sc := range sessions {
		sc.pconn.Close()
	}
	t.closeAll()
	select {
	case <-t.done:
	case <-time.After(2 * time.Second):
	}
	logf("SlowDNS dihentikan")
}

func (t *tunnel) closeAll() {
	t.mu.Lock()
	sessions := append([]*sessionConn(nil), t.sessions...)
	t.sessions = nil
	ln := t.ln
	t.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
	for _, sc := range sessions {
		if sc.sess != nil {
			sc.sess.Close()
		}
		if sc.kcp != nil {
			sc.kcp.Close()
		}
		if sc.transport != nil {
			sc.transport.Close()
		}
	}
}

// fail mencatat kesalahan fatal dan menutup channel done.
func (t *tunnel) fail(err error) {
	if err != nil {
		t.errOnce.Do(func() { t.errMsg.Store(err.Error()) })
	}
	select {
	case <-t.done:
	default:
		close(t.done)
	}
}

// run menjalankan seluruh rangkaian tunnel (meniru run() dnstt-client).
func (t *tunnel) run(pubkey []byte, domain dns.Name, qtype uint16, isAuto, stMode, tuMode, hcMode, lcMode bool, spec resolverSpec, kcpWindow, qnameLimit, ednsLimit, sessions int, autoCalibrate, diagnostics bool) (retErr error) {
	defer func() {
		// Saat run berakhir — gagal awal maupun di-Stop — hentikan loop DNS
		// lebih dulu lalu tutup socket supaya tidak ada goroutine yang
		// tertinggal terus menulis ke socket tertutup.
		t.mu.Lock()
		all := append([]*sessionConn(nil), t.sessions...)
		t.mu.Unlock()
		for _, sc := range all {
			sc.pconn.Close()
		}
		t.closeAll()
		t.fail(retErr)
	}()

	// Mode AUTO: kalibrasi tipe record yang lolos resolver/server.
	// Urutan baru (SLOWDNS-DIFF.md D1): NULL, TXT, ST, SVCB, HTTPS.
	if isAuto {
		// fix3: kalibrasi gagal total (tidak ada tipe yang melayani)
		// membuat run() gagal cepat dengan alasan jelas, bukan
		// memilih tipe mati lalu menggantung di WaitReady.
		var err error
		qtype, stMode, err = calibrateQType(spec, domain, pubkey, 1200*time.Millisecond, logf)
		if err != nil {
			return err
		}
		name := typeName(qtype)
		if stMode {
			name = "ST"
		}
		logf("SlowDNS: kalibrasi selesai • tipe %s", name)
	}

	// Kalibrasi batas QNAME/EDNS0 (gaya HTTP Custom): uji dari nilai
	// terbesar, pakai yang benar-benar lolos. Nilai profil tidak diubah.
	if autoCalibrate {
		qnameLimit, ednsLimit = calibrateLimits(spec, domain, qtype, qnameLimit, ednsLimit, diagnostics, logf)
	}

	// Buka semua sesi paralel. Masing-masing punya transport, ClientID,
	// KCP, dan Noise sendiri ("login terpisah").
	type opened struct {
		sc  *sessionConn
		err error
	}
	ch := make(chan opened, sessions)
	for i := 0; i < sessions; i++ {
		go func(idx int) {
			sc, err := t.openSession(pubkey, domain, qtype, stMode, tuMode, hcMode, lcMode, spec, kcpWindow, qnameLimit, ednsLimit)
			if err != nil && idx > 0 {
				err = fmt.Errorf("sesi %d: %v", idx+1, err)
			}
			ch <- opened{sc: sc, err: err}
		}(i)
	}
	var firstErr error
	for i := 0; i < sessions; i++ {
		res := <-ch
		if res.err != nil {
			if firstErr == nil {
				firstErr = res.err
			}
			continue
		}
		t.mu.Lock()
		t.sessions = append(t.sessions, res.sc)
		t.mu.Unlock()
	}
	if firstErr != nil {
		// Diagnosabilitas (fix1): alasan gagal (termasuk gagal
		// handshake Noise / smux) ditulis ke tab LOG juga — dulu
		// error ini hanya muncul di baris status "Gagal: ..."
		// sehingga tes berikutnya buta.
		logf("SlowDNS: gagal membuka sesi: %v", firstErr)
		return firstErr
	}

	close(t.ready)
	readyName := typeName(qtype)
	switch {
	case stMode:
		readyName = "ST"
	case tuMode:
		readyName = "TU"
	case hcMode:
		readyName = "HC"
	case lcMode:
		readyName = "LC"
	}
	logf("SlowDNS siap • 127.0.0.1:%d • tipe %s • %d sesi", t.port, readyName, len(t.sessions))

	for {
		local, err := t.ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				continue
			}
			return nil
		}
		// Pilih sesi bergiliran: stream/kanal SSH disebar ke semua sesi.
		t.mu.Lock()
		n := len(t.sessions)
		var sc *sessionConn
		if n > 0 {
			sc = t.sessions[int(t.next.Add(1)-1)%n]
		}
		t.mu.Unlock()
		if sc == nil {
			local.Close()
			continue
		}
		go func(local *net.TCPConn, sc *sessionConn) {
			defer local.Close()
			if err := handleStream(local, sc.sess, sc.conv); err != nil {
				logf("SlowDNS handle: %v", err)
			}
		}(local.(*net.TCPConn), sc)
	}
}

// openSession membangun satu sesi SlowDNS lengkap: transport resolver →
// DNSPacketConn → KCP → Noise → smux. stMode=true memakai query Short TXT
// dan prologue Noise "dnstt-txt-short/1"; tuMode=true memakai kawat NULL
// + jalur compact (base64); lcMode=true memakai prologue
// "dnstt-limits/1" + limitedTransportMTU; hcMode=true memakai prologue
// "dnstt-hc-only/1" + konfirmasi HC-only 19 byte (atau HC-auth bila
// material milik pengguna tersedia). ST dan jalur compact TU/LC masih
// eksperimental (butuh runtime test).
func (t *tunnel) openSession(
	pubkey []byte,
	domain dns.Name,
	qtype uint16,
	stMode, tuMode, hcMode, lcMode bool,
	spec resolverSpec,
	kcpWindow, qnameLimit, ednsLimit int,
) (*sessionConn, error) {
	tr, err := openTransport(spec)
	if err != nil {
		return nil, fmt.Errorf("membuka resolver: %v", err)
	}
	sc := &sessionConn{transport: tr.PacketConn, addr: tr.addr}
	ok := false
	defer func() {
		if !ok {
			tr.Close()
		}
	}()

	// MTU: mode LC memakai limitedTransportMTU (faktor compact 3/8, cap
	// 223); mode lain memakai dnsNameCapacity biasa. TU memakai MTU
	// biasa karena faktor kapasitas compact-nya belum terbukti.
	var mtu int
	if lcMode {
		mtu = limitedTransportMTU(domain, qnameLimit)
	} else {
		mtu = dnsNameCapacity(domain, qnameLimit) - 8 - 1 - numPadding - 1 // clientid + prefiks padding + padding + prefiks data
	}
	if mtu < 80 {
		return nil, fmt.Errorf("domain %s hanya menyisakan %d byte untuk payload", domain, mtu)
	}
	logf("SlowDNS native: effective MTU %d", mtu)

	// Jalur compact (base64) aktif untuk TU dan LC; ST memakai jalur
	// shorttxt sendiri, HC memakai jalur standar.
	compactQuery := tuMode || lcMode
	sc.pconn = NewDNSPacketConnMode(sc.transport, sc.addr, domain, qtype, ednsLimit, qnameLimit, stMode, compactQuery, logf)
	conn, err := kcp.NewConn2(sc.addr, nil, 0, 0, sc.pconn)
	if err != nil {
		sc.pconn.Close()
		return nil, fmt.Errorf("membuka KCP: %v", err)
	}
	sc.kcp = conn
	sc.conv = conn.GetConv()
	logf("SlowDNS native: begin session %08x", sc.conv)

	// Izinkan penggabungan payload beberapa pengiriman berturut-turut.
	conn.SetStreamMode(true)
	// Konfigurasi KCP agresif ala HC (SLOWDNS-DEEP-DIVE.md section 6.1):
	// noDelay=1, interval=20 ms, resend=2, nc=true; ACK-no-delay on;
	// write-delay off; window default 512 (kcpWindow dari profil).
	conn.SetNoDelay(1, 20, 2, 1)
	conn.SetACKNoDelay(true)
	conn.SetWriteDelay(false)
	conn.SetWindowSize(kcpWindow, kcpWindow)
	if rc := conn.SetMtu(mtu); !rc {
		conn.Close()
		sc.pconn.Close()
		return nil, errors.New("SetMtu gagal")
	}
	// Pengecualian ST: tipe efektif ST (0xFF10) menonaktifkan
	// ACK-no-delay (batching ACK lebih disukai untuk query kecil).
	if stMode {
		conn.SetACKNoDelay(false)
	}

	// Kanal Noise di atas KCP: Noise_NK_25519_ChaChaPoly_BLAKE2s.
	// Prologue tergantung mode (hasil bedah HTTP Custom 8.1.15, D6 +
	// SLOWDNS-DEEP-DIVE.md section 3.3): klasik "dnstt 2020-04-13",
	// ST "dnstt-txt-short/1", LC "dnstt-limits/1",
	// HC "dnstt-hc-only/1" (+ konfirmasi 19 byte bila server menuntut
	// mode HC-only dan klien tanpa material; HC-auth Ed25519 hanya bila
	// material milik pengguna tersedia).
	var rw io.ReadWriteCloser
	switch {
	case hcMode:
		material, merr := hcauth.LoadMaterial(hcAuthMaterialHex)
		if merr != nil {
			logf("SlowDNS: peringatan: material HC-auth tidak valid (%v), lanjut tanpa material", merr)
			material = nil
		}
		rw, err = noise.NewHCOnlyClientWithMaterial(conn, pubkey, material)
		if err != nil {
			conn.Close()
			sc.pconn.Close()
			return nil, err
		}
		if rw == nil {
			// Server tidak meng-echo hc-release: lewati sesi ini
			// (semantik ePro: newClientWithAuth mengembalikan nil,
			// nil). Butuh runtime test melawan server ePro baru.
			conn.Close()
			sc.pconn.Close()
			return nil, errors.New("server tidak meng-echo hc-release/2, sesi HC dilewati")
		}
	case lcMode:
		rw, err = noise.NewLimitClient(conn, pubkey)
		if err != nil {
			conn.Close()
			sc.pconn.Close()
			return nil, err
		}
	case stMode:
		rw, err = noise.NewShortTXTClient(conn, pubkey)
		if err != nil {
			conn.Close()
			sc.pconn.Close()
			return nil, err
		}
	default:
		rw, err = noise.NewClient(conn, pubkey)
		if err != nil {
			conn.Close()
			sc.pconn.Close()
			return nil, err
		}
	}

	// Sesi smux v2 di atas Noise (SLOWDNS-DEEP-DIVE.md section 6.3):
	// KeepAlive 10 dtk, timeout 120 dtk, frame 32768, receive buffer
	// 16 MB, stream buffer 4 MB.
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.KeepAliveTimeout = idleTimeout // 2 menit = 120 dtk
	cfg.MaxFrameSize = 32768
	cfg.MaxReceiveBuffer = 16 * 1024 * 1024
	cfg.MaxStreamBuffer = 4 * 1024 * 1024
	sess, err := smux.Client(rw, cfg)
	if err != nil {
		conn.Close()
		sc.pconn.Close()
		return nil, fmt.Errorf("membuka sesi smux: %v", err)
	}
	sc.sess = sess
	ok = true
	return sc, nil
}

// handleStream meneruskan satu koneksi TCP lokal ke satu stream smux.
func handleStream(local *net.TCPConn, sess *smux.Session, conv uint32) error {
	stream, err := sess.OpenStream()
	if err != nil {
		return fmt.Errorf("sesi %08x membuka stream: %v", conv, err)
	}
	defer func() {
		logf("SlowDNS: end stream %08x:%d", conv, stream.ID())
		stream.Close()
	}()
	logf("SlowDNS: begin stream %08x:%d", conv, stream.ID())

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(stream, local)
		if err == io.EOF {
			err = nil
		}
		if err != nil && !errors.Is(err, io.ErrClosedPipe) {
			logf("SlowDNS: stream %08x:%d copy stream←local: %v", conv, stream.ID(), err)
		}
		local.CloseRead()
		stream.Close()
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(local, stream)
		if err == io.EOF {
			err = nil
		}
		if err != nil && !errors.Is(err, io.ErrClosedPipe) {
			logf("SlowDNS: stream %08x:%d copy local←stream: %v", conv, stream.ID(), err)
		}
		local.CloseWrite()
	}()
	wg.Wait()

	return err
}

// dnsNameCapacity menghitung sisa byte untuk data terenkode setelah domain
// dimasukkan ke nama DNS (sama dengan dnstt-client).
func dnsNameCapacity(domain dns.Name, limit int) int {
	return dnsNameCapacityMode(domain, limit, false)
}

// limitedTransportMTU menghitung MTU untuk mode LC (limited): kapasitas
// nama yang sama dengan dnsNameCapacity tetapi memakai faktor compact
// 3/8 dengan cap 223 (varian compact NULL 0xFF0A, SLOWDNS-DEEP-DIVE.md
// section 2.5), dikurangi overhead 13 byte (clientid + prefiks padding +
// padding + prefiks data). Butuh runtime test melawan server ePro baru.
func limitedTransportMTU(domain dns.Name, limit int) int {
	return dnsNameCapacityMode(domain, limit, true) - 8 - 1 - numPadding - 1
}

// dnsNameCapacityMode menghitung kapasitas nama setelah langkah 63/64
// dan faktor transport: biasa 5/8 (base32), compact 3/8 cap 223.
func dnsNameCapacityMode(domain dns.Name, limit int, compact bool) int {
	// Nama maksimal 255 oktet. https://tools.ietf.org/html/rfc1035#section-2.3.4
	capacity := 255
	// Batas QNAME dari pengaturan (0 = default 255).
	if limit > 0 && limit < capacity {
		capacity = limit
	}
	// Null terminator.
	capacity -= 1
	for _, label := range domain {
		// Panjang label + oktet panjang.
		capacity -= len(label) + 1
	}
	// Label maksimal 63 byte, perlu 64 byte untuk dienkode.
	capacity = capacity * 63 / 64
	if compact {
		capacity = dns.CompactCapacity(dns.PayloadCodeCompactNULL, capacity)
	} else {
		// Base32 memperluas 5 byte menjadi 8.
		capacity = capacity * 5 / 8
	}
	return capacity
}
