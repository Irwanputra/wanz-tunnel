// Paket slowdns — DNSPacketConn diadaptasi dari dnstt-client/dns.go
// (https://www.bamsoftware.com/git/dnstt.git, CC0) dengan penyesuaian ala
// SlowDNS HTTP Custom:
//
//   - QTYPE query bisa NULL(10), TXT(16), CNAME(5), MX(15), NS(2), SRV(33),
//     FT/DNSKEY(48), RX/HTTPS(65), VX/SVCB(64), BX(40), HC(61), LC(32),
//     TU (kode internal 0xFF00, dinormalisasi ke NULL + jalur compact),
//     atau AUTO (kalibrasi: pilih tipe yang lolos resolver).
//   - Jawaban downstream diterima dari semua tipe record tersebut.
//   - Log diarahkan ke callback pemakai, bukan log standar.
package slowdns

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"wanz/slowdns/internal/dns"
	"wanz/slowdns/internal/shorttxt"
	"wanz/slowdns/internal/turbotunnel"
)

const (
	// Jumlah byte padding acak dalam query data.
	numPadding = 3
	// Padding ekstra untuk query polling kosong. Tidak boleh lebih dari 31
	// karena kode prefiks padding dimulai dari 224.
	numPaddingForPoll = 8

	// Jadwal poll otomatis ketika tidak ada data yang dikirim.
	initPollDelay       = 500 * time.Millisecond
	maxPollDelay        = 10 * time.Second
	pollDelayMultiplier = 2.0

	// Batas burst query poll kosong akibat penerimaan data.
	pollLimit = 16

	// QTYPE tambahan di luar dns.RRTypeTXT (16) yang dipakai SlowDNS.
	// Konstanta kanoniknya tinggal di paket dns; di sini hanya alias
	// supaya kode lama tetap jalan.
	rrTypeNS    uint16 = dns.RRTypeNS    // RFC 1035
	rrTypeCNAME uint16 = dns.RRTypeCNAME // RFC 1035
	rrTypeNULL  uint16 = dns.RRTypeNULL  // RFC 1035 (usang, tapi justru "licin" di resolver)
	rrTypeMX    uint16 = dns.RRTypeMX    // RFC 1035
	rrTypeSRV   uint16 = dns.RRTypeSRV   // RFC 2782
)

// autoCandidate adalah satu kandidat kalibrasi AUTO: kode internal jenis
// muatan (HC=61, TU=0xFF00, ST=0xFF10, atau nomor wire untuk tipe biasa),
// nomor QTYPE di kawat, plus apakah kandidat ini memakai mode Short TXT
// (ST memakai kawat TXT 16 yang sama dengan TXT biasa, jadi dibedakan
// lewat flag ini, bukan nomor).
type autoCandidate struct {
	code     uint16
	qtype    uint16
	shortTXT bool
}

// autoCandidates urutan tipe yang dicoba saat mode AUTO (hasil bedah
// HTTP Custom 8.1.15, SLOWDNS-DEEP-DIVE.md section 4/5): HC, TU, NULL,
// LC, TXT, RX, VX, FT, BX, ST. CNAME/MX/NS/SRV TIDAK dicoba di AUTO -
// server ePro baru kemungkinan tidak melayaninya - tetapi decoder-nya
// tetap dipertahankan sebagai fallback untuk server lama. RX = HTTPS 65,
// VX = SVCB 64, FT = DNSKEY 48.
var autoCandidates = []autoCandidate{
	{code: payloadTypeHC, qtype: rrTypeHC},
	{code: payloadTypeTU, qtype: wireTypeForCode(payloadTypeTU)},
	{code: dns.RRTypeNULL, qtype: rrTypeNULL},
	{code: payloadTypeLC, qtype: rrTypeLC},
	{code: dns.RRTypeTXT, qtype: dns.RRTypeTXT},
	{code: dns.RRTypeHTTPS, qtype: dns.RRTypeHTTPS},
	{code: dns.RRTypeSVCB, qtype: dns.RRTypeSVCB},
	{code: dns.RRTypeDNSKEY, qtype: dns.RRTypeDNSKEY},
	{code: payloadTypeBX, qtype: rrTypeBX},
	{code: payloadTypeST, qtype: dns.RRTypeTXT, shortTXT: true},
}

// typeName untuk log.
func typeName(qt uint16) string {
	switch qt {
	case rrTypeNULL:
		return "NULL"
	case dns.RRTypeTXT:
		return "TXT"
	case rrTypeCNAME:
		return "CNAME"
	case rrTypeMX:
		return "MX"
	case rrTypeNS:
		return "NS"
	case rrTypeSRV:
		return "SRV"
	case dns.RRTypeDNSKEY:
		return "DNSKEY"
	case dns.RRTypeSVCB:
		return "SVCB"
	case dns.RRTypeHTTPS:
		return "HTTPS"
	case rrTypeHC:
		return "HC"
	case rrTypeLC:
		return "LC"
	case rrTypeBX:
		return "BX"
	case dns.PayloadCodeTU:
		return "TU"
	case dns.PayloadCodeShortTXT:
		return "ST"
	case dns.PayloadCodeCompactNULL:
		return "NULL-compact"
	case dns.PayloadCodeCompactFT:
		return "FT-compact"
	}
	return fmt.Sprintf("TYPE%d", qt)
}

// cnameWindow mencatat ID query CNAME yang sudah dikirim beserta
// waktunya; jawaban yang ID-nya sudah kedaluwarsa diabaikan. Ini meniru
// "cnameWindow" hasil bedah HTTP Custom 8.1.15 (D11) dalam bentuk minimal:
// kirim → tunggu balasan → timeout 2 detik → expire.
type cnameWindow struct {
	mu      sync.Mutex
	pending map[uint16]time.Time
	timeout time.Duration
}

func newCNAMEWindow(timeout time.Duration) *cnameWindow {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &cnameWindow{pending: make(map[uint16]time.Time), timeout: timeout}
}

// afterSend mencatat satu query CNAME yang baru dikirim.
func (w *cnameWindow) afterSend(id uint16) {
	w.mu.Lock()
	w.pending[id] = time.Now()
	w.mu.Unlock()
}

// seen melaporkan apakah satu jawaban dengan ID ini masih ditunggu dan
// belum kedaluwarsa.
func (w *cnameWindow) seen(id uint16) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	sent, ok := w.pending[id]
	if !ok {
		return false
	}
	return time.Since(sent) <= w.timeout
}

// expire membuang entri yang sudah kedaluwarsa.
func (w *cnameWindow) expire() {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	for id, sent := range w.pending {
		if now.Sub(sent) > w.timeout {
			delete(w.pending, id)
		}
	}
}

// base32Encoding tanpa padding, huruf kecil, sesuai dnstt.
var base32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// DNSPacketConn menyediakan antarmuka net.PacketConn di atas query DNS.
// Paket dikodekan sebagai QNAME base32 (ClientID + padding + data) dan
// diterima kembali melalui RDATA record TXT/NULL/CNAME/MX/NS/SRV.
type DNSPacketConn struct {
	clientID turbotunnel.ClientID
	domain   dns.Name
	// qtype: tipe record untuk query upstream.
	qtype uint16
	// ednsLimit: ukuran payload UDP maksimum di OPT record (0 = 1232,
	// default server ePro).
	ednsLimit int
	// shortTXT: true = query upstream memakai mode Short TXT (ST) dari
	// paket shorttxt, bukan envelope dnstt klasik.
	shortTXT bool
	// qnameLimit: budget QNAME untuk mode ST (0 = target ST ~128 byte).
	qnameLimit int
	// compactQuery: true = muatan kecil dikirim via EncodeCompactUpload
	// bila QTYPE-nya mengizinkan (UsesCompactUpload).
	compactQuery bool
	// cnameWin: jendela jawaban CNAME (ID + timeout); nil = tidak dipakai.
	cnameWin *cnameWindow
	logf     func(format string, args ...interface{})
	// pollChan mengizinkan sendLoop mengirim query polling kosong.
	pollChan chan struct{}
	// done ditutup oleh Close untuk menghentikan loop kirim/terima.
	done      chan struct{}
	closeOnce sync.Once
	// QueuePacketConn penerima langsung ReadFrom/WriteTo.
	*turbotunnel.QueuePacketConn
}

// Close menghentikan loop kirim/terima. Aman dipanggil berkali-kali.
func (c *DNSPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.done) })
	return nil
}

// NewDNSPacketConn membuat DNSPacketConn. transport mengirim/menerima pesan
// DNS mentah (mis. *net.UDPConn). qtype dipakai untuk semua query upstream.
func NewDNSPacketConn(
	transport net.PacketConn,
	addr net.Addr,
	domain dns.Name,
	qtype uint16,
	ednsLimit int,
	logf func(format string, args ...interface{}),
) *DNSPacketConn {
	return NewDNSPacketConnMode(transport, addr, domain, qtype, ednsLimit, 0, false, false, logf)
}

// NewDNSPacketConnMode sama dengan NewDNSPacketConn tetapi dengan mode
// Short TXT dan upload ringkas: shortTXT=true memakai query ST dari paket
// shorttxt (budget qnameLimit; 0 = target ST ~128 byte), compactQuery=true
// membungkus muatan kecil dengan EncodeCompactUpload bila QTYPE-nya
// mengizinkan.
func NewDNSPacketConnMode(
	transport net.PacketConn,
	addr net.Addr,
	domain dns.Name,
	qtype uint16,
	ednsLimit, qnameLimit int,
	shortTXT, compactQuery bool,
	logf func(format string, args ...interface{}),
) *DNSPacketConn {
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	clientID := turbotunnel.NewClientID()
	c := &DNSPacketConn{
		clientID:        clientID,
		domain:          domain,
		qtype:           qtype,
		ednsLimit:       ednsLimit,
		shortTXT:        shortTXT,
		qnameLimit:      qnameLimit,
		compactQuery:    compactQuery,
		cnameWin:        newCNAMEWindow(2 * time.Second),
		logf:            logf,
		pollChan:        make(chan struct{}, pollLimit),
		done:            make(chan struct{}),
		QueuePacketConn: turbotunnel.NewQueuePacketConn(clientID, 0),
	}
	go func() {
		err := c.recvLoop(transport)
		// Socket tertutup adalah akhir yang normal saat tunnel di-Stop.
		if err != nil && !errors.Is(err, net.ErrClosed) {
			c.logf("SlowDNS recvLoop berhenti: %v", err)
		}
	}()
	go func() {
		err := c.sendLoop(transport, addr)
		if err != nil && !errors.Is(err, net.ErrClosed) {
			c.logf("SlowDNS sendLoop berhenti: %v", err)
		}
	}()
	return c
}

// buildQuery menyusun pesan query DNS dari satu paket (p kosong = polling).
// Isi QNAME sebelum base32: ClientID(8) ‖ 0xE0+n ‖ n byte acak ‖ [len ‖ data].
// ednsLimit 0 berarti 1232 (default server ePro).
func buildQuery(clientID turbotunnel.ClientID, domain dns.Name, qtype uint16, p []byte, ednsLimit int) ([]byte, error) {
	wire, _, err := buildQueryWithID(clientID, domain, qtype, p, ednsLimit)
	return wire, err
}

// buildQueryWithID sama dengan buildQuery tetapi juga mengembalikan ID pesan
// DNS yang dipakai, supaya pengirim bisa mencatatnya (mis. jendela CNAME).
func buildQueryWithID(clientID turbotunnel.ClientID, domain dns.Name, qtype uint16, p []byte, ednsLimit int) ([]byte, uint16, error) {
	if len(p) >= 224 {
		return nil, 0, fmt.Errorf("paket terlalu panjang")
	}
	if ednsLimit <= 0 {
		ednsLimit = 1232
	}
	if ednsLimit < 512 {
		ednsLimit = 512
	}
	if ednsLimit > 4096 {
		ednsLimit = 4096
	}
	var buf bytes.Buffer
	// ClientID
	buf.Write(clientID[:])
	n := numPadding
	if len(p) == 0 {
		n = numPaddingForPoll
	}
	// Padding / peredam cache
	buf.WriteByte(byte(224 + n))
	io.CopyN(&buf, rand.Reader, int64(n))
	// Isi paket
	if len(p) > 0 {
		buf.WriteByte(byte(len(p)))
		buf.Write(p)
	}
	decoded := buf.Bytes()

	encoded := make([]byte, base32Encoding.EncodedLen(len(decoded)))
	base32Encoding.Encode(encoded, decoded)
	encoded = bytes.ToLower(encoded)
	labels := chunks(encoded, 63)
	labels = append(labels, domain...)
	name, err := dns.NewName(labels)
	if err != nil {
		return nil, 0, err
	}

	return buildQueryMessage(name, qtype, ednsLimit)
}

// buildQueryMessage menyusun pesan query DNS dari nama + QTYPE + EDNS0,
// mengembalikan wire format dan ID pesannya. Dipakai buildQueryWithID
// (jalur base32) dan buildCompactQuery (jalur base64).
func buildQueryMessage(name dns.Name, qtype uint16, ednsLimit int) ([]byte, uint16, error) {
	var id uint16
	binary.Read(rand.Reader, binary.BigEndian, &id)
	query := &dns.Message{
		ID:    id,
		Flags: 0x0100, // QR = 0, RD = 1
		Question: []dns.Question{
			{
				Name:  name,
				Type:  qtype,
				Class: dns.ClassIN,
			},
		},
		// EDNS(0)
		Additional: []dns.RR{
			{
				Name:  dns.Name{},
				Type:  dns.RRTypeOPT,
				Class: uint16(ednsLimit), // ukuran payload UDP peminta
				TTL:   0,
				Data:  []byte{},
			},
		},
	}
	wire, err := query.WireFormat()
	if err != nil {
		return nil, 0, err
	}
	return wire, id, nil
}

// buildCompactQuery menyusun query DNS jalur compact (base64) dari satu
// paket (p kosong = polling). Muatan di atas 400 byte ditolak
// (SLOWDNS-DEEP-DIVE.md section 9.2). Kode internal dinormalisasi ke
// QTYPE wire (0xFF12 -> 48, 0xFF10 -> 16, 0xFF0A -> 10); TU (0xFF00)
// tidak punya QTYPE wire dan harus dinormalisasi pemanggil dulu.
// Pembingkaian sama dengan buildQueryWithID (ClientID + padding + data),
// hanya pengodean transportnya base64 (EncodeCompactUpload), bukan
// base32. Alfabet base64 dan pembingkaian compact ini interpretasi Wanz
// (yang terbukti hanya "base64", section 9.2) - butuh runtime test.
func buildCompactQuery(clientID turbotunnel.ClientID, domain dns.Name, qtype uint16, p []byte, ednsLimit int) ([]byte, uint16, error) {
	if len(p) > 400 {
		return nil, 0, fmt.Errorf("muatan compact terlalu panjang: %d byte (maks 400)", len(p))
	}
	wire := dns.WireTypeCode(qtype)
	if wire == 0 {
		return nil, 0, fmt.Errorf("tipe %d tidak punya QTYPE wire, normalisasi dulu sebelum query dikirim", qtype)
	}
	if ednsLimit <= 0 {
		ednsLimit = 1232
	}
	if ednsLimit < 512 {
		ednsLimit = 512
	}
	if ednsLimit > 4096 {
		ednsLimit = 4096
	}
	var buf bytes.Buffer
	// ClientID
	buf.Write(clientID[:])
	n := numPadding
	if len(p) == 0 {
		n = numPaddingForPoll
	}
	// Padding / peredam cache
	buf.WriteByte(byte(224 + n))
	io.CopyN(&buf, rand.Reader, int64(n))
	// Isi paket
	if len(p) > 0 {
		buf.WriteByte(byte(len(p)))
		buf.Write(p)
	}
	decoded := buf.Bytes()

	// Jalur compact: base64 (EncodeCompactUpload), bukan base32.
	encoded := dns.EncodeCompactUpload(decoded)
	labels := chunks(encoded, 63)
	labels = append(labels, domain...)
	name, err := dns.NewName(labels)
	if err != nil {
		return nil, 0, err
	}
	return buildQueryMessage(name, wire, ednsLimit)
}

// parsePackets memecah payload menjadi paket ber-prefiks panjang 2 byte
// (big-endian) — format downstream dnstt/SlowDNS.
func parsePackets(payload []byte) [][]byte {
	var out [][]byte
	r := bytes.NewReader(payload)
	for {
		var n uint16
		err := binary.Read(r, binary.BigEndian, &n)
		if err != nil {
			break
		}
		p := make([]byte, n)
		_, err = io.ReadFull(r, p)
		if err != nil {
			break
		}
		out = append(out, p)
	}
	return out
}

// parsePacketsStrict sama dengan parsePackets tetapi hanya berhasil bila
// SELURUH payload habis terpakai oleh paket-paket lengkap ber-prefiks
// panjang 2 byte; bila ada sisa/truncation, mengembalikan nil. Dipakai
// untuk tipe service-binding (DNSKEY/SVCB/HTTPS, fix3): upstream dnstt
// membingkai SEMUA data downstream sebagai aliran paket ber-prefiks
// panjang, dan HC memecahnya lewat nextPacket setelah decode — tetapi
// server ePro ini juga mengirim ack kosong 8 byte (`00 01 00 ff 00 00
// 01 01`) yang BUKAN aliran ber-prefiks; strict-parse membedakan
// keduanya (aliran valid -> dipecah; ack/blob mentah -> fallback satu
// paket utuh di pemanggil, bukan paket parsial yang salah).
func parsePacketsStrict(payload []byte) [][]byte {
	if len(payload) == 0 {
		return nil
	}
	packets := parsePackets(payload)
	if len(packets) == 0 {
		return nil
	}
	used := 0
	for _, p := range packets {
		used += 2 + len(p)
	}
	if used != len(payload) {
		return nil
	}
	return packets
}

// nameLabels membaca nama DNS tak-terkompresi dari RDATA. Pointer kompresi
// tidak didukung (server dnstt/ePro menulis nama apa adanya).
func nameLabels(rdata []byte) ([][]byte, bool) {
	var labels [][]byte
	i := 0
	for i < len(rdata) {
		n := int(rdata[i])
		i++
		if n == 0 {
			return labels, true
		}
		if n&0xC0 != 0 {
			// Pointer kompresi (0xC0..) atau label reserved.
			return nil, false
		}
		if i+n > len(rdata) {
			return nil, false
		}
		labels = append(labels, rdata[i:i+n])
		i += n
	}
	return nil, false
}

// payloadFromName mengambil payload dari nama yang disisipkan di RDATA
// (mode CNAME/MX/NS/SRV): label base32 sebelum domain tunnel digabung,
// didekode base32, lalu dipecah menjadi paket.
func payloadFromName(rdata []byte, domain dns.Name) [][]byte {
	labels, ok := nameLabels(rdata)
	if !ok || len(labels) < len(domain) {
		return nil
	}
	tail := labels[len(labels)-len(domain):]
	for i := range tail {
		if !bytes.Equal(tail[i], domain[i]) {
			return nil
		}
	}
	var cat []byte
	for _, l := range labels[:len(labels)-len(domain)] {
		cat = append(cat, l...)
	}
	// Data label selalu ditulis huruf kecil di kawat (seperti QNAME dnstt);
	// dekoder base32 standar memakai huruf besar — sama seperti dnstt-server.
	decoded, err := base32Encoding.DecodeString(strings.ToUpper(string(cat)))
	if err != nil {
		return nil
	}
	return parsePackets(decoded)
}

// decodeAnswerPackets mengekstrak paket downstream dari satu record jawaban
// sesuai tipe RDATA-nya. TXT/NULL/FT/BX/HC/LC/SVCB/HTTPS diurai lewat
// dns.DecodePayload (decoder ketat tahap 2); CNAME/MX/NS/SRV tetap memakai
// payloadFromName (decoder lama, dipertahankan untuk server lama); tipe
// tak dikenal diabaikan dengan log.
func decodeAnswerPackets(answer dns.RR, domain dns.Name, logf func(string, ...interface{})) [][]byte {
	switch answer.Type {
	case dns.RRTypeTXT, rrTypeNULL:
		payload, err := dns.DecodePayload(answer)
		if err != nil {
			logf("SlowDNS: RDATA %s tidak valid: %v", typeName(answer.Type), err)
			return nil
		}
		return parsePackets(payload)
	case rrTypeCNAME, rrTypeNS:
		return payloadFromName(answer.Data, domain)
	case rrTypeMX:
		if len(answer.Data) > 2 {
			return payloadFromName(answer.Data[2:], domain)
		}
	case rrTypeSRV:
		if len(answer.Data) > 6 {
			return payloadFromName(answer.Data[6:], domain)
		}
	case dns.RRTypeDNSKEY, dns.RRTypeSVCB, dns.RRTypeHTTPS:
		// Muatan DNSKEY/SVCB/HTTPS (fix3): downstream dnstt adalah
		// aliran paket ber-prefiks panjang 2 byte (HC memecahnya
		// lewat nextPacket setelah decode), jadi coba pecah dulu
		// secara ketat; bila payload BUKAN aliran ber-prefiks yang
		// utuh (mis. ack kosong 8 byte server `00 01 00 ff 00 00 01
		// 01`, atau satu segmen KCP mentah tanpa prefiks), pakai
		// seluruh payload sebagai satu paket seperti sebelumnya.
		// Tanpa pemecahan ini, blob aliran yang disuapkan utuh ke
		// KCP akan dibuang diam-diam (2 byte pertama = panjang,
		// bukan conv KCP) sehingga data tidak pernah mengalir.
		payload, err := dns.DecodePayload(answer)
		if err != nil {
			logf("SlowDNS: RDATA %s tidak valid: %v", typeName(answer.Type), err)
			return nil
		}
		if len(payload) == 0 {
			return nil
		}
		if packets := parsePacketsStrict(payload); packets != nil {
			return packets
		}
		return [][]byte{payload}
	case rrTypeBX, rrTypeHC, rrTypeLC:
		// BX/HC/LC: decoder mengembalikan aliran byte mentah
		// (setelah magic BX dilepas / passthrough HC-LC); aliran itu
		// dipecah menjadi paket ber-prefiks panjang seperti TXT/NULL.
		// Asumsi framing downstream dnstt ini belum terbukti runtime
		// untuk ketiga tipe ini.
		payload, err := dns.DecodePayload(answer)
		if err != nil {
			logf("SlowDNS: RDATA %s tidak valid: %v", typeName(answer.Type), err)
			return nil
		}
		return parsePackets(payload)
	default:
		// Tipe tak dikenal: diabaikan (dulu dicoba sebagai BX
		// best-effort; sejak tahap 2 BX punya nomor RR sendiri, 40).
		logf("SlowDNS: tipe jawaban %s tidak didukung, diabaikan", typeName(answer.Type))
		return nil
	}
	return nil
}

// dnsResponsePackets memeriksa jawaban DNS lalu mengambil semua paket
// downstream dari setiap record yang cocok dengan domain tunnel.
func (c *DNSPacketConn) dnsResponsePackets(resp *dns.Message) [][]byte {
	if resp.Flags&0x8000 != 0x8000 {
		// QR != 1, bukan jawaban.
		return nil
	}
	if resp.Flags&0x000f != dns.RcodeNoError {
		// RCODE != NOERROR (mis. NXDOMAIN dari resolver yang salah).
		return nil
	}

	var packets [][]byte
	for _, answer := range resp.Answer {
		if _, ok := answer.Name.TrimSuffix(c.domain); !ok {
			// Bukan nama milik tunnel.
			continue
		}
		if answer.Type == rrTypeCNAME && c.cnameWin != nil {
			// Jendela CNAME: jawaban yang ID-nya sudah kedaluwarsa
			// (atau tidak pernah dikirim) diabaikan.
			c.cnameWin.expire()
			if !c.cnameWin.seen(resp.ID) {
				c.logf("SlowDNS: jawaban CNAME ID %d di luar jendela, diabaikan", resp.ID)
				continue
			}
		}
		packets = append(packets, decodeAnswerPackets(answer, c.domain, c.logf)...)
	}
	return packets
}

// recvLoop menerima jawaban DNS, memecah paketnya, dan mengantrekannya untuk
// ReadFrom. Setiap jawaban berisi data mengizinkan satu poll segera.
func (c *DNSPacketConn) recvLoop(transport net.PacketConn) error {
	for {
		// Berhenti bersih saat tunnel ditutup.
		select {
		case <-c.done:
			return nil
		default:
		}
		var buf [4096]byte
		n, addr, err := transport.ReadFrom(buf[:])
		if err != nil {
			select {
			case <-c.done:
				return nil
			default:
			}
			return err
		}

		resp, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil {
			c.logf("SlowDNS: MessageFromWireFormat: %v", err)
			continue
		}

		any := false
		for _, p := range c.dnsResponsePackets(&resp) {
			any = true
			c.QueuePacketConn.QueueIncoming(p, addr)
		}

		if any {
			select {
			case c.pollChan <- struct{}{}:
			default:
			}
		}
	}
}

// chunks memecah p menjadi subirisan <= n byte.
func chunks(p []byte, n int) [][]byte {
	var result [][]byte
	for len(p) > 0 {
		sz := len(p)
		if sz > n {
			sz = n
		}
		result = append(result, p[:sz])
		p = p[sz:]
	}
	return result
}

// send mengirim satu paket sebagai query DNS dengan QTYPE terpilih.
// Mode ST memakai query Short TXT (budget pendek; muatan besar otomatis
// memakai query extended). Mode compact (compactQuery aktif dan QTYPE-nya
// mengizinkan) memakai query base64 lewat buildCompactQuery; muatan di
// atas 400 byte ditolak di sana.
func (c *DNSPacketConn) send(transport net.PacketConn, p []byte, addr net.Addr) error {
	if c.compactQuery && dns.UsesCompactUpload(c.qtype) {
		// Jalur compact (base64): TU dan varian compact (0xFF0A/0xFF12)
		// serta mode LC. Format pastinya belum terverifikasi runtime
		// (SLOWDNS-DEEP-DIVE.md section 9.2); hanya dipakai bila
		// profil mengaktifkannya (compactQuery).
		buf, _, err := buildCompactQuery(c.clientID, c.domain, c.qtype, p, c.ednsLimit)
		if err != nil {
			return err
		}
		_, err = transport.WriteTo(buf, addr)
		return err
	}
	if c.shortTXT {
		var buf []byte
		var err error
		clientID := [8]byte(c.clientID)
		if len(p) <= shorttxt.PayloadSizeForQName(c.qnameLimit, c.domain) {
			if c.ednsLimit > 0 {
				buf, err = shorttxt.BuildQueryWithEDNS(clientID, c.domain, p, c.ednsLimit)
			} else {
				buf, err = shorttxt.BuildQueryForQName(clientID, c.domain, p, c.qnameLimit)
			}
		} else {
			buf, err = shorttxt.BuildExtendedQuery(clientID, c.domain, p, c.qnameLimit)
		}
		if err != nil {
			return err
		}
		_, err = transport.WriteTo(buf, addr)
		return err
	}
	buf, id, err := buildQueryWithID(c.clientID, c.domain, c.qtype, p, c.ednsLimit)
	if err != nil {
		return err
	}
	if c.qtype == rrTypeCNAME && c.cnameWin != nil {
		c.cnameWin.afterSend(id)
	}
	_, err = transport.WriteTo(buf, addr)
	return err
}

// sendLoop mengirim paket keluar dan melakukan polling berkala.
func (c *DNSPacketConn) sendLoop(transport net.PacketConn, addr net.Addr) error {
	pollDelay := initPollDelay
	pollTimer := time.NewTimer(pollDelay)
	for {
		var p []byte
		outgoing := c.QueuePacketConn.OutgoingQueue(addr)
		pollTimerExpired := false
		// Utamakan paket data; poll hanya bila tidak ada paket.
		select {
		case p = <-outgoing:
		case <-c.done:
			return nil
		default:
			select {
			case p = <-outgoing:
			case <-c.pollChan:
			case <-pollTimer.C:
				pollTimerExpired = true
			case <-c.done:
				return nil
			}
		}

		if len(p) > 0 {
			// Paket data menggantikan satu kesempatan poll.
			select {
			case <-c.pollChan:
			default:
			}
		}

		if pollTimerExpired {
			pollDelay = time.Duration(float64(pollDelay) * pollDelayMultiplier)
			if pollDelay > maxPollDelay {
				pollDelay = maxPollDelay
			}
		} else {
			if !pollTimer.Stop() {
				<-pollTimer.C
			}
			pollDelay = initPollDelay
		}
		pollTimer.Reset(pollDelay)

		// Satu paket per query — kapasitas query terbatas.
		err := c.send(transport, p, addr)
		if err != nil {
			// Setelah tunnel ditutup, jangan membanjiri log dengan
			// "use of closed network connection" berulang.
			select {
			case <-c.done:
				return nil
			default:
			}
			c.logf("SlowDNS send: %v", err)
			continue
		}
	}
}

// probeQType mengirim satu query polling kosong dengan tipe tertentu dan
// menunggu jawaban server tunnel. true = tipe ini lolos resolver + server.
func probeQType(resolver *net.UDPAddr, domain dns.Name, qtype uint16, timeout time.Duration) bool {
	sock, err := dialUDP(resolver)
	if err != nil {
		return false
	}
	defer sock.Close()
	clientID := turbotunnel.NewClientID()
	buf, err := buildQuery(clientID, domain, qtype, nil, 0)
	if err != nil {
		return false
	}
	if err := sock.SetDeadline(time.Now().Add(timeout)); err != nil {
		return false
	}
	if _, err := sock.Write(buf); err != nil {
		return false
	}
	var rsp [4096]byte
	for {
		n, err := sock.Read(rsp[:])
		if err != nil {
			return false
		}
		msg, err := dns.MessageFromWireFormat(rsp[:n])
		if err != nil {
			continue
		}
		if msg.Flags&0x8000 != 0x8000 {
			continue
		}
		if msg.Flags&0x000f != dns.RcodeNoError {
			// Resolver/server menolak tipe ini (FORMERR/REFUSED/SERVFAIL).
			return false
		}
		for _, a := range msg.Answer {
			if _, ok := a.Name.TrimSuffix(domain); ok && a.Type == qtype {
				return true
			}
		}
		// Jawaban belum cocok; baca lagi sampai deadline.
	}
}

// probeQTypeSpec menguji satu tipe lewat transport apa pun (UDP/DoH/DoT).
func probeQTypeSpec(spec resolverSpec, domain dns.Name, qtype uint16, timeout time.Duration) bool {
	if spec.kind == "udp" {
		raddr, err := net.ResolveUDPAddr("udp", spec.addr)
		if err != nil {
			return false
		}
		return probeQType(raddr, domain, qtype, timeout)
	}

	tr, err := openTransport(spec)
	if err != nil {
		return false
	}
	defer tr.Close()
	buf, err := buildQuery(turbotunnel.NewClientID(), domain, qtype, nil, 0)
	if err != nil {
		return false
	}
	if _, err := tr.WriteTo(buf, tr.addr); err != nil {
		return false
	}

	type result struct {
		rsp []byte
		ok  bool
	}
	ch := make(chan result, 1)
	go func() {
		var rsp [4096]byte
		n, _, err := tr.ReadFrom(rsp[:])
		if err != nil {
			ch <- result{}
			return
		}
		out := make([]byte, n)
		copy(out, rsp[:n])
		ch <- result{rsp: out, ok: true}
	}()
	select {
	case res := <-ch:
		if !res.ok {
			return false
		}
		msg, err := dns.MessageFromWireFormat(res.rsp)
		if err != nil || msg.Flags&0x8000 != 0x8000 || msg.Flags&0x000f != dns.RcodeNoError {
			return false
		}
		for _, a := range msg.Answer {
			if _, ok := a.Name.TrimSuffix(domain); ok && a.Type == qtype {
				return true
			}
		}
		return false
	case <-time.After(timeout):
		// Tutup transport supaya goroutine ReadFrom tidak menggantung.
		tr.Close()
		return false
	}
}

// calibrateQType memilih tipe record mode AUTO. Dipakai mode AUTO,
// meniru "Automatic calibration" SlowDNS HTTP Custom 8.1.15: seleksi
// berbasis goodput + cache (selectAutomaticRecord), lalu fallback ke
// probe liveness satu-per-satu bila seleksi goodput tidak menghasilkan
// pemenang (mis. server tanpa -diagnostics hanya membalas ack kecil
// sehingga sampel 16 KiB tidak terkumpul). Mengembalikan tipe kawat
// yang lolos plus apakah kandidat itu memakai mode Short TXT (ST memakai
// kawat TXT yang sama dengan TXT biasa).
//
// Sejak fix3, bila pubkey tersedia, selectAutomaticRecord mencoba dulu
// race terautentikasi (sesi Noise sungguhan per kandidat). Bila race
// itu DAN race goodput mentah sama-sama gagal, calibrateQType TIDAK
// lagi jatuh ke probe liveness coin-flip: ia mengembalikan error yang
// jelas ("tidak ada tipe yang melayani") supaya run() gagal cepat
// dengan alasan yang terlihat di LOG/baris status, bukan memilih tipe
// mati (ST) lalu menggantung 20 detik di WaitReady. Jalur liveness
// hanya dipertahankan bila pubkey kosong (profil tanpa pubkey).
func calibrateQType(spec resolverSpec, domain dns.Name, pubkey []byte, timeout time.Duration, logf func(string, ...interface{})) (uint16, bool, error) {
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	if wire, st, ok := selectAutomaticRecord(spec, domain, pubkey, timeout, false, logf); ok {
		return wire, st, nil
	}
	if len(pubkey) > 0 {
		// Race terautentikasi + race goodput mentah sudah dicoba di
		// selectAutomaticRecord dan keduanya gagal: tidak ada tipe
		// yang terbukti melayani. Jangan coin-flip ST (fix3).
		err := fmt.Errorf("kalibrasi AUTO gagal: tidak ada tipe record yang melayani (handshake terautentikasi gagal untuk semua tipe dan probe goodput tidak menghasilkan pemenang)")
		logf("SlowDNS: %v", err)
		return 0, false, err
	}
	for _, cand := range autoCandidates {
		logf("SlowDNS: kalibrasi tipe %s…", candidateName(cand))
		if probeQTypeSpec(spec, domain, cand.qtype, timeout) {
			return cand.qtype, cand.shortTXT, nil
		}
	}
	return rrTypeNULL, false, nil
}
