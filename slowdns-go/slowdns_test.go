package slowdns

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"wanz/slowdns/internal/dns"
	"wanz/slowdns/internal/noise"
	"wanz/slowdns/internal/noise/hcauth"
	"wanz/slowdns/internal/shorttxt"
	"wanz/slowdns/internal/turbotunnel"
)

func testDomain(t *testing.T) dns.Name {
	t.Helper()
	d, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatalf("ParseName: %v", err)
	}
	return d
}

// Query harus mengandung ClientID + padding + paket di dalam QNAME base32.
func TestBuildQueryCarriesPacketInQName(t *testing.T) {
	domain := testDomain(t)
	clientID := turbotunnel.ClientID{1, 2, 3, 4, 5, 6, 7, 8}
	packet := []byte("hello-tunnel")

	wire, err := buildQuery(clientID, domain, rrTypeNULL, packet, 0)
	if err != nil {
		t.Fatalf("buildQuery: %v", err)
	}
	msg, err := dns.MessageFromWireFormat(wire)
	if err != nil {
		t.Fatalf("MessageFromWireFormat: %v", err)
	}
	if len(msg.Question) != 1 {
		t.Fatalf("question = %d, want 1", len(msg.Question))
	}
	q := msg.Question[0]
	if q.Type != rrTypeNULL {
		t.Fatalf("qtype = %d, want NULL(10)", q.Type)
	}
	labels, _ := q.Name.TrimSuffix(domain)
	if len(labels) == 0 {
		t.Fatal("QNAME tidak membawa label data")
	}
	var encoded strings.Builder
	for _, l := range labels {
		encoded.Write(l)
	}
	decoded, err := base32Encoding.DecodeString(strings.ToUpper(encoded.String()))
	if err != nil {
		t.Fatalf("base32 decode: %v", err)
	}
	if !bytes.HasPrefix(decoded, clientID[:]) {
		t.Fatal("ClientID tidak di awal QNAME terenkode")
	}
	padLen := int(decoded[8]) - 224
	if padLen != numPadding {
		t.Fatalf("padding = %d, want %d", padLen, numPadding)
	}
	rest := decoded[9+padLen:]
	if int(rest[0]) != len(packet) || !bytes.Equal(rest[1:], packet) {
		t.Fatalf("paket tidak utuh di QNAME: %q", rest)
	}
}

func TestParsePacketsSplitsLengthPrefixed(t *testing.T) {
	var payload []byte
	for _, p := range [][]byte{[]byte("alpha"), []byte("beta"), bytes.Repeat([]byte{7}, 300)} {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(p)))
		payload = append(payload, l[:]...)
		payload = append(payload, p...)
	}
	got := parsePackets(payload)
	if len(got) != 3 {
		t.Fatalf("pakets = %d, want 3", len(got))
	}
	if string(got[0]) != "alpha" || string(got[1]) != "beta" || len(got[2]) != 300 {
		t.Fatal("isi paket tidak sesuai")
	}
}

func TestDecodeAnswerTXTAndNULL(t *testing.T) {
	domain := testDomain(t)
	logf := func(string, ...interface{}) {}

	var body []byte
	for _, p := range [][]byte{[]byte("abc"), []byte("defg")} {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(p)))
		body = append(body, l[:]...)
		body = append(body, p...)
	}

	name, err := dns.NewName(append([][]byte{[]byte("abcd1234")}, domain...))
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}

	// TXT: RDATA character-string.
	txt := dns.RR{Name: name, Type: dns.RRTypeTXT, Data: dns.EncodeRDataTXT(body)}
	if got := decodeAnswerPackets(txt, domain, logf); len(got) != 2 || string(got[0]) != "abc" {
		t.Fatalf("TXT decode salah: %v", got)
	}

	// NULL: RDATA mentah.
	nullRR := dns.RR{Name: name, Type: rrTypeNULL, Data: body}
	if got := decodeAnswerPackets(nullRR, domain, logf); len(got) != 2 || string(got[1]) != "defg" {
		t.Fatalf("NULL decode salah: %v", got)
	}
}

func TestDecodeAnswerNameBearingTypes(t *testing.T) {
	domain := testDomain(t)
	logf := func(string, ...interface{}) {}

	var body []byte
	for _, p := range [][]byte{[]byte("xy"), []byte("zw")} {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(p)))
		body = append(body, l[:]...)
		body = append(body, p...)
	}
	encoded := strings.ToLower(base32Encoding.EncodeToString(body))
	labels := chunks([]byte(encoded), 63)
	labels = append(labels, domain...)
	name, err := dns.NewName(labels)
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}

	// CNAME: RDATA adalah nama.
	cname := dns.RR{Name: name, Type: rrTypeCNAME, Data: nameRData(t, name)}
	if got := decodeAnswerPackets(cname, domain, logf); len(got) != 2 || string(got[0]) != "xy" {
		t.Fatalf("CNAME decode salah: %v", got)
	}

	// MX: 2 byte preference + nama.
	mx := append([]byte{0, 10}, nameRData(t, name)...)
	mxRR := dns.RR{Name: name, Type: rrTypeMX, Data: mx}
	if got := decodeAnswerPackets(mxRR, domain, logf); len(got) != 2 || string(got[1]) != "zw" {
		t.Fatalf("MX decode salah: %v", got)
	}

	// SRV: 6 byte (priority, weight, port) + nama.
	srv := append([]byte{0, 5, 0, 5, 1, 187}, nameRData(t, name)...)
	srvRR := dns.RR{Name: name, Type: rrTypeSRV, Data: srv}
	if got := decodeAnswerPackets(srvRR, domain, logf); len(got) != 2 {
		t.Fatalf("SRV decode salah: %v", got)
	}
}

// nameRData menyusun RDATA nama tanpa kompresi (label + 0 terminator).
func nameRData(t *testing.T, name dns.Name) []byte {
	t.Helper()
	var out []byte
	for _, label := range name {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func TestParseQType(t *testing.T) {
	if qt, _ := parseQType("null"); qt != rrTypeNULL {
		t.Fatal("null harus 10")
	}
	if qt, _ := parseQType("txt"); qt != dns.RRTypeTXT {
		t.Fatal("txt harus 16")
	}
	for _, s := range []string{"AUTO", "auto", "CNAME", "MX", "NS", "SRV"} {
		if _, ok := parseQType(s); !ok {
			t.Fatalf("%s harus dikenali", s)
		}
	}
	if _, ok := parseQType("AXFR"); ok {
		t.Fatal("AXFR tidak boleh dikenali")
	}
}

func TestNormalizeResolver(t *testing.T) {
	if got := normalizeResolver("1.1.1.1"); got != "1.1.1.1:53" {
		t.Fatalf("normalizeResolver(1.1.1.1) = %s", got)
	}
	if got := normalizeResolver("udp://8.8.8.8:53"); got != "8.8.8.8:53" {
		t.Fatalf("normalizeResolver(udp://8.8.8.8:53) = %s", got)
	}
	if got := normalizeResolver(""); got != "8.8.8.8:53" {
		t.Fatalf("normalizeResolver('') = %s", got)
	}
}

func TestParseResolverKinds(t *testing.T) {
	cases := []struct {
		in, kind, addr string
	}{
		{"8.8.8.8", "udp", "8.8.8.8:53"},
		{"udp://1.1.1.1:5353", "udp", "1.1.1.1:5353"},
		{"https://dns.google/dns-query", "doh", "https://dns.google/dns-query"},
		{"https://cloudflare-dns.com", "doh", "https://cloudflare-dns.com/dns-query"},
		{"tls://1.1.1.1", "dot", "1.1.1.1:853"},
		{"dot://dns.google:8853", "dot", "dns.google:8853"},
	}
	for _, c := range cases {
		spec, err := parseResolver(c.in)
		if err != nil {
			t.Fatalf("parseResolver(%q): %v", c.in, err)
		}
		if spec.kind != c.kind || spec.addr != c.addr {
			t.Fatalf("parseResolver(%q) = %s %s, want %s %s", c.in, spec.kind, spec.addr, c.kind, c.addr)
		}
	}
}

func TestBuildQueryEDNSLimit(t *testing.T) {
	domain := testDomain(t)
	wire, err := buildQuery(turbotunnel.ClientID{9}, domain, rrTypeNULL, []byte("x"), 1232)
	if err != nil {
		t.Fatalf("buildQuery: %v", err)
	}
	msg, err := dns.MessageFromWireFormat(wire)
	if err != nil {
		t.Fatalf("MessageFromWireFormat: %v", err)
	}
	if len(msg.Additional) != 1 || msg.Additional[0].Class != 1232 {
		t.Fatalf("EDNS0 class = %+v, want 1232", msg.Additional)
	}
}

func TestDnsNameCapacityHonoursLimit(t *testing.T) {
	domain := testDomain(t)
	full := dnsNameCapacity(domain, 0)
	small := dnsNameCapacity(domain, 96)
	if small >= full {
		t.Fatalf("batas 96 (%d) harus lebih kecil dari default (%d)", small, full)
	}
	if small < 0 || full < 80 {
		t.Fatalf("kapasitas tidak wajar: %d / %d", small, full)
	}
}

func TestCalibrationCandidates(t *testing.T) {
	got := candidates(0, qnameSteps)
	if len(got) != len(qnameSteps) || got[0] != 255 {
		t.Fatalf("kandidat default = %v", got)
	}
	got = candidates(200, qnameSteps)
	if got[0] != 200 {
		t.Fatalf("kandidat manual = %v", got)
	}
	for i := 1; i < len(got); i++ {
		if got[i] >= got[0] {
			t.Fatalf("kandidat harus menurun: %v", got)
		}
	}
}

func TestSetSocketProtectorNil(t *testing.T) {
	// Regresi crash v2.9.12: SetSocketProtector(nil) dipanggil setiap Stop.
	SetSocketProtector(nil)
	SetSocketProtector(nil)
	protectFd(1) // tanpa pelindung: tidak boleh panic
}

type recordingProtector struct{ calls int }

func (r *recordingProtector) Protect(fd int) bool {
	r.calls++
	return true
}

func TestSetSocketProtectorReceivesFd(t *testing.T) {
	p := &recordingProtector{}
	SetSocketProtector(p)
	protectFd(7)
	SetSocketProtector(nil)
	if p.calls != 1 {
		t.Fatalf("Protect dipanggil %d kali, mau 1", p.calls)
	}
	protectFd(8) // setelah dilepas: tidak ada panggilan tambahan
	if p.calls != 1 {
		t.Fatalf("Protect dipanggil setelah dilepas (%d)", p.calls)
	}
}

// ---------------------------------------------------------------------------
// Tes porting HTTP Custom 8.1.15 (ST, SVCB/HTTPS, DNSKEY, BX, EDNS 1232,
// HC-auth, varian prologue Noise).
// ---------------------------------------------------------------------------

func TestShortTXTBuildParseRoundTrip(t *testing.T) {
	domain := testDomain(t)
	clientID := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	payload := []byte("hello-shorttxt")

	// Query biasa (tanpa EDNS).
	wire, err := shorttxt.BuildQueryForQName(clientID, domain, payload, 128)
	if err != nil {
		t.Fatalf("BuildQueryForQName: %v", err)
	}
	got, isPoll, err := shorttxt.ParseQuery(wire, domain)
	if err != nil {
		t.Fatalf("ParseQuery: %v", err)
	}
	if isPoll || !bytes.Equal(got, payload) {
		t.Fatalf("round-trip biasa: got %q poll=%v, want %q", got, isPoll, payload)
	}

	// Query polling kosong dikenali sebagai poll.
	wirePoll, err := shorttxt.BuildQueryForQName(clientID, domain, nil, 128)
	if err != nil {
		t.Fatalf("BuildQueryForQName poll: %v", err)
	}
	if _, isPoll, err := shorttxt.ParseQuery(wirePoll, domain); err != nil || !isPoll {
		t.Fatalf("poll: isPoll=%v err=%v", isPoll, err)
	}

	// Varian EDNS (OPT 1232).
	wireEDNS, err := shorttxt.BuildQueryWithEDNS(clientID, domain, payload, 1232)
	if err != nil {
		t.Fatalf("BuildQueryWithEDNS: %v", err)
	}
	got, _, err = shorttxt.ParseQuery(wireEDNS, domain)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("round-trip EDNS: got %q err=%v", got, err)
	}
	msg, err := dns.MessageFromWireFormat(wireEDNS)
	if err != nil {
		t.Fatalf("MessageFromWireFormat EDNS: %v", err)
	}
	if len(msg.Additional) != 1 || msg.Additional[0].Class != 1232 {
		t.Fatalf("EDNS ST class = %+v, want 1232", msg.Additional)
	}

	// Query extended.
	wireExt, err := shorttxt.BuildExtendedQuery(clientID, domain, payload, 128)
	if err != nil {
		t.Fatalf("BuildExtendedQuery: %v", err)
	}
	got, err = shorttxt.ParseExtendedQuery(wireExt, domain)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("round-trip extended: got %q err=%v", got, err)
	}
	// Query extended DITOLAK ParseQuery biasa, dan sebaliknya.
	if _, _, err := shorttxt.ParseQuery(wireExt, domain); err == nil {
		t.Fatal("ParseQuery harus menolak query extended")
	}
	if _, err := shorttxt.ParseExtendedQuery(wire, domain); err == nil {
		t.Fatal("ParseExtendedQuery harus menolak query biasa")
	}
}

func TestShortTXTFragments(t *testing.T) {
	domain := testDomain(t)
	clientID := [8]byte{9, 8, 7, 6, 5, 4, 3, 2}
	payload := []byte("fragment-payload")

	// Extended = fragment yang dibungkus envelope; round-trip utuh.
	wire, err := shorttxt.BuildExtendedQuery(clientID, domain, payload, 128)
	if err != nil {
		t.Fatalf("BuildExtendedQuery: %v", err)
	}
	got, err := shorttxt.ParseExtendedQuery(wire, domain)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("extended fragment: got %q err=%v", got, err)
	}

	// Wire rusak (byte terakhir dibalik) harus ditolak salah satu parser.
	bad := make([]byte, len(wire))
	copy(bad, wire)
	bad[len(bad)-1] ^= 0xff
	if _, err := shorttxt.ParseExtendedQuery(bad, domain); err == nil {
		if _, _, err2 := shorttxt.ParseQuery(bad, domain); err2 == nil {
			t.Fatal("wire rusak harus ditolak parser ST")
		}
	}

	// IsQuery / IsExtendedQuery membedakan keduanya.
	msg, _ := dns.MessageFromWireFormat(wire)
	if !shorttxt.IsExtendedQuery(msg.Question[0].Name, domain) {
		t.Fatal("query extended harus dikenali IsExtendedQuery")
	}
	wire2, _ := shorttxt.BuildQueryForQName(clientID, domain, payload, 128)
	msg2, _ := dns.MessageFromWireFormat(wire2)
	if !shorttxt.IsQuery(msg2.Question[0].Name, domain) {
		t.Fatal("query biasa harus dikenali IsQuery")
	}
	if shorttxt.IsExtendedQuery(msg2.Question[0].Name, domain) {
		t.Fatal("query biasa tidak boleh dikenali sebagai extended")
	}
}

func TestShortTXTPayloadSize(t *testing.T) {
	domain := testDomain(t)
	short := shorttxt.PayloadSizeForQName(128, domain)
	full := shorttxt.PayloadSizeForQName(255, domain)
	if short >= full {
		t.Fatalf("budget pendek (%d) harus lebih kecil dari budget penuh (%d)", short, full)
	}
	if short <= 0 || full <= 0 {
		t.Fatalf("budget ST tidak wajar: %d / %d", short, full)
	}
	if got := shorttxt.PayloadSize(0, domain); got != short {
		t.Fatalf("PayloadSize(0) = %d, want %d (default 128)", got, short)
	}
	if ext := shorttxt.ExtendedPayloadSize(128, domain); ext <= short {
		t.Fatalf("budget extended (%d) harus lebih besar dari budget pendek (%d)", ext, short)
	}
	if idx := shorttxt.EDNSPollIndex(128); idx != 2 {
		t.Fatalf("EDNSPollIndex(128) = %d, want 2", idx)
	}
	if idx := shorttxt.EDNSPollIndex(255); idx != 6 {
		t.Fatalf("EDNSPollIndex(255) = %d, want 6", idx)
	}
	if size := shorttxt.EDNSResponseSize(0); size != 1232-48 {
		t.Fatalf("EDNSResponseSize(0) = %d, want %d", size, 1232-48)
	}
}

func TestParseQTypeNew(t *testing.T) {
	if qt, _ := parseQType("ST"); qt != dns.RRTypeTXT {
		t.Fatalf("ST harus memakai kawat TXT(16), dapat %d", qt)
	}
	if !isShortTXTQType("ST") || !isShortTXTQType("short txt") {
		t.Fatal("ST harus dikenali sebagai mode Short TXT")
	}
	if qt, _ := parseQType("SVCB"); qt != dns.RRTypeSVCB {
		t.Fatalf("SVCB harus 64, dapat %d", qt)
	}
	if qt, _ := parseQType("HTTPS"); qt != dns.RRTypeHTTPS {
		t.Fatalf("HTTPS harus 65, dapat %d", qt)
	}
	// Tahap 2 (SLOWDNS-DEEP-DIVE.md section 1-2): FT/RX/VX/BX/HC/LC/TU
	// kini didukung dengan format wire terbukti - penolakan tahap 1 dicabut.
	for _, tc := range []struct {
		name string
		want uint16
	}{
		{"FT", dns.RRTypeDNSKEY},
		{"RX", dns.RRTypeHTTPS},
		{"VX", dns.RRTypeSVCB},
		{"BX", dns.RRTypeBX},
		{"HC", dns.RRTypeHC},
		{"LC", dns.RRTypeLC},
		{"TU", dns.RRTypeNULL}, // TU dinormalisasi ke NULL + mode compact
	} {
		qt, ok := parseQType(tc.name)
		if !ok {
			t.Fatalf("%s harus diterima parseQType", tc.name)
		}
		if qt != tc.want {
			t.Fatalf("%s harus %d, dapat %d", tc.name, tc.want, qt)
		}
	}
	if !isTUQType("TU") {
		t.Fatal("TU harus dikenali sebagai mode compact (isTUQType)")
	}
	if _, ok := parseQType("AXFR"); ok {
		t.Fatal("AXFR tidak boleh dikenali")
	}
}

func TestDecodeServiceBinding(t *testing.T) {
	domain := testDomain(t)
	logf := func(string, ...interface{}) {}
	// Header service-binding ePro (SLOWDNS-DEEP-DIVE.md section 1.2):
	// 00 00 01 00 | 00 | u16 len-7 | 01 | payload. Bukan SVCB RFC 9460.
	payload := []byte("hello")
	rdata := []byte{0, 0, 1, 0, 0, 0, 6, 1}
	rdata = append(rdata, payload...)
	rr := dns.RR{Name: domain, Type: dns.RRTypeSVCB, Data: rdata}
	got, err := dns.DecodePayload(rr)
	if err != nil {
		t.Fatalf("DecodePayload SVCB: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("SVCB payload = %v, want %v", got, payload)
	}
	// HTTPS (RX) berbagi decoder yang sama.
	rrRX := dns.RR{Name: domain, Type: dns.RRTypeHTTPS, Data: rdata}
	if got, err := dns.DecodePayload(rrRX); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("DecodePayload HTTPS = %v, err=%v", got, err)
	}
	// Lewat jalur jawaban lengkap: satu record = satu paket.
	msg := &dns.Message{Answer: []dns.RR{rr}}
	if ans, err := dns.DecodeAnswers(msg, domain); err != nil || len(ans) != 1 || !bytes.Equal(ans[0], payload) {
		t.Fatalf("DecodeAnswers SVCB = %v, err=%v", ans, err)
	}
	// RDATA rusak tidak lagi error di DecodePayload (fix2): cek ketat
	// gagal -> dicatat lalu dipakai mentah sebagai payload. Decoder
	// ketatnya sendiri (decodeServiceBindingPayload) tetap menolak
	// input ini — diuji di internal/dns.
	// Kasus rusak: magic salah, byte[4] != 0, panjang tidak cocok,
	// byte[7] != 1, terlalu pendek.
	badCases := [][]byte{
		{0, 0, 1, 1, 0, 0, 1, 1}, // magic salah
		{0, 0, 1, 0, 1, 0, 1, 1}, // byte[4] != 0
		{0, 0, 1, 0, 0, 0, 2, 1}, // u16 != len-7
		{0, 0, 1, 0, 0, 0, 1, 2}, // byte[7] != 1
		{0, 0, 1, 0, 0, 0},       // terlalu pendek (< 8)
	}
	for i, bad := range badCases {
		got, err := dns.DecodePayload(dns.RR{Name: domain, Type: dns.RRTypeSVCB, Data: bad})
		if err != nil {
			t.Fatalf("SVCB rusak #%d harus fallback mentah, dapat error %v", i, err)
		}
		if !bytes.Equal(got, bad) {
			t.Fatalf("SVCB rusak #%d fallback = %v, want %v", i, got, bad)
		}
	}
	// decodeAnswerPackets juga mengurai SVCB.
	if ans := decodeAnswerPackets(rr, domain, logf); len(ans) != 1 || !bytes.Equal(ans[0], payload) {
		t.Fatalf("decodeAnswerPackets SVCB = %v", ans)
	}
}

func TestDecodeDNSKEY(t *testing.T) {
	domain := testDomain(t)
	// FT: 24 byte magic + muatan (SLOWDNS-DEEP-DIVE.md section 2.6).
	// Menggantikan interpretasi RFC 4034 tahap 1.
	ftMagic := []byte("\x00\x00\x03\xfd\x06dnskey\x07eprodev\x03org\x00")
	rdata := append(append([]byte{}, ftMagic...), 'k', 'e', 'y')
	rr := dns.RR{Name: domain, Type: dns.RRTypeDNSKEY, Data: rdata}
	payload, err := dns.DecodePayload(rr)
	if err != nil {
		t.Fatalf("DecodePayload DNSKEY: %v", err)
	}
	if string(payload) != "key" {
		t.Fatalf("DNSKEY payload = %q, want \"key\"", payload)
	}
	// RDATA terlalu pendek dan magic salah harus error.
	short := dns.RR{Name: domain, Type: dns.RRTypeDNSKEY, Data: []byte{1, 2, 3}}
	if _, err := dns.DecodePayload(short); err == nil {
		t.Fatal("DNSKEY pendek harus error")
	}
	badMagic := append(append([]byte{}, ftMagic...), 'x')
	badMagic[0] = 0x01
	if _, err := dns.DecodePayload(dns.RR{Name: domain, Type: dns.RRTypeDNSKEY, Data: badMagic}); err == nil {
		t.Fatal("DNSKEY magic salah harus error")
	}
}

func TestDecodeBX(t *testing.T) {
	domain := testDomain(t)
	bxMagic := []byte("A\x03Content-Type: application/octet-stream\r\n\r\n")
	var body []byte
	for _, p := range [][]byte{[]byte("bx1"), []byte("bx22")} {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(p)))
		body = append(body, l[:]...)
		body = append(body, p...)
	}
	// BX: RR 40, magic 44 byte + aliran paket ber-prefiks panjang
	// (SLOWDNS-DEEP-DIVE.md section 2.1). Menggantikan best-effort tahap 1.
	rdata := append(append([]byte{}, bxMagic...), body...)
	msg := &dns.Message{Answer: []dns.RR{{Name: domain, Type: dns.RRTypeBX, Data: rdata}}}
	got, err := dns.DecodeAnswers(msg, domain)
	if err != nil {
		t.Fatalf("DecodeAnswers BX: %v", err)
	}
	if len(got) != 2 || string(got[0]) != "bx1" || string(got[1]) != "bx22" {
		t.Fatalf("BX decode salah: %v", got)
	}
	// DecodeBXPayload langsung: magic + muatan mentah.
	if raw, err := dns.DecodeBXPayload(rdata); err != nil || !bytes.Equal(raw, body) {
		t.Fatalf("DecodeBXPayload = %v, err=%v", raw, err)
	}
	// Magic salah dan RDATA terlalu pendek harus error.
	if _, err := dns.DecodeBXPayload([]byte{0xff}); err == nil {
		t.Fatal("DecodeBXPayload sampah harus error")
	}
	badMagic := append(append([]byte{}, bxMagic...), body...)
	badMagic[0] = 'B'
	if _, err := dns.DecodeBXPayload(badMagic); err == nil {
		t.Fatal("DecodeBXPayload magic salah harus error")
	}
	// Jawaban BX bermagic salah tidak menghasilkan paket (bukan fatal).
	badMsg := &dns.Message{Answer: []dns.RR{{Name: domain, Type: dns.RRTypeBX, Data: badMagic}}}
	if got, err := dns.DecodeAnswers(badMsg, domain); err != nil || len(got) != 0 {
		t.Fatalf("BX magic salah harus 0 paket, dapat %v err=%v", got, err)
	}
}

func TestEDNSDefault1232(t *testing.T) {
	domain := testDomain(t)
	// buildQuery dengan ednsLimit 0 sekarang memberi Class 1232
	// (default server ePro), bukan 4096.
	wire, err := buildQuery(turbotunnel.ClientID{9}, domain, rrTypeNULL, []byte("x"), 0)
	if err != nil {
		t.Fatalf("buildQuery: %v", err)
	}
	msg, err := dns.MessageFromWireFormat(wire)
	if err != nil {
		t.Fatalf("MessageFromWireFormat: %v", err)
	}
	if len(msg.Additional) != 1 || msg.Additional[0].Class != 1232 {
		t.Fatalf("EDNS0 class default = %+v, want 1232", msg.Additional)
	}
	// Nilai eksplisit tetap dihormati.
	wire, err = buildQuery(turbotunnel.ClientID{9}, domain, rrTypeNULL, []byte("x"), 4096)
	if err != nil {
		t.Fatalf("buildQuery: %v", err)
	}
	msg, _ = dns.MessageFromWireFormat(wire)
	if msg.Additional[0].Class != 4096 {
		t.Fatalf("EDNS0 class eksplisit = %d, want 4096", msg.Additional[0].Class)
	}
}

func TestCalibrationCandidatesEDNS(t *testing.T) {
	got := candidatesEDNS(0)
	if len(got) == 0 || got[0] != 1232 {
		t.Fatalf("kandidat EDNS default harus diawali 1232: %v", got)
	}
	for _, v := range ednsSteps {
		found := false
		for _, g := range got {
			if g == v {
				found = true
			}
		}
		if !found {
			t.Fatalf("kandidat EDNS kehilangan %d: %v", v, got)
		}
	}
	got = candidatesEDNS(2048)
	if got[0] != 2048 {
		t.Fatalf("kandidat EDNS manual harus diawali 2048: %v", got)
	}
}

func TestCNAMEWindow(t *testing.T) {
	w := newCNAMEWindow(50 * time.Millisecond)
	w.afterSend(7)
	if !w.seen(7) {
		t.Fatal("ID yang baru dikirim harus terlihat di jendela")
	}
	if w.seen(8) {
		t.Fatal("ID yang tidak dikirim tidak boleh terlihat")
	}
	time.Sleep(70 * time.Millisecond)
	if w.seen(7) {
		t.Fatal("ID kedaluwarsa harus hilang dari jendela")
	}
	w.afterSend(9)
	w.expire()
	if !w.seen(9) {
		t.Fatal("expire tidak boleh membuang entri yang masih segar")
	}
}

func TestHCAuthCertificateRoundTrip(t *testing.T) {
	cert := &hcauth.Certificate{Raw: []byte("test-cert-bytes")}
	parsed, err := hcauth.ParseCertificate(cert.Marshal())
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if !bytes.Equal(parsed.Raw, cert.Raw) {
		t.Fatalf("sertifikat tidak utuh: %q", parsed.Raw)
	}
	if err := hcauth.ValidateMaterial(cert.Marshal()); err != nil {
		t.Fatalf("ValidateMaterial: %v", err)
	}
	if _, err := hcauth.ParseCertificate([]byte{0, 5, 'a'}); err == nil {
		t.Fatal("sertifikat dengan prefiks panjang salah harus ditolak")
	}
	if _, err := hcauth.ParseCertificate(nil); err == nil {
		t.Fatal("sertifikat kosong harus ditolak")
	}
	if _, err := hcauth.NewBinding(nil); err == nil {
		t.Fatal("binding tanpa sertifikat harus ditolak")
	}
	if mat, err := hcauth.LoadMaterial(""); err != nil || mat != nil {
		t.Fatalf("LoadMaterial('') = %v, %v; want nil, nil", mat, err)
	}
	if _, err := hcauth.LoadMaterial("zz"); err == nil {
		t.Fatal("LoadMaterial hex tidak valid harus error")
	}

	// AuthenticateClient <-> AuthenticateServer di atas net.Pipe.
	c1, c2 := net.Pipe()
	srvCh := make(chan error, 1)
	go func() {
		_, _, err := hcauth.AuthenticateServer(c2, nil)
		srvCh <- err
	}()
	_, err = hcauth.AuthenticateClient(c1, cert)
	if err != nil {
		t.Fatalf("AuthenticateClient: %v", err)
	}
	if err := <-srvCh; err != nil {
		t.Fatalf("AuthenticateServer: %v", err)
	}
	c1.Close()
	c2.Close()
}

func TestNoisePrologueVariants(t *testing.T) {
	priv, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatalf("GeneratePrivkey: %v", err)
	}
	pub := noise.PubkeyFromPrivkey(priv)

	// Prologue sama di kedua sisi: handshake ST berhasil + data mengalir.
	c1, c2 := net.Pipe()
	srvCh := make(chan error, 1)
	go func() {
		srv, err := noise.NewServerWithPrologue(c2, priv, "dnstt-txt-short/1")
		if err != nil {
			srvCh <- err
			return
		}
		defer srv.Close()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(srv, buf); err != nil {
			srvCh <- err
			return
		}
		if string(buf) != "ping" {
			srvCh <- fmt.Errorf("server terima %q, want \"ping\"", buf)
			return
		}
		srvCh <- nil
	}()
	cli, err := noise.NewShortTXTClient(c1, pub)
	if err != nil {
		t.Fatalf("NewShortTXTClient: %v", err)
	}
	defer cli.Close()
	if _, err := cli.Write([]byte("ping")); err != nil {
		t.Fatalf("write ST: %v", err)
	}
	if err := <-srvCh; err != nil {
		t.Fatalf("server ST: %v", err)
	}
	c1.Close()
	c2.Close()

	// Prologue beda (klien ST vs server klasik): handshake harus gagal.
	d1, d2 := net.Pipe()
	cliCh := make(chan error, 1)
	srvCh2 := make(chan error, 1)
	go func() {
		_, err := noise.NewShortTXTClient(d1, pub)
		cliCh <- err
	}()
	go func() {
		_, err := noise.NewServer(d2, priv)
		srvCh2 <- err
	}()
	time.AfterFunc(3*time.Second, func() { d1.Close(); d2.Close() })
	errCli := <-cliCh
	errSrv := <-srvCh2
	if errCli == nil && errSrv == nil {
		t.Fatal("handshake prologue beda harus gagal di salah satu sisi")
	}
}

// ---------------------------------------------------------------------------
// Framing downstream service-binding (fix3)
// ---------------------------------------------------------------------------

func TestParsePacketsStrict(t *testing.T) {
	// Aliran ber-prefiks lengkap -> dipecah.
	var stream []byte
	for _, p := range [][]byte{[]byte("alpha"), []byte("beta")} {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(p)))
		stream = append(stream, l[:]...)
		stream = append(stream, p...)
	}
	if got := parsePacketsStrict(stream); len(got) != 2 || string(got[0]) != "alpha" {
		t.Fatalf("parsePacketsStrict aliran valid = %v, want [alpha beta]", got)
	}
	// Sisa/truncation -> nil (bukan paket parsial).
	if got := parsePacketsStrict(append(append([]byte{}, stream...), 0x00, 0x05, 'x')); got != nil {
		t.Fatalf("parsePacketsStrict dengan sisa harus nil, dapat %v", got)
	}
	// Ack kosong server 8 byte `00 01 00 ff 00 00 01 01` bukan aliran
	// ber-prefiks -> nil.
	ack := []byte{0x00, 0x01, 0x00, 0xff, 0x00, 0x00, 0x01, 0x01}
	if got := parsePacketsStrict(ack); got != nil {
		t.Fatalf("parsePacketsStrict ack 8 byte harus nil, dapat %v", got)
	}
	// Blob mentah (segmen KCP tanpa prefiks, u16 awal besar) -> nil.
	raw := []byte{0x12, 0x34, 0x56, 0x78, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	if got := parsePacketsStrict(raw); got != nil {
		t.Fatalf("parsePacketsStrict blob mentah harus nil, dapat %v", got)
	}
	if got := parsePacketsStrict(nil); got != nil {
		t.Fatalf("parsePacketsStrict kosong harus nil, dapat %v", got)
	}
}

func TestDecodeAnswerServiceBindingFraming(t *testing.T) {
	domain := testDomain(t)
	logf := func(string, ...interface{}) {}
	name, err := dns.NewName(append([][]byte{[]byte("abcd1234")}, domain...))
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}

	// Header ketat + aliran ber-prefiks 2 paket -> dipecah jadi 2 paket.
	var stream []byte
	for _, p := range [][]byte{[]byte("abc"), []byte("defg")} {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(p)))
		stream = append(stream, l[:]...)
		stream = append(stream, p...)
	}
	rdata := []byte{0, 0, 1, 0, 0, 0, byte(len(stream) + 1), 1}
	rdata = append(rdata, stream...)
	rr := dns.RR{Name: name, Type: dns.RRTypeHTTPS, Data: rdata}
	if got := decodeAnswerPackets(rr, domain, logf); len(got) != 2 || string(got[0]) != "abc" || string(got[1]) != "defg" {
		t.Fatalf("HTTPS aliran ber-prefiks = %v, want [abc defg]", got)
	}

	// Ack kosong 8 byte server (fix2 fallback mentah) -> SATU paket
	// utuh 8 byte, bukan paket parsial hasil parse yang salah.
	ack := []byte{0x00, 0x01, 0x00, 0xff, 0x00, 0x00, 0x01, 0x01}
	rrAck := dns.RR{Name: name, Type: dns.RRTypeHTTPS, Data: ack}
	if got := decodeAnswerPackets(rrAck, domain, logf); len(got) != 1 || !bytes.Equal(got[0], ack) {
		t.Fatalf("HTTPS ack 8 byte = %v, want satu paket 8 byte", got)
	}

	// Payload mentah bukan aliran (mis. satu segmen tanpa prefiks) ->
	// tetap satu paket utuh (perilaku lama dipertahankan).
	payload := []byte("hello")
	rdata2 := []byte{0, 0, 1, 0, 0, 0, 6, 1}
	rdata2 = append(rdata2, payload...)
	rr2 := dns.RR{Name: name, Type: dns.RRTypeSVCB, Data: rdata2}
	if got := decodeAnswerPackets(rr2, domain, logf); len(got) != 1 || !bytes.Equal(got[0], payload) {
		t.Fatalf("SVCB payload mentah = %v, want satu paket [hello]", got)
	}
}
