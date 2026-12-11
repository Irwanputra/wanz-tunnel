// Tes tahap 2: decoder ketat FT/BX/service-binding, tabel ParsePayloadType,
// WireType/WireTypeCode, kapasitas compact, upload compact base64, dan
// ResponseCapacity SVCB/HTTPS (SLOWDNS-DEEP-DIVE.md section 1-2, 9.2).
package dns

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

// serviceBindingRData menyusun RDATA SVCB/HTTPS valid: header 8 byte
// ketat + payload.
func serviceBindingRData(payload []byte) []byte {
	rdata := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint32(rdata[0:4], 0x00000100)
	rdata[4] = 0x00
	binary.BigEndian.PutUint16(rdata[5:7], uint16(len(rdata)-7))
	rdata[7] = 0x01
	copy(rdata[8:], payload)
	return rdata
}

// frameStream membungkus paket-paket menjadi aliran ber-prefiks panjang
// 2 byte (format downstream dnstt).
func frameStream(packets ...[]byte) []byte {
	var out []byte
	for _, p := range packets {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(p)))
		out = append(out, l[:]...)
		out = append(out, p...)
	}
	return out
}

func TestDecodeServiceBindingStrict(t *testing.T) {
	// Valid: kedua tipe (64/65) berbagi decoder yang sama.
	for _, typ := range []uint16{RRTypeSVCB, RRTypeHTTPS} {
		rr := RR{Type: typ, Data: serviceBindingRData([]byte("hello"))}
		payload, err := DecodePayload(rr)
		if err != nil {
			t.Fatalf("DecodePayload tipe %d: %v", typ, err)
		}
		if string(payload) != "hello" {
			t.Fatalf("tipe %d payload = %q, want %q", typ, payload, "hello")
		}
	}

	bad := map[string][]byte{
		"terlalu pendek": {0, 0, 1},
		"byte[0:4] salah": func() []byte {
			b := serviceBindingRData([]byte("h"))
			b[2] = 0x02
			return b
		}(),
		"byte[4] bukan 0": func() []byte {
			b := serviceBindingRData([]byte("h"))
			b[4] = 0x01
			return b
		}(),
		"field panjang salah": func() []byte {
			b := serviceBindingRData([]byte("h"))
			binary.BigEndian.PutUint16(b[5:7], 99)
			return b
		}(),
		"byte[7] bukan 1": func() []byte {
			b := serviceBindingRData([]byte("h"))
			b[7] = 0x02
			return b
		}(),
	}
	for name, rdata := range bad {
		if _, err := decodeServiceBindingPayload(rdata); err == nil {
			t.Fatalf("service-binding %s harus error", name)
		} else if err.Error() != "invalid service binding tunnel data" {
			t.Fatalf("service-binding %s error = %v, want invalid service binding tunnel data", name, err)
		}
	}

	// Payload di atas 65527 byte harus ditolak.
	huge := make([]byte, 8+65528)
	binary.BigEndian.PutUint32(huge[0:4], 0x00000100)
	binary.BigEndian.PutUint16(huge[5:7], uint16(len(huge)-7))
	huge[7] = 0x01
	if _, err := decodeServiceBindingPayload(huge); err == nil {
		t.Fatal("service-binding payload > 65527 harus error")
	}

	// Decoder lama tahap 1 (priority + target + params RFC 9460) kini
	// ditolak: header 8 byte-nya tidak cocok.
	old := []byte{0, 1, 0, 0, 1, 0, 2, 'h', '2'}
	if _, err := decodeServiceBindingPayload(old); err == nil {
		t.Fatal("RDATA SVCB gaya RFC 9460 tahap 1 harus ditolak decoder ketat")
	}
}

// TestDecodePayloadServiceBindingFallback (fix2): RDATA SVCB/HTTPS yang
// gagal cek ketat tidak lagi error di DecodePayload — dicatat lewat hook
// lalu dipakai mentah sebagai payload.
func TestDecodePayloadServiceBindingFallback(t *testing.T) {
	// Header ketat tetap diterima (jalur utama tidak berubah).
	for _, typ := range []uint16{RRTypeSVCB, RRTypeHTTPS} {
		rr := RR{Type: typ, Data: serviceBindingRData([]byte("hello"))}
		payload, err := DecodePayload(rr)
		if err != nil {
			t.Fatalf("DecodePayload tipe %d valid: %v", typ, err)
		}
		if string(payload) != "hello" {
			t.Fatalf("tipe %d payload = %q, want %q", typ, payload, "hello")
		}
	}

	// RDATA tanpa header sama sekali -> fallback mentah, tanpa error.
	raw := []byte("rawtunnelbytes-tanpa-header")
	for _, typ := range []uint16{RRTypeSVCB, RRTypeHTTPS} {
		rr := RR{Type: typ, Data: raw}
		payload, err := DecodePayload(rr)
		if err != nil {
			t.Fatalf("DecodePayload tipe %d tanpa header: %v", typ, err)
		}
		if !bytes.Equal(payload, raw) {
			t.Fatalf("tipe %d fallback = %q, want %q", typ, payload, raw)
		}
	}

	// Varian header rusak -> fallback mentah juga.
	bad := serviceBindingRData([]byte("h"))
	bad[2] = 0x02 // byte[0:4] salah
	rr := RR{Type: RRTypeHTTPS, Data: bad}
	payload, err := DecodePayload(rr)
	if err != nil {
		t.Fatalf("DecodePayload header rusak: %v", err)
	}
	if !bytes.Equal(payload, bad) {
		t.Fatalf("header rusak fallback = %q, want %q", payload, bad)
	}

	// RDATA yang ditolak cek ketat tetap ter-log (tipe, panjang, hex).
	var got []string
	saved := decodeLogf
	SetDecodeLogFunc(func(format string, args ...interface{}) {
		got = append(got, fmt.Sprintf(format, args...))
	})
	defer SetDecodeLogFunc(saved)
	rr = RR{Type: RRTypeSVCB, Data: []byte{0x11, 0x22, 0x33}}
	if _, err := DecodePayload(rr); err != nil {
		t.Fatalf("DecodePayload log-test: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("log hook dipanggil %d kali, want 1 (%q)", len(got), got)
	}
	if !strings.Contains(got[0], "SVCB") || !strings.Contains(got[0], "len=3") || !strings.Contains(got[0], "u16=-1") || !strings.Contains(got[0], "112233") {
		t.Fatalf("log hook = %q, want tipe SVCB, len=3, u16=-1, hex 112233", got[0])
	}

	// RDATA valid ketat tidak memicu log.
	got = nil
	rr = RR{Type: RRTypeHTTPS, Data: serviceBindingRData([]byte("ok"))}
	if _, err := DecodePayload(rr); err != nil {
		t.Fatalf("DecodePayload valid log-test: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("RDATA valid memicu log: %q", got)
	}
}

func TestDecodeBXStrict(t *testing.T) {
	valid := append(append([]byte(nil), bxMagic...), []byte("databx")...)
	payload, err := DecodeBXPayload(valid)
	if err != nil {
		t.Fatalf("DecodeBXPayload valid: %v", err)
	}
	if string(payload) != "databx" {
		t.Fatalf("BX payload = %q, want %q", payload, "databx")
	}
	// Lewat DecodePayload dengan tipe RR 40.
	rr := RR{Type: RRTypeBX, Data: valid}
	if p, err := DecodePayload(rr); err != nil || string(p) != "databx" {
		t.Fatalf("DecodePayload BX = %q, %v", p, err)
	}

	bad := map[string][]byte{
		"kosong":         {},
		"terlalu pendek": bxMagic[:43],
		"magic salah": func() []byte {
			b := append([]byte(nil), valid...)
			b[0] = 'B'
			return b
		}(),
		"tanpa magic": frameStream([]byte("bx1")),
	}
	for name, rdata := range bad {
		if _, err := DecodeBXPayload(rdata); err == nil {
			t.Fatalf("BX %s harus error", name)
		} else if err.Error() != "invalid BX tunnel data" {
			t.Fatalf("BX %s error = %v, want invalid BX tunnel data", name, err)
		}
	}
	// Panjang magic harus persis 44 byte.
	if len(bxMagic) != 44 {
		t.Fatalf("bxMagic = %d byte, want 44", len(bxMagic))
	}
}

func TestDecodeFTStrict(t *testing.T) {
	valid := append(append([]byte(nil), ftMagic...), []byte("ftdata")...)
	payload, err := DecodeFTPayload(valid)
	if err != nil {
		t.Fatalf("DecodeFTPayload valid: %v", err)
	}
	if string(payload) != "ftdata" {
		t.Fatalf("FT payload = %q, want %q", payload, "ftdata")
	}
	// Lewat DecodePayload dengan tipe DNSKEY 48.
	rr := RR{Type: RRTypeDNSKEY, Data: valid}
	if p, err := DecodePayload(rr); err != nil || string(p) != "ftdata" {
		t.Fatalf("DecodePayload FT = %q, %v", p, err)
	}

	bad := map[string][]byte{
		"kosong":         {},
		"terlalu pendek": ftMagic[:10],
		"magic salah": func() []byte {
			b := append([]byte(nil), valid...)
			b[3] = 0xfe
			return b
		}(),
		// Format lama tahap 1 (flags+protocol+algorithm+public key).
		"format RFC 4034 tahap 1": {0x01, 0x01, 3, 8, 'k', 'e', 'y'},
	}
	for name, rdata := range bad {
		if _, err := DecodeFTPayload(rdata); err == nil {
			t.Fatalf("FT %s harus error", name)
		} else if err.Error() != "invalid FT tunnel data" {
			t.Fatalf("FT %s error = %v, want invalid FT tunnel data", name, err)
		}
	}
	if len(ftMagic) != 24 {
		t.Fatalf("ftMagic = %d byte, want 24", len(ftMagic))
	}
}

func TestDecodePayloadHCLC(t *testing.T) {
	// HC (61) dan LC (32): raw passthrough.
	for _, typ := range []uint16{RRTypeHC, RRTypeLC} {
		raw := []byte{0xde, 0xad, 0xbe, 0xef}
		got, err := DecodePayload(RR{Type: typ, Data: raw})
		if err != nil {
			t.Fatalf("DecodePayload tipe %d: %v", typ, err)
		}
		if !bytes.Equal(got, raw) {
			t.Fatalf("tipe %d = %x, want %x (passthrough)", typ, got, raw)
		}
	}
	// Tipe tak dikenal kini error (dulu dicoba sebagai BX best-effort).
	if _, err := DecodePayload(RR{Type: 99, Data: []byte{1, 2, 3}}); err == nil {
		t.Fatal("tipe RR 99 harus error")
	}
}

func TestDecodeAnswersNewTypes(t *testing.T) {
	domain, err := ParseName("t.example.com")
	if err != nil {
		t.Fatalf("ParseName: %v", err)
	}
	stream := frameStream([]byte("abc"), []byte("de"))

	// BX: magic + aliran paket.
	bxData := append(append([]byte(nil), bxMagic...), stream...)
	msg := &Message{Answer: []RR{{Name: domain, Type: RRTypeBX, Data: bxData}}}
	got, err := DecodeAnswers(msg, domain)
	if err != nil || len(got) != 2 || string(got[0]) != "abc" || string(got[1]) != "de" {
		t.Fatalf("DecodeAnswers BX = %q, %v", got, err)
	}
	// BX dengan magic salah: tidak ada paket.
	badBX := &Message{Answer: []RR{{Name: domain, Type: RRTypeBX, Data: stream}}}
	if got, _ := DecodeAnswers(badBX, domain); len(got) != 0 {
		t.Fatalf("DecodeAnswers BX tanpa magic harus 0 paket, dapat %q", got)
	}

	// HC/LC: RDATA mentah = aliran paket.
	for _, typ := range []uint16{RRTypeHC, RRTypeLC} {
		m := &Message{Answer: []RR{{Name: domain, Type: typ, Data: stream}}}
		got, err := DecodeAnswers(m, domain)
		if err != nil || len(got) != 2 || string(got[0]) != "abc" || string(got[1]) != "de" {
			t.Fatalf("DecodeAnswers tipe %d = %q, %v", typ, got, err)
		}
	}

	// SVCB: satu record = satu paket (perilaku tahap 1 dipertahankan).
	svcb := &Message{Answer: []RR{{Name: domain, Type: RRTypeSVCB, Data: serviceBindingRData([]byte("xyz"))}}}
	got, err = DecodeAnswers(svcb, domain)
	if err != nil || len(got) != 1 || string(got[0]) != "xyz" {
		t.Fatalf("DecodeAnswers SVCB = %q, %v", got, err)
	}
}

func TestParsePayloadTypeTable(t *testing.T) {
	cases := map[string]uint16{
		"auto": 0, "AUTO": 0,
		"txt": 16, "TXT": 16,
		"txt-short": 0xFF10, "7": 0xFF10, "ST": 0xFF10, "short txt": 0xFF10,
		"mx": 15, "ns": 2, "srv": 33, "null": 10, "cname": 5,
		"ft": 48, "8": 48, "dnskey": 48,
		"rx": 65, "https": 65, "10": 65,
		"vx": 64, "svcb": 64, "11": 64,
		"tu": 0xFF00, "12": 0xFF00,
		"hc": 61, "13": 61,
		"bx": 40, "14": 40,
		"lc": 32, "15": 32,
		"  rx  ": 65,
	}
	for in, want := range cases {
		got, err := ParsePayloadType(in)
		if err != nil {
			t.Fatalf("ParsePayloadType(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("ParsePayloadType(%q) = %#x, want %#x", in, got, want)
		}
	}
	// Angka "9" tidak punya case; string tak dikenal dan kosong ditolak.
	for _, in := range []string{"9", "bogus", "", "16", "AXFR"} {
		if _, err := ParsePayloadType(in); err == nil {
			t.Fatalf("ParsePayloadType(%q) harus error", in)
		}
	}
	if _, err := ParsePayloadType("bogus"); !strings.Contains(err.Error(), `unsupported DNS payload type "bogus"`) {
		t.Fatalf("error string tak dikenal = %v", err)
	}
}

func TestWireTypeCode(t *testing.T) {
	cases := map[uint16]uint16{
		0xFF10: 16, // ST -> TXT
		0xFF00: 0,  // TU bukan RR sungguhan
		0xFF0A: 10, // compact NULL -> NULL
		0xFF12: 48, // compact FT -> DNSKEY
		65:     65,
		10:     10,
		0:      0,
	}
	for in, want := range cases {
		if got := WireTypeCode(in); got != want {
			t.Fatalf("WireTypeCode(%#x) = %d, want %d", in, got, want)
		}
	}
}

func TestWireTypePayloadType(t *testing.T) {
	cases := map[PayloadType]uint16{
		PayloadTypeTXT: 16, PayloadTypeST: 16,
		PayloadTypeNULL: 10, PayloadTypeCompactNULL: 10,
		PayloadTypeDNSKEY: 48, PayloadTypeFT: 48, PayloadTypeCompactFT: 48,
		PayloadTypeSVCB: 64, PayloadTypeVX: 64,
		PayloadTypeHTTPS: 65, PayloadTypeRX: 65,
		PayloadTypeBX: 40, PayloadTypeHC: 61, PayloadTypeLC: 32,
		PayloadTypeTU: 0,
	}
	for in, want := range cases {
		if got := WireType(in); got != want {
			t.Fatalf("WireType(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestCompactCapacity(t *testing.T) {
	// 0xFF0A: faktor 3/8, cap 223.
	if got := CompactCapacity(PayloadCodeCompactNULL, 1000); got != 223 {
		t.Fatalf("CompactCapacity(0xFF0A, 1000) = %d, want 223", got)
	}
	if got := CompactCapacity(PayloadCodeCompactNULL, 400); got != 150 {
		t.Fatalf("CompactCapacity(0xFF0A, 400) = %d, want 150", got)
	}
	// 0xFF12: sejajar 48 (faktor 5/8).
	if got := CompactCapacity(PayloadCodeCompactFT, 1000); got != 625 {
		t.Fatalf("CompactCapacity(0xFF12, 1000) = %d, want 625", got)
	}
	if got := CompactCapacity(48, 1000); got != 625 {
		t.Fatalf("CompactCapacity(48, 1000) = %d, want 625", got)
	}
	// Metode CompactRecord mendelegasikan ke fungsi yang sama.
	rec := CompactRecord{Type: PayloadCodeCompactNULL}
	if got := rec.Capacity(400); got != 150 {
		t.Fatalf("CompactRecord.Capacity = %d, want 150", got)
	}
}

func TestEncodeCompactUploadRoundTrip(t *testing.T) {
	for _, p := range [][]byte{[]byte("abc"), {}, []byte("muatan-compact")} {
		out := EncodeCompactUpload(p)
		decoded, err := base64.RawURLEncoding.DecodeString(string(out))
		if err != nil {
			t.Fatalf("EncodeCompactUpload(%q) bukan base64 URL-safe: %v", p, err)
		}
		if len(decoded) != 2+len(p) {
			t.Fatalf("EncodeCompactUpload(%q) terdekode %d byte, want %d", p, len(decoded), 2+len(p))
		}
		if n := int(binary.BigEndian.Uint16(decoded[:2])); n != len(p) {
			t.Fatalf("prefiks panjang = %d, want %d", n, len(p))
		}
		if !bytes.Equal(decoded[2:], p) {
			t.Fatalf("muatan terdekode = %q, want %q", decoded[2:], p)
		}
		// Tidak ada karakter base64 standar yang ilegal di label DNS.
		if strings.ContainsAny(string(out), "+/=") {
			t.Fatalf("EncodeCompactUpload mengandung +/= : %q", out)
		}
	}
}

func TestResponseCapacitySVCBHTTPS(t *testing.T) {
	cases := []struct {
		edns, qtype, want int
	}{
		{1232, RRTypeSVCB, 1232 - 0x2f},
		{1232, RRTypeHTTPS, 1232 - 0x2f},
		{4096, RRTypeHTTPS, 4096 - 0x2f},
		{70000, RRTypeSVCB, 65527},
		{0, RRTypeSVCB, 1232 - 0x2f},
		{1232, RRTypeTXT, 1232 - 64},  // tidak berubah
		{1232, RRTypeNULL, 1232 - 48}, // tidak berubah
	}
	for _, c := range cases {
		if got := ResponseCapacity(c.edns, uint16(c.qtype)); got != c.want {
			t.Fatalf("ResponseCapacity(%d, %d) = %d, want %d", c.edns, c.qtype, got, c.want)
		}
	}
}

func TestUsesCompactUploadExpanded(t *testing.T) {
	for _, qt := range []uint16{RRTypeTXT, RRTypeNULL, RRTypeDNSKEY, RRTypeLC,
		PayloadCodeTU, PayloadCodeCompactNULL, PayloadCodeCompactFT} {
		if !UsesCompactUpload(qt) {
			t.Fatalf("UsesCompactUpload(%d) harus true", qt)
		}
	}
	// RX/VX/BX memakai jalur standar base32, bukan compact.
	for _, qt := range []uint16{RRTypeSVCB, RRTypeHTTPS, RRTypeBX, RRTypeHC} {
		if UsesCompactUpload(qt) {
			t.Fatalf("UsesCompactUpload(%d) harus false", qt)
		}
	}
}
