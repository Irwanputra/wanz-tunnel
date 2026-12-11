// Tes tahap 2: parseQType menerima tipe baru, Start menolak string tak
// dikenal, query compact, typeName baru, dan MTU mode LC
// (SLOWDNS-DEEP-DIVE.md section 1-3, 6, 9.2).
package slowdns

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"wanz/slowdns/internal/dns"
	"wanz/slowdns/internal/noise"
	"wanz/slowdns/internal/turbotunnel"
)

func TestParseQTypeStage2(t *testing.T) {
	cases := map[string]uint16{
		"FT": 48, "ft": 48,
		"RX": 65, "rx": 65,
		"VX": 64, "vx": 64,
		"BX": 40, "bx": 40,
		"HC": 61, "hc": 61,
		"LC": 32, "lc": 32,
		"TU": 10, "tu": 10, // dinormalisasi ke NULL + mode compact
	}
	for in, want := range cases {
		got, ok := parseQType(in)
		if !ok {
			t.Fatalf("parseQType(%q) tidak dikenali", in)
		}
		if got != want {
			t.Fatalf("parseQType(%q) = %d, want %d", in, got, want)
		}
	}
	// Flag mode per tipe.
	if !isTUQType("TU") || !isTUQType("tu") {
		t.Fatal("TU harus dikenali sebagai mode TU")
	}
	if !isHCQType("HC") || !isLCQType("LC") {
		t.Fatal("HC/LC harus dikenali sebagai mode HC/LC")
	}
	if !isShortTXTQType("ST") {
		t.Fatal("ST harus tetap dikenali sebagai mode Short TXT")
	}
	if isTUQType("NULL") || isHCQType("NULL") || isLCQType("NULL") {
		t.Fatal("NULL bukan mode TU/HC/LC")
	}
	// Tipe lama tetap seperti semula; string tak dikenal tetap ditolak.
	if qt, _ := parseQType("SVCB"); qt != dns.RRTypeSVCB {
		t.Fatalf("SVCB harus 64, dapat %d", qt)
	}
	if qt, _ := parseQType("HTTPS"); qt != dns.RRTypeHTTPS {
		t.Fatalf("HTTPS harus 65, dapat %d", qt)
	}
	for _, s := range []string{"BOGUS", "AXFR", "9"} {
		if _, ok := parseQType(s); ok {
			t.Fatalf("parseQType(%q) tidak boleh dikenali", s)
		}
	}
	// String kosong tetap berarti NULL (default tahap 1).
	if qt, ok := parseQType(""); !ok || qt != rrTypeNULL {
		t.Fatalf("parseQType(\"\") = %d, %v; want NULL, true", qt, ok)
	}
	// Shim tahap 1: tidak ada lagi tipe yang "belum didukung".
	for _, s := range []string{"FT", "RX", "VX", "BX", "HC", "LC", "TU"} {
		if isUnsupportedQType(s) {
			t.Fatalf("isUnsupportedQType(%q) harus false sejak tahap 2", s)
		}
	}
}

func TestStartRejectsUnknownType(t *testing.T) {
	priv, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatalf("GeneratePrivkey: %v", err)
	}
	pubHex := hex.EncodeToString(noise.PubkeyFromPrivkey(priv))
	err = Start("8.8.8.8", "t.example.com", pubHex, "BOGUS", 0, 0, 0, 0, 1, false, false, nil, false)
	if err == nil {
		t.Fatal("Start dengan tipe BOGUS harus error")
	}
	if !strings.Contains(err.Error(), "tidak dikenal") {
		t.Fatalf("Start BOGUS error = %v, want menyebut tidak dikenal", err)
	}
	if IsRunning() {
		t.Fatal("Start yang gagal tidak boleh meninggalkan tunnel aktif")
		Stop()
	}
}

func TestStartAcceptsFT(t *testing.T) {
	priv, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatalf("GeneratePrivkey: %v", err)
	}
	pubHex := hex.EncodeToString(noise.PubkeyFromPrivkey(priv))
	// FT diterima Start (listener terbuka); sesi ke server tentu gagal
	// tanpa server ePro, jadi langsung Stop setelah Start berhasil.
	if err := Start("8.8.8.8", "t.example.com", pubHex, "FT", 0, 0, 0, 0, 1, false, false, nil, false); err != nil {
		t.Fatalf("Start dengan tipe FT harus diterima: %v", err)
	}
	defer Stop()
	if !IsRunning() {
		t.Fatal("Start FT harus meninggalkan tunnel aktif")
	}
	if ListenPort() == 0 {
		t.Fatal("ListenPort harus bukan 0 setelah Start FT")
	}
}

func TestBuildCompactQuery(t *testing.T) {
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatalf("ParseName: %v", err)
	}
	clientID := turbotunnel.ClientID{1, 2, 3, 4, 5, 6, 7, 8}

	// Muatan di atas 400 byte ditolak.
	big := make([]byte, 401)
	if _, _, err := buildCompactQuery(clientID, domain, dns.RRTypeNULL, big, 0); err == nil {
		t.Fatal("buildCompactQuery muatan 401 byte harus error")
	} else if !strings.Contains(err.Error(), "400") {
		t.Fatalf("error muatan besar = %v, want menyebut 400", err)
	}
	// TU (0xFF00) tidak punya QTYPE wire: harus dinormalisasi dulu.
	if _, _, err := buildCompactQuery(clientID, domain, dns.PayloadCodeTU, []byte("x"), 0); err == nil {
		t.Fatal("buildCompactQuery TU harus error (tidak punya QTYPE wire)")
	}

	// Varian compact FT (0xFF12) -> QTYPE 48; ST (0xFF10) -> QTYPE 16.
	for _, c := range []struct {
		code uint16
		want uint16
	}{
		{dns.PayloadCodeCompactFT, dns.RRTypeDNSKEY},
		{dns.PayloadCodeShortTXT, dns.RRTypeTXT},
		{dns.RRTypeNULL, dns.RRTypeNULL},
	} {
		wire, _, err := buildCompactQuery(clientID, domain, c.code, []byte("abc"), 0)
		if err != nil {
			t.Fatalf("buildCompactQuery(%#x): %v", c.code, err)
		}
		msg, err := dns.MessageFromWireFormat(wire)
		if err != nil {
			t.Fatalf("MessageFromWireFormat: %v", err)
		}
		if len(msg.Question) != 1 || msg.Question[0].Type != c.want {
			t.Fatalf("buildCompactQuery(%#x) QTYPE = %v, want %d", c.code, msg.Question, c.want)
		}
	}

	// Round-trip: label base64 -> ClientID + padding + [len|data].
	wire, _, err := buildCompactQuery(clientID, domain, dns.RRTypeNULL, []byte("abc"), 0)
	if err != nil {
		t.Fatalf("buildCompactQuery: %v", err)
	}
	msg, err := dns.MessageFromWireFormat(wire)
	if err != nil {
		t.Fatalf("MessageFromWireFormat: %v", err)
	}
	name := msg.Question[0].Name
	labels := name[:len(name)-len(domain)]
	var text []byte
	for _, l := range labels {
		text = append(text, l...)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(string(text))
	if err != nil {
		t.Fatalf("label compact bukan base64 URL-safe: %v", err)
	}
	if n := int(binary.BigEndian.Uint16(decoded[:2])); n != len(decoded)-2 {
		t.Fatalf("prefiks panjang compact = %d, want %d", n, len(decoded)-2)
	}
	framed := decoded[2:]
	if !bytes.Equal(framed[:8], clientID[:]) {
		t.Fatalf("ClientID compact = %x, want %x", framed[:8], clientID[:])
	}
	if !bytes.Equal(framed[len(framed)-4:], []byte{3, 'a', 'b', 'c'}) {
		t.Fatalf("ekor framed compact = %x, want [3 abc]", framed[len(framed)-4:])
	}

	// Poll kosong juga bisa lewat jalur compact.
	if _, _, err := buildCompactQuery(clientID, domain, dns.RRTypeNULL, nil, 0); err != nil {
		t.Fatalf("buildCompactQuery poll kosong: %v", err)
	}
}

func TestTypeNameNew(t *testing.T) {
	cases := map[uint16]string{
		dns.PayloadCodeTU:          "TU",
		dns.PayloadCodeShortTXT:    "ST",
		dns.PayloadCodeCompactNULL: "NULL-compact",
		dns.PayloadCodeCompactFT:   "FT-compact",
	}
	for code, want := range cases {
		if got := typeName(code); got != want {
			t.Fatalf("typeName(%#x) = %q, want %q", code, got, want)
		}
	}
}

func TestLimitedTransportMTU(t *testing.T) {
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatalf("ParseName: %v", err)
	}
	limited := limitedTransportMTU(domain, 0)
	standard := dnsNameCapacity(domain, 0) - 8 - 1 - numPadding - 1
	if limited <= 0 {
		t.Fatalf("limitedTransportMTU = %d, harus > 0", limited)
	}
	if limited >= standard {
		t.Fatalf("limitedTransportMTU (%d) harus lebih kecil dari MTU biasa (%d) karena faktor 3/8", limited, standard)
	}
}
