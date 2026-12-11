package shorttxt

import (
	"bytes"
	"testing"

	"wanz/slowdns/internal/dns"
)

func TestEncodeDecodeFragment(t *testing.T) {
	chunk := []byte("potongan-data")
	enc := encodeFragment(2, 5, chunk)
	idx, total, out, err := decodeFragment(enc)
	if err != nil {
		t.Fatalf("decodeFragment: %v", err)
	}
	if idx != 2 || total != 5 || !bytes.Equal(out, chunk) {
		t.Fatalf("fragment = %d/%d %q", idx, total, out)
	}
	if !validFragment(enc) {
		t.Fatal("fragment valid harus lolos validFragment")
	}
	// Fragment rusak ditolak.
	for _, bad := range [][]byte{
		{},
		{0},
		{0, 0, 'x'}, // total 0
		{5, 5, 'x'}, // index >= total
		{3, 2, 'x'}, // index > total
		{1, 2},      // tanpa chunk tetap valid? (panjang 2, index<total)
	} {
		if bad != nil && len(bad) == 2 && bad[0] == 1 && bad[1] == 2 {
			if !validFragment(bad) {
				t.Fatal("fragment header saja (tanpa chunk) harus tetap valid")
			}
			continue
		}
		if validFragment(bad) {
			t.Fatalf("fragment rusak %v harus ditolak", bad)
		}
	}
}

func TestValidQueryEnvelope(t *testing.T) {
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatalf("ParseName: %v", err)
	}
	clientID := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	wire, err := BuildQueryForQName(clientID, domain, []byte("data"), 128)
	if err != nil {
		t.Fatalf("BuildQueryForQName: %v", err)
	}
	msg, err := dns.MessageFromWireFormat(wire)
	if err != nil {
		t.Fatalf("MessageFromWireFormat: %v", err)
	}
	labels, _ := msg.Question[0].Name.TrimSuffix(domain)
	var cat []byte
	for _, l := range labels {
		cat = append(cat, l...)
	}
	decoded, err := base32Encoding.DecodeString(string(bytes.ToUpper(cat)))
	if err != nil {
		t.Fatalf("base32: %v", err)
	}
	_ = decoded
	// Envelope rusak: byte prefiks padding di luar 224..255.
	bad := append([]byte(nil), decoded...)
	bad[8] = 100
	if validQueryEnvelope(bad) {
		t.Fatal("envelope dengan prefiks padding salah harus ditolak")
	}
	// Envelope terpotong.
	if validQueryEnvelope(decoded[:5]) {
		t.Fatal("envelope terpotong harus ditolak")
	}
	// Envelope polling (tanpa data) valid.
	wirePoll, err := BuildQueryForQName(clientID, domain, nil, 128)
	if err != nil {
		t.Fatalf("BuildQueryForQName poll: %v", err)
	}
	msgPoll, _ := dns.MessageFromWireFormat(wirePoll)
	labelsPoll, _ := msgPoll.Question[0].Name.TrimSuffix(domain)
	var catPoll []byte
	for _, l := range labelsPoll {
		catPoll = append(catPoll, l...)
	}
	decodedPoll, err := base32Encoding.DecodeString(string(bytes.ToUpper(catPoll)))
	if err != nil {
		t.Fatalf("base32 poll: %v", err)
	}
	if !validQueryEnvelope(decodedPoll) {
		t.Fatal("envelope polling harus valid")
	}
}
