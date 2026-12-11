// Package shorttxt mengimplementasikan query Short TXT (ST) ala
// HTTP Custom 8.1.15.
//
// PERINGATAN KEJUJURAN — BACA DULU: format wire ST ePro belum terverifikasi
// dari analisis statis. Yang diketahui dari bedah libaio.so hanyalah nama
// API-nya (BuildQueryForQName, BuildQueryWithEDNS, BuildExtendedQuery,
// ParseQuery, ParseExtendedQuery, encode/decodeFragment, EDNSPollIndex,
// PayloadSizeForQName, dan prologue Noise "dnstt-txt-short/1") — bukan isi
// kawatnya. Upaya membaca layout fragment dari disassembly
// (go tool objdump pada libaio.so) GAGAL karena binary tanpa ELF symbol
// section. Jadi SEMUA fungsi di bawah ini adalah interpretasi Wanz:
// envelope mengikuti dnstt klasik (ClientID + padding + [len|data] base32
// di QNAME, QTYPE TXT), hanya saja dengan budget QNAME pendek (target
// total ~128 byte, bukan 255) dan varian EDNS + extended. BUTUH runtime
// test melawan server ePro baru sebelum diklaim kompatibel.
package shorttxt

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"wanz/slowdns/internal/dns"
)

// DefaultShortQNameLimit adalah target total panjang QNAME untuk query ST
// biasa: jauh lebih pendek dari 255 byte klasik, supaya lolos di resolver
// yang memotong/menolak QNAME panjang.
const DefaultShortQNameLimit = 128

// ExtendedQNameLimit adalah budget QNAME untuk query ST extended.
const ExtendedQNameLimit = 255

// extendedMarker adalah label pertama QNAME pada query extended, supaya
// penerima bisa membedakannya dari query ST biasa.
const extendedMarker = "ext"

// base32Encoding tanpa padding, huruf kecil, sesuai dnstt.
var base32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// nameCapacity menghitung sisa byte untuk data terenkode setelah domain
// dimasukkan ke nama DNS dengan batas limit (rumus yang sama dengan
// dnsNameCapacity di paket slowdns).
func nameCapacity(domain dns.Name, limit int) int {
	capacity := ExtendedQNameLimit
	if limit > 0 && limit < capacity {
		capacity = limit
	}
	capacity -= 1 // null terminator
	for _, label := range domain {
		capacity -= len(label) + 1
	}
	capacity = capacity * 63 / 64 // label maksimal 63 byte
	capacity = capacity * 5 / 8   // base32 memperluas 5 byte menjadi 8
	return capacity
}

// shortOverhead adalah byte envelope di luar muatan: ClientID(8) + prefiks
// padding(1) + padding(3) + prefiks data(1).
const shortOverhead = 8 + 1 + 3 + 1

// PayloadSize mengembalikan jumlah byte muatan yang muat dalam satu query
// ST biasa pada budget qnameLimit (0 = DefaultShortQNameLimit).
// Format wire ST ePro belum terverifikasi dari statis; ini interpretasi
// Wanz, butuh runtime test melawan server ePro baru.
func PayloadSize(qnameLimit int, domain dns.Name) int {
	if qnameLimit <= 0 {
		qnameLimit = DefaultShortQNameLimit
	}
	size := nameCapacity(domain, qnameLimit) - shortOverhead
	if size < 0 {
		size = 0
	}
	return size
}

// PayloadSizeForQName mengembalikan jumlah byte muatan yang muat dalam
// satu query ST untuk budget QNAME tertentu (0 = DefaultShortQNameLimit).
// Format wire ST ePro belum terverifikasi dari statis; ini interpretasi
// Wanz, butuh runtime test melawan server ePro baru.
func PayloadSizeForQName(qnameLimit int, domain dns.Name) int {
	return PayloadSize(qnameLimit, domain)
}

// ExtendedPayloadSize mengembalikan jumlah byte muatan yang muat dalam satu
// query ST extended (budget QNAME penuh 255, dikurangi header fragment
// 2 byte).
// Format wire ST ePro belum terverifikasi dari statis; ini interpretasi
// Wanz, butuh runtime test melawan server ePro baru.
func ExtendedPayloadSize(qnameLimit int, domain dns.Name) int {
	size := nameCapacity(domain, ExtendedQNameLimit) - shortOverhead - 2
	if size < 0 {
		size = 0
	}
	return size
}

// ednsPollTiers adalah tangga budget QNAME yang dipakai polling EDNS
// bertingkat: tiap tingkat dicoba dari kecil ke besar.
var ednsPollTiers = []int{64, 96, 128, 160, 192, 224, 255}

// EDNSPollIndex mengembalikan indeks tingkat polling EDNS untuk satu budget
// QNAME: indeks tangga terbesar yang masih muat dalam budget (0 bila
// budget di bawah tangga terkecil).
// Format wire ST ePro belum terverifikasi dari statis; ini interpretasi
// Wanz, butuh runtime test melawan server ePro baru.
func EDNSPollIndex(qnameLimit int) int {
	if qnameLimit <= 0 {
		qnameLimit = DefaultShortQNameLimit
	}
	idx := 0
	for i, tier := range ednsPollTiers {
		if tier <= qnameLimit {
			idx = i
		}
	}
	return idx
}

// EDNSResponseSize memperkirakan ukuran respons yang bisa dipakai pada satu
// batas EDNS (0 = 1232, default server ePro), dipotong perkiraan overhead
// header/record DNS.
// Format wire ST ePro belum terverifikasi dari statis; ini interpretasi
// Wanz, butuh runtime test melawan server ePro baru.
func EDNSResponseSize(ednsLimit int) int {
	if ednsLimit <= 0 {
		ednsLimit = 1232
	}
	if ednsLimit < 512 {
		ednsLimit = 512
	}
	if ednsLimit > 4096 {
		ednsLimit = 4096
	}
	size := ednsLimit - 48
	if size < 0 {
		size = 0
	}
	return size
}

// encodeFragment membungkus satu potongan muatan: [index:1][total:1]
// [chunk...]. index/total menghitung fragment, bukan byte.
// Format wire ST ePro belum terverifikasi dari statis; ini interpretasi
// Wanz, butuh runtime test melawan server ePro baru.
func encodeFragment(index, total uint8, chunk []byte) []byte {
	out := make([]byte, 2+len(chunk))
	out[0] = index
	out[1] = total
	copy(out[2:], chunk)
	return out
}

// decodeFragment membalik encodeFragment. Menolak header yang tidak masuk
// akal (total 0, index >= total, atau panjang < 2).
func decodeFragment(b []byte) (index, total uint8, chunk []byte, err error) {
	if len(b) < 2 {
		return 0, 0, nil, errors.New("fragment ST terlalu pendek")
	}
	index, total = b[0], b[1]
	if total == 0 {
		return 0, 0, nil, errors.New("fragment ST: total 0")
	}
	if index >= total {
		return 0, 0, nil, fmt.Errorf("fragment ST: index %d >= total %d", index, total)
	}
	return index, total, b[2:], nil
}

// validFragment melaporkan apakah b adalah fragment yang well-formed.
func validFragment(b []byte) bool {
	_, _, _, err := decodeFragment(b)
	return err == nil
}

// validQueryEnvelope memeriksa envelope dnstt klasik yang sudah didekode
// dari base32: ClientID(8) + byte(224+n) + n byte acak + [len|data]
// (atau tanpa data untuk query polling).
func validQueryEnvelope(decoded []byte) bool {
	if len(decoded) < 9 {
		return false
	}
	n := int(decoded[8]) - 224
	if n < 0 || n > 31 {
		return false
	}
	if len(decoded) < 9+n {
		return false
	}
	if len(decoded) == 9+n {
		return true // query polling kosong
	}
	dataLen := int(decoded[9+n])
	return 10+n+dataLen == len(decoded)
}

// buildQuery menyusun satu pesan query ST. Bila extended, muatan dibungkus
// fragment (index 0 dari total 1) dan QNAME diawali label "ext"; bila
// ednsLimit > 0, ditambah OPT record dengan Class = ednsLimit (0 di dalam
// varian EDNS berarti 1232).
// Format wire ST ePro belum terverifikasi dari statis; ini interpretasi
// Wanz, butuh runtime test melawan server ePro baru.
func buildQuery(clientID [8]byte, domain dns.Name, payload []byte, qnameLimit, ednsLimit int, extended bool) ([]byte, error) {
	if extended {
		if len(payload) > ExtendedPayloadSize(qnameLimit, domain) {
			return nil, fmt.Errorf("muatan ST extended %d byte melebihi budget %d byte", len(payload), ExtendedPayloadSize(qnameLimit, domain))
		}
	} else if len(payload) > PayloadSizeForQName(qnameLimit, domain) {
		return nil, fmt.Errorf("muatan ST %d byte melebihi budget QNAME %d byte; pakai BuildExtendedQuery", len(payload), PayloadSizeForQName(qnameLimit, domain))
	}
	if len(payload) >= 224 {
		return nil, fmt.Errorf("paket terlalu panjang")
	}

	data := payload
	if extended {
		data = encodeFragment(0, 1, payload)
	}
	var buf bytes.Buffer
	buf.Write(clientID[:])
	n := 3
	if len(data) == 0 {
		n = 8
	}
	buf.WriteByte(byte(224 + n))
	if _, err := io.CopyN(&buf, rand.Reader, int64(n)); err != nil {
		return nil, err
	}
	if len(data) > 0 {
		buf.WriteByte(byte(len(data)))
		buf.Write(data)
	}
	decoded := buf.Bytes()

	encoded := make([]byte, base32Encoding.EncodedLen(len(decoded)))
	base32Encoding.Encode(encoded, decoded)
	encoded = bytes.ToLower(encoded)
	labels := chunks(encoded, 63)
	if extended {
		labels = append([][]byte{[]byte(extendedMarker)}, labels...)
	}
	labels = append(labels, domain...)
	name, err := dns.NewName(labels)
	if err != nil {
		return nil, err
	}

	edns := ednsLimit
	if extended && edns <= 0 {
		edns = 1232
	}
	var id uint16
	if err := binary.Read(rand.Reader, binary.BigEndian, &id); err != nil {
		return nil, err
	}
	query := &dns.Message{
		ID:    id,
		Flags: 0x0100, // QR = 0, RD = 1
		Question: []dns.Question{
			{
				Name:  name,
				Type:  dns.RRTypeTXT,
				Class: dns.ClassIN,
			},
		},
	}
	if edns > 0 {
		if edns < 512 {
			edns = 512
		}
		if edns > 4096 {
			edns = 4096
		}
		query.Additional = []dns.RR{
			{
				Name:  dns.Name{},
				Type:  dns.RRTypeOPT,
				Class: uint16(edns),
				TTL:   0,
				Data:  []byte{},
			},
		}
	}
	return query.WireFormat()
}

// BuildQueryForQName menyusun query ST biasa (tanpa OPT) dengan budget
// QNAME pendek.
// Format wire ST ePro belum terverifikasi dari statis; ini interpretasi
// Wanz, butuh runtime test melawan server ePro baru.
func BuildQueryForQName(clientID [8]byte, domain dns.Name, payload []byte, qnameLimit int) ([]byte, error) {
	return buildQuery(clientID, domain, payload, qnameLimit, 0, false)
}

// BuildQueryWithEDNS menyusun query ST dengan OPT record EDNS(0)
// (ednsLimit 0 = 1232, default server ePro).
// Format wire ST ePro belum terverifikasi dari statis; ini interpretasi
// Wanz, butuh runtime test melawan server ePro baru.
func BuildQueryWithEDNS(clientID [8]byte, domain dns.Name, payload []byte, ednsLimit int) ([]byte, error) {
	return buildQuery(clientID, domain, payload, DefaultShortQNameLimit, ednsLimit, false)
}

// BuildExtendedQuery menyusun query ST extended: muatan dibungkus fragment
// dan QNAME diawali label "ext", dengan OPT 1232.
// Format wire ST ePro belum terverifikasi dari statis; ini interpretasi
// Wanz, butuh runtime test melawan server ePro baru.
func BuildExtendedQuery(clientID [8]byte, domain dns.Name, payload []byte, qnameLimit int) ([]byte, error) {
	return buildQuery(clientID, domain, payload, qnameLimit, 1232, true)
}

// parseQuery mengurai satu pesan query ST (biasa atau extended) dan
// mengembalikan muatan di dalam envelope beserta status polling.
func parseQuery(wire []byte, domain dns.Name, extended bool) (payload []byte, isPoll bool, err error) {
	msg, err := dns.MessageFromWireFormat(wire)
	if err != nil {
		return nil, false, err
	}
	if len(msg.Question) != 1 {
		return nil, false, errors.New("query ST harus punya tepat 1 question")
	}
	q := msg.Question[0]
	if q.Type != dns.RRTypeTXT {
		return nil, false, fmt.Errorf("query ST harus TXT, dapat TYPE%d", q.Type)
	}
	labels, ok := q.Name.TrimSuffix(domain)
	if !ok {
		return nil, false, errors.New("query ST bukan milik domain tunnel")
	}
	if len(labels) == 0 {
		return nil, false, errors.New("query ST tanpa label data")
	}
	if extended {
		if !bytes.Equal(labels[0], []byte(extendedMarker)) {
			return nil, false, errors.New("query extended ST harus diawali label ext")
		}
		labels = labels[1:]
	} else if len(labels) > 0 && bytes.Equal(labels[0], []byte(extendedMarker)) {
		return nil, false, errors.New("query extended ST harus diurai dengan ParseExtendedQuery")
	}
	var cat []byte
	for _, l := range labels {
		cat = append(cat, l...)
	}
	decoded, err := base32Encoding.DecodeString(strings.ToUpper(string(cat)))
	if err != nil {
		return nil, false, err
	}
	if !validQueryEnvelope(decoded) {
		return nil, false, errors.New("invalid ST packet size")
	}
	n := int(decoded[8]) - 224
	if len(decoded) == 9+n {
		return []byte{}, true, nil // polling kosong
	}
	dataLen := int(decoded[9+n])
	return decoded[10+n : 10+n+dataLen], false, nil
}

// ParseQuery mengurai query ST biasa (bukan extended) dan mengembalikan
// muatan + apakah ini query polling kosong.
// Format wire ST ePro belum terverifikasi dari statis; ini interpretasi
// Wanz, butuh runtime test melawan server ePro baru.
func ParseQuery(wire []byte, domain dns.Name) (payload []byte, isPoll bool, err error) {
	return parseQuery(wire, domain, false)
}

// ParseExtendedQuery mengurai query ST extended dan mengembalikan muatan
// setelah header fragment dibuka.
// Format wire ST ePro belum terverifikasi dari statis; ini interpretasi
// Wanz, butuh runtime test melawan server ePro baru.
func ParseExtendedQuery(wire []byte, domain dns.Name) ([]byte, error) {
	payload, _, err := parseQuery(wire, domain, true)
	if err != nil {
		return nil, err
	}
	_, _, chunk, err := decodeFragment(payload)
	if err != nil {
		return nil, fmt.Errorf("invalid extended ST fragment or domain: %v", err)
	}
	return chunk, nil
}

// IsQuery melaporkan apakah nama ini adalah query ST biasa untuk domain
// tunnel (bukan extended).
func IsQuery(name dns.Name, domain dns.Name) bool {
	labels, ok := name.TrimSuffix(domain)
	if !ok || len(labels) == 0 {
		return false
	}
	return !bytes.Equal(labels[0], []byte(extendedMarker))
}

// IsExtendedQuery melaporkan apakah nama ini adalah query ST extended
// untuk domain tunnel (diawali label "ext").
func IsExtendedQuery(name dns.Name, domain dns.Name) bool {
	labels, ok := name.TrimSuffix(domain)
	if !ok || len(labels) == 0 {
		return false
	}
	return bytes.Equal(labels[0], []byte(extendedMarker))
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
