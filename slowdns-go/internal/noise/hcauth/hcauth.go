// Package hcauth adalah lapisan autentikasi klien di atas Noise ala
// HTTP Custom 8.1.15 (paket noise/hcauth hasil bedah libaio.so).
//
// PERINGATAN KEJUJURAN — BACA DULU: skema proof ePro belum terverifikasi
// dari analisis statis. Yang diketahui hanyalah nama/simbolnya
// (AuthenticateClient/AuthenticateServer, NewBinding, ParseCertificate,
// ValidateMaterial, signOffer/verifyOffer, proofDigest, dan string
// "hc-slowdns-certificate/v1" + "hc-slowdns-proof/v2" yang juga ada di
// binary server) — bukan format sertifikat, bukan kunci proof, bukan
// urutan pesan pastinya. Implementasi di bawah ini adalah KERANGKA yang
// mengikuti nama/simbol tersebut: sertifikat length-prefixed, proof berupa
// HMAC-SHA256 atas (prologue + sertifikat + nonce). JANGAN klaim ini
// kompatibel dengan server ePro — butuh runtime test melawan server baru,
// dan tanpa material HC-auth koneksi HARUS tetap jalan dengan handshake
// polos (lihat pemakaian di slowdns.go).
package hcauth

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Prologue pesan HC-auth (string hasil bedah; ada di klien dan server).
const (
	// CertificatePrologue mengawali pesan sertifikat klien.
	CertificatePrologue = "hc-slowdns-certificate/v1"
	// ProofPrologue mengawali pesan proof klien.
	ProofPrologue = "hc-slowdns-proof/v2"
	// ConfirmationMessage adalah balasan server bila HC-auth diterima.
	// (Asumsi Wanz — belum terverifikasi; server bisa memakai balasan lain.)
	ConfirmationMessage = "hc-ok"
)

// Certificate adalah sertifikat HC-auth klien (byte mentah).
type Certificate struct {
	Raw []byte
}

// Marshal mengodekan sertifikat sebagai [len 2 byte BE | data].
func (c *Certificate) Marshal() []byte {
	if c == nil {
		return []byte{0, 0}
	}
	out := make([]byte, 2+len(c.Raw))
	binary.BigEndian.PutUint16(out, uint16(len(c.Raw)))
	copy(out[2:], c.Raw)
	return out
}

// ParseCertificate mengurai sertifikat length-prefixed [len|data].
// Validasi minimal: tidak kosong, panjang wajar, dan panjang prefiks harus
// cocok dengan sisa byte. Format pasti sertifikat ePro belum diketahui —
// ini BUKAN klaim kompatibel, hanya kerangka.
func ParseCertificate(b []byte) (*Certificate, error) {
	if len(b) < 3 {
		return nil, errors.New("sertifikat HC-auth terlalu pendek")
	}
	n := int(binary.BigEndian.Uint16(b))
	if n <= 0 || n != len(b)-2 {
		return nil, fmt.Errorf("sertifikat HC-auth: prefiks panjang %d tidak cocok dengan %d byte data", n, len(b)-2)
	}
	if n > 8192 {
		return nil, fmt.Errorf("sertifikat HC-auth terlalu besar: %d byte", n)
	}
	raw := make([]byte, n)
	copy(raw, b[2:])
	return &Certificate{Raw: raw}, nil
}

// Binding mengikat satu sertifikat ke kunci proof yang dipakai signOffer.
// Kunci di sini diturunkan dari byte sertifikat itu sendiri (kerangka —
// kunci sebenarnya berasal dari material HC-auth yang diterbitkan server;
// lihat NewBinding).
type Binding struct {
	Cert *Certificate
	key  []byte
}

// NewBinding membuat Binding dari sertifikat. Sertifikat nil/kosong
// ditolak.
func NewBinding(cert *Certificate) (*Binding, error) {
	if cert == nil || len(cert.Raw) == 0 {
		return nil, errors.New("binding HC-auth butuh sertifikat yang tidak kosong")
	}
	// Kunci proof kerangka: SHA-256 atas byte sertifikat. BUKAN skema
	// ePro — hanya supaya signOffer/verifyOffer punya kunci yang
	// deterministik sampai material asli tersedia.
	sum := sha256.Sum256(cert.Raw)
	return &Binding{Cert: cert, key: sum[:]}, nil
}

// ValidateMaterial memeriksa apakah byte mentah bisa dipakai sebagai
// material HC-auth (saat ini: harus bisa diurai sebagai sertifikat).
func ValidateMaterial(b []byte) error {
	if len(b) == 0 {
		return errors.New("material HC-auth kosong")
	}
	_, err := ParseCertificate(b)
	return err
}

// LoadMaterial membaca material HC-auth dari string hex (nanti diisi dari
// profil). String kosong berarti tidak ada material: mengembalikan
// (nil, nil) dan pemanggil HARUS melewati HC-auth dengan log peringatan,
// bukan menggagalkan koneksi.
func LoadMaterial(hexMaterial string) ([]byte, error) {
	s := strings.TrimSpace(hexMaterial)
	if s == "" {
		return nil, nil
	}
	material, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("material HC-auth bukan hex yang valid: %v", err)
	}
	if len(material) == 0 {
		return nil, nil
	}
	return material, nil
}

// proofDigest menghitung digest proof: SHA-256(prologue + 0x00 + cert +
// nonce). Deterministik untuk input yang sama. Skema proof ePro belum
// terverifikasi; ini kerangka yang mengikuti nama/simbol hasil bedah.
func proofDigest(prologue string, cert, nonce []byte) []byte {
	h := sha256.New()
	h.Write([]byte(prologue))
	h.Write([]byte{0})
	h.Write(cert)
	h.Write(nonce)
	return h.Sum(nil)
}

// signOffer menandatangani data dengan HMAC-SHA256 berkunci key.
// Skema proof ePro belum terverifikasi; ini kerangka.
func signOffer(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// verifyOffer memeriksa tanda tangan HMAC-SHA256 atas data.
func verifyOffer(key, data, sig []byte) bool {
	return hmac.Equal(signOffer(key, data), sig)
}

// writeRecord menulis satu record ber-prefiks panjang 2 byte (BE).
func writeRecord(w io.Writer, record []byte) error {
	if len(record) > 0xffff {
		return fmt.Errorf("record HC-auth terlalu panjang: %d byte", len(record))
	}
	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(len(record)))
	if _, err := w.Write(prefix[:]); err != nil {
		return err
	}
	_, err := w.Write(record)
	return err
}

// readRecord membaca satu record ber-prefiks panjang 2 byte (BE).
func readRecord(r io.Reader) ([]byte, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(prefix[:]))
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// AuthenticateClient menjalankan sisi klien HC-auth di atas conn yang
// sudah handshake Noise: kirim certificateMessage
// ("hc-slowdns-certificate/v1" + sertifikat), lalu proof
// ("hc-slowdns-proof/v2" + nonce + tanda tangan), lalu tunggu konfirmasi
// server. Mengembalikan conn yang sama bila berhasil; bila gagal,
// kembalikan error dan pemanggil memutuskan (disarankan: log peringatan
// dan lanjut dengan Noise polos, jangan gagalkan koneksi).
// Skema proof ePro belum terverifikasi; implementasi ini kerangka yang
// mengikuti nama/simbol hasil bedah, BUKAN klaim kompatibel.
func AuthenticateClient(conn io.ReadWriteCloser, cert *Certificate) (io.ReadWriteCloser, error) {
	if conn == nil {
		return nil, errors.New("koneksi HC-auth nil")
	}
	binding, err := NewBinding(cert)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	certMsg := append([]byte(CertificatePrologue), 0)
	certMsg = append(certMsg, cert.Marshal()...)
	if err := writeRecord(conn, certMsg); err != nil {
		return nil, fmt.Errorf("kirim sertifikat HC-auth: %v", err)
	}

	digest := proofDigest(ProofPrologue, cert.Raw, nonce)
	sig := signOffer(binding.key, digest)
	proofMsg := append([]byte(ProofPrologue), 0)
	proofMsg = append(proofMsg, nonce...)
	proofMsg = append(proofMsg, sig...)
	if err := writeRecord(conn, proofMsg); err != nil {
		return nil, fmt.Errorf("kirim proof HC-auth: %v", err)
	}

	reply, err := readRecord(conn)
	if err != nil {
		return nil, fmt.Errorf("baca konfirmasi HC-auth: %v", err)
	}
	if !bytes.Equal(reply, []byte(ConfirmationMessage)) {
		return nil, fmt.Errorf("server menolak HC-auth: %q", string(reply))
	}
	return conn, nil
}

// AuthenticateServer menjalankan sisi server HC-auth: baca sertifikat,
// validasi (bila validate diberikan), baca proof dan verifikasi, lalu
// kirim konfirmasi. Mengembalikan koneksi dan sertifikat klien bila
// berhasil. Skema proof ePro belum terverifikasi; ini kerangka.
func AuthenticateServer(conn io.ReadWriteCloser, validate func(*Certificate) error) (io.ReadWriteCloser, *Certificate, error) {
	if conn == nil {
		return nil, nil, errors.New("koneksi HC-auth nil")
	}
	certMsg, err := readRecord(conn)
	if err != nil {
		return nil, nil, fmt.Errorf("baca sertifikat HC-auth: %v", err)
	}
	prefix := append([]byte(CertificatePrologue), 0)
	if !bytes.HasPrefix(certMsg, prefix) {
		return nil, nil, errors.New("pesan sertifikat HC-auth tidak diawali prologue yang dikenal")
	}
	cert, err := ParseCertificate(certMsg[len(prefix):])
	if err != nil {
		return nil, nil, err
	}
	if validate != nil {
		if err := validate(cert); err != nil {
			return nil, nil, fmt.Errorf("validasi sertifikat HC-auth: %v", err)
		}
	}

	proofMsg, err := readRecord(conn)
	if err != nil {
		return nil, nil, fmt.Errorf("baca proof HC-auth: %v", err)
	}
	proofPrefix := append([]byte(ProofPrologue), 0)
	if !bytes.HasPrefix(proofMsg, proofPrefix) || len(proofMsg) != len(proofPrefix)+32+32 {
		return nil, nil, errors.New("pesan proof HC-auth tidak valid")
	}
	nonce := proofMsg[len(proofPrefix) : len(proofPrefix)+32]
	sig := proofMsg[len(proofPrefix)+32:]
	binding, err := NewBinding(cert)
	if err != nil {
		return nil, nil, err
	}
	digest := proofDigest(ProofPrologue, cert.Raw, nonce)
	if !verifyOffer(binding.key, digest, sig) {
		return nil, nil, errors.New("proof HC-auth tidak cocok")
	}

	if err := writeRecord(conn, []byte(ConfirmationMessage)); err != nil {
		return nil, nil, fmt.Errorf("kirim konfirmasi HC-auth: %v", err)
	}
	return conn, cert, nil
}
