package hcauth

import (
	"bytes"
	"testing"
)

func TestProofDigestDeterministic(t *testing.T) {
	cert := []byte("cert-bytes")
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	a := proofDigest(ProofPrologue, cert, nonce)
	b := proofDigest(ProofPrologue, cert, nonce)
	if !bytes.Equal(a, b) {
		t.Fatal("proofDigest harus deterministik")
	}
	if len(a) != 32 {
		t.Fatalf("proofDigest = %d byte, want 32 (SHA-256)", len(a))
	}
	// Nonce atau prologue beda → digest beda.
	nonce2 := append([]byte(nil), nonce...)
	nonce2[0] ^= 0xff
	if bytes.Equal(a, proofDigest(ProofPrologue, cert, nonce2)) {
		t.Fatal("nonce beda harus mengubah digest")
	}
	if bytes.Equal(a, proofDigest(CertificatePrologue, cert, nonce)) {
		t.Fatal("prologue beda harus mengubah digest")
	}
}

func TestSignVerifyOffer(t *testing.T) {
	key := []byte("kunci-uji")
	data := []byte("data-tawaran")
	sig := signOffer(key, data)
	if !verifyOffer(key, data, sig) {
		t.Fatal("tanda tangan sendiri harus terverifikasi")
	}
	if verifyOffer(key, []byte("data-lain"), sig) {
		t.Fatal("data beda tidak boleh terverifikasi")
	}
	if verifyOffer([]byte("kunci-lain"), data, sig) {
		t.Fatal("kunci beda tidak boleh terverifikasi")
	}
}
