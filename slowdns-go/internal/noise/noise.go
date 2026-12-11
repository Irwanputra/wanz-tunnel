// Package noise provides a net.Conn-like interface for a
// Noise_NK_25519_ChaChaPoly_BLAKE2s. It encodes Noise messages onto a reliable
// stream using 16-bit length prefixes.
//
// https://noiseprotocol.org/noise.html
package noise

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/flynn/noise"
	"golang.org/x/crypto/curve25519"
	"wanz/slowdns/internal/noise/hcauth"
)

// The length of public and private keys as returned by GeneratePrivkey.
const KeyLen = 32

// ErrHCAuthRequired adalah error sentinel: server meng-echo
// "hc-release/2:"+prologue tetapi klien tidak punya material HC-auth,
// jadi sesi ini tidak bisa lanjut. Pemanggil sebaiknya melewati kandidat
// ini (skip ke tipe record berikutnya) dengan log yang jelas, bukan
// menganggapnya kegagalan fatal.
var ErrHCAuthRequired = errors.New("server membutuhkan HC-auth (hc-release) tetapi klien tidak punya material HC-auth")

// Prefiks prologue HC (SLOWDNS-DEEP-DIVE.md section 3.3).
const (
	// hcOnlyPrefix mengawali echo server saat server menuntut pengakuan
	// mode HC-only (bukan sertifikat).
	hcOnlyPrefix = "dnstt-hc-only/1:"
	// hcReleasePrefix mengawali prologue klien yang punya material
	// HC-auth, dan echo server yang menuntut autentikasi HC-release.
	hcReleasePrefix = "hc-release/2:"
)

// cipherSuite represents 25519_ChaChaPoly_BLAKE2s.
var cipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

// readMessage reads a length-prefixed message from r. It returns a nil error
// only when a complete message was read. It returns io.EOF only when there were
// 0 bytes remaining to read from r. It returns io.ErrUnexpectedEOF when EOF
// occurs in the middle of an encoded message.
func readMessage(r io.Reader) ([]byte, error) {
	var length uint16
	err := binary.Read(r, binary.BigEndian, &length)
	if err != nil {
		// We may return a real io.EOF only here.
		return nil, err
	}
	msg := make([]byte, int(length))
	_, err = io.ReadFull(r, msg)
	// Here we must change io.EOF to io.ErrUnexpectedEOF.
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return msg, err
}

// writeMessage writes msg as a length-prefixed message to w. It panics if the
// length of msg cannot be represented in 16 bits.
func writeMessage(w io.Writer, msg []byte) error {
	length := uint16(len(msg))
	if int(length) != len(msg) {
		panic(len(msg))
	}
	err := binary.Write(w, binary.BigEndian, length)
	if err != nil {
		return err
	}
	_, err = w.Write(msg)
	return err
}

// socket is the internal type that represents a Noise-wrapped
// io.ReadWriteCloser.
type socket struct {
	recvPipe   *io.PipeReader
	sendCipher *noise.CipherState
	io.ReadWriteCloser
}

func newSocket(rwc io.ReadWriteCloser, recvCipher, sendCipher *noise.CipherState) *socket {
	pr, pw := io.Pipe()
	// This loop calls readMessage, decrypts the messages, and feeds them
	// into recvPipe where they will be returned from Read.
	go func() (err error) {
		defer func() {
			pw.CloseWithError(err)
		}()
		for {
			msg, err := readMessage(rwc)
			if err != nil {
				return err
			}
			p, err := recvCipher.Decrypt(nil, nil, msg)
			if err != nil {
				return err
			}
			_, err = pw.Write(p)
			if err != nil {
				return err
			}
		}
	}()
	return &socket{
		sendCipher:      sendCipher,
		recvPipe:        pr,
		ReadWriteCloser: rwc,
	}
}

// Read reads decrypted data from the wrapped io.Reader.
func (s *socket) Read(p []byte) (int, error) {
	return s.recvPipe.Read(p)
}

// Write writes encrypted data from the wrapped io.Writer.
func (s *socket) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > 4096 {
			n = 4096
		}
		msg, err := s.sendCipher.Encrypt(nil, nil, p[:n])
		if err != nil {
			return total, err
		}
		err = writeMessage(s.ReadWriteCloser, msg)
		if err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// newConfig instantiates configuration settings that are common to clients and
// servers.
func newConfig() noise.Config {
	return newConfigWithPrologue("dnstt 2020-04-13")
}

// newConfigWithPrologue sama dengan newConfig tetapi dengan prologue Noise
// yang dipilih pemanggil. Prologue yang berbeda berarti handshake yang
// berbeda: server harus memakai prologue yang sama, kalau tidak handshake
// gagal. Prologue "dnstt-txt-short/1" dkk. berasal dari hasil bedah
// HTTP Custom 8.1.15 (SLOWDNS-DIFF.md D6).
func newConfigWithPrologue(prologue string) noise.Config {
	return noise.Config{
		CipherSuite: cipherSuite,
		Pattern:     noise.HandshakeNK,
		Prologue:    []byte(prologue),
	}
}

// NewClient wraps an io.ReadWriteCloser in a Noise protocol as a client, and
// returns after completing the handshake. It returns a non-nil error if there
// is an error during the handshake.
func NewClient(rwc io.ReadWriteCloser, serverPubkey []byte) (io.ReadWriteCloser, error) {
	return NewClientWithPrologue(rwc, serverPubkey, "dnstt 2020-04-13")
}

// NewClientWithPrologue sama dengan NewClient tetapi dengan prologue Noise
// yang dipilih pemanggil (mis. "dnstt-txt-short/1" untuk mode ST).
// Echo handshake server ditangani newClientWithMaterial (tanpa material:
// echo prologue polos/kosong -> sesi polos; echo "dnstt-hc-only/1:" ->
// konfirmasi 19 byte lalu sesi polos; echo "hc-release/2:" ->
// ErrHCAuthRequired).
func NewClientWithPrologue(rwc io.ReadWriteCloser, serverPubkey []byte, prologue string) (io.ReadWriteCloser, error) {
	return newClientWithMaterial(rwc, serverPubkey, prologue, nil)
}

// writeHCOnlyConfirmation mengirim konfirmasi 19 byte mode HC-only
// (SLOWDNS-DEEP-DIVE.md section 3.3): payload 1 byte {0x01} terenkripsi
// Noise dengan AD {0x01} (1 byte + tag 16 byte = 17 byte ciphertext)
// ditambah prefiks panjang 2 byte (0x0011) = 19 byte di kawat. Semantik
// byte 0x11 dan {0x01} belum terbukti (hanya bentuk pesannya yang
// terbukti) - jangan ditafsirkan lebih jauh. Write harus mengembalikan
// tepat panjang ciphertext; bila tidak, kembalikan error.
func writeHCOnlyConfirmation(w io.Writer, sendCipher *noise.CipherState) error {
	ct, err := sendCipher.Encrypt(nil, []byte{0x01}, []byte{0x01})
	if err != nil {
		return err
	}
	if len(ct) != 17 {
		return fmt.Errorf("konfirmasi HC-only: ciphertext %d byte, want 17", len(ct))
	}
	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(len(ct)))
	if _, err := w.Write(prefix[:]); err != nil {
		return err
	}
	n, err := w.Write(ct)
	if err != nil {
		return err
	}
	if n != len(ct) {
		return fmt.Errorf("konfirmasi HC-only: tertulis %d dari %d byte ciphertext", n, len(ct))
	}
	return nil
}

// newClientWithMaterial adalah NewClientWithPrologue ditambah penanganan
// echo handshake server ala HC (SLOWDNS-DEEP-DIVE.md section 3.3).
// material nil berarti klien tanpa HC-auth; material non-nil berarti
// klien membawa material HC-auth (sertifikat milik pengguna sendiri,
// BUKAN material embedded ePro - jangan salin seed/sertifikat ePro).
//
// Setelah handshake Noise, server boleh meng-echo prologue di payload
// handshake-nya. Cabang yang ditangani (tanpa material):
//   - payload kosong (server dnstt upstream) -> sesi polos.
//   - payload == prologue -> sesi polos, tanpa HC-auth.
//   - payload == "dnstt-hc-only/1:"+prologue -> kirim konfirmasi 19 byte
//     lalu sesi polos.
//   - payload == "hc-release/2:"+prologue -> ErrHCAuthRequired.
//   - payload lain -> error `unexpected server payload`.
//
// Dengan material, prologue yang dikirim adalah
// "hc-release/2:"+prologue; echo yang sama memicu authenticateHCRelease
// (hcauth.AuthenticateClient); echo lain mengembalikan (nil, nil)
// diam-diam (semantik ePro: pemanggil lanjut ke kandidat berikutnya,
// jadi pemanggil HARUS memeriksa nil sebelum memakai koneksi).
func newClientWithMaterial(rwc io.ReadWriteCloser, serverPubkey []byte, prologue string, material []byte) (io.ReadWriteCloser, error) {
	effectivePrologue := prologue
	if len(material) > 0 {
		effectivePrologue = hcReleasePrefix + prologue
	}
	config := newConfigWithPrologue(effectivePrologue)
	config.Initiator = true
	config.PeerStatic = serverPubkey
	handshakeState, err := noise.NewHandshakeState(config)
	if err != nil {
		return nil, err
	}

	// -> e, es
	msg, _, _, err := handshakeState.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	err = writeMessage(rwc, msg)
	if err != nil {
		return nil, err
	}

	// <- e, es
	msg, err = readMessage(rwc)
	if err != nil {
		return nil, err
	}
	payload, sendCipher, recvCipher, err := handshakeState.ReadMessage(nil, msg)
	if err != nil {
		return nil, err
	}

	// Tanpa material: echo prologue polos atau kosong -> sesi polos.
	if len(material) == 0 {
		switch {
		case len(payload) == 0 || bytes.Equal(payload, []byte(effectivePrologue)):
			// Sesi polos, tanpa HC-auth.
		case bytes.Equal(payload, []byte(hcOnlyPrefix+effectivePrologue)):
			// Server menuntut pengakuan mode HC-only: kirim
			// konfirmasi 19 byte, lalu sesi polos.
			if err := writeHCOnlyConfirmation(rwc, sendCipher); err != nil {
				return nil, err
			}
		case bytes.Equal(payload, []byte(hcReleasePrefix+effectivePrologue)):
			return nil, ErrHCAuthRequired
		default:
			return nil, errors.New("unexpected server payload")
		}
		return newSocket(rwc, recvCipher, sendCipher), nil
	}

	// Dengan material: hanya echo hc-release yang dilayani.
	if !bytes.Equal(payload, []byte(effectivePrologue)) {
		// Echo lain: diam-diam lewati (nil, nil) seperti klien bawaan.
		return nil, nil
	}
	sock := newSocket(rwc, recvCipher, sendCipher)
	cert, err := hcauth.ParseCertificate(material)
	if err != nil {
		sock.Close()
		return nil, fmt.Errorf("material HC-auth bukan sertifikat yang valid: %v", err)
	}
	authed, err := hcauth.AuthenticateClient(sock, cert)
	if err != nil {
		sock.Close()
		return nil, fmt.Errorf("HC release authentication failed: %v", err)
	}
	return authed, nil
}

// NewShortTXTClient adalah NewClient dengan prologue mode Short TXT
// ("dnstt-txt-short/1") — hasil bedah HTTP Custom 8.1.15.
func NewShortTXTClient(rwc io.ReadWriteCloser, serverPubkey []byte) (io.ReadWriteCloser, error) {
	return NewClientWithPrologue(rwc, serverPubkey, "dnstt-txt-short/1")
}

// NewCalibrationClient adalah NewClient dengan prologue mode kalibrasi
// ("dnstt-calibration/1") — hasil bedah HTTP Custom 8.1.15.
func NewCalibrationClient(rwc io.ReadWriteCloser, serverPubkey []byte) (io.ReadWriteCloser, error) {
	return NewClientWithPrologue(rwc, serverPubkey, "dnstt-calibration/1")
}

// NewLimitClient adalah NewClient dengan prologue mode terbatas
// ("dnstt-limits/1") — hasil bedah HTTP Custom 8.1.15.
func NewLimitClient(rwc io.ReadWriteCloser, serverPubkey []byte) (io.ReadWriteCloser, error) {
	return NewClientWithPrologue(rwc, serverPubkey, "dnstt-limits/1")
}

// NewHCOnlyClient adalah NewClient dengan prologue mode HC-only
// ("dnstt-hc-only/1") - hasil bedah HTTP Custom 8.1.15. Echo handshake
// server ditangani di dalam: echo "dnstt-hc-only/1:" dijawab konfirmasi
// 19 byte lalu sesi polos; echo "hc-release/2:" mengembalikan
// ErrHCAuthRequired (klien tanpa material). Untuk klien DENGAN material
// HC-auth (milik pengguna sendiri), pakai NewHCOnlyClientWithMaterial.
func NewHCOnlyClient(rwc io.ReadWriteCloser, serverPubkey []byte) (io.ReadWriteCloser, error) {
	return NewClientWithPrologue(rwc, serverPubkey, "dnstt-hc-only/1")
}

// NewHCOnlyClientWithMaterial adalah NewHCOnlyClient dengan material
// HC-auth (byte sertifikat milik pengguna sendiri, mis. dari
// SetHCAuthMaterial). material nil/kosong berarti tanpa HC-auth (sama
// dengan NewHCOnlyClient). Dengan material, prologue yang dikirim adalah
// "hc-release/2:dnstt-hc-only/1" dan echo yang sama memicu autentikasi
// HC-release; echo lain mengembalikan (nil, nil) diam-diam (pemanggil
// harus memeriksa nil dan lanjut ke kandidat berikutnya).
func NewHCOnlyClientWithMaterial(rwc io.ReadWriteCloser, serverPubkey, material []byte) (io.ReadWriteCloser, error) {
	return newClientWithMaterial(rwc, serverPubkey, "dnstt-hc-only/1", material)
}

// loadHCAuthMaterial membaca material HC-auth dari string hex (nanti diisi
// dari profil). String kosong berarti tidak ada material (nil, nil) —
// pemanggil harus memperlakukannya sebagai "HC-auth dilewati", bukan error.
// Skema proof ePro belum terverifikasi; fungsi ini hanya memuat byte
// material apa adanya.
func loadHCAuthMaterial(hexMaterial string) ([]byte, error) {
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

// NewClient wraps an io.ReadWriteCloser in a Noise protocol as a server, and
// returns after completing the handshake. It returns a non-nil error if there
// is an error during the handshake.
func NewServer(rwc io.ReadWriteCloser, serverPrivkey []byte) (io.ReadWriteCloser, error) {
	return NewServerWithPrologue(rwc, serverPrivkey, "dnstt 2020-04-13")
}

// NewServerWithPrologue sama dengan NewServer tetapi dengan prologue Noise
// yang dipilih pemanggil. Dipakai terutama untuk menguji varian prologue
// klien (server harus memakai prologue yang sama dengan klien).
func NewServerWithPrologue(rwc io.ReadWriteCloser, serverPrivkey []byte, prologue string) (io.ReadWriteCloser, error) {
	config := newConfigWithPrologue(prologue)
	config.Initiator = false
	config.StaticKeypair = noise.DHKey{
		Private: serverPrivkey,
		Public:  PubkeyFromPrivkey(serverPrivkey),
	}
	handshakeState, err := noise.NewHandshakeState(config)
	if err != nil {
		return nil, err
	}

	// -> e, es
	msg, err := readMessage(rwc)
	if err != nil {
		return nil, err
	}
	payload, _, _, err := handshakeState.ReadMessage(nil, msg)
	if err != nil {
		return nil, err
	}
	if len(payload) != 0 {
		return nil, errors.New("unexpected client payload")
	}

	// <- e, es
	msg, recvCipher, sendCipher, err := handshakeState.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	err = writeMessage(rwc, msg)
	if err != nil {
		return nil, err
	}

	return newSocket(rwc, recvCipher, sendCipher), nil
}

// GeneratePrivkey generates a private key. The corresponding public key can be
// derived using PubkeyFromPrivkey.
func GeneratePrivkey() ([]byte, error) {
	pair, err := noise.DH25519.GenerateKeypair(rand.Reader)
	return pair.Private, err
}

// PubkeyFromPrivkey returns the public key that corresponds to privkey.
func PubkeyFromPrivkey(privkey []byte) []byte {
	pubkey, err := curve25519.X25519(privkey, curve25519.Basepoint)
	if err != nil {
		panic(err)
	}
	return pubkey
}

// ReadKey reads a hex-encoded key from r. r must consist of a single line, with
// or without a '\n' line terminator. The line must consist of KeyLen
// hex-encoded bytes.
func ReadKey(r io.Reader) ([]byte, error) {
	br := bufio.NewReader(io.LimitReader(r, 100))
	line, err := br.ReadString('\n')
	if err == io.EOF {
		err = nil
	}
	if err == nil {
		// Check that we're at EOF.
		_, err = br.ReadByte()
		if err == io.EOF {
			err = nil
		} else if err == nil {
			err = fmt.Errorf("file contains more than one line")
		}
	}
	if err != nil {
		return nil, err
	}
	line = strings.TrimSuffix(line, "\n")
	return DecodeKey(line)
}

// WriteKey writes the hex-encoded key in a single line to w.
func WriteKey(w io.Writer, key []byte) error {
	_, err := fmt.Fprintf(w, "%x\n", key)
	return err
}

// DecodeKey decodes a hex-encoded private or public key.
func DecodeKey(s string) ([]byte, error) {
	key, err := hex.DecodeString(s)
	if err == nil && len(key) != KeyLen {
		err = fmt.Errorf("length is %d, expected %d", len(key), KeyLen)
	}
	return key, err
}

// EncodeKey encodes a hex-encoded private or public key.
func EncodeKey(key []byte) string {
	return hex.EncodeToString(key)
}
