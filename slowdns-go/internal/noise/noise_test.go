// Tes tahap 2 + fix1: cabang echo handshake HC (SLOWDNS-DEEP-DIVE.md section 3.3)
//   - echo prologue polos / kosong -> sesi polos
//   - echo "dnstt-hc-only/1:" (dengan atau tanpa sufiks prologue) tanpa
//     material -> konfirmasi 19 byte lalu sesi polos
//   - echo "hc-release/2:" (dengan atau tanpa sufiks prologue) tanpa
//     material -> konfirmasi 19 byte yang sama lalu sesi polos (fix1;
//     dulu ErrHCAuthRequired)
//   - echo lain -> "unexpected server payload"
//   - echo hc-release dengan material -> autentikasi HC-release
//   - echo handshake dicatat lewat hook log (len + hex)
package noise

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/flynn/noise"
	"wanz/slowdns/internal/noise/hcauth"
)

// testServerHandshake menjalankan sisi server NK dengan prologue dan
// payload echo yang dipilih, lalu mengembalikan cipher penerima/pengirim
// (arah dari sudut server). Dipakai untuk menguji cabang echo klien.
func testServerHandshake(t *testing.T, conn net.Conn, priv []byte, prologue string, echo []byte) (recvCipher, sendCipher *noise.CipherState, err error) {
	t.Helper()
	config := newConfigWithPrologue(prologue)
	config.Initiator = false
	config.StaticKeypair = noise.DHKey{Private: priv, Public: PubkeyFromPrivkey(priv)}
	hs, err := noise.NewHandshakeState(config)
	if err != nil {
		return nil, nil, err
	}
	msg, err := readMessage(conn)
	if err != nil {
		return nil, nil, err
	}
	if _, _, _, err := hs.ReadMessage(nil, msg); err != nil {
		return nil, nil, err
	}
	reply, recvC, sendC, err := hs.WriteMessage(nil, echo)
	if err != nil {
		return nil, nil, err
	}
	if err := writeMessage(conn, reply); err != nil {
		return nil, nil, err
	}
	return recvC, sendC, nil
}

// testPipeWithTimeout membuat sepasang net.Pipe yang ditutup otomatis
// setelah 5 detik supaya tes tidak menggantung bila handshake macet.
func testPipeWithTimeout(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	c1, c2 := net.Pipe()
	time.AfterFunc(5*time.Second, func() { c1.Close(); c2.Close() })
	return c1, c2
}

// testKeypair membuat pasangan kunci Noise untuk tes.
func testKeypair(t *testing.T) (priv, pub []byte) {
	t.Helper()
	priv, err := GeneratePrivkey()
	if err != nil {
		t.Fatalf("GeneratePrivkey: %v", err)
	}
	return priv, PubkeyFromPrivkey(priv)
}

// testServerPingPong menjalankan sisi server: baca "ping", balas "pong".
func testServerPingPong(t *testing.T, srv io.ReadWriteCloser, srvCh chan error) {
	t.Helper()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(srv, buf); err != nil {
		srvCh <- err
		return
	}
	if string(buf) != "ping" {
		srvCh <- errors.New("server terima bukan ping")
		return
	}
	if _, err := srv.Write([]byte("pong")); err != nil {
		srvCh <- err
		return
	}
	srvCh <- nil
}

// testClientPingPong menjalankan sisi klien: kirim "ping", tunggu "pong".
func testClientPingPong(t *testing.T, cli io.ReadWriteCloser) {
	t.Helper()
	if _, err := cli.Write([]byte("ping")); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(cli, buf); err != nil {
		t.Fatalf("baca pong: %v", err)
	}
	if string(buf) != "pong" {
		t.Fatalf("klien terima %q, want %q", buf, "pong")
	}
}

// readHCConfirmation membaca konfirmasi 19 byte dari klien, memeriksa
// bentuk dan isinya ({0x01} terenkripsi Noise, AD {0x01}), lalu
// mengembalikan socket server siap ping/pong. Dipakai tes jalur
// hc-only/hc-release tanpa material. Mengembalikan error (bukan
// t.Fatal) karena dipanggil dari goroutine server.
func readHCConfirmation(conn net.Conn, recv, send *noise.CipherState) (*socket, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(conn, prefix[:]); err != nil {
		return nil, fmt.Errorf("baca prefiks konfirmasi: %v", err)
	}
	if n := int(binary.BigEndian.Uint16(prefix[:])); n != 17 {
		return nil, fmt.Errorf("prefiks panjang konfirmasi = %d, want 17", n)
	}
	ct := make([]byte, 17)
	if _, err := io.ReadFull(conn, ct); err != nil {
		return nil, fmt.Errorf("baca ciphertext konfirmasi: %v", err)
	}
	pt, err := recv.Decrypt(nil, []byte{0x01}, ct)
	if err != nil {
		return nil, fmt.Errorf("dekripsi konfirmasi: %v", err)
	}
	if !bytes.Equal(pt, []byte{0x01}) {
		return nil, fmt.Errorf("konfirmasi terdekripsi = %x, want 01", pt)
	}
	return newSocket(conn, recv, send), nil
}

func TestHCOnlyConfirmation(t *testing.T) {
	priv, pub := testKeypair(t)
	c1, c2 := testPipeWithTimeout(t)
	defer c1.Close()
	defer c2.Close()

	const prologue = "dnstt-hc-only/1"
	echo := hcOnlyPrefix + prologue

	srvCh := make(chan error, 1)
	go func() {
		recv, send, err := testServerHandshake(t, c2, priv, prologue, []byte(echo))
		if err != nil {
			srvCh <- err
			return
		}
		// Konfirmasi 19 byte: prefiks panjang 2 byte (0x0011 = 17)
		// + ciphertext 17 byte. Baca mentah sebelum socket dibuat.
		var prefix [2]byte
		if _, err := io.ReadFull(c2, prefix[:]); err != nil {
			srvCh <- err
			return
		}
		if n := int(binary.BigEndian.Uint16(prefix[:])); n != 17 {
			srvCh <- errors.New("prefiks panjang konfirmasi bukan 17")
			return
		}
		ct := make([]byte, 17)
		if _, err := io.ReadFull(c2, ct); err != nil {
			srvCh <- err
			return
		}
		// Dekripsi dengan AD {0x01} harus menghasilkan {0x01}.
		pt, err := recv.Decrypt(nil, []byte{0x01}, ct)
		if err != nil {
			srvCh <- err
			return
		}
		if !bytes.Equal(pt, []byte{0x01}) {
			srvCh <- errors.New("konfirmasi HC-only bukan {0x01}")
			return
		}
		// Setelah konfirmasi, sesi polos jalan dua arah.
		srv := newSocket(c2, recv, send)
		defer srv.Close()
		testServerPingPong(t, srv, srvCh)
	}()

	cli, err := NewHCOnlyClient(c1, pub)
	if err != nil {
		t.Fatalf("NewHCOnlyClient (echo hc-only): %v", err)
	}
	defer cli.Close()
	testClientPingPong(t, cli)
	if err := <-srvCh; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestWriteHCOnlyConfirmationShape(t *testing.T) {
	// writeHCOnlyConfirmation langsung: total 19 byte (prefiks 2 byte
	// 0x0011 + ciphertext 17 byte), dan ciphertext terdekripsi dengan
	// AD {0x01} menjadi {0x01}.
	priv, pub := testKeypair(t)
	c1, c2 := testPipeWithTimeout(t)
	defer c1.Close()
	defer c2.Close()

	const prologue = "dnstt-hc-only/1"
	srvRecv := make(chan *noise.CipherState, 1)
	srvErr := make(chan error, 1)
	go func() {
		recv, _, err := testServerHandshake(t, c2, priv, prologue, nil)
		if err != nil {
			srvErr <- err
			return
		}
		srvRecv <- recv
	}()

	// Handshake klien manual (tanpa penanganan echo) untuk mendapatkan
	// sendCipher yang siap dipakai.
	config := newConfigWithPrologue(prologue)
	config.Initiator = true
	config.PeerStatic = pub
	hs, err := noise.NewHandshakeState(config)
	if err != nil {
		t.Fatalf("NewHandshakeState: %v", err)
	}
	msg, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
	if err := writeMessage(c1, msg); err != nil {
		t.Fatalf("writeMessage: %v", err)
	}
	reply, err := readMessage(c1)
	if err != nil {
		t.Fatalf("readMessage: %v", err)
	}
	payload, sendCipher, _, err := hs.ReadMessage(nil, reply)
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if len(payload) != 0 {
		t.Fatalf("payload handshake server = %q, want kosong", payload)
	}

	var buf bytes.Buffer
	if err := writeHCOnlyConfirmation(&buf, sendCipher); err != nil {
		t.Fatalf("writeHCOnlyConfirmation: %v", err)
	}
	if buf.Len() != 19 {
		t.Fatalf("konfirmasi = %d byte, want 19", buf.Len())
	}
	if n := int(binary.BigEndian.Uint16(buf.Bytes()[:2])); n != 17 {
		t.Fatalf("prefiks panjang = %d, want 17", n)
	}
	select {
	case err := <-srvErr:
		t.Fatalf("server: %v", err)
	case recv := <-srvRecv:
		pt, err := recv.Decrypt(nil, []byte{0x01}, buf.Bytes()[2:])
		if err != nil {
			t.Fatalf("dekripsi konfirmasi: %v", err)
		}
		if !bytes.Equal(pt, []byte{0x01}) {
			t.Fatalf("konfirmasi terdekripsi = %x, want 01", pt)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server tidak selesai handshake")
	}
}

func TestHCReleaseWithoutMaterialContinuesPlain(t *testing.T) {
	priv, pub := testKeypair(t)
	c1, c2 := testPipeWithTimeout(t)
	defer c1.Close()
	defer c2.Close()

	const prologue = "dnstt-hc-only/1"
	echo := hcReleasePrefix + prologue

	srvCh := make(chan error, 1)
	go func() {
		recv, send, err := testServerHandshake(t, c2, priv, prologue, []byte(echo))
		if err != nil {
			srvCh <- err
			return
		}
		// Fix1: tanpa material, echo hc-release dijawab konfirmasi
		// 19 byte yang sama seperti jalur hc-only, lalu sesi polos
		// jalan dua arah (bukan ErrHCAuthRequired).
		srv, err := readHCConfirmation(c2, recv, send)
		if err != nil {
			srvCh <- err
			return
		}
		defer srv.Close()
		testServerPingPong(t, srv, srvCh)
	}()

	cli, err := NewHCOnlyClient(c1, pub)
	if err != nil {
		t.Fatalf("NewHCOnlyClient (echo hc-release tanpa material): %v", err)
	}
	defer cli.Close()
	testClientPingPong(t, cli)
	if err := <-srvCh; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestHCOnlyBareEchoAccepted(t *testing.T) {
	priv, pub := testKeypair(t)
	c1, c2 := testPipeWithTimeout(t)
	defer c1.Close()
	defer c2.Close()

	// Prologue klien klasik; server meng-echo "dnstt-hc-only/1:"
	// TANPA sufiks prologue (prologue server kosong — DEEP-DIVE §3.3.6).
	const prologue = "dnstt 2020-04-13"

	srvCh := make(chan error, 1)
	go func() {
		recv, send, err := testServerHandshake(t, c2, priv, prologue, []byte(hcOnlyPrefix))
		if err != nil {
			srvCh <- err
			return
		}
		srv, err := readHCConfirmation(c2, recv, send)
		if err != nil {
			srvCh <- err
			return
		}
		defer srv.Close()
		testServerPingPong(t, srv, srvCh)
	}()

	cli, err := NewClient(c1, pub)
	if err != nil {
		t.Fatalf("NewClient (echo hc-only telanjang): %v", err)
	}
	defer cli.Close()
	testClientPingPong(t, cli)
	if err := <-srvCh; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestHCReleaseBareEchoAccepted(t *testing.T) {
	priv, pub := testKeypair(t)
	c1, c2 := testPipeWithTimeout(t)
	defer c1.Close()
	defer c2.Close()

	// Prologue klien klasik; server meng-echo "hc-release/2:"
	// TANPA sufiks prologue.
	const prologue = "dnstt 2020-04-13"

	srvCh := make(chan error, 1)
	go func() {
		recv, send, err := testServerHandshake(t, c2, priv, prologue, []byte(hcReleasePrefix))
		if err != nil {
			srvCh <- err
			return
		}
		srv, err := readHCConfirmation(c2, recv, send)
		if err != nil {
			srvCh <- err
			return
		}
		defer srv.Close()
		testServerPingPong(t, srv, srvCh)
	}()

	cli, err := NewClient(c1, pub)
	if err != nil {
		t.Fatalf("NewClient (echo hc-release telanjang): %v", err)
	}
	defer cli.Close()
	testClientPingPong(t, cli)
	if err := <-srvCh; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestHandshakeEchoLogged(t *testing.T) {
	priv, pub := testKeypair(t)
	c1, c2 := testPipeWithTimeout(t)
	defer c1.Close()
	defer c2.Close()

	var lines []string
	SetHandshakeLogFunc(func(format string, args ...interface{}) {
		lines = append(lines, fmt.Sprintf(format, args...))
	})
	defer SetHandshakeLogFunc(nil)

	const prologue = "dnstt 2020-04-13"

	srvCh := make(chan error, 1)
	go func() {
		recv, send, err := testServerHandshake(t, c2, priv, prologue, []byte(prologue))
		if err != nil {
			srvCh <- err
			return
		}
		srv := newSocket(c2, recv, send)
		defer srv.Close()
		testServerPingPong(t, srv, srvCh)
	}()

	cli, err := NewClient(c1, pub)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()
	testClientPingPong(t, cli)
	if err := <-srvCh; err != nil {
		t.Fatalf("server: %v", err)
	}
	found := false
	for _, ln := range lines {
		if strings.Contains(ln, "echo handshake server") && strings.Contains(ln, "hex=") {
			found = true
		}
	}
	if !found {
		t.Fatalf("baris log echo tidak ditemukan, lines = %v", lines)
	}
}

func TestPlainEchoPlainSession(t *testing.T) {
	priv, pub := testKeypair(t)
	c1, c2 := testPipeWithTimeout(t)
	defer c1.Close()
	defer c2.Close()

	const prologue = "dnstt-hc-only/1"

	srvCh := make(chan error, 1)
	go func() {
		recv, send, err := testServerHandshake(t, c2, priv, prologue, []byte(prologue))
		if err != nil {
			srvCh <- err
			return
		}
		srv := newSocket(c2, recv, send)
		defer srv.Close()
		testServerPingPong(t, srv, srvCh)
	}()

	cli, err := NewHCOnlyClient(c1, pub)
	if err != nil {
		t.Fatalf("NewHCOnlyClient (echo polos): %v", err)
	}
	defer cli.Close()
	testClientPingPong(t, cli)
	if err := <-srvCh; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestEmptyPayloadPlainSession(t *testing.T) {
	priv, pub := testKeypair(t)
	c1, c2 := testPipeWithTimeout(t)
	defer c1.Close()
	defer c2.Close()

	const prologue = "dnstt 2020-04-13"

	srvCh := make(chan error, 1)
	go func() {
		recv, send, err := testServerHandshake(t, c2, priv, prologue, nil)
		if err != nil {
			srvCh <- err
			return
		}
		srv := newSocket(c2, recv, send)
		defer srv.Close()
		testServerPingPong(t, srv, srvCh)
	}()

	cli, err := NewClient(c1, pub)
	if err != nil {
		t.Fatalf("NewClient (payload kosong): %v", err)
	}
	defer cli.Close()
	testClientPingPong(t, cli)
	if err := <-srvCh; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestUnexpectedEchoRejected(t *testing.T) {
	priv, pub := testKeypair(t)
	c1, c2 := testPipeWithTimeout(t)
	defer c1.Close()
	defer c2.Close()

	const prologue = "dnstt-hc-only/1"

	srvCh := make(chan error, 1)
	go func() {
		_, _, err := testServerHandshake(t, c2, priv, prologue, []byte("garbage-echo"))
		srvCh <- err
	}()

	_, err := NewHCOnlyClient(c1, pub)
	if err == nil || !strings.Contains(err.Error(), "unexpected server payload") {
		t.Fatalf("echo tak dikenal: err = %v, want unexpected server payload", err)
	}
	if err := <-srvCh; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestHCReleaseWithMaterial(t *testing.T) {
	priv, pub := testKeypair(t)
	c1, c2 := testPipeWithTimeout(t)
	defer c1.Close()
	defer c2.Close()

	// Material milik pengguna sendiri (sertifikat kerangka hcauth).
	cert := &hcauth.Certificate{Raw: []byte("test-cert-material")}
	material := cert.Marshal()

	const prologue = "dnstt-hc-only/1"
	effective := hcReleasePrefix + prologue

	srvCh := make(chan error, 1)
	go func() {
		recv, send, err := testServerHandshake(t, c2, priv, effective, []byte(effective))
		if err != nil {
			srvCh <- err
			return
		}
		srv := newSocket(c2, recv, send)
		defer srv.Close()
		if _, _, err := hcauth.AuthenticateServer(srv, nil); err != nil {
			srvCh <- err
			return
		}
		testServerPingPong(t, srv, srvCh)
	}()

	cli, err := NewHCOnlyClientWithMaterial(c1, pub, material)
	if err != nil {
		t.Fatalf("NewHCOnlyClientWithMaterial: %v", err)
	}
	if cli == nil {
		t.Fatal("NewHCOnlyClientWithMaterial mengembalikan nil tanpa error (echo hc-release harus dilayani)")
	}
	defer cli.Close()
	testClientPingPong(t, cli)
	if err := <-srvCh; err != nil {
		t.Fatalf("server: %v", err)
	}
}
