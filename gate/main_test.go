package main

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestToken(t *testing.T) {
	s := &signer{key: bytes.Repeat([]byte{7}, 32), bindIP: true}
	ip := netip.MustParseAddr("203.0.113.9")
	now := time.Unix(1_800_000_000, 0)
	label := s.mint(ip, now.Add(time.Hour))

	if len(label) != tokenChars {
		t.Fatalf("label %q is %d chars", label, len(label))
	}
	if _, err := s.verify(label, ip, now); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if _, err := s.verify(label, netip.MustParseAddr("::ffff:203.0.113.9"), now); err != nil {
		t.Fatalf("v4-mapped form of the same address rejected: %v", err)
	}
	if _, err := s.verify(label, netip.MustParseAddr("203.0.113.10"), now); !errors.Is(err, errBadMAC) {
		t.Fatalf("other address: got %v", err)
	}
	if _, err := s.verify(label, ip, now.Add(time.Hour)); !errors.Is(err, errExpired) {
		t.Fatalf("at expiry: got %v", err)
	}
	// Extending the expiry without the key must break the MAC.
	raw, _ := b32.DecodeString(label)
	raw[3]++
	if _, err := s.verify(b32.EncodeToString(raw), ip, now); !errors.Is(err, errBadMAC) {
		t.Fatalf("tampered expiry: got %v", err)
	}
	for _, bad := range []string{"", "www", label[:31], label + "a", label[:31] + "!", "a." + label[2:]} {
		if _, err := s.verify(bad, ip, now); !errors.Is(err, errMalformed) {
			t.Fatalf("%q: got %v", bad, err)
		}
	}
	other := &signer{key: bytes.Repeat([]byte{8}, 32), bindIP: true}
	if _, err := other.verify(label, ip, now); !errors.Is(err, errBadMAC) {
		t.Fatalf("other key: got %v", err)
	}

	// IPv6 binds to the /64.
	a, b, c := netip.MustParseAddr("2001:db8:1:2::1"), netip.MustParseAddr("2001:db8:1:2:ffff::9"), netip.MustParseAddr("2001:db8:1:3::1")
	l6 := s.mint(a, now.Add(time.Hour))
	if _, err := s.verify(l6, b, now); err != nil {
		t.Fatalf("same /64 rejected: %v", err)
	}
	if _, err := s.verify(l6, c, now); !errors.Is(err, errBadMAC) {
		t.Fatalf("other /64: got %v", err)
	}
}

// The bytes handed back by peekSNI must be exactly what the client sent, or
// the backend's handshake transcript would not match the client's.
func TestPeekSNIReplaysVerbatim(t *testing.T) {
	cliSide, srvSide := net.Pipe()
	defer cliSide.Close()
	defer srvSide.Close()

	var sent lockedBuf
	go func() {
		c := tls.Client(recordingConn{cliSide, &sent}, &tls.Config{ServerName: "Tok.App.Example.Test"})
		c.SetDeadline(time.Now().Add(2 * time.Second))
		c.Handshake() // never completes; we only want the ClientHello on the wire
	}()

	srvSide.SetReadDeadline(time.Now().Add(2 * time.Second))
	sni, consumed, err := peekSNI(srvSide)
	if err != nil {
		t.Fatal(err)
	}
	if sni != "tok.app.example.test" {
		t.Fatalf("sni = %q", sni)
	}
	// The client is now blocked waiting for a ServerHello, so everything it
	// wrote is exactly its ClientHello flight.
	sent.mu.Lock()
	defer sent.mu.Unlock()
	if len(consumed) == 0 || !bytes.Equal(consumed, sent.b.Bytes()) {
		t.Fatalf("replayed %d bytes, client wrote %d: not identical", len(consumed), sent.b.Len())
	}
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

type recordingConn struct {
	net.Conn
	w *lockedBuf
}

func (r recordingConn) Write(p []byte) (int, error) {
	r.w.mu.Lock()
	r.w.b.Write(p)
	r.w.mu.Unlock()
	return r.Conn.Write(p)
}

func TestMintRequiresViaGateSecret(t *testing.T) {
	s := &signer{key: bytes.Repeat([]byte{7}, 32), bindIP: true}
	g := &gate{gateHost: "gate.example.test", appSuffix: ".app.example.test", ttl: time.Hour, signer: s}

	call := func(secret string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://gate.example.test/p?q=1", nil)
		r.Header.Set("X-Real-Ip", "203.0.113.9")
		if secret != "" {
			r.Header.Set(viaGateHeader, secret)
		}
		w := httptest.NewRecorder()
		g.mint(w, r)
		return w
	}
	for _, secret := range []string{"", "guess"} {
		if w := call(secret); w.Code != 403 || w.Header().Get("Location") != "" || len(w.Result().Cookies()) != 0 {
			t.Fatalf("secret %q: code %d, location %q", secret, w.Code, w.Header().Get("Location"))
		}
	}
	w := call(s.viaGateSecret())
	loc := w.Header().Get("Location")
	label, rest, _ := strings.Cut(strings.TrimPrefix(loc, "https://"), ".")
	if w.Code != 302 || rest != "app.example.test/p?q=1" {
		t.Fatalf("code %d, location %q", w.Code, loc)
	}
	if _, err := s.verify(label, netip.MustParseAddr("203.0.113.9"), time.Now()); err != nil {
		t.Fatalf("minted label does not verify: %v", err)
	}
}

func TestPeekSNINotTLS(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go a.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	b.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := peekSNI(b); err == nil {
		t.Fatal("plain HTTP accepted as a ClientHello")
	}
}
