// gate: the minimal service on the middle VPS.
//
// It owns the public :443 socket and never holds key material for the backend's
// hostnames. For every connection it reads the (plaintext) TLS ClientHello and
// routes on the SNI:
//
//	gate host                 -> TLS terminated here (own cert), HTTP proxied to Anubis.
//	                             Anubis's TARGET is the mint endpoint below, so only
//	                             clients that passed the challenge get a token.
//	<token>.<app suffix>      -> token verified, then raw TCP spliced to the backend.
//	                             The backend does the TLS handshake; we only move bytes.
//	anything else             -> fatal TLS alert, connection closed.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// ---------------------------------------------------------------- tokens ---

// A token is one DNS label: base32(expiry_u32 || mac[:16]) = 32 characters.
// The MAC covers the expiry and (optionally) the client's address, so the
// router can verify it statelessly from nothing but the SNI and the socket.
const (
	macLen     = 16
	tokenBytes = 4 + macLen
	tokenChars = 32
	cookieName = "gate_token"

	// Set by the gate on requests it proxies to Anubis and required by the mint
	// endpoint. Loopback alone would let any local process mint tokens.
	viaGateHeader = "X-Gate-Auth"
)

var b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

var (
	errMalformed = errors.New("malformed token")
	errBadMAC    = errors.New("bad MAC (forged, or minted for another address)")
	errExpired   = errors.New("expired token")
)

type signer struct {
	key    []byte
	bindIP bool
}

// ipKey is what a token is bound to: the IPv4 address or the IPv6 /64.
func (s *signer) ipKey(ip netip.Addr) []byte {
	if !s.bindIP {
		return nil
	}
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		return b[:]
	}
	b := ip.As16()
	return b[:8]
}

func (s *signer) mac(exp uint32, ip netip.Addr) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte("sni-gate-v1\x00"))
	var e [4]byte
	binary.BigEndian.PutUint32(e[:], exp)
	m.Write(e[:])
	m.Write(s.ipKey(ip))
	return m.Sum(nil)[:macLen]
}

// viaGateSecret is derived from the key, so it needs no extra configuration.
func (s *signer) viaGateSecret() string {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte("sni-gate-v1 via-gate\x00"))
	return b32.EncodeToString(m.Sum(nil))
}

func (s *signer) mint(ip netip.Addr, expiry time.Time) string {
	exp := uint32(expiry.Unix())
	raw := binary.BigEndian.AppendUint32(make([]byte, 0, tokenBytes), exp)
	raw = append(raw, s.mac(exp, ip)...)
	return b32.EncodeToString(raw)
}

func (s *signer) verify(label string, ip netip.Addr, now time.Time) (time.Time, error) {
	if len(label) != tokenChars {
		return time.Time{}, errMalformed
	}
	raw, err := b32.DecodeString(strings.ToLower(label))
	if err != nil || len(raw) != tokenBytes {
		return time.Time{}, errMalformed
	}
	exp := binary.BigEndian.Uint32(raw[:4])
	if !hmac.Equal(raw[4:], s.mac(exp, ip)) {
		return time.Time{}, errBadMAC
	}
	expiry := time.Unix(int64(exp), 0)
	if !now.Before(expiry) {
		return expiry, errExpired
	}
	return expiry, nil
}

// ---------------------------------------------------- ClientHello peeking ---

// roConn lets crypto/tls parse a ClientHello without being able to answer.
type roConn struct{ r io.Reader }

func (c roConn) Read(p []byte) (int, error)     { return c.r.Read(p) }
func (roConn) Write([]byte) (int, error)        { return 0, io.ErrClosedPipe }
func (roConn) Close() error                     { return nil }
func (roConn) LocalAddr() net.Addr              { return nil }
func (roConn) RemoteAddr() net.Addr             { return nil }
func (roConn) SetDeadline(time.Time) error      { return nil }
func (roConn) SetReadDeadline(time.Time) error  { return nil }
func (roConn) SetWriteDeadline(time.Time) error { return nil }

var errPeeked = errors.New("clienthello peeked")

// peekSNI reads the ClientHello from c and returns its server name together
// with every byte consumed, so the caller can replay them to whoever ends up
// handling the connection.
func peekSNI(c net.Conn) (sni string, consumed []byte, err error) {
	var buf bytes.Buffer
	var got bool
	err = tls.Server(roConn{io.TeeReader(c, &buf)}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			sni, got = h.ServerName, true
			return nil, errPeeked
		},
	}).Handshake()
	if !got {
		return "", nil, err
	}
	return strings.ToLower(sni), buf.Bytes(), nil
}

// prefixConn replays already-consumed bytes before reading from the socket.
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// chanListener feeds connections chosen by the router to the local HTTPS server.
type chanListener struct {
	ch   chan net.Conn
	addr net.Addr
}

func (l *chanListener) Accept() (net.Conn, error) { return <-l.ch, nil }
func (l *chanListener) Close() error              { return nil }
func (l *chanListener) Addr() net.Addr            { return l.addr }

// ---------------------------------------------------------------- router ---

const (
	alertInternalError    = 80
	alertUnrecognizedName = 112
)

// sendAlert writes a plaintext fatal TLS alert. Before any keys exist this is
// all a party without the certificate can legitimately say.
func sendAlert(c net.Conn, desc byte) {
	c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, desc})
}

type gate struct {
	gateHost    string // gate.example.com
	appSuffix   string // .app.example.com
	publicPort  string // "" or ":8443", appended to minted URLs
	backendAddr string
	ttl         time.Duration
	signer      *signer
	local       *chanListener
}

func remoteIP(a net.Addr) netip.Addr {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func (g *gate) serveConn(c *net.TCPConn) {
	start := time.Now()
	ip := remoteIP(c.RemoteAddr())

	c.SetReadDeadline(start.Add(5 * time.Second))
	sni, hello, err := peekSNI(c)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		log.Printf("conn %s: no ClientHello: %v", ip, err)
		c.Close()
		return
	}

	if sni == g.gateHost {
		// Ours: hand over to the local TLS+HTTP server.
		g.local.ch <- &prefixConn{Conn: c, r: io.MultiReader(bytes.NewReader(hello), c)}
		return
	}

	label, ok := strings.CutSuffix(sni, g.appSuffix)
	if !ok {
		log.Printf("conn %s sni=%q: REJECT unknown name", ip, sni)
		sendAlert(c, alertUnrecognizedName)
		c.Close()
		return
	}
	expiry, err := g.signer.verify(label, ip, start)
	if err != nil {
		log.Printf("conn %s sni=%q: REJECT %v", ip, sni, err)
		sendAlert(c, alertUnrecognizedName)
		c.Close()
		return
	}

	be, err := net.DialTimeout("tcp", g.backendAddr, 5*time.Second)
	if err != nil {
		log.Printf("conn %s sni=%q: backend unreachable: %v", ip, sni, err)
		sendAlert(c, alertInternalError)
		c.Close()
		return
	}
	log.Printf("conn %s sni=%q: PASS to backend (token valid until %s)", ip, sni, expiry.UTC().Format(time.RFC3339))
	up, down := splice(c, be.(*net.TCPConn), hello)
	log.Printf("conn %s sni=%q: closed after %s, %d bytes up / %d bytes down (opaque)",
		ip, sni, time.Since(start).Round(time.Millisecond), up, down)
}

// splice forwards the replayed ClientHello and then copies both directions
// verbatim. On Linux io.Copy between TCP sockets is splice(2): the payload
// never even enters this process's memory.
func splice(client, backend *net.TCPConn, hello []byte) (up, down int64) {
	defer client.Close()
	defer backend.Close()
	if _, err := backend.Write(hello); err != nil {
		return 0, 0
	}
	// Once one direction ends, give the other a minute to finish.
	grace := func() {
		t := time.Now().Add(time.Minute)
		client.SetDeadline(t)
		backend.SetDeadline(t)
	}
	done := make(chan int64, 1)
	go func() {
		n, _ := io.Copy(backend, client)
		backend.CloseWrite()
		grace()
		done <- n
	}()
	down, _ = io.Copy(client, backend)
	client.CloseWrite()
	grace()
	up = int64(len(hello)) + <-done
	return up, down
}

// ------------------------------------------------------- gate-host HTTPS ---

// proxyToAnubis is everything served on the gate hostname. The client address
// headers and the via-gate secret are set here; whatever the client sent under
// those names is overwritten.
func (g *gate) proxyToAnubis(anubis *url.URL) http.Handler {
	secret := g.signer.viaGateSecret()
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(anubis)
			pr.Out.Host = pr.In.Host
			ip := remoteIP(addrString(pr.In.RemoteAddr)).String()
			pr.Out.Header.Set("X-Real-Ip", ip)
			pr.Out.Header.Set("X-Forwarded-For", ip)
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			pr.Out.Header.Set(viaGateHeader, secret)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if host, _, _ := strings.Cut(r.Host, ":"); strings.ToLower(host) != g.gateHost {
			http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
			return
		}
		rp.ServeHTTP(w, r)
	})
}

type addrString string

func (a addrString) Network() string { return "tcp" }
func (a addrString) String() string  { return string(a) }

// mint is Anubis's TARGET: Anubis forwards a request here only after the
// challenge was passed. The via-gate secret proves the request entered through
// the gate's own proxy (which is what set X-Real-Ip), not from some other
// process on this host talking to the loopback port.
func (g *gate) mint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !hmac.Equal([]byte(r.Header.Get(viaGateHeader)), []byte(g.signer.viaGateSecret())) {
		log.Printf("mint: REFUSED request from %s that did not come through the gate", r.RemoteAddr)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	ip, err := netip.ParseAddr(r.Header.Get("X-Real-Ip"))
	if err != nil {
		log.Printf("mint: no usable X-Real-Ip (%q)", r.Header.Get("X-Real-Ip"))
		http.Error(w, "client address unknown", http.StatusInternalServerError)
		return
	}
	now := time.Now()

	// Keep handing out the same hostname while it has plenty of life left, so
	// the client stays on one web origin (cookies, storage) between visits.
	var label string
	if c, err := r.Cookie(cookieName); err == nil {
		if exp, err := g.signer.verify(c.Value, ip, now); err == nil && exp.Sub(now) > g.ttl/2 {
			label = c.Value
		}
	}
	if label == "" {
		exp := now.Add(g.ttl)
		label = g.signer.mint(ip, exp)
		http.SetCookie(w, &http.Cookie{
			Name: cookieName, Value: label, Path: "/", Expires: exp,
			Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
		log.Printf("mint: %s -> %s%s", ip, label, g.appSuffix)
	}

	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "https://"+label+g.appSuffix+g.publicPort+r.URL.RequestURI(), http.StatusFound)
}

// ------------------------------------------------------------------ main ---

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return def
}

func loadSigner() *signer {
	path := env("KEY_FILE", "/secrets/hmac.key")
	key, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("KEY_FILE: %v", err)
	}
	if key = bytes.TrimSpace(key); len(key) < 32 {
		log.Fatalf("KEY_FILE %s: need at least 32 bytes of key", path)
	}
	bind, err := strconv.ParseBool(env("BIND_IP", "true"))
	if err != nil {
		log.Fatalf("BIND_IP: %v", err)
	}
	return &signer{key: key, bindIP: bind}
}

// mintCmd prints a token label; used by the tests to forge edge cases
// (expired, other address) with the real key.
func mintCmd(args []string) {
	fs := flag.NewFlagSet("mint", flag.ExitOnError)
	ipStr := fs.String("ip", "127.0.0.1", "client address the token is bound to")
	ttl := fs.Duration("ttl", time.Hour, "lifetime (negative for an already expired token)")
	fs.Parse(args)
	ip, err := netip.ParseAddr(*ipStr)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(loadSigner().mint(ip, time.Now().Add(*ttl)))
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) > 1 && os.Args[1] == "mint" {
		mintCmd(os.Args[2:])
		return
	}

	ttl, err := time.ParseDuration(env("TOKEN_TTL", "1h"))
	if err != nil || ttl <= 0 {
		log.Fatalf("TOKEN_TTL: invalid")
	}
	anubis, err := url.Parse(env("ANUBIS_URL", "http://127.0.0.1:18923"))
	if err != nil {
		log.Fatalf("ANUBIS_URL: %v", err)
	}
	g := &gate{
		gateHost:    strings.ToLower(env("GATE_HOST", "")),
		appSuffix:   strings.ToLower(env("APP_SUFFIX", "")),
		backendAddr: env("BACKEND_ADDR", "127.0.0.1:18443"),
		ttl:         ttl,
		signer:      loadSigner(),
	}
	if g.gateHost == "" || !strings.HasPrefix(g.appSuffix, ".") {
		log.Fatal("GATE_HOST and APP_SUFFIX (starting with a dot) are required")
	}
	if p := env("PUBLIC_PORT", "443"); p != "443" {
		g.publicPort = ":" + p
	}

	ln, err := net.Listen("tcp", env("LISTEN", ":443"))
	if err != nil {
		log.Fatal(err)
	}
	g.local = &chanListener{ch: make(chan net.Conn), addr: ln.Addr()}

	// TLS for the gate hostname only: a static cert (local test mode) or ACME.
	var tlsCfg *tls.Config
	var acmeHTTP func(http.Handler) http.Handler
	if certFile := env("GATE_CERT_FILE", ""); certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, env("GATE_KEY_FILE", ""))
		if err != nil {
			log.Fatalf("gate cert: %v", err)
		}
		tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}
	} else {
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(g.gateHost),
			Cache:      autocert.DirCache(env("ACME_CACHE", "/acme")),
			Email:      env("ACME_EMAIL", ""),
		}
		if dir := env("ACME_DIRECTORY", ""); dir != "" {
			m.Client = &acme.Client{DirectoryURL: dir}
		}
		tlsCfg = m.TLSConfig() // serves TLS-ALPN-01 on the same socket
		acmeHTTP = m.HTTPHandler
	}

	errc := make(chan error, 4)

	httpsSrv := &http.Server{
		Handler:           g.proxyToAnubis(anubis),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	go func() { errc <- httpsSrv.Serve(tls.NewListener(g.local, tlsCfg)) }()

	mintSrv := &http.Server{
		Addr:              env("MINT_LISTEN", "127.0.0.1:18081"),
		Handler:           http.HandlerFunc(g.mint),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { errc <- mintSrv.ListenAndServe() }()

	if addr := env("HTTP_LISTEN", ":80"); addr != "" {
		var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if host, _, _ := strings.Cut(r.Host, ":"); strings.ToLower(host) != g.gateHost {
				http.NotFound(w, r)
				return
			}
			http.Redirect(w, r, "https://"+g.gateHost+g.publicPort+r.URL.RequestURI(), http.StatusMovedPermanently)
		})
		if acmeHTTP != nil {
			h = acmeHTTP(h)
		}
		redirSrv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
		go func() { errc <- redirSrv.ListenAndServe() }()
	}

	go func() {
		for {
			c, err := ln.Accept()
			if errors.Is(err, net.ErrClosed) {
				errc <- err
				return
			}
			if err != nil { // e.g. out of file descriptors: back off, keep serving
				log.Printf("accept: %v", err)
				time.Sleep(100 * time.Millisecond)
				continue
			}
			go g.serveConn(c.(*net.TCPConn))
		}
	}()

	log.Printf("gate up: listen=%s gate=%s tokens=*%s backend=%s anubis=%s ttl=%s bind_ip=%v",
		ln.Addr(), g.gateHost, g.appSuffix, g.backendAddr, anubis, ttl, g.signer.bindIP)
	// Any listener failing is fatal: exit loudly rather than run with a piece missing.
	log.Fatal(<-errc)
}
