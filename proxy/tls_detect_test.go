package proxy

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func captureClientHello(t *testing.T) []byte {
	t.Helper()

	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	go tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "example.com"}).Handshake()

	buf := make([]byte, 1<<16)
	s.SetReadDeadline(time.Now().Add(testIOTimeout))
	n, err := s.Read(buf)
	if err != nil {
		t.Fatal(err)
	}

	return buf[:n]
}

func TestDetectClientHello(t *testing.T) {
	ch := captureClientHello(t)
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	// a decoy record header with handshake type ClientHello
	decoy := []byte{0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c, 0x03, 0x03}

	cases := []struct {
		name      string
		data      []byte
		search    bool
		wantStart int // -1: no detection
	}{
		{"alone", ch, false, 0},
		{"alone, search", ch, true, 0},
		{"prefix", cat([]byte("STARTTLS\r\n"), ch), false, -1},
		{"prefix, search", cat([]byte("STARTTLS\r\n"), ch), true, 10},
		{"decoy prefix, search", cat([]byte("x"), decoy, []byte("y"), ch), true, 1 + len(decoy) + 1},
		{"trailing data", cat(ch, []byte{0x17, 0x03, 0x03}), false, 0},
		{"prefix and trailing data, search", cat([]byte("abc"), ch, []byte("def")), true, 3},
		{"truncated", ch[:len(ch)-1], true, -1},
		{"first 100 bytes", ch[:100], true, -1},
		{"plaintext", []byte("GET / HTTP/1.1\r\n\r\n"), true, -1},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := DetectClientHello(c.data, true, c.search)
			if c.wantStart < 0 {
				if res != nil {
					t.Fatalf("detected ClientHello at %d", res.StartIndex)
				}
				return
			}

			if res == nil {
				t.Fatal("ClientHello not detected")
			}
			if res.StartIndex != c.wantStart {
				t.Fatalf("StartIndex = %d, want %d", res.StartIndex, c.wantStart)
			}
			if !bytes.Equal(res.ClientHello, ch) {
				t.Fatalf("ClientHello has %d bytes, want %d", len(res.ClientHello), len(ch))
			}
		})
	}
}

// prefixConn sends prefix together with the first Write, in a single write.
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Write(b []byte) (int, error) {
	if c.prefix == nil {
		return c.Conn.Write(b)
	}

	data := append(c.prefix, b...)
	c.prefix = nil
	if _, err := c.Conn.Write(data); err != nil {
		return 0, err
	}

	return len(b), nil
}

// plaintext sent in the same write as the ClientHello reaches the server as plaintext, then the upgrade proceeds
func TestDetectTls_ClientHelloWithPrefix(t *testing.T) {
	serverCfg := &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}}
	clientCfg := &tls.Config{InsecureSkipVerify: true}

	upstream, front := listenTCP(t), listenTCP(t)
	h := &ConnHandler{
		Setting: ConnSettings{ConnectEndpoint: upstream.Addr().String(), Mode: ModeDetectTls, TlsClientConfig: clientCfg, TlsServerConfig: serverCfg},
		logger:  testLogger(),
	}
	done := runHandler(front, h, nil)

	rawC := dialTCP(t, front)
	rawS := acceptConn(t, upstream)

	const prefix = "STARTTLS\r\n"
	cTLS := tls.Client(&prefixConn{Conn: rawC, prefix: []byte(prefix)}, clientCfg)
	clientHandshake := make(chan error, 1)
	go func() { clientHandshake <- cTLS.Handshake() }()

	if got := mustRead(t, rawS, len(prefix)); got != prefix {
		t.Fatalf("server got %q, want %q", got, prefix)
	}

	sTLS := tls.Server(rawS, serverCfg)
	if err := sTLS.Handshake(); err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if err := <-clientHandshake; err != nil {
		t.Fatalf("client handshake: %v", err)
	}

	cTLS.Write([]byte("c2s"))
	if got := mustRead(t, sTLS, 3); got != "c2s" {
		t.Fatalf("server got %q", got)
	}

	sTLS.Write([]byte("s2c"))
	if got := mustRead(t, cTLS, 3); got != "s2c" {
		t.Fatalf("client got %q", got)
	}

	cTLS.CloseWrite()
	mustEOF(t, sTLS)
	sTLS.CloseWrite()
	mustEOF(t, cTLS)
	rawC.SetWriteDeadline(time.Time{})
	rawS.SetWriteDeadline(time.Time{})
	closeWriteOf(t, rawC)
	closeWriteOf(t, rawS)
	waitHandler(t, done)
}

// a prefix is still forwarded when the ClientHello behind it cannot be honored
func TestDetectTls_PrefixForwardedWhenUpgradeRejected(t *testing.T) {
	serverCfg := &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}}
	clientCfg := &tls.Config{InsecureSkipVerify: true}

	upstream, front := listenTCP(t), listenTCP(t)
	h := &ConnHandler{
		Setting:          ConnSettings{ConnectEndpoint: upstream.Addr().String(), Mode: ModeDetectTls, TlsClientConfig: clientCfg, TlsServerConfig: serverCfg},
		logger:           testLogger(),
		halfCloseTimeout: time.Minute, // a hang must not be mistaken for the timeout ending the connection
	}
	done := runHandler(front, h, nil)

	rawC := dialTCP(t, front)
	rawS := acceptConn(t, upstream)

	closeWriteOf(t, rawS)
	mustEOF(t, rawC)

	const prefix = "STARTTLS\r\n"
	go tls.Client(&prefixConn{Conn: rawC, prefix: []byte(prefix)}, clientCfg).Handshake()

	if got := mustRead(t, rawS, len(prefix)); got != prefix {
		t.Fatalf("server got %q, want %q", got, prefix)
	}
	waitHandler(t, done)
}

// rebuildClientHello re-encodes ch keeping only the extensions keep accepts; with keep == nil, the
// extensions block is omitted entirely. clientVersion replaces the legacy_version if non-zero.
func rebuildClientHello(t *testing.T, ch []byte, clientVersion uint16, keep func(id uint16) bool) []byte {
	t.Helper()

	o := 9 + 2 + 32
	o += 1 + int(ch[o])
	o += 2 + int(readUint16(ch, o))
	o += 1 + int(ch[o])

	body := append([]byte{}, ch[9:o]...)
	if clientVersion != 0 {
		body[0], body[1] = byte(clientVersion>>8), byte(clientVersion)
	}

	if keep != nil {
		var exts []byte
		extBuf := ch[o+2:]
		for i := 0; i < len(extBuf); {
			id, l := readUint16(extBuf, i), int(readUint16(extBuf, i+2))
			if keep(id) {
				exts = append(exts, extBuf[i:i+4+l]...)
			}
			i += 4 + l
		}
		body = append(body, byte(len(exts)>>8), byte(len(exts)))
		body = append(body, exts...)
	}

	hsLen, recLen := len(body), len(body)+4
	out := []byte{0x16, ch[1], ch[2], byte(recLen >> 8), byte(recLen), 0x01, byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)}
	return append(out, body...)
}

func TestDetectClientHello_LegacyVersion(t *testing.T) {
	ch := captureClientHello(t)
	cases := []struct {
		name string
		data []byte
		want uint16
	}{
		{"TLS 1.2 without supported_versions", rebuildClientHello(t, ch, 0, func(id uint16) bool { return id != 0x002b }), tls.VersionTLS12},
		{"TLS 1.0 without extensions", rebuildClientHello(t, ch, tls.VersionTLS10, nil), tls.VersionTLS10},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, prefix := range [][]byte{nil, []byte("abc")} {
				res := DetectClientHello(append(append([]byte{}, prefix...), c.data...), true, true)
				if res == nil {
					t.Fatalf("ClientHello not detected (prefix %q)", prefix)
				}
				if res.StartIndex != len(prefix) || len(res.SupportedVersions) != 1 || res.SupportedVersions[0] != c.want {
					t.Fatalf("got StartIndex %d, versions %x; want %d, [%x]", res.StartIndex, res.SupportedVersions, len(prefix), c.want)
				}
			}

			if DetectClientHello(c.data[:len(c.data)-1], true, true) != nil {
				t.Fatal("truncated ClientHello detected")
			}
		})
	}
}

func TestFindPartialClientHello(t *testing.T) {
	ch := captureClientHello(t)
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	with := func(i int, b byte) []byte {
		c := append([]byte{}, ch[:20]...)
		c[i] = b
		return c
	}

	cases := []struct {
		name string
		data []byte
		want int
	}{
		{"3 bytes", ch[:3], 0},
		{"record header", ch[:5], 0},
		{"handshake type", ch[:6], 0},
		{"handshake length", ch[:9], 0},
		{"client version", ch[:11], 0},
		{"most of it", ch[:len(ch)-1], 0},
		{"after prefix", cat([]byte("abc"), ch[:50]), 3},
		{"bare 16 03 01 after plaintext", []byte("abc\x16\x03\x01"), 3},
		{"2 bytes", ch[:2], -1},
		{"complete", ch, -1},
		{"bad record version", with(2, 0x05), -1},
		{"not a ClientHello", with(5, 0x02), -1},
		{"handshake length mismatch", with(8, ch[8]+1), -1},
		{"bad client version", with(10, 0x07), -1},
		{"record too long", with(3, 0x50), -1},
		{"16 03 01 inside plaintext", []byte("a\x16\x03\x01hello world"), -1},
		{"plaintext", []byte("GET / HTTP/1.1\r\n"), -1},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := FindPartialClientHello(c.data); got != c.want {
				t.Fatalf("got %d, want %d", got, c.want)
			}
		})
	}
}

// splitConn splits its first Write at the given offset, pausing between the two parts.
type splitConn struct {
	net.Conn
	at    int
	pause time.Duration
	done  bool
}

func (c *splitConn) Write(b []byte) (int, error) {
	if c.done || len(b) <= c.at {
		return c.Conn.Write(b)
	}

	c.done = true
	if _, err := c.Conn.Write(b[:c.at]); err != nil {
		return 0, err
	}

	time.Sleep(c.pause)
	n, err := c.Conn.Write(b[c.at:])
	return c.at + n, err
}

type graceSetup struct {
	h          *ConnHandler
	done       <-chan error
	rawC, rawS net.Conn
	serverCfg  *tls.Config
}

func newGraceSetup(t *testing.T, grace, halfCloseTimeout time.Duration) *graceSetup {
	t.Helper()

	serverCfg := &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}}
	upstream, front := listenTCP(t), listenTCP(t)
	h := &ConnHandler{
		Setting: ConnSettings{
			ConnectEndpoint:  upstream.Addr().String(),
			Mode:             ModeDetectTls,
			ClientHelloGrace: grace,
			TlsClientConfig:  &tls.Config{InsecureSkipVerify: true},
			TlsServerConfig:  serverCfg,
		},
		logger:           testLogger(),
		halfCloseTimeout: halfCloseTimeout,
	}
	done := runHandler(front, h, nil)

	return &graceSetup{h: h, done: done, rawC: dialTCP(t, front), rawS: acceptConn(t, upstream), serverCfg: serverCfg}
}

// splitHandshake runs a TLS 1.2-capped client whose ClientHello is split after at bytes, and returns
// the version the server negotiated: TLS 1.3 only if the proxy intercepted.
func (g *graceSetup) splitHandshake(t *testing.T, at int, pause time.Duration) uint16 {
	t.Helper()

	clientCfg := &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}
	cTLS := tls.Client(&splitConn{Conn: g.rawC, at: at, pause: pause}, clientCfg)
	clientHandshake := make(chan error, 1)
	go func() { clientHandshake <- cTLS.Handshake() }()

	sTLS := tls.Server(g.rawS, g.serverCfg)
	if err := sTLS.Handshake(); err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if err := <-clientHandshake; err != nil {
		t.Fatalf("client handshake: %v", err)
	}

	cTLS.Write([]byte("c2s"))
	if got := mustRead(t, sTLS, 3); got != "c2s" {
		t.Fatalf("server got %q", got)
	}

	return sTLS.ConnectionState().Version
}

func TestDetectTls_SplitClientHelloWithinGrace(t *testing.T) {
	for _, at := range []int{3, 7, 100} {
		g := newGraceSetup(t, 2*time.Second, 0)
		if v := g.splitHandshake(t, at, 100*time.Millisecond); v != tls.VersionTLS13 {
			t.Fatalf("split at %d: server negotiated %s, ClientHello was not intercepted", at, tls.VersionName(v))
		}
	}
}

func TestDetectTls_SplitClientHelloAfterGrace(t *testing.T) {
	g := newGraceSetup(t, 100*time.Millisecond, 0)
	if v := g.splitHandshake(t, 100, 400*time.Millisecond); v != tls.VersionTLS12 {
		t.Fatalf("server negotiated %s, want the client's own TLS 1.2 handshake passed through", tls.VersionName(v))
	}
}

func TestDetectTls_SplitClientHelloWithoutGrace(t *testing.T) {
	g := newGraceSetup(t, 0, 0)
	if v := g.splitHandshake(t, 100, 100*time.Millisecond); v != tls.VersionTLS12 {
		t.Fatalf("server negotiated %s, want the client's own TLS 1.2 handshake passed through", tls.VersionName(v))
	}
}

// readWithin reads exactly n bytes from conn and fails unless that takes less than max.
func readWithin(t *testing.T, conn net.Conn, n int, max time.Duration) string {
	t.Helper()

	start := time.Now()
	got := mustRead(t, conn, n)
	if d := time.Since(start); d >= max {
		t.Fatalf("reading %q took %v, want less than %v", got, d, max)
	}

	return got
}

func TestDetectTls_FalsePartialClientHelloForwardedAfterGrace(t *testing.T) {
	const grace = 300 * time.Millisecond
	g := newGraceSetup(t, grace, 0)

	start := time.Now()
	g.rawC.Write([]byte("abc\x16\x03\x01"))
	if got := readWithin(t, g.rawS, 3, grace/2); got != "abc" {
		t.Fatalf("server got %q", got)
	}
	if got := mustRead(t, g.rawS, 3); got != "\x16\x03\x01" {
		t.Fatalf("server got %q", got)
	}
	if d := time.Since(start); d < grace*8/10 {
		t.Fatalf("held bytes arrived after %v, before the grace period of %v", d, grace)
	}

	g.rawC.Write([]byte("more"))
	if got := readWithin(t, g.rawS, 4, grace/2); got != "more" {
		t.Fatalf("server got %q", got)
	}
}

func TestDetectTls_FalsePartialClientHelloContradicted(t *testing.T) {
	g := newGraceSetup(t, 2*time.Second, 0)

	g.rawC.Write([]byte("\x16\x03\x01"))
	time.Sleep(50 * time.Millisecond)
	g.rawC.Write([]byte("hello"))
	if got := readWithin(t, g.rawS, 8, time.Second); got != "\x16\x03\x01hello" {
		t.Fatalf("server got %q", got)
	}
}

func TestDetectTls_EOFWhileHoldingClientHello(t *testing.T) {
	g := newGraceSetup(t, 2*time.Second, 0)

	g.rawC.Write([]byte("\x16\x03\x01\x00"))
	time.Sleep(50 * time.Millisecond)
	closeWriteOf(t, g.rawC)
	if got := readWithin(t, g.rawS, 4, time.Second); got != "\x16\x03\x01\x00" {
		t.Fatalf("server got %q", got)
	}
	mustEOF(t, g.rawS)

	closeWriteOf(t, g.rawS)
	waitHandler(t, g.done)
}

// the half-close timeout terminates the connection while a ClientHello is held; the hold must not delay that
func TestDetectTls_TerminateWhileHoldingClientHello(t *testing.T) {
	g := newGraceSetup(t, time.Minute, 100*time.Millisecond)

	g.rawC.Write([]byte("\x16\x03\x01"))
	time.Sleep(50 * time.Millisecond)
	closeWriteOf(t, g.rawS)
	mustEOF(t, g.rawC)

	waitHandler(t, g.done)
}

// terminate() during the pre-upgrade drain of a server that never goes quiet must end the connection
func TestDetectTls_TerminateDuringDrain(t *testing.T) {
	g := newGraceSetup(t, 0, 0)

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				if _, err := g.rawS.Write([]byte("x")); err != nil {
					return
				}
			}
		}
	}()

	go tls.Client(g.rawC, &tls.Config{InsecureSkipVerify: true}).Handshake()
	time.Sleep(100 * time.Millisecond) // the upgrade is now draining the server's stream
	g.h.terminate()
	waitHandler(t, g.done)
}
