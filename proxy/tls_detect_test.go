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
