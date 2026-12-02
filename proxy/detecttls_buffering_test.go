package proxy

import (
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"
)

func (f *fakeBuffering) setHolding(holding bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.holding = holding
}

// recorder passes data through and records it.
type recorder struct {
	mu   sync.Mutex
	seen []byte
}

func (r *recorder) Init(addr net.TCPAddr) error                { return nil }
func (r *recorder) Finalize(addr net.TCPAddr)                  {}
func (r *recorder) ConnectionEstablished(info *ConnInfo) error { return nil }
func (r *recorder) ConnectionUpgraded(info *ConnInfo) error    { return nil }
func (r *recorder) ConnectionTerminated(info *ConnInfo) error  { return nil }

func (r *recorder) Intercept(info *ConnInfo, data []byte) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, data...)
	return data, nil
}

func (r *recorder) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return string(r.seen)
}

type detectSetup struct {
	h          *ConnHandler
	done       <-chan error
	rawC, rawS net.Conn
	serverCfg  *tls.Config
	clientCfg  *tls.Config
}

func newDetectSetup(t *testing.T, up, down []Interceptor, halfCloseTimeout time.Duration) *detectSetup {
	t.Helper()

	serverCfg := &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}}
	clientCfg := &tls.Config{InsecureSkipVerify: true}
	upstream, front := listenTCP(t), listenTCP(t)
	h := &ConnHandler{
		Setting:          ConnSettings{ConnectEndpoint: upstream.Addr().String(), Mode: ModeDetectTls, TlsClientConfig: clientCfg, TlsServerConfig: serverCfg},
		InterceptorsUp:   up,
		InterceptorsDown: down,
		bufferingUp:      scanBuffering(up),
		bufferingDown:    scanBuffering(down),
		logger:           testLogger(),
		halfCloseTimeout: halfCloseTimeout,
	}
	done := runHandler(front, h, nil)

	return &detectSetup{h: h, done: done, rawC: dialTCP(t, front), rawS: acceptConn(t, upstream), serverCfg: serverCfg, clientCfg: clientCfg}
}

// upgrade runs both handshakes through the proxy.
func (d *detectSetup) upgrade(t *testing.T) (cTLS, sTLS *tls.Conn) {
	t.Helper()

	cTLS = tls.Client(d.rawC, d.clientCfg)
	sTLS = tls.Server(d.rawS, d.serverCfg)
	serverHandshake := make(chan error, 1)
	go func() { serverHandshake <- sTLS.Handshake() }()
	if err := cTLS.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-serverHandshake; err != nil {
		t.Fatalf("server handshake: %v", err)
	}

	return cTLS, sTLS
}

// closeTls ends both TLS sessions (client first) and resets the write deadlines CloseWrite leaves behind.
func (d *detectSetup) closeTls(t *testing.T, cTLS, sTLS *tls.Conn) {
	t.Helper()

	cTLS.CloseWrite()
	mustEOF(t, sTLS)
	sTLS.CloseWrite()
	mustEOF(t, cTLS)
	d.rawC.SetWriteDeadline(time.Time{})
	d.rawS.SetWriteDeadline(time.Time{})
}

// plaintext held from the client delays the upgrade until it is released, and reaches the server first
func TestDetectTlsBuffering_HeldClientPlaintextBeforeUpgrade(t *testing.T) {
	fake := newFakeBuffering(true)
	d := newDetectSetup(t, []Interceptor{fake}, nil, 0)

	d.rawC.Write([]byte("hello"))
	fake.waitHeld(t, 1)

	cTLS := tls.Client(d.rawC, d.clientCfg)
	clientHandshake := make(chan error, 1)
	go func() { clientHandshake <- cTLS.Handshake() }()
	expectSilence(t, d.rawS)

	fake.stopHolding()
	if got := mustRead(t, d.rawS, 5); got != "hello" {
		t.Fatalf("server got %q", got)
	}

	sTLS := tls.Server(d.rawS, d.serverCfg)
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
}

// plaintext held from the server while the upgrade drains it reaches the client before the ServerHello
func TestDetectTlsBuffering_HeldServerPlaintextDuringDrain(t *testing.T) {
	fake := newFakeBuffering(true)
	d := newDetectSetup(t, nil, []Interceptor{fake}, 0)

	d.rawS.Write([]byte("banner"))
	fake.waitHeld(t, 1)

	d.rawC.Write(captureClientHello(t))
	expectSilence(t, d.rawC)

	fake.stopHolding()
	if got := mustRead(t, d.rawC, 6); got != "banner" {
		t.Fatalf("client got %q", got)
	}
	if got := mustRead(t, d.rawC, 1); got != "\x16" {
		t.Fatalf("client got %q after the plaintext, want the start of a handshake record", got)
	}
}

func TestDetectTlsBuffering_HoldInTlsSession(t *testing.T) {
	fakeUp, fakeDown := newFakeBuffering(false), newFakeBuffering(false)
	d := newDetectSetup(t, []Interceptor{fakeUp}, []Interceptor{fakeDown}, 0)
	cTLS, sTLS := d.upgrade(t)

	fakeUp.setHolding(true)
	cTLS.Write([]byte("a"))
	fakeUp.waitHeld(t, 1)
	cTLS.Write([]byte("b"))
	fakeUp.waitHeld(t, 2)
	expectSilence(t, sTLS)
	fakeUp.releaseOne()
	if got := mustRead(t, sTLS, 1); got != "a" {
		t.Fatalf("server got %q", got)
	}
	fakeUp.stopHolding()
	if got := mustRead(t, sTLS, 1); got != "b" {
		t.Fatalf("server got %q", got)
	}

	fakeDown.setHolding(true)
	sTLS.Write([]byte("s2c"))
	fakeDown.waitHeld(t, 1)
	expectSilence(t, cTLS)
	fakeDown.stopHolding()
	if got := mustRead(t, cTLS, 3); got != "s2c" {
		t.Fatalf("client got %q", got)
	}
}

// close_notify while data is held: the data goes first, then that direction bypasses the buffering
// interceptor (later interceptors still see the data), while the other direction keeps it
func TestDetectTlsBuffering_CloseNotifyFlushesThenBypasses(t *testing.T) {
	fakeUp, fakeDown, rec := newFakeBuffering(false), newFakeBuffering(false), &recorder{}
	d := newDetectSetup(t, []Interceptor{fakeUp, rec}, []Interceptor{fakeDown}, 0)
	cTLS, sTLS := d.upgrade(t)

	fakeUp.setHolding(true)
	cTLS.Write([]byte("x"))
	fakeUp.waitHeld(t, 1)
	cTLS.CloseWrite()
	d.rawC.SetWriteDeadline(time.Time{})
	expectSilence(t, sTLS)

	fakeUp.releaseAll()
	if got := mustRead(t, sTLS, 1); got != "x" {
		t.Fatalf("server got %q", got)
	}
	mustEOF(t, sTLS)

	// the client direction is plain now and bypasses the fake, which would hold
	d.rawC.Write([]byte("plain"))
	if got := mustRead(t, d.rawS, 5); got != "plain" {
		t.Fatalf("server got %q", got)
	}
	if got := rec.String(); got != "xplain" {
		t.Fatalf("recorder saw %q, want %q", got, "xplain")
	}

	// the server direction is still TLS and still buffers
	fakeDown.setHolding(true)
	sTLS.Write([]byte("s2c"))
	fakeDown.waitHeld(t, 1)
	expectSilence(t, cTLS)
	fakeDown.stopHolding()
	if got := mustRead(t, cTLS, 3); got != "s2c" {
		t.Fatalf("client got %q", got)
	}
}

func TestDetectTlsBuffering_FinFlushesHeldData(t *testing.T) {
	fake := newFakeBuffering(true)
	d := newDetectSetup(t, []Interceptor{fake}, nil, 0)

	d.rawC.Write([]byte("p"))
	fake.waitHeld(t, 1)
	closeWriteOf(t, d.rawC)
	expectSilence(t, d.rawS)

	fake.releaseAll()
	if got := mustRead(t, d.rawS, 1); got != "p" {
		t.Fatalf("server got %q", got)
	}
	mustEOF(t, d.rawS)

	closeWriteOf(t, d.rawS)
	mustEOF(t, d.rawC)
	waitHandler(t, d.done)
}

// after both directions bypassed their buffering interceptors, a new TLS session works without them
func TestDetectTlsBuffering_ReUpgradeAfterBypass(t *testing.T) {
	fakeUp, fakeDown := newFakeBuffering(false), newFakeBuffering(false)
	d := newDetectSetup(t, []Interceptor{fakeUp}, []Interceptor{fakeDown}, 0)

	cTLS, sTLS := d.upgrade(t)
	d.closeTls(t, cTLS, sTLS)

	fakeUp.setHolding(true)
	fakeDown.setHolding(true)

	cTLS, sTLS = d.upgrade(t)
	cTLS.Write([]byte("c2s"))
	if got := mustRead(t, sTLS, 3); got != "c2s" {
		t.Fatalf("server got %q", got)
	}
	sTLS.Write([]byte("s2c"))
	if got := mustRead(t, cTLS, 3); got != "s2c" {
		t.Fatalf("client got %q", got)
	}
}

func TestDetectTlsBuffering_AbortWhileUpgradeWaits(t *testing.T) {
	fake := newFakeBuffering(true)
	d := newDetectSetup(t, []Interceptor{fake}, nil, 0)

	d.rawC.Write([]byte("p"))
	fake.waitHeld(t, 1)
	go tls.Client(d.rawC, d.clientCfg).Handshake()
	expectSilence(t, d.rawS)

	fake.abort()
	waitHandler(t, d.done)
}

func TestDetectTlsBuffering_HalfCloseTimeoutWaitsForHeldData(t *testing.T) {
	fake := newFakeBuffering(true)
	d := newDetectSetup(t, []Interceptor{fake}, nil, 100*time.Millisecond)

	d.rawC.Write([]byte("p"))
	fake.waitHeld(t, 1)
	closeWriteOf(t, d.rawS)
	mustEOF(t, d.rawC)

	time.Sleep(300 * time.Millisecond)
	fake.releaseAll()
	if got := mustRead(t, d.rawS, 1); got != "p" {
		t.Fatalf("server got %q", got)
	}

	closeWriteOf(t, d.rawC)
	mustEOF(t, d.rawS)
	waitHandler(t, d.done)
}
