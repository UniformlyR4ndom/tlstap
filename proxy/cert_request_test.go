package proxy

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"tlstap/logging"
)

// handshakeWithCertRequest runs a handshake against a server with the given client auth policy, the client
// answering certificate requests via answerCertificateRequest; it returns the server's handshake error, the
// number of certificates the server received, and the log output.
func handshakeWithCertRequest(t *testing.T, auth tls.ClientAuthType, clientCerts []tls.Certificate) (error, int, string) {
	t.Helper()

	var logBuf bytes.Buffer
	logger := logging.NewLogger(&logBuf, nil, false)
	clientCfg := &tls.Config{InsecureSkipVerify: true, Certificates: clientCerts}
	clientCfg.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return answerCertificateRequest(&logger, 0, clientCfg, info), nil
	}

	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	sTLS := tls.Server(s, &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}, ClientAuth: auth})
	serverErr := make(chan error, 1)
	go func() {
		err := sTLS.Handshake()
		if err == nil {
			// TLS 1.3: the server only checks the client's certificate after the client's handshake ends
			_, err = sTLS.Write([]byte("x"))
		}
		serverErr <- err
	}()

	cTLS := tls.Client(c, clientCfg)
	if err := cTLS.Handshake(); err == nil {
		cTLS.Read(make([]byte, 1))
	}

	err := <-serverErr
	return err, len(sTLS.ConnectionState().PeerCertificates), logBuf.String()
}

func TestAnswerCertificateRequest(t *testing.T) {
	const warning = "Connection 0: upstream server requested a client certificate"

	t.Run("none configured, server accepts none", func(t *testing.T) {
		err, n, log := handshakeWithCertRequest(t, tls.RequestClientCert, nil)
		if err != nil {
			t.Fatalf("server handshake: %v", err)
		}
		if n != 0 {
			t.Fatalf("server received %d certificates, want none", n)
		}
		if !strings.Contains(log, "[ WARN] "+warning) || !strings.Contains(log, "None is configured") {
			t.Fatalf("missing warning in log:\n%s", log)
		}
	})

	t.Run("none configured, server requires one", func(t *testing.T) {
		if err, _, _ := handshakeWithCertRequest(t, tls.RequireAnyClientCert, nil); err == nil {
			t.Fatal("server accepted a handshake without a certificate")
		}
	})

	t.Run("configured certificate is sent", func(t *testing.T) {
		err, n, log := handshakeWithCertRequest(t, tls.RequireAnyClientCert, []tls.Certificate{selfSignedCert(t)})
		if err != nil {
			t.Fatalf("server handshake: %v", err)
		}
		if n != 1 {
			t.Fatalf("server received %d certificates, want 1", n)
		}
		if !strings.Contains(log, "[ WARN] "+warning) || !strings.Contains(log, "Sending the configured one") {
			t.Fatalf("missing warning in log:\n%s", log)
		}
	})
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// proxyWithCertRequest sends one connection through a handler in mode to an upstream server with the
// given client auth policy and maximum TLS version; the proxy has no client certificate. It returns the
// handler's log.
func proxyWithCertRequest(t *testing.T, mode Mode, auth tls.ClientAuthType, maxVersion uint16) string {
	t.Helper()

	cert := selfSignedCert(t)
	upstreamCfg := &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: auth, MaxVersion: maxVersion}
	frontCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	clientCfg := &tls.Config{InsecureSkipVerify: true}

	upstream := listenTCP(t)
	go func() {
		c, err := upstream.Accept()
		if err != nil {
			return
		}
		defer c.Close()

		s := tls.Server(c, upstreamCfg)
		if s.Handshake() == nil {
			s.Read(make([]byte, 1)) // TLS 1.3: the client's certificate is checked here
			s.Write([]byte("y"))
		}
	}()

	var logBuf syncBuffer
	logger := logging.NewLogger(&logBuf, nil, false)
	h := &ConnHandler{
		Setting: ConnSettings{ConnectEndpoint: upstream.Addr().String(), Mode: mode, TlsClientConfig: &tls.Config{InsecureSkipVerify: true}, TlsServerConfig: frontCfg},
		logger:  &logger,
	}

	var front net.Listener
	var prepare func(net.Conn)
	if mode == ModeTls {
		l, err := tls.Listen("tcp", "127.0.0.1:0", frontCfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		front, prepare = l, func(c net.Conn) { c.(*tls.Conn).Handshake() }
	} else {
		front = listenTCP(t)
	}
	done := runHandler(front, h, prepare)

	client := tls.Client(dialTCP(t, front), clientCfg)
	if err := client.Handshake(); err == nil {
		client.Write([]byte("x"))
		client.SetReadDeadline(time.Now().Add(testIOTimeout))
		client.Read(make([]byte, 1))
	}
	client.Close()

	select {
	case <-done:
	case <-time.After(testIOTimeout):
		t.Fatal("handler did not finish")
	}

	return logBuf.String()
}

func TestProxy_UpstreamRejectsMissingClientCertificate(t *testing.T) {
	const requested = "[ WARN] Connection 0: upstream server requested a client certificate. None is configured"
	const rejected = "[ WARN] Connection 0: the upstream server ended the connection with a TLS alert"

	for _, mode := range []Mode{ModeTls, ModeDetectTls} {
		for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			t.Run(fmt.Sprintf("%v %s", mode, tls.VersionName(v)), func(t *testing.T) {
				log := proxyWithCertRequest(t, mode, tls.RequireAnyClientCert, v)
				if !strings.Contains(log, requested) || !strings.Contains(log, rejected) {
					t.Fatalf("missing warnings in log:\n%s", log)
				}
			})
		}
	}

	t.Run("accepted without certificate", func(t *testing.T) {
		log := proxyWithCertRequest(t, ModeTls, tls.RequestClientCert, tls.VersionTLS13)
		if !strings.Contains(log, requested) || strings.Contains(log, rejected) {
			t.Fatalf("want only the request warning in log:\n%s", log)
		}
	})
}
