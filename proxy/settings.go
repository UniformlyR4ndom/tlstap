package proxy

import (
	"crypto/tls"
	"time"
)

type ConnSettings struct {
	ConnectEndpoint string

	Mode Mode

	ClientHelloGrace time.Duration

	TlsClientConfig *tls.Config
	TlsServerConfig *tls.Config
}
