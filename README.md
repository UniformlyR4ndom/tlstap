# tlstap

*tlstap* is a TLS-intercepting proxy for analysing and manipulating arbitrary TCP
protocols, not just HTTP. It sits between a client and a server, terminates TLS on both
sides, and passes the plaintext through a chain of **interceptors** that can log,
record, rewrite, hold or drop it.

![The tlstap web UI showing a decrypted PostgreSQL session split into protocol messages](doc/img/ui-overview.png)

*A PostgreSQL connection intercepted in `detecttls` mode: the client's SSLRequest, the
switch to TLS, and the decrypted SCRAM login, shown message by message with the bundled
`postgres-framer`.*

## Features

- **Any TCP protocol, with or without TLS.** Plain forwarding, TLS from the first byte,
  or [automatic detection](doc/modes.md#detecttls) of TLS upgrades such as STARTTLS,
  including downgrades back to plaintext and repeated upgrades.
- **Full TLS control.** SNI and ALPN passthrough or override, ALPN probing of the
  upstream server, client certificates on both sides, TLS version and cipher suite
  selection, key logging for Wireshark, and [SNI-based routing](doc/modes.md#tls-mux) to
  different upstreams, certificates and interceptors.
- **Recording and analysis.** [`dbdump`](doc/interceptor/dbdump.md) records all traffic
  to SQLite. The [web UI](doc/web-ui.md) shows it as a hex dump, live while it is
  captured, with search, markers, extraction and a CyberChef-like transform panel.
- **Protocol framing and dissection.** JavaScript framer scripts split streams into
  messages and dissector scripts break messages into fields. Scripts for TLS, HTTP/1.x
  (with WebSocket), HTTP/2 (with HPACK) and PostgreSQL are included.
- **Live interception.** [`tamper`](doc/interceptor/tamper.md) holds traffic so you can
  edit, forward or drop it by hand, or automate decisions with JavaScript.
- **Command line.** [`tapctl`](doc/tapctl.md) exposes all of the above for shell scripts.
- **Extensible.** Write interceptors [in Go](doc/interceptor/custom-go.md) or, through
  the [bridge](doc/interceptor/bridge.md), in any other language.

## Building

*tlstap* is written in Go (1.25 or newer) and has no other build dependencies; the web
UI is embedded in the binary.

```shell
go build .                                # tlstap
go build -o tapctl ./tapctl               # command-line client (optional)
GOOS=windows go build -o tlstap.exe .     # cross-compile, e.g. for Windows
```

## Quick start

[`config.example.json`](config.example.json) contains a proxy for each mode. Run *tlstap*
from the repository root so the relative paths in it resolve.

### 1. Watch plain TCP traffic

```shell
go run ./test/echoserver-cli -listen 127.0.0.1:6000 &      # a test server
./tlstap -config config.example.json -enable plain-hexdump
printf 'Hello there!\n' | nc 127.0.0.1 5000               # in another terminal
```

*tlstap* logs a hex dump of the request and the echoed response.

### 2. Intercept TLS

*tlstap* needs a certificate that the client trusts. Generate a throwaway CA and a server
certificate for the name the client connects to (here `example.com`) into `certs/`
(requires `openssl`; the directory is ignored by git):

```shell
test/gen-certs.sh certs example.com
```

The `tls-capture` proxy in the example configuration forwards to `example.com:443` and
records the traffic with `dbdump` (to `capture.sqlite`) and `pcapdump` (to
`capture.pcap`). Its client config, `passthrough-client`, forwards the SNI and ALPN the
client sends. To test it, make the client connect to *tlstap* while still using the real
host name:

```shell
./tlstap -config config.example.json -enable tls-capture
curl --cacert certs/ca.pem --connect-to example.com:443:127.0.0.1:5443 https://example.com/
```

For real clients, install `certs/ca.pem` as a trusted CA and redirect the traffic to
*tlstap*, e.g. with an `/etc/hosts` entry, DNS, or firewall rules. The `keylog` file
written by `default-server` lets Wireshark decrypt a capture of the client's traffic.

### 3. Open the web UI

With the `api` section of the example configuration, the web UI is at
<http://127.0.0.1:9090/ui/> while *tlstap* is running; the address is also printed at
startup (`Starting API server at 127.0.0.1:9090, web UI: http://127.0.0.1:9090/ui/`).
The Analysis tab shows the
recorded `tls-capture` session. Select the stream, choose `http2-framer` (or `http1-framer`) in the **Framer**
dropdown and click **Run** to see it message by message. See [Web UI](doc/web-ui.md).

### 4. Hold and edit live traffic

```shell
go run ./test/echoserver-cli -listen 127.0.0.1:6001 &      # a test server
./tlstap -config config.example.json -enable live-tamper
nc 127.0.0.1 5001                                          # in another terminal
```

Open the **Tamper** tab, tick the connection and type something into `nc`. Each chunk
now waits for you to forward, edit or drop it. See [tamper](doc/interceptor/tamper.md).

## Documentation

| Topic | |
|---|---|
| [Configuration](doc/config.md) | All configuration options, the API server and the core services |
| [Proxy modes](doc/modes.md) | `plain`, `tls`, `detecttls`, `tls-mux`, ALPN, connection shutdown |
| [Web UI](doc/web-ui.md) | Analysis and Tamper tabs |
| [tapctl](doc/tapctl.md) | Command-line client |
| Interceptors | [hexdump](doc/interceptor/hexdump.md) · [pcapdump](doc/interceptor/pcapdump.md) · [match-replace](doc/interceptor/match-replace.md) · [droptls](doc/interceptor/droptls.md) · [bridge](doc/interceptor/bridge.md) · [dbdump](doc/interceptor/dbdump.md) · [tamper](doc/interceptor/tamper.md) |
| [Transform operations](doc/transforms.md) | Encoding, compression, crypto and hash operations for the Transform panel and scripts |
| [Custom interceptors in Go](doc/interceptor/custom-go.md) | Writing your own interceptors |
| [Known limitations](doc/limitations.md) | What doesn't work (yet) |
| [REST API](doc/openapi.yaml) | OpenAPI specification of all endpoints |
| [Design notes](doc/design/README.md) | Background on larger features, for contributors |

## Development

```shell
go test ./...                 # Go tests
cd web && npm test            # web UI unit tests (Node.js)
```

`test/` contains helper programs for manual testing: echo servers and clients (including
a [STARTTLS-style echo pair](doc/modes.md#testing-detecttls) for `detecttls`), a bulk
data client and an ALPN probe tool.

The repository contains no certificates. `test/gen-certs.sh` generates a test PKI (root
CA, intermediate CA, server and client certificates) into `test/certs/`, where the test
configurations expect it; run `test/gen-certs.sh -h` for options.
