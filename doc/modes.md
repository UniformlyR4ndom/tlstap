# Proxy modes and connection behaviour

Every proxy runs in one of four modes, set with `mode` in its
[configuration](config.md#proxies).

| Mode | TLS | Use case |
|---|---|---|
| `plain` | none | Forward TCP as-is. Any TLS in the stream passes through encrypted. |
| `tls` | from the first byte | Intercept protocols that start with a TLS handshake (HTTPS, IMAPS, ...). |
| `detecttls` | when a Client Hello appears | Intercept protocols that switch to TLS later (STARTTLS, custom upgrades), or a mix of plain and TLS connections on one port. |
| `tls-mux` | from the first byte | Like `tls`, but routes each connection by server name (SNI) to its own upstream, certificate and interceptors. |

In every TLS mode, *tlstap* terminates TLS on both sides: it runs a TLS server towards the
client (using the [server config](config.md#tls-server-configuration)) and a separate TLS
client towards the upstream server (using the
[client config](config.md#tls-client-configuration)). Interceptors always see plaintext.
The client must trust the certificate *tlstap* presents; see the
[quick start](../README.md#2-intercept-tls) for creating a CA and certificate.

## `plain`

Bytes are forwarded unchanged (apart from what interceptors do). `server`/`client`
configs are ignored.

## `tls`

Both handshakes happen as soon as the client connects. The upstream handshake uses the
client config's SNI and ALPN settings (`server-name`/`sni-passthrough`,
`alpn`/`alpn-passthrough`); see [ALPN negotiation](#alpn-negotiation).

## `tls-mux`

Like `tls`, but the Client Hello's server name selects a mux handler with its own
`connect`, TLS configurations and interceptors. See
[Mux handlers](config.md#mux-handlers-tls-mux-only) for the matching rules.

## `detecttls`

The connection starts as plain TCP. *tlstap* inspects the data of every read from the
client before forwarding it. When it looks like a TLS Client Hello, *tlstap* stops
forwarding, finishes reading whatever the server is still sending, then performs both
handshakes and continues in TLS. Interceptors are notified through `ConnectionUpgraded`.

```mermaid
stateDiagram-v2
    [*] --> Plain
    Plain --> TLS: Client Hello detected (both directions plain)
    TLS --> CloseNotify: close_notify received
    CloseNotify --> Plain: plaintext follows
    CloseNotify --> TLS: new Client Hello (re-upgrade)
    Plain --> [*]: connection closed
    CloseNotify --> [*]: connection closed
```

Each direction (client → server and server → client) has its own state:

- **Downgrade:** when one side sends a TLS `close_notify`, *tlstap* sends a
  `close_notify` to the other side as well and switches that direction back to plaintext.
  One direction can be plain while the other is still TLS.
- **Re-upgrade:** a new Client Hello starts a new TLS session, but only if both
  directions are plain at that point. Otherwise the connection is closed.
- `sni-passthrough` and `alpn-passthrough` are ignored in this mode.
- Interceptors that hold data ([`tamper`](interceptor/tamper.md)) work in the plaintext
  phase and in the first TLS session:
  - Before an upgrade, *tlstap* waits until everything held in either direction has been
    forwarded, so held plaintext always arrives before the TLS handshake. While you hold
    data, the handshake waits too, and the client may time out.
  - When a direction's TLS session ends, held data is forwarded first. From then on that
    direction bypasses the holding interceptor for the rest of the connection (other
    interceptors still see the data), and the log says so. This only has a visible effect
    if the connection continues after the TLS session, in plaintext or with a new
    session.

### Client Hello detection

Without knowledge of the application protocol, detection is a heuristic: *tlstap* checks
whether the data has the structure of a TLS Client Hello record. A protocol could
deliberately produce data that looks like one, but no false positives have been seen in
normal traffic so far.

A Client Hello is detected if a single read from the client contains one complete
Client Hello record. Other data may come before or after it in the same read:

```
---------------------------------------
| some data | Client Hello | more data |
---------------------------------------
```

Data before the Client Hello is forwarded to the server as plaintext (through the
interceptors) before the upgrade starts. Data after it is treated as part of the TLS
session.

A Client Hello can also be split across multiple reads, e.g. when a large one (as sent
by browsers with post-quantum key exchange) doesn't fit into one TCP segment:

```
-----------------------   -----------------------
| Client Hello part 1 |   | Client Hello part 2 |
-----------------------   -----------------------
```

By default, it is then not detected and is forwarded as plain data: the client's
handshake goes through to the server unintercepted. Set `clienthello-grace-ms` on the
proxy (see [Proxies](config.md#proxies)) to wait for the rest: if a read ends with what
could be the beginning of a Client Hello (at least 3 bytes, consistent with the record
and handshake headers as far as they go), *tlstap* holds those bytes back for up to that
many milliseconds. Data before them is forwarded right away. If the Client Hello is
completed in time, the connection is upgraded; otherwise, or as soon as further data
shows it isn't one, the held bytes are forwarded as plain data. A false match therefore
only delays a few bytes, by at most the grace period. Values between 200 and 2000 ms are
a reasonable choice.

A Client Hello whose first part is shorter than 3 bytes, or one spread over several TLS
records, is not detected.

### Testing `detecttls`

`test/echoserver-framed-cli` and `test/echoclient-framed-cli` are a line-based echo
server and client that switch TLS on and off when a message contains a trigger word:

| Trigger (default) | Effect |
|---|---|
| `starttls` | Both directions switch to TLS (only while both are plain). |
| `stoptls` | Both directions leave TLS together. |
| `s2c-plain` | The server sends `close_notify` and answers in plaintext; the client keeps sending TLS. |
| `c2s-plain` | The client sends `close_notify` and continues in plaintext; the server keeps answering in TLS. |

The words can be changed in `server-config.json`/`client-config.json` in the two
directories. Both read their certificates from `test/certs/`; create them first with
`test/gen-certs.sh`, and run the programs from their own directories (the paths are
relative). Run a `detecttls` proxy with `"loglevel": "debug"` between them to watch
the transitions.

## ALPN negotiation

For `tls` and `tls-mux`, the protocol (e.g. `h2` or `http/1.1`) offered to the client is
chosen in one of three ways (server config):

1. **`alpn-preference`** — *tlstap* picks the first protocol in this list that the client
   offers.
2. **The client offers exactly one protocol** — it is accepted.
3. **`alpn-probe`** — *tlstap* makes a probe TLS connection to the upstream server with
   the client's offered protocols and selects what the upstream picks. Needs
   `alpn-passthrough` in the client config. `alpn-probe-cache` caches the result.

With `alpn-passthrough`, the protocol negotiated with the client is then offered
upstream. This way the client and server end up speaking the same protocol through the
proxy.

## Connection shutdown

- A clean close of one direction (TCP FIN, or TLS `close_notify`) only ends that
  direction. *tlstap* passes it on: a FIN in `plain` mode, a `close_notify` in TLS modes.
  The other direction keeps working until it also ends, or until **5 seconds** after the
  first one ended. While an interceptor holds data (`tamper`), this timeout is extended.
- Any other error (connection reset, unexpected EOF, timeout) ends both directions.
- Data received together with a close is always forwarded first.
- In TLS modes, Go can't distinguish a `close_notify` from the peer closing TCP right
  after a complete TLS record; both are treated as `close_notify`.

## Shutting down *tlstap*

On `SIGINT` (Ctrl-C) or `SIGTERM`, *tlstap*:

1. stops accepting connections and stops the API servers,
2. waits a bounded time for open connections and API requests to finish,
3. finalizes all interceptors (e.g. flushes and closes `dbdump` databases and pcap
   files).

A second signal exits immediately. Open WebSocket connections (web UI, `tapctl`) are not
waited for.
