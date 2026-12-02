# Known limitations

## Proxy

- **One certificate per server config.** *tlstap* presents the configured certificate
  for every connection and doesn't generate certificates per server name. Use `tls-mux`
  with per-handler server configs to present different certificates for different
  server names.
- **Client certificates aren't mirrored.** Whether *tlstap* asks the client for a
  certificate is fixed by the server config's `client-auth`, not by whether the upstream
  server asks, and a client's certificate can't be passed on upstream. Upstream,
  *tlstap* sends its configured client certificate or none; a request is logged as a
  warning. See [TLS client configuration](config.md#tls-client-configuration).
- **Channel binding detects interception.** Authentication that is bound to the TLS
  session or certificate (e.g. PostgreSQL's `SCRAM-SHA-256-PLUS`, which `psql` uses by
  default when the server offers it) fails through *tlstap*, unless *tlstap* presents the
  server's own certificate and key. Configure clients to use a non-binding method (e.g.
  `channel_binding=disable` for libpq) when you can't.
- **Only the client-side TLS session is recorded.** `dbdump` and `ConnInfo.TLS` show
  SNI, ALPN, version and cipher suite of the session between the client and *tlstap*.
  The upstream session may differ, e.g. without SNI/ALPN passthrough.
- **Half-close timeout is fixed.** After one direction ends cleanly, the other is closed
  5 seconds later at most (longer while `tamper` holds data). A slow response after a
  half-close can be cut off. The timeout isn't configurable.

## `detecttls`

- **Client Hello detection** only works if a single read contains a complete Client
  Hello record, unless `clienthello-grace-ms` is set; see [Client Hello detection](modes.md#client-hello-detection).
- **`tamper`** (or other interceptors that hold data) only sees each direction until that
  direction's TLS session ends; see [`detecttls`](modes.md#detecttls).
- **Re-upgrade** only works while both directions are plaintext; otherwise the
  connection is closed.
- **Upgrade delay:** before an upgrade, *tlstap* waits until the server has been silent
  for 100 ms. A server that sends continuously can delay the upgrade indefinitely.
- `sni-passthrough` and `alpn-passthrough` are ignored.
- There is no downgrade event for interceptors; `ConnInfo.TLS` is `nil` after a
  downgrade.

## Interceptors

- **match-replace and bridge work per chunk.** A pattern or message split across two
  socket reads is seen in two parts.
- **tamper:** one control client at a time (web UI or `tapctl`). When it disconnects,
  everything held is forwarded. See [tapctl](tapctl.md#tapctl-tamper) for the effect on
  command-line use.
- **tamper framer scripts** are implemented but not yet verified against live traffic
  in the browser.
- **pcapdump** writes synthesized packets, one per chunk, without TCP handshake packets.

## Web UI and scripts

- **Framer and dissector scripts run in the browser.** Framing a stream needs an open UI
  tab, also when triggered from `tapctl`.
- **Frame view is single-stream only.** The combined view always shows raw chunks.
- **Search in frame view:** jumping to a search result doesn't work properly while the
  stream is shown in frame view. Switch to raw chunks (**Show raw chunks**) first.
- **Selecting bytes:** dragging a selection past the top or bottom of the hex view
  doesn't scroll, so a selection is limited to what's on screen.
- **Transform input:** there's no direct way to send bytes to the Transform panel; copy
  them (hex view or dissector context menu) and paste them into its input.
- **Empty frame view:** if a framer finds no frames, the view stays blank without a
  message.
- **Search:** without **Contiguous**, matches spanning chunk boundaries aren't found.
  With it, a regex match spanning more than 4 KiB across an internal 2 MiB batch
  boundary can still be missed.
- **HTTP/1 framer and `Expect: 100-continue`:** frame view shows the interim
  `100 Continue` response before its request. A request's frame ends with its body,
  which the client sends only after the `100 Continue`, so the request frame sorts
  after it.
- **HTTP/2 framer:** WebSocket over HTTP/2 (RFC 8441) isn't recognised; such streams are
  shown as plain HTTP/2 DATA frames.
- Markers are stored in the browser's local storage, not on the server. Search and
  Transform panel contents are lost when the page is reloaded.

## API

- No authentication other than optional client certificates on `https` base URLs. Don't
  expose the API to untrusted networks.
- `tapctl` always uses the first instance of each interceptor type.
- On shutdown, open WebSocket connections (web UI, `tapctl`) are closed without waiting.
