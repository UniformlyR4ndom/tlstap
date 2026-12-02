# Configuration reference

*tlstap* is configured through a single JSON file, passed with `-config` (default:
`config.json` in the current directory). A complete, runnable example with one proxy
per mode is in [`config.example.json`](../config.example.json).

```shell
tlstap -config config.json -enable proxy-a,proxy-c
```

- `-config` — path to the configuration file (default `config.json`).
- `-enable` — comma-separated list of proxy names to start. If omitted, **all** proxies
  in the file are started. Proxies that listen on the same address cannot be enabled
  together.
- `-version` — print the version and the commit the binary was built from, e.g.
  `tlstap 0.1.0 (4e225a6)`, and exit. The same line is logged at startup.

Relative paths in the configuration (certificates, keylog files, databases, script
directories) are resolved relative to the current working directory, not the config
file.

## Top-level structure

```json
{
    "proxies":            { "<proxy-name>": { ... } },
    "tls-server-configs": { "<server-config-name>": { ... } },
    "tls-client-configs": { "<client-config-name>": { ... } },
    "interceptors":       { "<interceptor-name>": { ... } },
    "api":                { ... }
}
```

Proxies reference TLS configurations and interceptors **by name**, so one definition can
be shared by several proxies. The Go structs behind all of this are in
[`proxy/config.go`](../proxy/config.go).

## Proxies

```json
"example-proxy": {
    "mode": "plain|tls|detecttls|tls-mux",
    "listen": "127.0.0.1:8443",
    "connect": "10.10.10.10:443",
    "loglevel": "debug|info|warn|error",
    "logtime": false,
    "logfile": "/path/to/example-proxy.log",
    "server": "name-of-tls-server-config",
    "client": "name-of-tls-client-config",
    "interceptors": ["dbdump", "tamper"],
    "mux": { "<handler-name>": { ... } }
}
```

| Key | Description |
|---|---|
| `mode` | **Required.** `plain`, `tls`, `detecttls` or `tls-mux`; see [Proxy modes](modes.md). |
| `listen` | **Required.** TCP address to listen on, e.g. `127.0.0.1:8443` or `[::1]:8443`. |
| `connect` | Upstream TCP address to forward to. Required for `plain`, `tls` and `detecttls`; optional for `tls-mux` (the fallback for connections no mux handler matches). |
| `loglevel` | `debug`, `info` (default), `warn` or `error`. `debug` logs TLS handshake details (Client Hello, certificate requests, ALPN decisions). |
| `logtime` | Prefix log lines with timestamps (default `false`). |
| `logfile` | Write this proxy's log to a file instead of stdout. |
| `server` | Name of a TLS server configuration (the side facing the client). Required for `tls` and `detecttls`. |
| `client` | Name of a TLS client configuration (the side facing the upstream server). Required for `tls` and `detecttls`. |
| `clienthello-grace-ms` | `detecttls` only: how long to hold back the beginning of a Client Hello split across reads while waiting for the rest; see [Client Hello detection](modes.md#client-hello-detection). `0` (default) disables waiting. |
| `interceptors` | Ordered list of interceptor names (keys of the top-level `interceptors` section). Each chunk passes through them in this order; see [Interceptors](#interceptors). |
| `mux` | SNI-based routing; only for `tls-mux`. See below. |

### Mux handlers (`tls-mux` only)

```json
"mux": {
    "internal-api": {
        "sni-matches": ["^api\\.example\\.org$", "^api2\\.example\\.org$"],
        "connect": "10.0.0.5:443",
        "server": "api-server",
        "client": "api-client",
        "interceptors": ["dbdump"],
        "loglevel": "debug",
        "logfile": "internal-api.log"
    }
}
```

When a client connects, the server name (SNI) from its Client Hello is matched against
every handler's `sni-matches`:

- Each entry is a [Go regular expression](https://pkg.go.dev/regexp/syntax). Matching is
  **unanchored** (`example.org` also matches `www.example.org.evil`), so use `^…$` for
  exact names.
- **Exactly one match:** the connection uses that handler's `connect`, `interceptors`
  and TLS configurations. A handler without `server`/`client` falls back to the proxy's
  own `server`/`client`. The handler's interceptor list *replaces* the proxy-level one;
  it is not added to it.
- **No match** (or no SNI at all): the proxy-level `connect`, `server`, `client` and
  `interceptors` are used.
- **More than one match:** the handshake fails.
- A handler without any `sni-matches` is never used (a warning is logged).
- `loglevel`/`logfile` override the proxy's own settings for connections on that handler.
  Without any `logfile`, the handler logs to stdout.

## TLS server configuration

Used for the TLS session between the client and *tlstap*.

```json
"example-server": {
    "cert-pem": "/path/to/server.pem",
    "cert-key": "/path/to/server.key",
    "client-roots": "path/to/client-ca1.pem,path/to/client-ca2.pem",
    "client-auth": "none|request|require-any|verify-if-given|require-and-verify",
    "alpn-preference": ["h2", "http/1.1"],
    "alpn-probe": false,
    "alpn-probe-cache": false,
    "min-version": "1.0|1.1|1.2|1.3",
    "max-version": "1.0|1.1|1.2|1.3",
    "keylog": "path/to/key.log",
    "truncate-keylog": false
}
```

| Key | Description |
|---|---|
| `cert-pem`, `cert-key` | **Required.** Certificate (or chain) and key in PEM format that *tlstap* presents to clients. The same certificate is used for every connection; *tlstap* doesn't generate certificates per server name. Use `tls-mux` with per-handler server configs to present different certificates for different server names. |
| `client-roots` | Comma-separated list of PEM files used to verify client certificates. |
| `client-auth` | Client certificate policy (see [`tls.ClientAuthType`](https://pkg.go.dev/crypto/tls#ClientAuthType)): `none` (default), `request`, `require-any`, `verify-if-given`, `require-and-verify`. Fixed per config: *tlstap* doesn't ask the client for a certificate just because the upstream server asks it for one, and can't forward a client's certificate upstream (it lacks the client's key). |
| `alpn-preference` | Protocols to accept, by preference. The first protocol in this list that the client also offers is selected. Incompatible with `alpn-probe`. |
| `alpn-probe` | If the client config has `alpn-passthrough` set, open a probe connection to the upstream server with the protocols the client offered, and select the protocol the upstream picks. Incompatible with `alpn-preference`. |
| `alpn-probe-cache` | Cache probe results, one per ordered list of offered protocols. This may give wrong results behind load balancers that forward to servers with different TLS configurations. |
| `min-version`, `max-version` | Accepted TLS versions: `1.0`, `1.1`, `1.2`, `1.3`. |
| `keylog` | Append TLS secrets for the client↔proxy session to this file ([NSS key log format](https://pkg.go.dev/crypto/tls#Config), readable by Wireshark). |
| `truncate-keylog` | Truncate the keylog file on startup (default `false`). Don't use this if several configs share one keylog file. |

If neither `alpn-preference` nor `alpn-probe` is set and the client offers exactly one
protocol, that protocol is accepted.

## TLS client configuration

Used for the TLS session between *tlstap* and the upstream server.

```json
"example-client": {
    "cert-pem": "/path/to/client.pem",
    "cert-key": "/path/to/client.key",
    "roots": "path/to/ca1.pem,path/to/ca2.pem",
    "skip-verify": false,
    "min-version": "1.0|1.1|1.2|1.3",
    "max-version": "1.0|1.1|1.2|1.3",
    "server-name": "target-server.local",
    "sni-passthrough": false,
    "alpn": ["h2"],
    "alpn-passthrough": false,
    "ciphersuites-override": ["TLS_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
    "keylog": "path/to/key.log",
    "truncate-keylog": false
}
```

| Key | Description |
|---|---|
| `cert-pem`, `cert-key` | Client certificate (or chain) and key, sent if the upstream server requests one. Without them, *tlstap* answers a request with no certificate, like a client that has none; the server decides whether to continue. Either way, a request is logged as a warning, and if the server then ends the connection with a TLS alert after getting no certificate, a second warning points that out. |
| `roots` | Comma-separated list of CA certificates for verifying the server. Defaults to the system trust store. |
| `skip-verify` | Don't verify the server certificate (default `false`). |
| `min-version`, `max-version` | As for the server configuration. |
| `server-name` | SNI to send upstream. Takes precedence over `sni-passthrough`. |
| `sni-passthrough` | Send the SNI the client sent to *tlstap* (default `false`). |
| `alpn` | Protocols to offer upstream. Incompatible with `alpn-passthrough`. |
| `alpn-passthrough` | Offer upstream the protocol negotiated with the client. At most one protocol is passed, not the client's full list; combine with the server option `alpn-probe` to let the upstream server choose. |
| `ciphersuites-override` | Cipher suites to offer, by [Go name](https://pkg.go.dev/crypto/tls#CipherSuites). |
| `keylog`, `truncate-keylog` | As for the server configuration, for the proxy↔server session. |

In `detecttls` mode, `sni-passthrough` and `alpn-passthrough` are ignored (a warning is
logged at startup).

## Interceptors

```json
"my-interceptor": {
    "type": "dbdump",
    "disable": false,
    "direction": "up|down|any",
    "args": { "...": "..." }
}
```

| Key | Description |
|---|---|
| `type` | Interceptor type. Built in: `hexdump`, `pcapdump`, `match-replace`, `bridge`, `droptls`, `dbdump`, `tamper`. Any other type is passed to the custom interceptor callback (see [Custom interceptors in Go](interceptor/custom-go.md)). |
| `disable` | Skip this interceptor without removing it from proxies (default `false`). |
| `direction` | `up` (client → server only), `down` (server → client only) or `any` (default, both directions). |
| `args` | Type-specific arguments; see each interceptor's page. |

The key (`my-interceptor` above) is what proxies reference; `type` selects the implementation.
The same type can be configured several times under different keys, e.g. two `dbdump`
instances writing to different files.

Built-in interceptors and their arguments:

| Type | Page | Arguments |
|---|---|---|
| `hexdump` | [hexdump](interceptor/hexdump.md) | none |
| `pcapdump` | [pcapdump](interceptor/pcapdump.md) | `file`, `truncate` |
| `match-replace` | [match-replace](interceptor/match-replace.md) | `replacements` |
| `bridge` | [bridge](interceptor/bridge.md) | `connect` |
| `droptls` | [droptls](interceptor/droptls.md) | none |
| `dbdump` | [dbdump](interceptor/dbdump.md) | `file`, `truncate`, `scripts-dir`, `dissect-scripts-dir` |
| `tamper` | [tamper](interceptor/tamper.md#configuration) | `hold-timeout-ms`, `hold-until-connected`, `scripts-dir`, `framer-scripts-dir`, `log-file` |

## API server (`api`)

The `api` section starts the HTTP server that serves the [web UI](web-ui.md) (at `/ui/`),
the interceptors' REST/WebSocket APIs (used by the web UI and [`tapctl`](tapctl.md)) and
the core services. Without it, none of these are available.

```json
"api": {
    "base-urls": ["http://127.0.0.1:9090", "https://0.0.0.0:9443"],
    "cert-pem": "path/to/api.pem",
    "cert-key": "path/to/api.key",
    "client-roots": "path/to/client-ca.pem",
    "client-auth": "require-and-verify",
    "core-services": {
        "kv": { "file": "core-kv.sqlite" },
        "fs": { "dir": "shared-files" }
    }
}
```

| Key | Description |
|---|---|
| `base-urls` | One server is started per entry, listening on its host and port. Each needs an `http` or `https` scheme and no path. Empty or missing means no API server. |
| `cert-pem`, `cert-key` | Certificate for all `https` entries (one shared certificate). Required as soon as any entry uses `https`. |
| `client-roots`, `client-auth` | Optional client-certificate authentication for all `https` entries, same values as in a TLS server configuration. `client-auth` defaults to not requesting a certificate, so `client-roots` alone has no effect. |
| `core-services` | Optional services not tied to any interceptor; see below. |

> **Security:** the API gives full control over intercepted traffic (and read/write
> access to the `fs` directory). There is no authentication other than the optional
> client certificates. Bind it to `127.0.0.1` or protect it with `client-auth`.

Some web UI features need a [secure context](https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts):
open the UI via `http://localhost`/`http://127.0.0.1`, or use an `https` base URL when
accessing it from another host.

### Core services

| Key | Arguments | Purpose |
|---|---|---|
| `kv` | `file` — SQLite file, created if missing | General-purpose key-value store, e.g. to share a value (such as a key exchanged on one connection) between scripts and streams. REST API at `/api/core/kv`; scripts use `<runtime>.kv.*` (e.g. `tamper.kv.*`, `framer.kv.*`). |
| `fs` | `dir` — must already exist | Read/write/list access to one host directory. REST API at `/api/core/fs`; scripts use `<runtime>.fs.*`. |

A missing key disables that service. Both are available to all script types (tamper,
framer and dissector scripts) and to `tapctl core`.

### Endpoints

- `/ui/` — web UI.
- `GET /api/instances` — lists every interceptor instance that has an API, with its
  `basePath`.
- `/<proxy-name>/api/i/<type>/...` — an interceptor's API, e.g.
  `/tls-capture/api/i/dbdump/sessions`. `<type>` is the interceptor type (`dbdump`,
  `tamper`), not the config key.
- `/api/i/<type>/...` — shortcut to the first instance of that type; used by `tapctl`.
- `/api/core/kv/...`, `/api/core/fs/...` — core services.

The full API is specified in [`doc/openapi.yaml`](openapi.yaml).
