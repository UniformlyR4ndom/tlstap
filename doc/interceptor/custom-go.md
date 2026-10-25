# Custom interceptors in Go

A custom interceptor is a Go type implementing the
[`Interceptor`](../../proxy/interceptor.go) interface. You build your own binary that
includes it, and that binary keeps *tlstap*'s full command line, configuration file and
built-in interceptors.

## The interface

```go
type Interceptor interface {
    Init(addr net.TCPAddr) error                 // before the first connection
    Finalize(addr net.TCPAddr)                   // once during shutdown
    ConnectionEstablished(info *ConnInfo) error
    ConnectionUpgraded(info *ConnInfo) error     // TLS handshake completed
    ConnectionTerminated(info *ConnInfo) error
    Intercept(info *ConnInfo, data []byte) ([]byte, error)
}
```

Embed `intercept.NullInterceptor` to get no-op implementations of everything you don't
need, and implement only `Intercept` (or whatever else you need).

`Intercept` receives one chunk (one socket read, up to 64 KiB) and returns what should be
passed on:

- Return the data, modified or not, to pass it to the next interceptor and then to the
  destination.
- Return an empty slice to drop the chunk. Later interceptors in the chain aren't called.
- Return `proxy.ErrAbort` to close the connection.
- Any other error is logged, and the data that went into this interceptor is forwarded
  unchanged.

Any error returned from `ConnectionEstablished` or `ConnectionUpgraded` closes the
connection (this is how [`droptls`](droptls.md) works); return `proxy.ErrAbort` to make
the intent clear.

Things to keep in mind:

- **Chunks aren't messages.** A chunk is whatever one read returned; an application
  message can be split over several chunks, and one chunk can contain several messages.
- **The buffer is reused.** Copy `data` if you keep it after `Intercept` returns.
- **Concurrency.** With `"direction": "any"` (the default), the same instance handles
  both directions, and all connections share it. `Intercept` is called concurrently, so
  protect shared state.
- **Direction.** `ConnInfo.SrcEndpoint`/`DstEndpoint` describe the direction of the
  current call. The connection events are called once per direction, so an
  `"any"` interceptor sees `ConnectionEstablished` twice per connection; the first call
  has the client as source.
- **TLS info.** `ConnInfo.TLS` holds SNI, ALPN, version and cipher suite of the
  client-side TLS session, or `nil` for plain connections. In
  [`detecttls`](../modes.md#detecttls) mode it is `nil` until the upgrade, and becomes
  `nil` again after a downgrade (including in `ConnectionTerminated`). Copy it in
  `ConnectionUpgraded` if you need it later.
- `ConnectionTerminated` is only called once no `Intercept` call for that connection is
  still running.

## Wiring it up

`cli.StartWithCli` takes a callback that is called for every interceptor in the
configuration whose `type` isn't a built-in one. The callback creates the interceptor
from the configured `args` (available as JSON in `iConfig.ArgsJson`):

```go
type RotConfig struct {
    Rot int `json:"rot"`
}

type RotInterceptor struct {
    intercept.NullInterceptor
    rot int
}

func (i *RotInterceptor) Intercept(info *proxy.ConnInfo, data []byte) ([]byte, error) {
    // transform data
    return data, nil
}

func configCallback(config proxy.ResolvedProxyConfig, iConfig proxy.InterceptorConfig, logger *logging.Logger) (proxy.Interceptor, error) {
    if iConfig.Type != "rot" {
        return nil, fmt.Errorf("unexpected interceptor type: %s", iConfig.Type)
    }

    var conf RotConfig
    if err := json.Unmarshal(iConfig.ArgsJson, &conf); err != nil {
        return nil, err
    }

    return &RotInterceptor{rot: conf.Rot}, nil
}

func main() {
    cli.StartWithCli(configCallback)
}
```

```json
"interceptors": {
    "rot13": {
        "type": "rot",
        "args": { "rot": 13 }
    }
}
```

Complete examples: [rot-interceptor](../../examples/rot-interceptor/main.go) and
[string-replacer](../../examples/string-replacer/main.go).

```shell
go build -o rot-tlstap ./examples/rot-interceptor
./rot-tlstap -config config.json -enable my-proxy
```

## Optional interfaces

- **`proxy.ApiProvider`** (`RegisterRoutes(mux *http.ServeMux, basePath string)`):
  register HTTP handlers on the [API server](../config.md#api-server-api) under
  `/<proxy-name>/api/i/<type>`.
- **`proxy.BufferingInterceptor`**: for interceptors that hold data across several
  `Intercept` calls and release it later (as [`tamper`](tamper.md) does) without
  blocking the connection. The contract is documented in
  [`proxy/buffering.go`](../../proxy/buffering.go). At most one buffering interceptor
  per direction is allowed, and none in `detecttls` mode.
