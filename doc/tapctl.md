# tapctl

`tapctl` is a command-line client for *tlstap*'s API. It does what the web UI does, from
a shell or a script: query recorded traffic, hold and release live data, manage scripts
and use the core services.

```shell
go build -o tapctl ./tapctl
tapctl help
tapctl <group> help        # group: tamper, dbdump, core
tapctl version             # e.g. "tapctl 0.1.0 (4e225a6)"
```

Every command connects, does one thing, prints JSON to stdout and exits; only
`chunks-follow`/`frames-follow` keep running. Commands that return raw content
(`script-get`, `fs-get`, `kv-read`) print it unwrapped, so it can be piped or redirected.

`--api` sets the API server (default `http://127.0.0.1:9090`). `tapctl` always talks to
the first `dbdump`/`tamper` instance (`/api/i/<type>/...`); with several proxies, it
can't select another instance.

Directions are numbers: `0` = client → server, `1` = server → client. Session and stream
IDs are those shown by `dbdump sessions`/`streams`, and the stream ID equals the
connection ID used by `tamper`. Script names are given without `.js`.

## `tapctl tamper`

Drives the [tamper](interceptor/tamper.md) interceptor.

| Command | Description |
|---|---|
| `streams` | Open connections, their mode and what is held. |
| `set-auto-intercept --enabled=true\|false` | Start new connections in intercept mode. |
| `set-mode --conn N --intercepting=true\|false` | Intercept a connection, or let it pass again. |
| `peek --conn N --direction D [--offset N] [--length N]` | Print held bytes (base64). |
| `release --conn N --direction D [...]` | Edit and/or forward or drop held data (see below). |
| `drop-connection --conn N --direction D` | Close the connection. |
| `script-list`, `script-get`, `script-put`, `script-delete` | Manage interception scripts. |
| `framer-script-list`, `-get`, `-put`, `-delete` | Manage tamper's framer scripts. |
| `script-log --level log\|error --text TEXT` | Append a line to the server-side script log. |
| `log-file` | Show whether and where script logs are written on the server. |

`release` combines an optional edit with an optional release:

- `--release-chunks N` releases the first N chunks of the (edited) held data; the
  default `0` only edits. `--action forward` (default) or `drop` decides what happens to
  them.
- `--edit PATH` (or `-` for stdin) / `--edit-base64 DATA` replaces the first
  `--prefix-length` bytes of the held data. Pass the length you saw in your last `peek`;
  if more data has arrived in the meantime, it stays untouched after your edit.
- `--bounds "0,10"` splits the edited data into chunks at these offsets (default: one
  chunk).

```shell
tapctl tamper set-mode --conn 3 --intercepting=true
tapctl tamper peek --conn 3 --direction 0
# replace the 42 held bytes with patched.bin and forward the result
tapctl tamper release --conn 3 --direction 0 --release-chunks 1 \
    --edit patched.bin --prefix-length 42
```

**Limitations:**

- `streams`, `release`, `drop-connection`, `set-mode`, `set-auto-intercept` and
  `script-log` need the single control connection, so they fail while the web UI's
  Tamper tab is open.
- Data is held only while a control client is connected, or, with the tamper option
  `hold-until-connected`, while none is. Each control command disconnects when it is
  done, and a disconnect forwards everything still held, on all streams. To work with
  `tapctl` alone, set `hold-until-connected: true`: data is then held between commands
  and `peek` shows it. A `release` acts on the chunks it names, and everything else
  that is held is forwarded when the command exits.

## `tapctl dbdump`

Queries data recorded by [dbdump](interceptor/dbdump.md).

| Command | Description |
|---|---|
| `status` | Check that the interceptor responds. |
| `sessions` | List sessions. |
| `streams --session N` | List the streams of a session, including TLS details. |
| `chunklist --session N --stream N` | Latest chunk ID and byte count per direction. |
| `latest [--session N] [--stream N]` | Cheap check for new sessions, streams or chunks. |
| `chunk --session N --stream N --direction D --chunks 0,1,2` | Fetch chunks by ID. |
| `byte-range --session N --stream N --direction D --offset N --length N` | Fetch a byte range of one direction. |
| `stid-stream`, `sgid-stream` | Fetch chunks of a stream (both directions) or a whole session, in capture order. |
| `chunks-timeline` | Chunk metadata (no data) in capture order. |
| `chunk-stid`, `byte-stid` | Map a chunk ID or byte offset to the stream position. |
| `search --pattern P [--session N] [--stream N] [--direction D] [--pattern-encoding text\|base64\|regex] [--contiguous]` | Search; without `--session`, every session is searched. |
| `chunks-follow --session N --stream N` | Print new chunks as they arrive (one JSON object per line) until stopped. |
| `script-list`, `-get`, `-put`, `-delete` | Manage framer scripts. `script-get --hash` prints the script version. |
| `dissect-script-list`, `-get`, `-put`, `-delete` | Manage dissector scripts. |
| `run-framer --session N --stream N --script NAME` | Have the web UI frame a stream (see below). |
| `frame-progress`, `frames-timeline`, `frames-follow` | Read stored frames. Need `--script` and `--script-version` (from `script-get --hash`). |
| `run-dissector ...` | Have the web UI dissect one stored frame and print the field tree. |

Framer and dissector scripts only run in the browser. `run-framer` and `run-dissector`
send the job to an open web UI tab that has **View → Remote framer runs** (or **Remote
dissector runs**) enabled, and wait for the result. Without such a tab they fail with
HTTP 503.

```shell
tapctl dbdump sessions
tapctl dbdump streams --session 1
tapctl dbdump search --session 1 --pattern 'GET /login'
tapctl dbdump search --session 1 --stream 0 --direction 1 \
    --pattern '^HTTP/1\.[01] [0-9]{3}' --pattern-encoding regex
tapctl dbdump chunks-follow --session 1 --stream 0

# frame stream 0 with http1-framer.js in the browser, then list the frames
V=$(tapctl dbdump script-get --name http1-framer --hash | jq -r .sha256)
tapctl dbdump run-framer --session 1 --stream 0 --script http1-framer
tapctl dbdump frames-timeline --session 1 --stream 0 --script http1-framer --script-version "$V"
```

## `tapctl core`

Uses the [core services](config.md#core-services).

| Command | Description |
|---|---|
| `fs-list [--path P]` | List a directory. |
| `fs-get --path P` | Print a file. |
| `fs-put --path P --file F\|-` | Write a file (parent directories are created). |
| `fs-append --path P --file F\|-` | Append to a file, creating it if needed. |
| `kv-list [--prefix P]` | List keys. |
| `kv-read --key K` | Print a value. |
| `kv-write --key K --file F\|-` | Set a value. |
| `kv-delete --key K` | Delete a key. |

```shell
echo -n "hello" | tapctl core kv-write --key demo:key1 --file -
tapctl core kv-list --prefix demo:
tapctl core fs-put --path fixtures/response.json --file ./response.json
```
