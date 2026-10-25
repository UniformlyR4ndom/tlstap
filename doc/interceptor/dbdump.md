# dbdump

Records all traffic passing through it to an SQLite database and makes it available for
analysis in the [web UI](../web-ui.md)'s **Analysis** tab, over a REST/WebSocket API and
with [`tapctl dbdump`](../tapctl.md#tapctl-dbdump). It can also run user-written
**framer** and **dissector** scripts that split streams into protocol messages and
break messages down into fields, similar to Wireshark's packet list and packet details.

Recording is passive and doesn't change the traffic.

## Configuration

```json
"dbdump": {
    "type": "dbdump",
    "args": {
        "file": "capture.sqlite",
        "truncate": false,
        "scripts-dir": "examples/dbdump/framer",
        "dissect-scripts-dir": "examples/dbdump/dissect"
    }
}
```

| Argument | Description |
|---|---|
| `file` | SQLite database file. Created if it doesn't exist. |
| `truncate` | `true` deletes the database file on startup. Default `false`: each run adds a new session to the existing database. |
| `scripts-dir` | Directory for framer scripts (created if missing). Without it, framing is unavailable. |
| `dissect-scripts-dir` | Directory for dissector scripts (created if missing), separate from framer scripts. Without it, dissection is unavailable. |

The API (and with it the web UI) requires an [`api`](../config.md#api-server-api)
section in the configuration.

Use one `dbdump` instance (one database file) per proxy. The web UI lists every instance
and lets you switch between them.

## What is recorded

- **Session:** one per *tlstap* run in which this interceptor saw traffic, with a
  snapshot of the proxy's configuration. Runs without any traffic leave no session.
- **Stream:** one per connection: client and server address, start and end time, and,
  for TLS connections, SNI, ALPN, TLS version and cipher suite of the client-side
  handshake.
- **Chunk:** every piece of data as it was read from the socket, with direction,
  timestamp and byte offset within its direction.

Data is written to the database asynchronously, so the latest chunks may take up to a
second to show up.

### Order relative to other interceptors

Interceptors run in the order listed in the proxy's `interceptors`. `dbdump` records
what it receives, so its position matters when other interceptors change data:

- `["dbdump", "tamper"]` records the original traffic, before any edits.
- `["tamper", "dbdump"]` records what was actually forwarded.

Connection IDs are the same for both, so a stream in the Analysis tab can be matched to
the same connection in the Tamper tab.

## Framer scripts

A raw chunk is whatever one socket read returned, which rarely lines up with protocol
messages. A **framer script** splits a stream into **frames**: TLS records, HTTP
messages, length-prefixed messages, etc. The web UI can then show the stream frame by
frame instead of chunk by chunk.

Framer scripts are JavaScript files in `scripts-dir`. They can be edited in the web UI
(Analysis → bottom panel → **Framing → Scripts**) or managed with
`tapctl dbdump script-*`. They run **in the browser** (in a Web Worker), not in
*tlstap*; the resulting frames are stored in the database, so a stream only needs to be
framed once per script version. Editing a script discards the frames produced by its
previous version.

### Contract

A framer script defines a top-level function `frame(state, chunk)`:

```js
function frame(state, chunk) {
    // chunk.direction: 'c2s' (client → server) or 's2c' (server → client)
    // chunk.offset:    byte offset of chunk.data within its direction
    // chunk.data:      Uint8Array with the chunk's bytes
    // chunk.closed:    true on a final call with empty data once that direction has ended
    // chunk.tls:       null, or {sni, alpn, version, cipherSuite} of the client-side TLS session
    return {
        frames: [{ ranges: [{ offset, length }], meta: { kind: 'request' } }],
        state: newState,
    }
}
```

- The function is called once per chunk, with the chunks of **both directions** in the
  order they were captured. A single `state` is shared across both directions, so a
  script can correlate them (e.g. match HTTP responses to requests). Keep separate
  sub-states per direction, e.g. `state.c2s`/`state.s2c`.
- `state` is `undefined` on the first call. Whatever the function returns as `state` is
  passed to the next call. Use `.slice()`, not `.subarray()`, for bytes you keep.
- `state` and `meta` are stored as JSON, so they may only contain JSON values (objects,
  arrays, strings, numbers, booleans, `null`) plus `Uint8Array`s, which are stored and
  restored automatically. Other values are lost or break the run: a `Map`, `Set` or class
  instance comes back as a plain object, and a `bigint` (e.g. from
  `framer.number.decodeU64be`) makes saving fail. Convert such values first, e.g.
  `Number(big)` or `big.toString()`.
- Each frame is a list of byte ranges, as offsets within the direction of the current
  chunk; the frame belongs to that direction. Most frames have one range; several ranges
  join non-contiguous parts into one frame (e.g. a fragmented WebSocket message). Ranges
  must only cover bytes received so far in that direction. This isn't checked: bytes
  beyond that are simply missing when the frame is shown. Frames may overlap.
- `meta` is optional data stored with the frame. `meta.kind` is passed to dissector
  scripts as `frame.kind`.
- `frame` may be `async`; it is awaited before the next call.
- Returning nothing means "no new frames, state unchanged". Throwing an error stops the
  run; the error is shown in the UI and in the Framing → **Log** tab.
- `chunk.closed` lets a script finish messages whose end is only marked by the
  connection closing (e.g. an HTTP/1 response without `Content-Length`).

A global `framer` object provides helpers. All of them are synchronous unless noted:

| Helper | Description |
|---|---|
| `framer.log(...args)` | Write to the Framing → Log tab. |
| `framer.number.decodeU32be(bytes)`, `encodeU16le(n)`, ... | Fixed-width integers (8 to 64 bit, signed/unsigned, big/little endian; 64-bit types use `bigint`). |
| `framer.encode.hex/base64/hexdump(bytes)`, `framer.decode.*` | Byte formatting and parsing. |
| `framer.transform.<category>.<op>(bytes, params)` | All operations of the web UI's Transform panel (compression, hashes, encryption, checksums, ...); see [Transform operations](../transforms.md). |
| `framer.hpack.decode(bytes, table)` | Decodes one complete HPACK (HTTP/2 header compression) block. Returns `{headers, table}`; pass `table` to the next call for the same direction (`undefined` for the first). |
| `framer.fs.*`, `framer.kv.*` | [Core services](../config.md#core-services) access (asynchronous; `await` them). |

The editor offers auto-completion for all of these.

Minimal example: messages with a 4-byte big-endian length prefix
(from [`length-prefix-framer.js`](../../examples/dbdump/framer/length-prefix-framer.js)):

```js
function frame(state, chunk) {
    const sub = (state && state[chunk.direction]) || {}
    const carry = sub.carry || new Uint8Array(0)
    const buf = new Uint8Array(carry.length + chunk.data.length)
    buf.set(carry, 0)
    buf.set(chunk.data, carry.length)
    const base = chunk.offset - carry.length

    const frames = []
    let pos = 0
    while (buf.length - pos >= 4) {
        const length = framer.number.decodeU32be(buf.subarray(pos, pos + 4))
        if (buf.length - pos < 4 + length) break
        frames.push({ ranges: [{ offset: base + pos + 4, length }] })
        pos += 4 + length
    }

    return { frames, state: { ...state, [chunk.direction]: { carry: buf.slice(pos) } } }
}
```

### Bundled framer scripts

In [`examples/dbdump/framer/`](../../examples/dbdump/framer):

| Script | Frames |
|---|---|
| `tls-framer.js` | TLS records (works on encrypted traffic, e.g. from a `plain` proxy). |
| `http1-framer.js` | HTTP/1.x messages, including chunked encoding, and WebSocket frames after an upgrade. |
| `http2-framer.js` | HTTP/2 frames, with decoded headers in `meta`. |
| `postgres-framer.js` | PostgreSQL protocol messages, including the SSLRequest/TLS upgrade, SASL authentication and query results (column names in `meta`). |
| `length-prefix-framer.js` | Messages with a 4-byte big-endian length prefix. |
| `simple-framer.js` | Template for length-prefixed protocols, configured through constants at the top. |

## Dissector scripts

A **dissector script** breaks one frame down into a tree of named fields, shown next to
the hex view when a frame is selected. Clicking a field highlights its bytes.

Dissector scripts live in `dissect-scripts-dir` and are edited in the web UI's
**Dissect** tab or with `tapctl dbdump dissect-script-*`. They run on demand in the
browser and nothing is stored.

```js
function dissect(bytes, frame) {
    // bytes: Uint8Array with the frame's bytes
    // frame: { offset, length, direction, kind, meta }
    //   direction: 0 (client → server) or 1 (server → client); note: not 'c2s'/'s2c'
    //   kind, meta: from the framer that produced the frame
    return [
        { label: 'Type', offset: 0, length: 1, 'display-hint': 'hex',
          sub: [{ label: 'Value', content: 'handshake (22)' }] },
        { label: 'Payload', offset: 5, length: bytes.length - 5, 'display-hint': 'hexdump' },
    ]
}
```

The function returns a list of field nodes:

| Field | Description |
|---|---|
| `label` | Required. Field name. |
| `offset`, `length` | The field's bytes within the frame. Such a field is clickable and highlights its bytes. |
| `content` | A computed value instead of `offset`/`length`: a string, number or boolean. If `display-hint` is set, a string is interpreted as base64-encoded bytes. |
| `display-hint` | How to show byte values: `hex` (default), `ascii`, `hexdump`, `base64`, `raw`. |
| `sub` | Child nodes. A node with only `label` and `sub` is a group. |

`dissect` can be `async`. A global `dissector` object offers the same `number`,
`encode`/`decode`, `transform`, `fs` and `kv` helpers as `framer` (no `log` or `hpack`).
There is no state across frames; anything that needs earlier frames (like HPACK) belongs
in the framer, which can pass results on through `meta`.

Bundled dissectors in [`examples/dbdump/dissect/`](../../examples/dbdump/dissect):
`tls-dissector.js`, `http1-dissector.js`, `http2-dissector.js` and `postgres-dissector.js`,
matching the framers of the same name.

For a complete framer and dissector pair, see
[`http2-framer.js`](../../examples/dbdump/framer/http2-framer.js) and
[`http2-dissector.js`](../../examples/dbdump/dissect/http2-dissector.js): the framer
keeps per-direction state (a byte carry and the HPACK table), sets `meta.kind` and puts
decoded headers into `meta`; the dissector picks its layout by `frame.kind` and shows
the headers from `frame.meta`.

## Developing scripts from the command line

Scripts only run in the browser, but with one web UI tab open, a script can be written
and tested entirely with [`tapctl dbdump`](../tapctl.md#tapctl-dbdump). In that tab,
enable **View → Remote framer runs** and **Remote dissector runs**; `run-framer` and
`run-dissector` then run scripts there and fail with HTTP 503 if no such tab is
connected.

```shell
# 1. upload (or update) the framer and note its version
tapctl dbdump script-put --name my-framer --file my-framer.js
V=$(tapctl dbdump script-get --name my-framer --hash | jq -r .sha256)

# 2. frame a recorded stream; a script error is printed with its stack trace
tapctl dbdump run-framer --session 1 --stream 0 --script my-framer

# 3. inspect the frames: ids, directions, ranges and meta (meta is a JSON string)
tapctl dbdump frames-timeline --session 1 --stream 0 --script my-framer --script-version "$V" \
    | jq -c '.[] | {id, direction, ranges, meta: (.meta | fromjson?)}'

# 4. upload a dissector and run it on one frame (id and direction from step 3);
#    the field tree is printed as JSON
tapctl dbdump dissect-script-put --name my-dissector --file my-dissector.js
tapctl dbdump run-dissector --session 1 --stream 0 --direction 0 --frame-id 3 \
    --framer-script my-framer --framer-script-version "$V" --dissect-script my-dissector
```

- Uploading a changed framer gives it a new version and discards the frames of the old
  one, so step 2 then frames the stream from scratch.
- `framer.log()` output only appears in the tab's **Framing → Log**, not in `tapctl`.
  To inspect values from the command line, put them into `meta` temporarily and read
  them with `frames-timeline`.
- To find a suitable stream, use `tapctl dbdump sessions`, `streams --session N` and
  `search`.

## API

The REST and WebSocket endpoints are listed in [`doc/openapi.yaml`](../openapi.yaml)
(tags `sessions`, `streams`, `chunks`, `search`, `framer` and `dissector`). They are available at `/<proxy-name>/api/i/dbdump/...`,
and at `/api/i/dbdump/...` for the first instance.
