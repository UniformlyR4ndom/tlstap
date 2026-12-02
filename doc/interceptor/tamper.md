# tamper

The `tamper` interceptor lets you hold live traffic and decide what happens to it: inspect
it, edit it, forward it, drop it, or close the connection. You can do this by hand in the
[web UI](../web-ui.md#tamper-tab)'s **Tamper** tab, with
[`tapctl tamper`](../tapctl.md#tapctl-tamper), or automatically with a JavaScript
**interception script** (see [Scripts](#scripts)).

## Configuration

```json
"tamper": {
    "type": "tamper",
    "args": {
        "hold-timeout-ms": 60000,
        "hold-until-connected": false,
        "scripts-dir": "tamper-scripts",
        "framer-scripts-dir": "tamper-framer-scripts",
        "log-file": "tamper.log"
    }
}
```

| Argument | Description |
|---|---|
| `hold-timeout-ms` | If held data receives no decision for this long (counted from the last chunk added to it), it is forwarded unchanged. `0` or negative: hold indefinitely. |
| `hold-until-connected` | `true`: hold all traffic while no control client (web UI or `tapctl`) is connected, instead of passing it through. Useful if traffic may start before you attach. Still bounded by `hold-timeout-ms`. |
| `scripts-dir` | Directory for interception scripts (created if missing). Without it, the Scripts tab is unavailable. |
| `framer-scripts-dir` | Directory for framer scripts used by interception scripts (see [Framer scripts](#framer-scripts)), separate from `scripts-dir` and from dbdump's framer scripts. |
| `log-file` | Also append script log output to this file on the server. |

Restrictions:

- Only one `tamper` instance per direction per proxy is allowed. The proxy refuses to
  start otherwise.
- In [`detecttls`](../modes.md#detecttls) proxies, `tamper` stops seeing a direction once
  that direction's TLS session ends (see there).
- Holding data delays the connection, so clients and servers may hit their own timeouts.

## Watching and intercepting

Each connection (stream) is in one of two modes:

- **watch** (default): data passes through immediately. Clients can still view it live.
- **intercept**: every chunk is held until a decision is made: forward (possibly edited),
  drop, or close the connection. Chunks that arrive while earlier ones are held queue
  up behind them, per direction; nothing is reordered.

A stream can be switched to intercept mode at any time. With **auto-intercept** enabled,
new connections start in intercept mode. Switching a stream back to watch mode forwards
everything held for it, unchanged.

There is only **one control client** at a time: either the web UI's Tamper tab or a
`tapctl tamper` command. A second one is rejected with *"a control connection is already
active"*, so close the Tamper tab before using `tapctl tamper streams`, `release`,
`drop-connection`, `set-mode`, `set-auto-intercept` or `script-log`. (`peek` and the
script commands work regardless.) When the control client disconnects, all held data is
forwarded unchanged, and streams behave as in watch mode (unless `hold-until-connected`
is set).

To record what was actually sent, combine `tamper` with
[`dbdump`](dbdump.md#order-relative-to-other-interceptors).

## Scripts

An interception script automates what you would otherwise do by hand in the Intercept
sub-tab: it is notified of new connections and held data, and decides what to forward,
edit, drop or hold for you.

### Running a script

Scripts are JavaScript files in `scripts-dir`. Edit them in the Tamper tab's **Scripts**
sub-tab or manage them with `tapctl tamper script-*`. Select a script, optionally a
[framer script](#framer-scripts), and click **Run**. A script can only be started there;
`tapctl` can upload it but not run it.

The script runs **in your browser tab** (in a Web Worker), not in *tlstap*, and acts
through the tab's control connection. Only one script runs at a time. It stops when you
click **Stop**, when it has a syntax error, when the control connection is lost, or when
the tab is closed. Held data is then handled as described in
[Watching and intercepting](#watching-and-intercepting).

A script has full access to the traffic passing through the `tamper` instance and to the
configured [core services](../config.md#core-services). It has no access to the web
page itself. Only run scripts you wrote or trust.

A minimal script that forwards everything unchanged and logs what it sees:

```js
tamper.register('onConnect', (conn) => tamper.setIntercept(conn.conn, true))

tamper.register('onReceive', async (ctx) => {
    ctx.log(`${ctx.get().length} bytes held`)
    await ctx.release()
})
```

### Hooks

```js
tamper.register(name, handler)
```

| Hook | Called when | Handler |
|---|---|---|
| `onConnect` | A new connection is established. | `(conn) => ...` |
| `onReceive` | Data was held on an intercepted stream, in either direction. Only if no framer script is selected. | `(ctx) => ...` |
| `onFrame` | A selected framer script completed a frame. Called instead of `onReceive`. | `(ctx, frame) => ...` |
| `onClose` | A connection was closed. | `(conn) => ...` |

Any other name is reported as an error and ignored. A hook can be registered several
times; the handlers are called (and awaited) in registration order. A script can
register both `onReceive` and `onFrame` and so work with or without a framer.

`conn` is `{ conn, src, dst }`: the connection ID (the same as the stream ID in
[`dbdump`](dbdump.md)) and the client and server addresses as `"host:port"`. For a
connection that was already open when the script started, `onClose` only gets `{ conn }`.

**`onReceive` is only called for streams in intercept mode.** New connections start in
watch mode unless auto-intercept is enabled, so most scripts call
`tamper.setIntercept(conn.conn, true)` in `onConnect`, as above.

### Event order

Events of one connection are handled one at a time, in order: the next event is only
dispatched once all handlers for the previous one have finished, including any
`ctx.pause()`. Different connections are handled independently of each other.

Data that arrives while an `onReceive` handler is still running is not necessarily
passed to a separate call: several arrivals in the same direction may be combined into
one call that sees all of them. As a consequence, a later call can occasionally find the
held buffer already empty. Scripts that log or count should skip that case:

```js
if (ctx.get().length === 0) return
```

### Editing held data: `ctx`

`onReceive` gets a `ctx` object with a local copy of everything currently held for this
connection and direction:

```js
ctx.conn        // connection ID
ctx.direction   // 'c2s' (client → server) or 's2c' (server → client)
ctx.newLength   // size of the newly arrived data that triggered this call

ctx.get()                    // -> Uint8Array, a copy of the held data
ctx.set(bytes, start?, end?) // replace bytes [start, end) of the copy with bytes;
                             // without start/end, replace everything
ctx.append(bytes)            // add bytes at the end

await ctx.release(n?)        // forward the first n bytes (default: everything)
await ctx.drop(n?)           // discard the first n bytes (default: everything)
await ctx.pause()            // hand the decision over to a human, see below

ctx.log(...args)             // log, prefixed with time, connection and direction
```

- `get`, `set` and `append` only change the local copy. `release`, `drop` and `pause`
  apply the edits to the held data first.
- `release` and `drop` always act on the beginning of the held data; whatever is left
  stays held.
- **Always `await` `release`, `drop` and `pause`.** They are not queued, so two calls
  without `await` can overtake each other.
- If a handler changes the data without calling `release`, `drop` or `pause`, the edit
  is saved and the data stays held. If it changes nothing and doesn't release anything,
  the data stays held until another call or a human releases it, or `hold-timeout-ms`
  expires.

### Handing over to a human

`await ctx.pause()` saves pending edits and switches the Tamper tab to the Intercept
sub-tab, with a **Continue** button in place of the usual actions. You can inspect and
edit the held data there. **Continue** saves your edits and resumes the script, which
then sees the current held data in `ctx` and decides what to do with it. If the
connection is closed while paused, `pause()` throws.

### State across events

A script keeps running between events, so ordinary top-level variables keep their
values:

```js
const counts = new Map()   // per connection
tamper.register('onConnect', (c) => counts.set(c.conn, 0))
tamper.register('onReceive', (ctx) => { counts.set(ctx.conn, counts.get(ctx.conn) + 1) })
tamper.register('onClose', (c) => counts.delete(c.conn))
```

This state is lost when the script stops. Use the
[file and key-value functions](#files-and-key-value-store) for anything that must survive
that. (Because of [combined calls](#event-order), the count above is the number of
`onReceive` calls, not of chunks.)

### Errors and logging

- A syntax error in the script stops it. An error thrown in a handler is logged, and the
  script continues with the next event.
- `tamper.log(...)` and `ctx.log(...)` write to the log panel below the editor, which
  keeps the last 500 lines. With **Skip browser log** checked, nothing is shown there.
- With the `log-file` option, every log line is also appended to that file on the
  server, independent of **Skip browser log**.

### Low-level functions

These work outside `onReceive` and without `ctx`. `direction` is `'c2s'` or `'s2c'`.

```js
await tamper.peek(conn, direction)
// -> { direction, time, offset, length, totalLength, bounds, data: Uint8Array }
// All data currently held for this connection and direction (empty if nothing is held).

await tamper.release(conn, direction, opts, editedBytes?)
// opts: { action: 'forward'|'drop', releaseChunks, edited, prefixLength, bounds }
// edited: false: forward or drop the first releaseChunks chunks as they are.
// edited: true: first replace the first prefixLength bytes with editedBytes, split into
// chunks at the offsets in bounds; prefixLength must be the length you last peeked.

await tamper.dropConnection(conn, direction)   // close the connection
await tamper.setIntercept(conn, intercepting)  // switch between watch and intercept mode
await tamper.listStreams()
// -> [{ conn, src, dst, intercepting, pending: [{ direction, chunks, length }] }]

tamper.log(...args)
```

### Files and key-value store

These need the corresponding [core service](../config.md#core-services) to be
configured; otherwise every call throws. The same functions are available to framer and
dissector scripts as `framer.fs`/`framer.kv` and `dissector.fs`/`dissector.kv`.

**Files** (`core.fs`): paths are relative to the configured directory and use `/`; `''`
is the directory itself.

```js
await tamper.fs.listFiles(path)          // -> [{ name, dir, size }], one level
await tamper.fs.readFile(path)           // -> Uint8Array
await tamper.fs.writeFile(path, bytes)   // create or overwrite, creating parent directories
await tamper.fs.appendFile(path, bytes)  // append, creating the file if needed
```

`appendFile` appends on the server, so concurrent appends from several connections don't
lose data.

**Key-value store** (`core.kv`): string keys, shared with all other scripts and with
`tapctl core kv-*`.

```js
await tamper.kv.write(key, value)        // store value as JSON
await tamper.kv.read(key)                // -> the parsed value
await tamper.kv.writeBytes(key, bytes)   // store raw bytes
await tamper.kv.readBytes(key)           // -> Uint8Array
await tamper.kv.list(prefix?)            // -> keys starting with prefix (default: all)
await tamper.kv.delete(key)              // no error if the key doesn't exist
```

`read` and `readBytes` throw if the key doesn't exist.

### Transforms and encoding

`tamper.transform.<category>.<function>(bytes, params)` runs any operation of the web
UI's [Transform](../web-ui.md#transform) panel (encoding, compression, checksums,
encryption, MACs, hashes) and returns a `Uint8Array`. `tamper.encode`/`tamper.decode`
convert between bytes and hex, base64 or hexdump text, and `tamper.number` reads and
writes fixed-width integers:

```js
const digest = tamper.encode.hex(tamper.transform.hash.sha256(bytes))
const plain = tamper.transform.compression.gzipDecompress(bytes)
const length = tamper.number.decodeU32be(bytes.subarray(0, 4))
```

See [Transform operations](../transforms.md) for every operation and its parameters.
Parameters you leave out take the same defaults as in the Transform panel.

Inside hooks, all of these return their result directly. Called at the top level of a
script, before it has finished starting, they return a `Promise` instead.

## Framer scripts

A framer script reassembles the raw chunks of a connection into protocol messages
(frames), such as HTTP/1 messages or length-prefixed records. With one selected, the
interception script handles whole frames in `onFrame` instead of raw data in
`onReceive`, and doesn't have to do the reassembly itself.

Tamper framer scripts are stored in `framer-scripts-dir` and edited in the **Framer
Scripts** sub-tab or with `tapctl tamper framer-script-*`. In the **Scripts** sub-tab,
choose one in the **framer** dropdown next to **Run**. The choice can only be changed
while no script is running.

### The `frame(state, chunk)` function

A framer script defines a top-level function `frame`:

```js
function frame(state, chunk) {
    // chunk.direction: 'c2s' or 's2c'
    // chunk.data:      Uint8Array with the new bytes
    // chunk.closed:    true on a final call with empty data once that direction has ended
    return {
        frames: [{ length: 42, meta: { kind: 'request' } }],
        state: newState,
    }
}
```

- `frame` is called with the data of **both directions** of one connection, in order of
  arrival. A single `state` is shared, so a script can correlate the two directions;
  keep separate sub-states such as `state.c2s` and `state.s2c`.
- `state` is `undefined` on the first call; whatever is returned as `state` is passed to
  the next call. Returning nothing means "no new frames, state unchanged".
- `chunk.data` contains only bytes not seen before. Bytes of an incomplete frame must be
  kept in `state` and combined with the next call's data.
- Each returned frame takes `length` bytes from the front of the data received so far
  but not yet assigned to a frame. One call can return several frames.
- `meta` is optional, arbitrary data that is passed to `onFrame`.
- The framer always sees the original bytes. If the interception script changes data
  that framing depends on (e.g. a length field), keeping the following frames consistent
  is up to the interception script.

The global `framer` object offers `framer.transform`, `framer.encode`/`framer.decode`
(as for `tamper`), `framer.number` (integer encoding, as for
[dbdump framers](dbdump.md#contract)), `framer.fs`/`framer.kv`, and `framer.log`, which
writes to the same log panel, prefixed with `[framer]`.

### `onFrame(ctx, frame)`

```js
tamper.register('onFrame', async (ctx, frame) => {
    // frame: { direction, data: Uint8Array, meta, final }
    tamper.log(frame.direction, frame.meta, frame.data.length, 'bytes')
    await ctx.release()
})
```

`ctx` works as in `onReceive`, but covers only this frame's bytes. `frame.meta` is the
framer's `meta` for this frame, or `null`.

A frame stays held until the handler releases or drops it. If a framer is selected but
the script has no `onFrame` handler, every frame stays held until `hold-timeout-ms`
expires.

### Connection close

When a direction ends, `frame` is called one last time with `chunk.closed = true` and
empty `data`, so it can finish frames whose end is only marked by the close (e.g. an
HTTP/1 response without `Content-Length`). Any bytes still not assigned to a frame after
that are passed to `onFrame` as one last frame with `meta: null`.

All frames produced at close have `frame.final = true`. The connection's data has
already been forwarded or dropped at that point, so `release`, `drop` and `pause` do
nothing for them.

### Differences from dbdump framer scripts

Tamper and [dbdump](dbdump.md#framer-scripts) framer scripts work much the same way, so a
script can often be copied between them with small changes:

| | dbdump | tamper |
|---|---|---|
| Data | Recorded traffic | Live traffic, before it is forwarded |
| Frames | `ranges: [{ offset, length }]`, absolute offsets | `length`, taken from the front of the unassigned data |
| Results | Stored in the database | Passed to `onFrame`, not stored |
| `state` | Stored as JSON (plus `Uint8Array`) | Any JavaScript value, kept in memory only |
| Stored in | dbdump's `scripts-dir` | tamper's `framer-scripts-dir` |

## Examples

### Hash logger

The bundled `examples/tamper/scripts/hash-logger.js` (the `scripts-dir` of
`config.example.json`) logs a SHA-256 hash of all data in both directions and forwards it
unchanged:

```js
tamper.register('onConnect', (conn) => {
    tamper.log(`[connect] #${conn.conn} ${conn.src} -> ${conn.dst}`)
    tamper.setIntercept(conn.conn, true)
})

tamper.register('onClose', (conn) => {
    tamper.log(`[close] #${conn.conn} ${conn.src} -> ${conn.dst}`)
})

tamper.register('onReceive', async (ctx) => {
    const bytes = ctx.get()
    if (bytes.length === 0) return
    const sha256Hex = tamper.encode.hex(tamper.transform.hash.sha256(bytes))
    ctx.log(`(${ctx.direction}) SHA256(<data> ${bytes.length} bytes): ${sha256Hex}`)
    await ctx.release(bytes.length)
})
```

### Replace a response header

```js
tamper.register('onConnect', (c) => tamper.setIntercept(c.conn, true))

tamper.register('onReceive', async (ctx) => {
    if (ctx.direction !== 's2c') { await ctx.release(); return }
    const text = new TextDecoder().decode(ctx.get())
    const patched = text.replace(/Server: nginx/i, 'Server: tlstap')
    if (patched !== text) ctx.set(new TextEncoder().encode(patched))
    await ctx.release()
})
```

### Review client requests by hand

Logs the beginning of every client → server chunk and hands it over to you:

```js
tamper.register('onConnect', (c) => tamper.setIntercept(c.conn, true))

tamper.register('onReceive', async (ctx) => {
    if (ctx.direction !== 'c2s') { await ctx.release(); return }
    const preview = new TextDecoder().decode(ctx.get().slice(0, 64))
    ctx.log(`review needed: ${JSON.stringify(preview)}`)
    await ctx.pause()     // wait for Continue
    await ctx.release()   // forward what is held now
})
```

### Audit log file

Appends a line per chunk to `audit.log` in the `core.fs` directory, which survives
restarts of the script:

```js
tamper.register('onConnect', (c) => tamper.setIntercept(c.conn, true))

tamper.register('onReceive', async (ctx) => {
    const bytes = ctx.get()
    if (bytes.length === 0) return
    const line = `${new Date().toISOString()} #${ctx.conn} (${ctx.direction}) ${bytes.length} bytes\n`
    await tamper.fs.appendFile('audit.log', new TextEncoder().encode(line))
    await ctx.release()
})
```

### Log decompressed gzip data

Logs the decompressed content of gzip data from the server, without changing what is
forwarded:

```js
tamper.register('onConnect', (c) => tamper.setIntercept(c.conn, true))

tamper.register('onReceive', async (ctx) => {
    const bytes = ctx.get()
    if (ctx.direction === 's2c' && bytes[0] === 0x1f && bytes[1] === 0x8b) {
        try {
            const plain = tamper.transform.compression.gzipDecompress(bytes)
            ctx.log(`decompressed ${bytes.length} -> ${plain.length} bytes: ` +
                new TextDecoder().decode(plain))
        } catch (err) {
            ctx.log(`gzip decompression failed: ${err.message}`)
        }
    }
    await ctx.release()
})
```

### Share a key between connections

Stores a value found on one connection (e.g. a session key from a handshake) in the
`core.kv` store, keyed by the client's IP address, so later connections from the same
client, other scripts or `tapctl core kv-read` can use it:

```js
const clients = new Map()   // connection ID -> client IP
tamper.register('onConnect', (c) => {
    clients.set(c.conn, c.src.slice(0, c.src.lastIndexOf(':')))
    tamper.setIntercept(c.conn, true)
})
tamper.register('onClose', (c) => clients.delete(c.conn))

tamper.register('onReceive', async (ctx) => {
    const bytes = ctx.get()
    if (ctx.direction === 'c2s' && looksLikeHandshake(bytes)) {   // protocol-specific
        const key = deriveKeyFrom(bytes)                          // protocol-specific
        await tamper.kv.write(`session-key:${clients.get(ctx.conn)}`, { key: [...key] })
    }
    await ctx.release()
})
```
