# Web UI

*tlstap* has a built-in web interface for browsing recorded traffic and for live
interception. It is served by the [API server](config.md#api-server-api) at `/ui/`, e.g.
<http://127.0.0.1:9090/ui/>, and needs nothing installed besides a browser.

It has two tabs:

- **Analysis** — browse traffic recorded by [`dbdump`](interceptor/dbdump.md): hex view,
  search, extraction, decoding, and protocol framing/dissection.
- **Tamper** — hold, edit, forward and drop live traffic with
  [`tamper`](interceptor/tamper.md), by hand or with scripts.

![Analysis tab with an intercepted PostgreSQL session in frame view](img/ui-overview.png)

The Tamper tab only appears if a `tamper` instance is configured. If several `dbdump` or
`tamper` instances are configured (for example one per proxy), an **instance** selector
at the right end of the tab bar chooses which one to use, listed by proxy name.

![Instance selector listing the dbdump instances of two proxies](img/ui-instance-selector.png)

Some features (script versioning, saving files, clipboard) need a
[secure context](https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts).
A banner appears if the page isn't one; open the UI via `localhost`/`127.0.0.1`, or
configure an `https` base URL.

## Analysis tab

### Sessions and streams

The left sidebar lists **sessions** (one per *tlstap* run) and the **streams**
(connections) of the selected session, with addresses and duration.
Both lists update live while traffic is being captured, as does the hex view. The `↺`
button in the header reloads everything.

### Hex view

Selecting a stream shows its data as a hex dump. Both directions are shown together in
the order they were captured, each chunk starting with a header showing direction,
relative time and size. The bar above the hex view shows the bytes captured per
direction.

- Select bytes with the mouse. Right-click for **Copy as** hex/ASCII/base64/hexdump,
  **Set marker**, and **Set selection start/end/range** for the Extract tab.
- The header buttons jump to the start or end of the stream, or to the next/previous
  chunk.
- The **View** menu has these options:
  - **Global offset**: show offsets within the whole direction instead of within the chunk.
  - **Single stream / Combined streams**: show one stream, or all streams of the session
    merged in time order.
  - **Size / Byte count**: how chunk sizes are shown.
  - **Pin header when scrolled past**: keep the current chunk's header visible.
  - **Remember stream position**: return to where you were when you switch back to a stream.
  - **Remote framer/dissector runs**: let `tapctl` run scripts in this tab.
  - **Default framer / Default dissector**: the scripts preselected for new streams.

Large streams are loaded on demand while scrolling, so streams of any size can be viewed.

### Bottom panel

The bottom panel (resizable, collapsible) has these tabs:

| Tab | Purpose |
|---|---|
| **Goto** | Jump to a chunk number or a byte offset (decimal or `0x` hex), overall or per direction. |
| **Markers** | Named byte positions, set from the hex view's context menu. Click to jump, double-click to rename. Markers are kept in the browser and can be exported/imported as files or via the clipboard. |
| **Search** | Search a session or one stream for text (ASCII, UTF-16LE/BE), hex bytes or a regular expression, optionally per direction. **Contiguous** also finds matches spanning chunk boundaries. Click a result to jump to it. |
| **Extract** | Save or copy a byte range of one direction as raw bytes, base64, hex or hexdump. The range can be set from the hex view's context menu. |
| **Transform** | Run bytes through a pipeline of operations (see below). |
| **Framing** | Edit framer scripts and read their log. |
| **Dissect** | Edit dissector scripts. |

![Regex search for email addresses in a captured PostgreSQL stream, with a hit highlighted in the hex view](img/ui-search.png)

### Transform

The Transform tab decodes or encodes data step by step, similar to CyberChef. Enter or
paste input (as text or in a hex editor), add steps from the **+** menu, reorder them by
dragging, and click **Go**. Available operations:

- **Basic:** hex, base64 (standard/URL-safe), octal, base-N
- **Numeric:** 8- to 64-bit integers, signed/unsigned, big/little endian
- **Compression:** gzip, deflate, zlib, zip
- **Checksum:** CRC-16, CRC-32 (with presets and custom parameters), Adler-32
- **Encryption:** AES (CBC/CTR/ECB/CFB/OFB/GCM), DES, 3DES, RC4, Salsa20, ChaCha20, XOR
- **Hash:** MD2, MD4, MD5, NTLM, SHA-1, SHA-2, Whirlpool
- **MAC:** HMAC with MD5, SHA-1 and SHA-2

The same operations are available to scripts as `<runtime>.transform.*`; see
[Transform operations](transforms.md) for all of them and their parameters.

![Transform pipeline decoding a base64-encoded, gzip-compressed payload copied from a captured database result into JSON](img/ui-transform.png)

*A `payload` column value, copied via the dissector panel's **Copy value**, decoded with
Base64 decode → Gzip decompress.*

### Frame view and dissection

With a [framer script](interceptor/dbdump.md#framer-scripts), a stream can be shown as
protocol messages (frames) instead of raw chunks:

1. Pick a framer in the **Framer** dropdown above the hex view (e.g. `http2-framer`
   for an HTTP/2 stream) and click **Run**. The stream is processed once; afterwards,
   frames are loaded from the database. While the stream is still live, new data is
   framed as it arrives.
2. Each frame is shown with its own header. **Show raw chunks** switches back.
3. Click a frame header to dissect it with the dissector selected in the panel on the
   right. Click a field to highlight its bytes in the hex view.

Errors and `framer.log()` output appear in **Framing → Log**. Scripts are edited in the
**Framing → Scripts** and **Dissect** tabs, which have syntax highlighting and
auto-completion for the script APIs. Frame view is only available in the single-stream
view.

![An HTTPS request to example.com in frame view with http2-framer, a response HEADERS frame selected and dissected into its frame header fields and decoded response headers](img/ui-http2-framed.png)

![The Framing → Scripts tab with http2-framer open in the script editor](img/ui-framer-script-editor.png)

## Tamper tab

The Tamper tab connects to a [`tamper`](interceptor/tamper.md) instance. Only one client
can control a `tamper` instance at a time; while the tab is open, the `tapctl tamper`
commands that need the control connection (`streams`, `release`, `set-mode`, ...) are
rejected; see [tapctl](tapctl.md#tapctl-tamper). If the connection is lost (e.g. *tlstap* restarted), use **Reconnect**.

### Intercept

- **Streams** (left) lists the open connections. Tick a stream to intercept it; untick
  it to let its data through again. **Auto-intercept new connections** intercepts every
  new connection from the start.
- **Held buffers** (right) lists held data, one entry per connection and direction, with the
  number of chunks and bytes.
- The **detail panel** (bottom) shows the selected entry in a hex editor. Edit the bytes
  in place (insert or overwrite mode, under the cog icon), then:
  - **Forward** sends everything held, with your edits.
  - **Drop** discards it.
  - **Drop Connection** closes the connection.
  - **New Chunk…** inserts data from the clipboard or a file (plain, hex, base64 or
    hexdump).
- Held data is shown chunk by chunk by default; the cog menu switches to one continuous
  view. Right-click a chunk to drop, forward (first chunk only), split, merge or insert
  chunks individually.
- If new data arrives for the entry you're editing, a banner offers to reload, which
  discards your edits.

![The Tamper → Intercept view with two intercepted streams, their held client → server HTTP requests in the queue, and one request's User-Agent header being edited in the detail panel](img/ui-tamper-edit.png)

### Scripts

The **Scripts** sub-tab edits and runs interception scripts: JavaScript that receives
connection events and held data and decides what to do with it. Pick a script, optionally
a framer script, and click **Run**. Script output appears in the log panel below. A
script that calls `ctx.pause()` hands the decision to you; paused entries can be
continued from the Intercept sub-tab. The **Framer Scripts** sub-tab edits the framer
scripts available there.

See the [scripting API](interceptor/tamper.md#scripts) for how to write scripts.

![The Tamper → Scripts sub-tab with a script open in the editor that redacts passwords in both directions, with the framer selection, Run button and log panel](img/ui-tamper-script.png)
