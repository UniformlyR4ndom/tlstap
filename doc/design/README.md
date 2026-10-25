# Design notes

These documents record design decisions and their rationale for larger features. They
are written for contributors, not users; for how to *use* a feature, see the
[documentation index](../../README.md#documentation).

The status column reflects the state of the code, which may be newer than the status
line at the top of a document.

| Document | Topic | Status |
|---|---|---|
| [packet-dissector.md](packet-dissector.md) | Framer and dissector scripts for dbdump: concepts, field node schema, execution model | Implemented (v1) |
| [framer-cross-direction-correlation.md](framer-cross-direction-correlation.md) | One framer instance per stream with shared state across both directions ("combined mode") | Implemented |
| [http1-framer.md](http1-framer.md) | HTTP/1 framing rules, HTTP/0.9, tunnels, WebSocket upgrade | Implemented; WebSocket handling not yet verified in the browser |
| [hexview-segment-buffer.md](hexview-segment-buffer.md) | Byte-budgeted loading for the hex view (large streams and frames) | Implemented for the single-stream view; combined view still uses the old mechanism |
| [tamper-framer.md](tamper-framer.md) | Framer scripts for live interception (`onFrame`) | Implemented; not yet verified in the browser |
| [core-kv-store.md](core-kv-store.md) | General-purpose key-value store (`core.kv`) | Implemented (the document's own status line is outdated) |
