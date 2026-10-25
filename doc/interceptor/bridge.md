# bridge

The bridge interceptor lets you write interceptors in any programming language. It
forwards everything it intercepts to an external program over TCP, using a simple binary
framing protocol, and passes on whatever that program sends back.

- For each proxied connection, the bridge opens a new TCP connection to the external
  program and sends connection events as info frames.
- Every chunk is sent as a data frame. The program must reply with exactly one data
  frame, containing the (possibly modified) data to forward. An empty reply drops the
  chunk.
- As with any interceptor, data arrives in chunks as read from the socket, not as
  complete application messages.

## Configuration

```json
"py-bridge": {
    "type": "bridge",
    "args": {
        "connect": "127.0.0.1:7000"
    }
}
```

| Argument | Description |
|---|---|
| `connect` | TCP address where the external interceptor listens. |

## Protocol

The framing is implemented in [bridge.go](../../intercept/bridge/bridge.go).
The two frame types `InfoFrame` and `DataFrame` exist. Event IDs used in info frames: `0x10` connection established, `0x11` connection terminated, `0x20` info.
Note that all strings are UTF8 encoded and prefixed by their length (uint32).
Integer values are encoded in little endian.

## Info frames
`InfoFrame`s have the following layout:
```
// InfoFrame
type                - byte
event ID            - byte
connection ID       - uint32
downstream remote   - string
upstream remote	    - string
```
For example, an `InfoFrame` with event ID `0x20` (`BridgeEventInfo`), connection ID `17`, downstream remote `127.0.0.1:5000` and upstream remote `127.0.0.1:6000` serializes to the following byte stream:
```
0120110000000e0000003132372e302e302e313a353030300e0000003132372e302e302e313a36303030

// parts
01                                      // frame type info
20                                      // event ID 32
11000000                                // connection ID 17
0e000000 3132372e302e302e313a35303030   // downstream remote "127.0.0.1:5000"
0e000000 3132372e302e302e313a36303030   // upstream remote "127.0.0.1:6000"
``` 

## Data frames
`DataFrame`s have the following layout:
```
// DataFrame
type            - byte
data size       - uint32
connection ID   - uint32
data            - byte[size]
```

For example, a `DataFrame` with connection ID `17` and data `hello proxy` (11 bytes) serializes to the following byte stream:
```
000b0000001100000068656c6c6f2070726f7879

// parts
00                          // frame type data
0b000000                    // size (11 bytes)
11000000                    // connection ID 17
68656c6c6f2070726f7879      // data ("hello proxy")
```

## Python framework
For Python, this message framing is implemented in [pyintercept](../../examples/pyintercept).
With this small framework, only the class [Interceptor](../../examples/pyintercept/interceptor.py) needs to be implemented.
An example of a custom interceptor written in Python can be found in [string-replacer-py](../../examples/string-replacer-py/main.py).

Run the example against a bridge interceptor configured with `"connect": "127.0.0.1:7000"`:

```shell
python3 examples/string-replacer-py/main.py -ip 127.0.0.1 -p 7000
```
