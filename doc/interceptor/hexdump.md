# hexdump

Logs every chunk passing through it as a hex dump to the proxy's log, along with
connection open and close events. No arguments.

```json
{
    "proxies": {
        "example-hexdump-plain": {
            "listen": "127.0.0.1:5000",
            "connect": "127.0.0.1:6000",
            "mode": "plain",
            "interceptors": ["hexdump"]
        }
    },
    "interceptors": {
        "hexdump": {
            "type": "hexdump"
        }
    }
}
```

With an echo server on port 6000 (`go run ./test/echoserver-cli -listen 127.0.0.1:6000`)
and `printf 'Hello there!\n' | nc 127.0.0.1 5000`:

```
$ tlstap -config config.json -enable example-hexdump-plain
[ INFO] Proxy (mode plain) listening at 127.0.0.1:5000 and forwarding to 127.0.0.1:6000
[ INFO] Forwarding 127.0.0.1:49744 <-> 127.0.0.1:6000
[ INFO] Connection established: 0 (127.0.0.1:49744->127.0.0.1:6000)
[ INFO] Connection established: 0 (127.0.0.1:6000->127.0.0.1:49744)
[ INFO] 127.0.0.1:49744 -> 127.0.0.1:6000 (0):
00000000  48 65 6c 6c 6f 20 74 68  65 72 65 21 0a           |Hello there!.|

[ INFO] 127.0.0.1:6000 -> 127.0.0.1:49744 (0):
00000000  48 65 6c 6c 6f 20 74 68  65 72 65 21 0a           |Hello there!.|

[ INFO] Connection terminated: 0 (127.0.0.1:49744->127.0.0.1:6000)
[ INFO] Connection terminated: 0 (127.0.0.1:6000->127.0.0.1:49744)
```

The number in parentheses is the connection ID. Each chunk is one read from the socket,
so a single application message may be split over several dumps, and several messages
may appear in one.
