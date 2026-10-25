# droptls

Terminates a connection as soon as it is upgraded to TLS. No arguments.

This is for testing how clients of opportunistic-TLS protocols (STARTTLS etc.) react
when the TLS upgrade fails: a vulnerable client falls back to plaintext and sends
sensitive data unencrypted. Use it with a [`detecttls`](../modes.md#detecttls) proxy:

```json
"proxies": {
    "downgrade-test": {
        "mode": "detecttls",
        "listen": "127.0.0.1:5025",
        "connect": "mail.example.org:25",
        "server": "default-server",
        "client": "passthrough-client",
        "interceptors": ["droptls", "hexdump"]
    }
},
"interceptors": {
    "droptls": { "type": "droptls" },
    "hexdump": { "type": "hexdump" }
}
```

Adding `hexdump` (or `dbdump`) shows whatever the client sends on its next attempt.
