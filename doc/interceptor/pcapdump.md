# pcapdump

Writes all traffic passing through it to a pcap file, for example to analyse it in
[Wireshark](https://www.wireshark.org). In TLS modes, the decrypted plaintext is
written, so Wireshark can dissect the application protocol directly.

```json
"pcapdump": {
    "type": "pcapdump",
    "args": {
        "file": "capture.pcap",
        "truncate": false
    }
}
```

| Argument | Description |
|---|---|
| `file` | Path to the pcap file. Created if it doesn't exist. |
| `truncate` | `true` overwrites the file on startup; `false` (default) appends to it. |

*tlstap* doesn't see real packets, so the file contains synthesized IPv4/IPv6 + TCP
packets with the real endpoint addresses and ports and consistent sequence numbers.
Each chunk becomes one packet (split if it exceeds the maximum packet size), so packet
boundaries reflect socket reads, not what was on the wire. There are no handshake
(SYN/FIN) packets.

![pcapdump output in Wireshark](../img/pcapdump-wireshark.png)

If you want the encrypted traffic instead, capture on the network interface as usual
and use the `keylog` option of the [TLS configurations](../config.md#tls-server-configuration)
to let Wireshark decrypt it.
