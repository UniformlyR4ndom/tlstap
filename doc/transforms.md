# Transform operations

The same set of operations is available in the web UI's
[Transform panel](web-ui.md#transform) and to all scripts:

- `tamper.transform.*` in [interception scripts](interceptor/tamper.md#scripts)
- `framer.transform.*` in [framer scripts](interceptor/dbdump.md#framer-scripts) (dbdump
  and tamper)
- `dissector.transform.*` in [dissector scripts](interceptor/dbdump.md#dissector-scripts)

This page lists every operation with its script function and parameters.

## Calling an operation from a script

```js
const out = framer.transform.<category>.<function>(bytes, params)
```

- `bytes` is a `Uint8Array`; the result is a new `Uint8Array`. Text-producing operations
  (hex, base64, numbers as decimal) return the text's UTF-8 bytes; use
  `new TextDecoder().decode(out)` or the simpler `encode`/`decode` helpers (see
  [Related helpers](#related-helpers)).
- Invalid input or parameters throw an `Error` with a readable message.
- `params` is optional. A parameter you leave out takes the default listed below, the
  same value a new step in the Transform panel starts with. Keys, IVs and nonces have no
  usable default and must always be given.
- Function names are the operation IDs in camelCase (`hmac-sha256` becomes
  `hmacSha256`). Exceptions: `3des-encrypt`/`3des-decrypt` are `tripleDesEncrypt`/
  `tripleDesDecrypt`, and XOR, which is its own inverse, has a single function
  `xorCrypt`.
- All operations are synchronous in framer and dissector scripts and inside tamper
  hooks. At the top level of a tamper script, before it has finished starting, they
  return a `Promise`.

```js
framer.transform.basic.hexEncode(bytes)                    // '48 69' (separator ' ')
framer.transform.basic.hexEncode(bytes, { separator: '' }) // '4869'
```

## Basic

| Operation | Function | Parameters |
|---|---|---|
| Hex encode / decode | `basic.hexEncode`, `basic.hexDecode` | `prefix`, `separator` |
| Base64 encode / decode | `basic.base64Encode`, `basic.base64Decode` | `urlSafe` |
| Octal encode / decode | `basic.octalEncode`, `basic.octalDecode` | none |
| Base-N encode / decode | `basic.basenEncode`, `basic.basenDecode` | `base` |

| Parameter | Values | Default |
|---|---|---|
| `prefix` | `''`, `'0x'` or `'\\x'` (a literal `\x`), written before every byte | `''` |
| `separator` | Any string, written between bytes | `' '` |
| `urlSafe` | `true`: URL-safe alphabet (`-`, `_`) without `=` padding | `false` |
| `base` | 2 to 64; digits are `A-Z`, `a-z`, `0-9`, `+`, `/`, in that order | `64` |

- Hex decode removes the given prefix and separator, ignores whitespace, and needs an
  even number of hex digits.
- Octal is 3 digits per byte, separated by spaces.
- Base-N treats the whole input as one big number. Leading zero bytes become leading
  `A` digits (as in Base58), so they survive a round trip.

## Numeric

Convert between fixed-width integers and their **decimal text**:

| Operation | Function | Parameters |
|---|---|---|
| Decode `<type>` | `numeric.decnum<Type>`, e.g. `numeric.decnumU32be` | none |
| Encode `<type>` | `numeric.encnum<Type>`, e.g. `numeric.encnumI16le` | none |

`<type>` is one of `i8`, `u8`, and `i16`, `u16`, `i32`, `u32`, `i64`, `u64`, each with
`be` (big endian) or `le` (little endian). Decode needs exactly the type's size in bytes
and returns the number as decimal text; encode takes decimal text and checks the range.

In scripts, `<runtime>.number.*` is usually more convenient: it works with real numbers
(`bigint` for 64-bit types) instead of text:

```js
const length = framer.number.decodeU32be(bytes.subarray(0, 4))   // -> number
const header = framer.number.encodeU16le(513)                    // -> Uint8Array [0x01, 0x02]
```

## Compression

| Operation | Function | Parameters |
|---|---|---|
| Gzip | `compression.gzipCompress`, `compression.gzipDecompress` | none |
| Deflate (raw DEFLATE, no header) | `compression.deflateCompress`, `compression.deflateDecompress` | none |
| Zlib (DEFLATE with zlib header) | `compression.zlibCompress`, `compression.zlibDecompress` | none |
| Zip | `compression.zipCompress` | `filename` |
| Zip | `compression.zipDecompress` | `entry` |

| Parameter | Values | Default |
|---|---|---|
| `filename` | Name of the single file in the created archive | `'data.bin'` |
| `entry` | Name of the file to extract; `''` extracts the only file and fails if there are several | `''` |

## Checksum

| Operation | Function | Parameters |
|---|---|---|
| CRC-16 | `checksum.crc16` | `variant`, and for `custom`: `poly`, `init`, `xorout`, `refin`, `refout` |
| CRC-32 | `checksum.crc32` | as for CRC-16 |
| Adler-32 | `checksum.adler32` | none |

The result is the checksum as big-endian bytes (2 bytes for CRC-16, 4 for CRC-32 and
Adler-32).

| `variant` | CRC-16 | CRC-32 |
|---|---|---|
| Presets | `'ccitt-false'` (default), `'arc'`, `'modbus'`, `'xmodem'`, `'kermit'`, `'usb'` | `'crc32'` (default), `'crc32c'`, `'bzip2'`, `'mpeg2'` |
| Own parameters | `'custom'` | `'custom'` |

With `variant: 'custom'`, set the CRC parameters yourself:

| Parameter | Values |
|---|---|
| `poly`, `init`, `xorout` | Polynomial, initial value and final XOR as strings: `'0x1021'`, decimal `'4129'` or bare hex `'1021'` |
| `refin`, `refout` | Booleans: reflect input bytes / the result |

```js
const crc = framer.transform.checksum.crc32(bytes, { variant: 'crc32c' })
```

## Encryption

Keys, IVs and nonces are **hex strings** (`'00112233...'`, optionally with a `0x` prefix
and whitespace).

| Operation | Function | Parameters |
|---|---|---|
| AES | `encryption.aesEncrypt`, `encryption.aesDecrypt` | `mode`, `key`, and depending on the mode: `iv`, `nonce`, `padding`, `aad` |
| DES | `encryption.desEncrypt`, `encryption.desDecrypt` | `mode`, `key`, `iv` (except ECB), `padding` (CBC/ECB) |
| 3DES | `encryption.tripleDesEncrypt`, `encryption.tripleDesDecrypt` | as for DES |
| RC4 | `encryption.rc4Encrypt`, `encryption.rc4Decrypt` | `key` |
| Salsa20 | `encryption.salsa20Encrypt`, `encryption.salsa20Decrypt` | `key`, `nonce` |
| ChaCha20 | `encryption.chacha20Encrypt`, `encryption.chacha20Decrypt` | `key`, `nonce` |
| XOR | `encryption.xorCrypt` | `key` (repeated over the input) |

Modes and the parameters they use:

| `mode` | AES | DES / 3DES | Uses |
|---|---|---|---|
| `'cbc'` (default) | yes | yes | `iv`, `padding` |
| `'ecb'` | yes | yes | `padding` |
| `'ctr'` | yes | yes | `iv` |
| `'cfb'` | yes | yes | `iv` |
| `'ofb'` | yes | yes | `iv` |
| `'gcm'` | yes | no | `nonce`, `aad` |

- `padding`: `'pkcs7'` (default) or `'none'`. Only used by CBC and ECB; with `'none'`,
  the input must be a multiple of the block size.
- `aad` (GCM only): additional authenticated data, hex, may be empty.
- AES-GCM appends the 16-byte authentication tag to the ciphertext, and decryption
  expects it there. A wrong key, nonce, AAD or tag fails with
  *"AES-GCM authentication failed"*.

Lengths in bytes:

| Cipher | `key` | `iv` | `nonce` |
|---|---|---|---|
| AES | 16, 24 or 32 | 16 | GCM: any, usually 12 |
| DES | 8 | 8 | |
| 3DES | 16 or 24 | 8 | |
| RC4 | any | | |
| Salsa20 | 16 or 32 | | 8 |
| ChaCha20 (RFC 8439) | 32 | | 12 |
| XOR | any | | |

```js
const plain = tamper.transform.encryption.aesDecrypt(bytes, {
    mode: 'gcm', key: sessionKeyHex, nonce: nonceHex, aad: '',
})
```

## MAC

| Operation | Function | Parameters |
|---|---|---|
| HMAC-MD5, -SHA1, -SHA224, -SHA256, -SHA384, -SHA512 | `mac.hmacMd5`, `mac.hmacSha1`, `mac.hmacSha224`, `mac.hmacSha256`, `mac.hmacSha384`, `mac.hmacSha512` | `key` (hex string, any length) |

## Hash

| Operation | Function | Parameters |
|---|---|---|
| MD2, MD4, MD5 | `hash.md2`, `hash.md4`, `hash.md5` | none |
| SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 | `hash.sha1`, `hash.sha224`, `hash.sha256`, `hash.sha384`, `hash.sha512` | none |
| NTLM | `hash.ntlm` | none; MD4 of the input text (read as UTF-8) encoded as UTF-16LE |
| Whirlpool | `hash.whirlpool` | none |

## Related helpers

Every script runtime also has these helpers next to `transform`
(`tamper.*`, `framer.*`, `dissector.*`). They return strings instead of bytes, and
`encode.hex`/`decode.hex` default to no separator, so `encode.hex(bytes)` gives plain
`'4869'`.

```js
encode.hex(bytes, { prefix, separator }?)   // -> string; both options default to ''
encode.base64(bytes, { urlSafe }?)          // -> string
encode.hexdump(bytes, baseOffset?)          // -> xxd-style text
decode.hex(text, { prefix, separator }?)    // -> Uint8Array
decode.base64(text, { urlSafe }?)           // -> Uint8Array
decode.hexdump(text)                        // -> Uint8Array
number.decode<Type>(bytes)                  // -> number, or bigint for 64-bit types
number.encode<Type>(value)                  // -> Uint8Array
```

`<Type>` for `number` is as in [Numeric](#numeric), capitalized: `U32be`, `I16le`,
`U64be`, ...
