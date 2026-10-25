# match-replace

Applies regular-expression replacements to every chunk.

```json
"match-replace-demo": {
    "type": "match-replace",
    "direction": "up",
    "args": {
        "replacements": [
            {"one": "1"},
            {"delete[0-9]*": ""}
        ]
    }
}
```

`replacements` is an ordered list. Each entry is an object with exactly one
`"regex": "replacement"` pair. The replacements are applied one after another, each
to the output of the previous one. With the configuration above, `deleteonetwo` becomes
`delete1two` and then `two`.

- Regexes use [Go syntax](https://pkg.go.dev/regexp/syntax) and are matched against raw
  bytes.
- The replacement may refer to capture groups with `$1`, `${name}`, etc.
  (see [`Regexp.ReplaceAll`](https://pkg.go.dev/regexp#Regexp.ReplaceAll)); write `$$`
  for a literal `$`.
- Use `direction` (`up`/`down`) to limit the replacements to one direction.

**Matching is done per chunk.** A match that is split across two socket reads is not
found. For reliable rewriting of message-based protocols, use [tamper](tamper.md)
scripts with a framer script instead.
