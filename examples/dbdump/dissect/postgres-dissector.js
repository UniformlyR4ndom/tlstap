// PostgreSQL frontend/backend protocol (v3) dissector — pairs with
// examples/dbdump/framer/postgres-framer.js, which tags every frame with meta.kind (the
// message name; message type letters alone are ambiguous across directions) and gives
// DataRow frames the column names of the preceding RowDescription in meta.columns.
//
// Numeric fields show their decoded value in the label ("Length: 54") and their raw bytes
// as the value; text fields show the text itself. Every field is clickable.

const TYPE_NAMES = {
    16: 'bool', 17: 'bytea', 18: 'char', 19: 'name', 20: 'int8', 21: 'int2', 23: 'int4',
    25: 'text', 26: 'oid', 114: 'json', 700: 'float4', 701: 'float8', 1042: 'bpchar',
    1043: 'varchar', 1082: 'date', 1083: 'time', 1114: 'timestamp', 1184: 'timestamptz',
    1700: 'numeric', 2950: 'uuid', 3802: 'jsonb',
}

const NOTICE_FIELDS = {
    S: 'Severity', V: 'Severity (non-localized)', C: 'SQLSTATE', M: 'Message', D: 'Detail',
    H: 'Hint', P: 'Position', p: 'Internal position', q: 'Internal query', W: 'Where',
    s: 'Schema', t: 'Table', c: 'Column', d: 'Data type', n: 'Constraint', F: 'File',
    L: 'Line', R: 'Routine',
}

const TRANSACTION_STATUS = { I: 'idle', T: 'in transaction', E: 'failed transaction' }
const UNTYPED = new Set(['SSLRequest', 'GSSENCRequest', 'CancelRequest', 'StartupMessage'])
const decoder = new TextDecoder()

function i16(bytes, pos) { return dissector.number.decodeI16be(bytes.subarray(pos, pos + 2)) }
function i32(bytes, pos) { return dissector.number.decodeI32be(bytes.subarray(pos, pos + 4)) }
function u32(bytes, pos) { return dissector.number.decodeU32be(bytes.subarray(pos, pos + 4)) }

function num(label, offset, length, value) {
    return { label: `${label}: ${value}`, offset, length, 'display-hint': 'hex' }
}

function text(label, offset, length) {
    return { label, offset, length, 'display-hint': 'ascii' }
}

// Reads a NUL-terminated string at pos; the node covers the string without its terminator.
function cstring(bytes, pos, label) {
    let end = bytes.indexOf(0, pos)
    if (end < 0) end = bytes.length
    return { value: decoder.decode(bytes.subarray(pos, end)), node: text(label, pos, end - pos), next: end + 1 }
}

function typeName(oid) {
    return TYPE_NAMES[oid] ?? `oid ${oid}`
}

function dissectStartup(bytes, kind) {
    const nodes = [num('Length', 0, 4, u32(bytes, 0))]
    if (kind === 'SSLRequest' || kind === 'GSSENCRequest') {
        nodes.push(num('Request code', 4, 4, `${u32(bytes, 4)} (${kind})`))
        return nodes
    }
    if (kind === 'CancelRequest') {
        nodes.push(num('Request code', 4, 4, u32(bytes, 4)))
        nodes.push(num('Process ID', 8, 4, u32(bytes, 8)))
        if (bytes.length > 12) nodes.push({ label: 'Secret key', offset: 12, length: bytes.length - 12, 'display-hint': 'hex' })
        return nodes
    }

    const version = u32(bytes, 4)
    nodes.push(num('Protocol version', 4, 4, `${version >>> 16}.${version & 0xffff}`))
    const params = []
    let pos = 8
    while (pos < bytes.length && bytes[pos] !== 0) {
        const name = cstring(bytes, pos, 'Name')
        const value = cstring(bytes, name.next, 'Value')
        params.push({ label: `${name.value}: ${value.value}`, offset: pos, length: value.next - 1 - pos, 'display-hint': 'ascii' })
        pos = value.next
    }
    nodes.push({ label: `Parameters (${params.length})`, sub: params })
    return nodes
}

function dissectAuthentication(body, base) {
    const code = u32(body, 0)
    const nodes = [num('Authentication code', base, 4, code)]
    if (code === 5) nodes.push({ label: 'Salt', offset: base + 4, length: 4, 'display-hint': 'hex' })
    if (code === 10) {
        const mechanisms = []
        let pos = 4
        while (pos < body.length && body[pos] !== 0) {
            const m = cstring(body, pos, '')
            mechanisms.push(text(m.value, base + pos, m.next - 1 - pos))
            pos = m.next
        }
        nodes.push({ label: `Mechanisms (${mechanisms.length})`, sub: mechanisms })
    }
    if (code === 8 || code === 11 || code === 12) {
        nodes.push(text(code === 12 ? 'SASL outcome' : 'SASL challenge', base + 4, body.length - 4))
    }
    return nodes
}

function dissectRowDescription(body, base) {
    const count = i16(body, 0)
    const nodes = [num('Field count', base, 2, count)]
    let pos = 2
    for (let i = 0; i < count && pos < body.length; i++) {
        const name = cstring(body, pos, 'Name')
        let p = name.next
        const typeOid = u32(body, p + 6)
        nodes.push({
            label: `${name.value} (${typeName(typeOid)})`,
            sub: [
                { ...name.node, offset: base + pos },
                num('Table OID', base + p, 4, u32(body, p)),
                num('Column number', base + p + 4, 2, i16(body, p + 4)),
                num('Type OID', base + p + 6, 4, `${typeOid} (${typeName(typeOid)})`),
                num('Type size', base + p + 10, 2, i16(body, p + 10)),
                num('Type modifier', base + p + 12, 4, i32(body, p + 12)),
                num('Format', base + p + 16, 2, i16(body, p + 16) === 0 ? 'text' : 'binary'),
            ],
        })
        pos = p + 18
    }
    return nodes
}

function dissectDataRow(body, base, columns) {
    const count = i16(body, 0)
    const nodes = [num('Column count', base, 2, count)]
    let pos = 2
    for (let i = 0; i < count && pos + 4 <= body.length; i++) {
        const label = columns?.[i] ?? `Column ${i + 1}`
        const length = i32(body, pos)
        if (length < 0) {
            nodes.push({ label, content: 'NULL' })
            pos += 4
            continue
        }
        nodes.push(text(label, base + pos + 4, length))
        pos += 4 + length
    }
    return nodes
}

function dissectNotice(body, base) {
    const nodes = []
    let pos = 0
    while (pos < body.length && body[pos] !== 0) {
        const code = String.fromCharCode(body[pos])
        const value = cstring(body, pos + 1, NOTICE_FIELDS[code] ?? `Field ${code}`)
        nodes.push({ ...value.node, offset: base + pos + 1 })
        pos = value.next
    }
    return nodes
}

// Generic dissection of a sequence of NUL-terminated strings, labelled in order.
function cstrings(body, base, labels) {
    const nodes = []
    let pos = 0
    for (const label of labels) {
        if (pos >= body.length) break
        const s = cstring(body, pos, label)
        nodes.push({ ...s.node, offset: base + pos })
        pos = s.next
    }
    return { nodes, next: pos }
}

function dissectBody(kind, body, base, meta) {
    switch (kind) {
    case 'Query':
        return [text('SQL', base, Math.max(0, body.length - 1))]
    case 'AuthenticationOk': case 'AuthenticationKerberosV5': case 'AuthenticationCleartextPassword':
    case 'AuthenticationMD5Password': case 'AuthenticationGSS': case 'AuthenticationGSSContinue':
    case 'AuthenticationSSPI': case 'AuthenticationSASL': case 'AuthenticationSASLContinue':
    case 'AuthenticationSASLFinal':
        return dissectAuthentication(body, base)
    case 'SASLInitialResponse': {
        const mechanism = cstring(body, 0, 'Mechanism')
        const length = i32(body, mechanism.next)
        const nodes = [{ ...mechanism.node, offset: base }, num('Response length', base + mechanism.next, 4, length)]
        if (length > 0) nodes.push(text('Client first message', base + mechanism.next + 4, length))
        return nodes
    }
    case 'SASLResponse':
        return [text('Client final message', base, body.length)]
    case 'PasswordMessage':
        return [text('Password', base, Math.max(0, body.length - 1))]
    case 'ParameterStatus':
        return cstrings(body, base, ['Name', 'Value']).nodes
    case 'BackendKeyData':
        return [num('Process ID', base, 4, u32(body, 0)), { label: 'Secret key', offset: base + 4, length: body.length - 4, 'display-hint': 'hex' }]
    case 'ReadyForQuery': {
        const status = String.fromCharCode(body[0])
        return [num('Transaction status', base, 1, `${status} (${TRANSACTION_STATUS[status] ?? 'unknown'})`)]
    }
    case 'RowDescription':
        return dissectRowDescription(body, base)
    case 'DataRow':
        return dissectDataRow(body, base, meta?.columns)
    case 'CommandComplete':
        return cstrings(body, base, ['Command tag']).nodes
    case 'ErrorResponse': case 'NoticeResponse':
        return dissectNotice(body, base)
    case 'NotificationResponse':
        return [num('Process ID', base, 4, u32(body, 0)), ...cstrings(body.subarray(4), base + 4, ['Channel', 'Payload']).nodes]
    case 'Parse': {
        const { nodes, next } = cstrings(body, base, ['Statement', 'SQL'])
        const count = i16(body, next)
        nodes.push(num('Parameter types', base + next, 2, count))
        for (let i = 0; i < count; i++) {
            const oid = u32(body, next + 2 + 4 * i)
            nodes.push(num(`  $${i + 1}`, base + next + 2 + 4 * i, 4, typeName(oid)))
        }
        return nodes
    }
    case 'Bind': {
        const { nodes, next } = cstrings(body, base, ['Portal', 'Statement'])
        let pos = next
        const formats = i16(body, pos)
        nodes.push(num('Parameter format codes', base + pos, 2, formats))
        pos += 2 + 2 * formats
        const params = i16(body, pos)
        nodes.push(num('Parameter count', base + pos, 2, params))
        pos += 2
        for (let i = 0; i < params; i++) {
            const length = i32(body, pos)
            if (length < 0) {
                nodes.push({ label: `$${i + 1}`, content: 'NULL' })
                pos += 4
            } else {
                nodes.push(text(`$${i + 1}`, base + pos + 4, length))
                pos += 4 + length
            }
        }
        return nodes
    }
    case 'Describe': case 'Close': {
        const target = String.fromCharCode(body[0])
        return [num('Target', base, 1, target === 'S' ? 'statement' : 'portal'), ...cstrings(body.subarray(1), base + 1, ['Name']).nodes]
    }
    case 'Execute': {
        const { nodes, next } = cstrings(body, base, ['Portal'])
        nodes.push(num('Max rows', base + next, 4, i32(body, next)))
        return nodes
    }
    case 'ParameterDescription': {
        const count = i16(body, 0)
        const nodes = [num('Parameter count', base, 2, count)]
        for (let i = 0; i < count; i++) nodes.push(num(`$${i + 1}`, base + 2 + 4 * i, 4, typeName(u32(body, 2 + 4 * i))))
        return nodes
    }
    default:
        return body.length > 0 ? [{ label: 'Body', offset: base, length: body.length, 'display-hint': 'hexdump' }] : []
    }
}

function dissect(bytes, frame) {
    const kind = frame.kind ?? frame.meta?.kind
    if (kind === 'EncryptionResponse') {
        const answer = String.fromCharCode(bytes[0])
        const meaning = { S: 'TLS accepted', G: 'GSSAPI encryption accepted', N: 'refused' }[answer] ?? 'unknown'
        return [{ label: 'Message: EncryptionResponse', sub: [num('Response', 0, 1, `${answer} (${meaning})`)] }]
    }
    if (UNTYPED.has(kind)) {
        return [{ label: `Message: ${kind}`, sub: dissectStartup(bytes, kind) }]
    }
    if (bytes.length < 5) {
        return [{ label: 'Message', content: `truncated (${bytes.length} byte(s) loaded)` }]
    }

    const type = String.fromCharCode(bytes[0])
    const length = u32(bytes, 1)
    const body = bytes.subarray(5, 1 + length)
    return [{
        label: `Message: ${kind ?? type}`,
        sub: [
            num('Type', 0, 1, `'${type}'`),
            num('Length', 1, 4, length),
            ...dissectBody(kind, body, 5, frame.meta),
        ],
    }]
}
