// PostgreSQL frontend/backend protocol (v3) framer — one frame per protocol message.
//
// Most messages are a 1-byte type, a uint32 big-endian length (counting itself but not
// the type byte) and a body. The exceptions are the client's first messages, which have
// no type byte (SSLRequest, GSSENCRequest, CancelRequest, StartupMessage), and the
// server's 1-byte answer to an SSLRequest/GSSENCRequest ('S'/'G' = go ahead with
// TLS/GSSAPI, 'N' = no). With detecttls, the TLS handshake that follows an 'S' isn't part
// of the captured stream, so the decrypted messages continue right after it.
//
// Message type letters mean different things per direction (e.g. 'D' is Describe from the
// client but DataRow from the server), and a client 'p' message is a password, SASL
// initial response or SASL response depending on the server's last authentication
// request — so both directions share one state. meta.kind is the message name; DataRow
// frames also get the column names of the preceding RowDescription in meta.columns, since
// a dissector has no state across frames.

const SSL_REQUEST_CODE = 80877103
const GSSENC_REQUEST_CODE = 80877104
const CANCEL_REQUEST_CODE = 80877102
const MAX_MESSAGE_LENGTH = 1 << 30

const FRONTEND = {
    B: 'Bind', C: 'Close', d: 'CopyData', c: 'CopyDone', f: 'CopyFail', D: 'Describe',
    E: 'Execute', H: 'Flush', F: 'FunctionCall', P: 'Parse', p: 'PasswordMessage',
    Q: 'Query', S: 'Sync', X: 'Terminate',
}

const BACKEND = {
    R: 'Authentication', K: 'BackendKeyData', 2: 'BindComplete', 3: 'CloseComplete',
    C: 'CommandComplete', d: 'CopyData', c: 'CopyDone', G: 'CopyInResponse',
    H: 'CopyOutResponse', W: 'CopyBothResponse', D: 'DataRow', I: 'EmptyQueryResponse',
    E: 'ErrorResponse', V: 'FunctionCallResponse', v: 'NegotiateProtocolVersion',
    n: 'NoData', N: 'NoticeResponse', A: 'NotificationResponse', t: 'ParameterDescription',
    S: 'ParameterStatus', 1: 'ParseComplete', s: 'PortalSuspended', Z: 'ReadyForQuery',
    T: 'RowDescription',
}

const AUTH_SASL = 10
const AUTH_SASL_CONTINUE = 11

const AUTH_KINDS = {
    0: 'AuthenticationOk', 2: 'AuthenticationKerberosV5', 3: 'AuthenticationCleartextPassword',
    5: 'AuthenticationMD5Password', 7: 'AuthenticationGSS', 8: 'AuthenticationGSSContinue',
    9: 'AuthenticationSSPI', 10: 'AuthenticationSASL', 11: 'AuthenticationSASLContinue',
    12: 'AuthenticationSASLFinal',
}

function u32(buf, pos) {
    return framer.number.decodeU32be(buf.subarray(pos, pos + 4))
}

function rowDescriptionNames(body) {
    const names = []
    const count = framer.number.decodeU16be(body.subarray(0, 2))
    const decoder = new TextDecoder()
    let pos = 2
    for (let i = 0; i < count && pos < body.length; i++) {
        const end = body.indexOf(0, pos)
        if (end < 0) break
        names.push(decoder.decode(body.subarray(pos, end)))
        pos = end + 1 + 18 // table OID, column number, type OID, type size, modifier, format
    }
    return names
}

function frame(state, chunk) {
    const st = state || { c2s: { startup: true }, s2c: {}, pendingNegotiation: false }
    const sub = st[chunk.direction]
    const carry = sub.carry || new Uint8Array(0)

    const buf = new Uint8Array(carry.length + chunk.data.length)
    buf.set(carry, 0)
    buf.set(chunk.data, carry.length)
    const bufBaseOffset = chunk.offset - carry.length

    const frames = []
    const emit = (pos, length, meta) => frames.push({ ranges: [{ offset: bufBaseOffset + pos, length }], meta })

    let pos = 0
    while (pos < buf.length) {
        if (chunk.direction === 'c2s' && sub.startup) {
            if (buf.length - pos < 8) break
            const length = u32(buf, pos)
            if (length < 8 || length > 10000) {
                throw new Error(`implausible startup message length ${length} at offset ${bufBaseOffset + pos} (bytes ${framer.encode.hex(buf.subarray(pos, pos + 8))}) — not PostgreSQL?`)
            }
            if (buf.length - pos < length) break

            const code = u32(buf, pos + 4)
            let kind = 'StartupMessage'
            if (code === SSL_REQUEST_CODE) kind = 'SSLRequest'
            else if (code === GSSENC_REQUEST_CODE) kind = 'GSSENCRequest'
            else if (code === CANCEL_REQUEST_CODE) kind = 'CancelRequest'

            if (kind === 'SSLRequest' || kind === 'GSSENCRequest') st.pendingNegotiation = true
            if (kind === 'StartupMessage') sub.startup = false
            emit(pos, length, { kind })
            pos += length
            continue
        }

        if (chunk.direction === 's2c' && st.pendingNegotiation) {
            const answer = String.fromCharCode(buf[pos])
            st.pendingNegotiation = false
            emit(pos, 1, { kind: 'EncryptionResponse', accepted: answer !== 'N' })
            pos += 1
            continue
        }

        if (buf.length - pos < 5) break
        const type = String.fromCharCode(buf[pos])
        const length = u32(buf, pos + 1)
        if (length < 4 || length > MAX_MESSAGE_LENGTH) {
            throw new Error(`implausible message length ${length} at offset ${bufBaseOffset + pos} (bytes ${framer.encode.hex(buf.subarray(pos, pos + 5))}) — probably misaligned`)
        }
        if (buf.length - pos < 1 + length) break

        const body = buf.subarray(pos + 5, pos + 1 + length)
        const meta = { type }
        if (chunk.direction === 'c2s') {
            meta.kind = FRONTEND[type] ?? `Unknown(${type})`
            if (type === 'p' && st.auth === AUTH_SASL) meta.kind = 'SASLInitialResponse'
            if (type === 'p' && st.auth === AUTH_SASL_CONTINUE) meta.kind = 'SASLResponse'
        } else {
            meta.kind = BACKEND[type] ?? `Unknown(${type})`
            if (type === 'R' && body.length >= 4) {
                st.auth = u32(body, 0)
                meta.kind = AUTH_KINDS[st.auth] ?? meta.kind
            }
            if (type === 'T') st.columns = rowDescriptionNames(body)
            if (type === 'D' && st.columns) meta.columns = st.columns
        }

        emit(pos, 1 + length, meta)
        pos += 1 + length
    }

    sub.carry = buf.slice(pos)
    return { frames, state: st }
}
