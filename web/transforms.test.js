import { test } from 'node:test'
import assert from 'node:assert/strict'
import { runOperation } from './transforms.js'

const enc = new TextEncoder()
const dec = new TextDecoder()

function toHex(bytes) {
    return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
}

test('runOperation: omitted params take their defaults', () => {
    assert.equal(dec.decode(runOperation('hex-encode', enc.encode('Hi'))), '48 69')
    assert.equal(toHex(runOperation('crc32', enc.encode('123456789'), {})), 'cbf43926')
})

test('runOperation: given params override the defaults', () => {
    const out = runOperation('hex-encode', enc.encode('Hi'), { prefix: '0x', separator: ',' })
    assert.equal(dec.decode(out), '0x48,0x69')
    assert.equal(toHex(runOperation('crc32', enc.encode('123456789'), { variant: 'crc32c' })), 'e3069283')
})

test('runOperation: operations without params', () => {
    assert.equal(toHex(runOperation('md5', enc.encode(''))), 'd41d8cd98f00b204e9800998ecf8427e')
})

test('runOperation: a required param without a default still fails clearly', () => {
    assert.throws(() => runOperation('hmac-sha256', enc.encode('x')), /Key must not be empty/)
})
