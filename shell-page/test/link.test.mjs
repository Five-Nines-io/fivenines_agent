import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto'
import { readLink } from '../site/page/link.js'
import { fingerprint, keyLine, rawSignature } from '../site/page/keys.js'

const link = (kind, carried) => readLink(`#${kind}=${Buffer.from(typeof carried === 'string' ? carried : JSON.stringify(carried)).toString('base64url')}`)
const spki = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'der' })
const key = spki.subarray(-65).toString('base64url')
const credential = 'AAECAwQFBgcICQoLDA0ODw'

test('a link says what its shape allows, and nothing else', () => {
  assert.deepEqual(link('new', { state: 'abc-1', email: 'marc@lark.example', organization: 'Larkfield', label: 'marc', locale: 'fr', extra: 1 }),
    { kind: 'new', locale: 'fr', state: 'abc-1', email: 'marc@lark.example', organization: 'Larkfield', label: 'marc', machine: null, fresh: false })
  assert.deepEqual(link('show', { credential, key, label: 'marc', device: 'x', email: 'x' }), { kind: 'show', locale: undefined, credential, key, label: 'marc', machine: null, fresh: false })
  // Only the app's own `true` opens the card on a new machine.
  assert.deepEqual([true, 'true', 1, undefined].map((fresh) => [link('show', { credential, key, label: 'marc', fresh }).fresh, link('new', { state: 'x', fresh }).fresh]), [[true, true], ...Array(3).fill([false, false])])
  assert.deepEqual(link('saved', { credential }), { kind: 'saved', locale: undefined, credential })
  assert.deepEqual(link('refused', { credential, code: 'label_taken', state: 'x' }), { kind: 'refused', locale: undefined, credential, code: 'label_taken', state: 'x' })
})

test('the instance the person comes from is an id, or is not there: the rest of the link still counts', () => {
  const machine = '6f1c2f5e-0b7a-4b0e-9d58-2f3a4c5d6e7f'
  for (const [kind, carried] of [['new', { state: 'x' }], ['show', { credential, key, label: 'marc' }]]) {
    assert.equal(link(kind, { ...carried, machine }).machine, machine)
    for (const bad of [undefined, null, 7, '', [machine], { id: machine }, `${machine}\n`, `${machine}/../../keys`, machine.toUpperCase(), 'https://attacker.example/']) {
      assert.equal(link(kind, { ...carried, machine: bad }).machine, null, String(bad))
    }
  }
})

test('a language that is not a word is none', () => {
  for (const locale of [{ toString: 1 }, ['fr'], 1, null]) assert.equal(link('saved', { credential, locale }).locale, undefined)
})

test('what only informs is cleaned and cut', () => {
  const { email, organization, label } = link('new', { state: 'x', email: 'a\u202eb\u200b\n@x', organization: '\u0000' + 'e\u0301'.repeat(200), label: "marc'; id #" })
  assert.deepEqual([email, organization, label], ['ab@x', 'e\u0301'.repeat(50), ''])
  assert.deepEqual([link('new', { state: 'x' }).email, link('new', { state: 'x', organization: { a: 1 } }).organization], ['', ''])
})

test('a link of another shape is no link', () => {
  const point = Buffer.from(key, 'base64url')
  const wrong = {
    'no such kind': readLink('#toString=e30'), 'not base64url': readLink('#new=<img>'), 'no value': readLink('#new='), 'nothing': readLink(''),
    'not JSON': link('new', '{'), 'not UTF-8': readLink('#new=_w'), 'null': link('new', 'null'), 'no state': link('new', { email: 'x' }), 'a state with a space': link('new', { state: 'a b' }),
    'too long': link('new', { state: 'x', email: 'x'.repeat(20000) }), 'another spelling of the credential': link('saved', { credential: 'AAECAwQFBgcICQoLDA0ODx' }),
    'a credential of no length': link('saved', { credential: '' }), 'a quote in the name': link('show', { credential, key, label: "marc'" }),
    'a line feed after the name': link('show', { credential, key, label: 'marc\n' }), 'a name of 25 characters': link('show', { credential, key, label: 'm'.repeat(25) }),
    'a name that starts with a hyphen': link('show', { credential, key, label: '-marc' }), 'a list for a name': link('show', { credential, key, label: ['marc'] }),
    'a point a byte short': link('show', { credential, key: point.subarray(1).toString('base64url'), label: 'marc' }),
    'a compressed point': link('show', { credential, key: Buffer.from([2, ...point.subarray(1)]).toString('base64url'), label: 'marc' })
  }
  for (const [name, read] of Object.entries(wrong)) assert.equal(read, null, name)
})

test('the line root adds is built from a key and a name, or not at all', async () => {
  assert.equal(keyLine({ key, label: 'marc' }), `p256:${spki.subarray(-65).toString('base64')} marc`)
  for (const label of ["marc'; id #", 'marc ', '', 'Marc', undefined]) assert.throws(() => keyLine({ key, label }), TypeError)
  assert.throws(() => keyLine({ key: `${key}'`, label: 'marc' }), TypeError)
  assert.equal(await fingerprint(key), `SHA256:${createHash('sha256').update(spki.subarray(-65)).digest('base64url')}`)
})

test('a signature is read whatever the size of its two numbers', () => {
  // DER writes a number without its leading zeros, and with one when its first bit is set.
  const numbers = { 33: 'ff'.repeat(32), 32: '7f'.repeat(32), 31: `00${'7f'.repeat(31)}`, 30: `0000${'11'.repeat(30)}`, 1: '01'.padStart(64, '0') }
  const der = (hex) => {
    const digits = hex.replace(/^(00)+/, '')
    const bytes = Buffer.from(parseInt(digits.slice(0, 2), 16) > 127 ? `00${digits}` : digits, 'hex')
    return [2, bytes.length, ...bytes]
  }
  for (const [size, r] of Object.entries(numbers)) {
    assert.equal(der(r)[1], Number(size))
    for (const s of Object.values(numbers)) {
      const both = [...der(r), ...der(s)]
      assert.equal(Buffer.from(rawSignature(new Uint8Array([0x30, both.length, ...both]))).toString('hex'), r + s)
    }
  }
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const raw = rawSignature(new Uint8Array(sign('sha256', Buffer.from('x'), privateKey)))
  assert.ok(verify('sha256', Buffer.from('x'), { key: publicKey, dsaEncoding: 'ieee-p1363' }, raw))
})
