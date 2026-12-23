// The page's side of the protocol against the vectors of docs/remote-shell-protocol.md, which
// the machine's side is held to as well: here, then in each browser. And its own rules.
import assert from 'node:assert/strict'
import { createCipheriv } from 'node:crypto'
import { after, before, describe, test } from 'node:test'
import { since } from '../site/page/clock.js'
import * as frames from '../site/page/frames.js'
import { makeOnceKey, readHello, sessionKeys } from '../site/page/protocol.js'
import { ENGINES, SITE, startBrowser } from './browser.mjs'
import { Machine, makePasskey } from './machine.mjs'
import { holdVectors, vectors } from './vectors.mjs'
import { Incoming, Outgoing, numbered, readMessage } from '../site/page/transport.js'

const bytes = (hex) => new Uint8Array(Buffer.from(hex, 'hex'))
const base64url = (hexed) => Buffer.from(hexed, 'hex').toString('base64url')
const second = (seconds) => ({ steady: seconds * 1000, day: seconds * 1000 })

for (const [name, fault] of Object.entries(await holdVectors((module) => import(`../site/page/${module}`), vectors))) test(name, () => assert.equal(fault, null))

for (const engine of ENGINES) {
  describe(engine, () => {
    let browser
    before(async () => { browser = await startBrowser(engine) })
    after(() => browser?.close())

    test('the page that is served holds the same vectors, on the cryptography of the browser', async () => {
      const page = await browser.newPage()
      await page.goto(SITE)
      const told = await page.evaluate(`(${holdVectors})((module) => import('/page/' + module), ${JSON.stringify(vectors)})`)
      assert.ok(Object.keys(told).length > 8)
      assert.deepEqual(told, Object.fromEntries(Object.keys(told).map((name) => [name, null])))
      assert.deepEqual(page.said, [])
      await page.context().close()
    })
  })
}

test('a machine whose key is written another way is refused, though the key is the same', async () => {
  const sent = []
  const machine = new Machine({ passkeys: [makePasskey()] })
  machine.page = { readyState: 1, send: (message) => sent.push(message) }
  const read = async (changed) => { machine.hello(changed()); return readHello(new Uint8Array(sent.pop()), machine.session) }
  const hybrid = (point) => { const other = Buffer.from(point); other[0] = 6 + (other[64] & 1); return other.toString('base64url') }
  // What makes the rule needed: here, the same key is read from both.
  assert.ok(await crypto.subtle.importKey('raw', Buffer.from(hybrid(machine.identity.point), 'base64url'), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']))

  assert.equal((await read(() => ({}))).name, 'web-1')
  await assert.rejects(read(() => ({ identity: hybrid(machine.identity.point) })), { message: 'key' })
  await assert.rejects(read(() => ({ once_key: hybrid(machine.once.generateKeys()) })), { message: 'key' })
  await assert.rejects(sessionKeys(await half(), hybrid(machine.identity.point), new Uint8Array(32)), { message: 'key' })
})

const { page_key: ours, once_key: theirs } = vectors.test_keys
const half = async () => crypto.subtle.importKey('jwk',
  { kty: 'EC', crv: 'P-256', d: base64url(ours.private), x: base64url(ours.public.slice(2, 66)), y: base64url(ours.public.slice(66)) }, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])

test('a frame whose padding is not zero is refused, whoever sealed it', async () => {
  const { theirs: key } = await sessionKeys(await half(), base64url(theirs.public), bytes(vectors.keys.salt))
  const sealed = (at) => {
    const plain = Buffer.alloc(128)
    plain.set([frames.OUTPUT, 0, 2, 104, 105])
    if (at) plain[at] = 1
    const iv = Buffer.alloc(12)
    iv[11] = 1
    const cipher = createCipheriv('aes-256-gcm', bytes(vectors.keys.machine_sends_with), iv)
    return Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()])
  }
  assert.equal(Buffer.from((await frames.open(key, 1n, sealed())).body).toString(), 'hi')
  for (const at of [5, 64, 127]) await assert.rejects(frames.open(key, 1n, sealed(at)), /not a frame/)
})

test('no secret key can be read out of WebCrypto', async () => {
  const once = await makeOnceKey()
  const keys = await sessionKeys(once.privateKey, base64url(theirs.public), bytes(vectors.keys.salt))
  assert.deepEqual([once.privateKey, keys.ours, keys.theirs].map(({ extractable }) => extractable), [false, false, false])
})

test('a frame that waited for the window leaves after the drop once, behind those sent again', () => {
  const outgoing = new Outgoing()
  const typed = (size) => outgoing.add(frames.TYPED, new Uint8Array(size), { at: second(0) })
  assert.deepEqual([typed(32_768).length, typed(32_000).length, typed(1000).length], [1, 1, 0])
  outgoing.drop()
  const { again, frames: next } = outgoing.acknowledged(1n)
  assert.deepEqual([again.map(({ number }) => number), next.map(({ number }) => number)], [[2n], [3n]])
})

test('what never left cannot be said held, even on a connection whose end is not known yet', () => {
  const outgoing = new Outgoing()
  const [frame] = outgoing.add(frames.STAY, new Uint8Array(0))
  frame.left = false
  assert.throws(() => outgoing.acknowledged(1n))
})

test('the longer of two clocks counts: one may stop in a sleep, the other may be changed', () => {
  const then = { steady: 5000, day: 1_000_000 }
  assert.equal(since(then, { steady: 6000, day: 1_181_000 }), 181_000)
  assert.equal(since(then, { steady: 186_000, day: 900_000 }), 181_000)
})

test('output is said held once drawn, half a window at once, and after a minute in any case', () => {
  const incoming = new Incoming()
  const arrives = (number, size, undrawn, at) => { assert.ok(incoming.isNext(BigInt(number))); incoming.keep(size, undrawn, second(at)) }
  arrives(1, 153, 0, 0)
  assert.equal(incoming.due({ at: second(0.01) }), null, 'a moment, for more to come')
  assert.equal(incoming.due({ at: second(0.05) }), 1n)
  assert.equal(incoming.due({ at: second(1) }), null, 'said once')
  arrives(2, 1000, 900, 1)
  arrives(3, 153, 0, 1)
  assert.equal(incoming.due({ at: second(2) }), null, 'the second is not drawn, and the third comes after it')
  incoming.drawn(899)
  assert.equal(incoming.due({ at: second(2) }), null)
  incoming.drawn(1)
  assert.equal(incoming.due({ at: second(2) }), 3n)
  for (let number = 4; number < 8; number++) { arrives(number, 32_793, 32_768, 3); incoming.drawn(32_768) }
  assert.equal(incoming.due({ at: second(3) }), 7n, 'half of what the machine may have on its way')
  arrives(8, 1000, 900, 4)
  arrives(9, 153, 0, 10)
  assert.equal(incoming.due({ at: second(63.9) }), null)
  assert.equal(incoming.due({ at: second(64) }), 9n, 'a hidden tab may draw nothing')
  arrives(10, 1000, 900, 66)
  incoming.drawn(900)
  assert.equal(incoming.due({ at: second(67) }), null, 'what is drawn at last is the eighth, not the tenth')
  assert.equal(incoming.due({ at: second(67), last: true }), 10n)
})

test('after a drop the page says what it received, and never less after that', () => {
  const incoming = new Incoming()
  assert.ok(incoming.isNext(1n))
  incoming.keep(1000, 900, second(0))
  assert.equal(incoming.resume(), 1n)
  incoming.drawn(900)
  assert.equal(incoming.due({ at: second(5) }), null)
  assert.ok(!incoming.isNext(1n), 'sent again, and already held')
  assert.ok(incoming.isNext(2n))
  incoming.keep(153, 0, second(6))
  assert.equal(incoming.due({ at: second(7) }), 2n)
})

test('a number is carried whole, however large', () => {
  const most = 2n ** 64n - 1n
  assert.deepEqual(readMessage(numbered(0x11, most), { resumed: true }), { acknowledged: most })
  assert.throws(() => new Outgoing().acknowledged(most))
})
