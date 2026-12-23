// The page's side of the protocol against the vectors of docs/remote-shell-protocol.md, which
// the machine's side is held to as well. WebCrypto is the same in Node and in the browsers.
import assert from 'node:assert/strict'
import { createCipheriv } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { lateness, since } from '../site/page/clock.js'
import * as frames from '../site/page/frames.js'
import { machineCode, makeOnceKey, readHello, requestMessage, sessionKeys, typedCode, writeRequest } from '../site/page/protocol.js'
import { Machine, makePasskey } from './machine.mjs'
import { Incoming, Outgoing, numbered, readMessage } from '../site/page/transport.js'

const vectors = JSON.parse(readFileSync(new URL('../../tests/fixtures/remote_shell/protocol.json', import.meta.url)))
const bytes = (hex) => new Uint8Array(Buffer.from(hex, 'hex'))
const hex = (data) => Buffer.from(data).toString('hex')
const base64url = (hexed) => Buffer.from(hexed, 'hex').toString('base64url')
const second = (seconds) => ({ steady: seconds * 1000, day: seconds * 1000 })

test('a hello is read, or refused for the reason the protocol names', async () => {
  for (const { name, message, text } of vectors.hello.accepted) {
    const hello = await readHello(bytes(message), vectors.hello.session)
    const said = JSON.parse(text)
    assert.deepEqual([hello.name, hello.accounts, hello.maxMinutes, hello.idleMinutes], [said.name, said.accounts, said.max_minutes, said.idle_minutes], name)
  }
  for (const { name, message, why } of vectors.hello.refused) await assert.rejects(readHello(bytes(message), vectors.hello.session), { message: why }, name)
})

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

test('the code of a machine, and what a person types for it', async () => {
  for (const { identity, name, code } of vectors.codes.printed) assert.equal(await machineCode({ identity: base64url(identity), name }), code, name)
  for (const { text, code } of vectors.codes.typed) assert.equal(typedCode(text), code, text)
})

test('the request, its challenge and its message, to the byte', async () => {
  const hello = await readHello(bytes(vectors.hello.accepted[0].message), vectors.hello.session)
  const { bytes: request, challenge } = await writeRequest(hello, hello.accounts[0], JSON.parse(vectors.request.text).page_key)
  assert.equal(Buffer.from(request).toString(), vectors.request.text)
  assert.equal(hex(challenge), vectors.request.challenge)
  const message = bytes(vectors.request.accepted[0].message)
  const parts = []
  for (let at = 66; at < message.length;) {
    const size = message[at] << 8 | message[at + 1]
    parts.push(message.slice(at + 2, at + 2 + size))
    at += 2 + size
  }
  const [authenticatorData, clientDataJSON, signature] = parts
  assert.equal(hex(requestMessage(Buffer.from(message.slice(1, 66)).toString('base64url'), { authenticatorData, clientDataJSON, signature }, request)), hex(message))
  const later = await readHello(bytes(vectors.hello.accepted.find(({ name }) => name.startsWith('a later version')).message), vectors.hello.session)
  assert.equal(JSON.parse(Buffer.from((await writeRequest(later, later.accounts[0], later.onceKey)).bytes)).v, 1)
})

const { page_key: ours, once_key: theirs } = vectors.test_keys
const half = async () => crypto.subtle.importKey('jwk',
  { kty: 'EC', crv: 'P-256', d: base64url(ours.private), x: base64url(ours.public.slice(2, 66)), y: base64url(ours.public.slice(66)) }, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])

test('the two keys of a session, and every frame sealed and opened to the byte', async () => {
  const keys = await sessionKeys(await half(), base64url(theirs.public), bytes(vectors.keys.salt))
  const kinds = { typed: frames.TYPED, answer: frames.ANSWER, resize: frames.RESIZE, stay: frames.STAY, alive: frames.ALIVE, close: frames.CLOSE, output: frames.OUTPUT, keepalive: frames.KEEPALIVE }
  for (const { from, counter, kind, body, message } of vectors.frames.accepted) {
    if (from === 'page') {
      const sealed = await frames.seal(keys.ours, BigInt(counter), kinds[kind], bytes(body))
      assert.equal(hex(sealed), message.slice(18), kind)
      assert.equal(sealed.length, frames.sealedSize(body.length / 2))
    } else {
      const { sealed } = readMessage(bytes(message), { begun: true })
      const opened = await frames.open(keys.theirs, BigInt(counter), sealed)
      assert.deepEqual([opened.kind, hex(opened.body)], [kind === 'close' ? frames.CLOSED : kinds[kind], body], kind)
    }
  }
  const refused = vectors.frames.refused.filter(({ from }) => from === 'machine')
  assert.ok(refused.length > 5)
  for (const { name, counter, message } of refused) await assert.rejects(async () => frames.open(keys.theirs, BigInt(counter), readMessage(bytes(message), { begun: true }).sealed), undefined, name)
})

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

test('the machine starts with a keepalive, and says nothing after its close', () => {
  for (const { name, kinds, over_at: overAt } of vectors.frames.order.filter(({ from }) => from === 'machine')) {
    const turn = frames.inTurn()
    const over = kinds.findIndex((kind) => {
      try { turn({ keepalive: frames.KEEPALIVE, output: frames.OUTPUT, close: frames.CLOSED }[kind]) } catch { return true }
      return false
    })
    assert.equal(over === -1 ? null : over, overAt, name)
  }
})

test('a message is one of the machine\'s, in its turn, or it is a fault', () => {
  for (const { name, when, message, zeros_after: zeros, is } of vectors.messages.filter(({ from, when }) => from === 'machine' && when !== 'recording')) {
    const whole = new Uint8Array(message.length / 2 + zeros)
    whole.set(bytes(message))
    const read = () => readMessage(whole, { begun: when === 'session' })
    if (is === null) assert.throws(read, undefined, name)
    else assert.deepEqual(read(), is.type === 'refusal' ? { refusal: is.word } : { acknowledged: BigInt(is.number) }, name)
  }
})

test('frames across a connection that drops', () => {
  for (const { name, steps } of vectors.transport) {
    const outgoing = new Outgoing()
    const incoming = new Incoming()
    let resuming = false
    const does = {
      send: () => {
        const [{ number }] = outgoing.add(frames.STAY, new Uint8Array(0))
        return outgoing.resuming ? `keeps ${number}` : `sends ${number}`
      },
      resume: () => { resuming = true; outgoing.drop(); return `sends ack ${incoming.resume()}` },
      ack: (number) => {
        const { again } = outgoing.acknowledged(BigInt(number))
        for (const frame of again) frame.left = true
        const back = resuming
        resuming = false
        return back ? `sends again ${again.map((held) => held.number).join() || '-'}` : `forgets up to ${number}`
      },
      frame: (number) => {
        if (outgoing.resuming) throw new Error('before the ack')
        return incoming.isNext(BigInt(number)) ? 'delivers' : 'ignores'
      }
    }
    for (const { event, n, then } of steps) {
      let did
      try { did = does[event](n) } catch { did = 'over' }
      assert.equal(did, then, `${name}: ${event} ${n}`)
    }
  }
})

test('the window: what does not fit waits, in order, and not for long', () => {
  const kinds = { typed: frames.TYPED, stay: frames.STAY, alive: frames.ALIVE, close: frames.CLOSE }
  for (const { name, steps } of vectors.window.filter(({ from }) => from === 'page')) {
    const outgoing = new Outgoing()
    const numbers = (list) => `sends ${list.map(({ number }) => number).join()}`
    const over = () => {
      outgoing.forgetWaiting()
      return `${numbers(outgoing.add(frames.CLOSE, new Uint8Array(0), { hurry: true }))}, over`
    }
    for (const { at, event, n, then } of steps) {
      const time = second(at)
      let did
      if (outgoing.isTooLate(time) || event === 'close') did = over()
      else if (event === 'ack') did = numbers(outgoing.acknowledged(BigInt(n)).frames)
      else if (event !== 'time') {
        const sent = outgoing.add(kinds[event], new Uint8Array(n), { hurry: event === 'alive', at: time })
        did = sent.length > 0 ? numbers(sent) : 'waits'
      }
      assert.equal(did, then, `${name}: ${event} at ${at}`)
    }
  }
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

test('how late the display is', () => {
  for (const { name, asked_at: askedAt, max_minutes: minutes, arrivals, late_by: lateBy } of vectors.clock.page) {
    const late = lateness(askedAt, minutes * 60)
    assert.deepEqual(arrivals.map(({ at, left }) => late(at, left)), lateBy, name)
  }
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
