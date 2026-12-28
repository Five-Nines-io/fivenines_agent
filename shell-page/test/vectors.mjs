// The protocol's vectors against the page's own modules, wherever they run: in Node, where a
// mistake is found in a second, and in each browser, whose cryptography is the one that counts.
// One function that uses nothing around it, since a browser is given its text.
import { readFileSync } from 'node:fs'

export const vectors = JSON.parse(readFileSync(new URL('../../tests/fixtures/remote_shell/protocol.json', import.meta.url)))

// `load` gives a module of site/page/ by its name. The answer: each check, and its fault or null.
export const holdVectors = async (load, vectors) => {
  const [{ lateness }, frames, protocol, transport] = await Promise.all(['clock.js', 'frames.js', 'protocol.js', 'transport.js'].map(load))
  const { machineCode, readHello, requestMessage, sessionKeys, typedCode, writeRequest } = protocol
  const { Incoming, Outgoing, readMessage } = transport

  const bytes = (hex) => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16))
  const hex = (data) => Array.from(new Uint8Array(data), (byte) => byte.toString(16).padStart(2, '0')).join('')
  const url = (data) => btoa(String.fromCharCode(...data)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '')
  const base64url = (hexed) => url(bytes(hexed))
  const plain = (value) => JSON.stringify(value, (key, part) => typeof part === 'bigint' ? `${part}n` : part)
  const same = (is, should, what) => { if (plain(is) !== plain(should)) throw new Error(`${what}: ${plain(is)}, not ${plain(should)}`) }
  const some = (list, least = 1) => { if (list.length < least) throw new Error(`${list.length} vectors, not ${least}`); return list }
  // What it threw, or null.
  const fault = async (act) => { try { await act() } catch (error) { return error } return null }
  const second = (seconds) => ({ steady: seconds * 1000, day: seconds * 1000 })

  const checks = {
    'a hello is read, or refused for the reason the protocol names': async () => {
      for (const { name, message, text } of some(vectors.hello.accepted)) {
        const hello = await readHello(bytes(message), vectors.hello.session)
        const said = JSON.parse(text)
        same([hello.name, hello.accounts, hello.maxMinutes, hello.idleMinutes], [said.name, said.accounts, said.max_minutes, said.idle_minutes], name)
      }
      for (const { name, message, why } of some(vectors.hello.refused)) same((await fault(() => readHello(bytes(message), vectors.hello.session)))?.message, why, name)
    },

    'the code of a machine, and what a person types for it': async () => {
      for (const { identity, name, code } of some(vectors.codes.printed)) same(await machineCode({ identity: base64url(identity), name }), code, name)
      for (const { text, code } of some(vectors.codes.typed)) same(typedCode(text), code, text)
    },

    'the request, its challenge and its message, to the byte': async () => {
      const hello = await readHello(bytes(vectors.hello.accepted[0].message), vectors.hello.session)
      const { bytes: request, challenge } = await writeRequest(hello, hello.accounts[0], JSON.parse(vectors.request.text).page_key)
      same(new TextDecoder().decode(request), vectors.request.text, 'the request')
      same(hex(challenge), vectors.request.challenge, 'the challenge')
      const message = bytes(vectors.request.accepted[0].message)
      const parts = []
      for (let at = 66; at < message.length;) {
        const size = message[at] << 8 | message[at + 1]
        parts.push(message.slice(at + 2, at + 2 + size))
        at += 2 + size
      }
      const [authenticatorData, clientDataJSON, signature] = parts
      same(hex(requestMessage(url(message.slice(1, 66)), { authenticatorData, clientDataJSON, signature }, request)), hex(message), 'the message')
      const later = await readHello(bytes(vectors.hello.accepted.find(({ name }) => name.startsWith('a later version')).message), vectors.hello.session)
      same(JSON.parse(new TextDecoder().decode((await writeRequest(later, later.accounts[0], later.onceKey)).bytes)).v, 1, 'its version')
    },

    'the two keys of a session, and every frame sealed and opened to the byte': async () => {
      const { page_key: ours, once_key: theirs } = vectors.test_keys
      const half = await crypto.subtle.importKey('jwk',
        { kty: 'EC', crv: 'P-256', d: base64url(ours.private), x: base64url(ours.public.slice(2, 66)), y: base64url(ours.public.slice(66)) }, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
      const keys = await sessionKeys(half, base64url(theirs.public), bytes(vectors.keys.salt))
      const kinds = { typed: frames.TYPED, answer: frames.ANSWER, resize: frames.RESIZE, stay: frames.STAY, alive: frames.ALIVE, close: frames.CLOSE, output: frames.OUTPUT, keepalive: frames.KEEPALIVE }
      for (const { from, counter, kind, body, message } of some(vectors.frames.accepted)) {
        if (from === 'page') {
          const sealed = await frames.seal(keys.ours, BigInt(counter), kinds[kind], bytes(body))
          same(hex(sealed), message.slice(18), kind)
          same(sealed.length, frames.sealedSize(body.length / 2), `the size of ${kind}`)
        } else {
          const { sealed } = readMessage(bytes(message), { begun: true })
          const opened = await frames.open(keys.theirs, BigInt(counter), sealed)
          same([opened.kind, hex(opened.body)], [kind === 'close' ? frames.CLOSED : kinds[kind], body], kind)
        }
      }
      for (const { name, counter, message } of some(vectors.frames.refused.filter(({ from }) => from === 'machine'), 6)) {
        if (!await fault(() => frames.open(keys.theirs, BigInt(counter), readMessage(bytes(message), { begun: true }).sealed))) throw new Error(`opened: ${name}`)
      }
    },

    'the machine starts with a keepalive, and says nothing after its close': () => {
      for (const { name, kinds, over_at: overAt } of some(vectors.frames.order.filter(({ from }) => from === 'machine'))) {
        const turn = frames.inTurn()
        const over = kinds.findIndex((kind) => {
          try { turn({ keepalive: frames.KEEPALIVE, output: frames.OUTPUT, close: frames.CLOSED }[kind]) } catch { return true }
          return false
        })
        same(over === -1 ? null : over, overAt, name)
      }
    },

    'a message is one of the machine\'s, in its turn, or it is a fault': () => {
      for (const { name, when, message, zeros_after: zeros, is } of some(vectors.messages.filter(({ from, when }) => from === 'machine' && when !== 'recording'))) {
        const whole = new Uint8Array(message.length / 2 + zeros)
        whole.set(bytes(message))
        let read = null
        try { read = readMessage(whole, { begun: when === 'session' }) } catch { /* a fault */ }
        same(read, is && (is.type === 'refusal' ? { refusal: is.word } : { acknowledged: BigInt(is.number) }), name)
      }
    },

    'frames across a connection that drops': () => {
      for (const { name, steps } of some(vectors.transport)) {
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
          same(did, then, `${name}: ${event} ${n}`)
        }
      }
    },

    'the window: what does not fit waits, in order, and not for long': () => {
      const kinds = { typed: frames.TYPED, stay: frames.STAY, alive: frames.ALIVE, close: frames.CLOSE }
      for (const { name, steps } of some(vectors.window.filter(({ from }) => from === 'page'))) {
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
          same(did, then, `${name}: ${event} at ${at}`)
        }
      }
    },

    'how late the display is': () => {
      for (const { name, asked_at: askedAt, max_minutes: minutes, arrivals, late_by: lateBy } of some(vectors.clock.page)) {
        const late = lateness(askedAt, minutes * 60)
        same(arrivals.map(({ at, left }) => late(at, left)), lateBy, name)
      }
    }
  }
  const told = {}
  for (const [name, check] of Object.entries(checks)) told[name] = (await fault(check))?.message ?? null
  return told
}
