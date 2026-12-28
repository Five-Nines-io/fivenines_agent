// A shell's session in Node: the page's own code, the tests' machine, and between them a
// connection made of two objects, which stops exactly where a test wants it to.
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { after, beforeEach, test } from 'node:test'
import { Session } from '../site/page/session.js'
import { Machine, makePasskey } from './machine.mjs'

const [pageKey, machineKey] = [Buffer.alloc(32, 1), Buffer.alloc(32, 2)]
const importKey = (key, usage) => crypto.subtle.importKey('raw', key, 'AES-GCM', false, [usage])
const { encrypt } = SubtleCrypto.prototype
const day = Date.now
let machine
let socket // the page's end of the last connection
let hears // what a test does as a message of the machine arrives, before the page reads it

globalThis.WebSocket = class extends EventTarget {
  static OPEN = 1
  readyState = 0

  constructor(address, [, ticket]) {
    super()
    socket = this
    const say = (type, facts) => this.dispatchEvent(Object.assign(new Event(type), facts))
    this.theirs = Object.assign(new EventEmitter(), {
      readyState: 1,
      send: (message) => setImmediate(() => {
        if (this.readyState === 3) return
        hears?.(message)
        say('message', { data: Uint8Array.from(message).buffer })
      }),
      close: (code) => {
        this.theirs.readyState = this.readyState = 3
        say('close', { code, reason: '' })
        this.theirs.emit('close', code)
      },
      terminate: () => this.theirs.close(1006)
    })
    setImmediate(() => { this.readyState = 1; say('open'); machine.connected(this.theirs, ticket) })
  }

  send(message) {
    const data = Buffer.from(message)
    if (data[0] !== 2) return setImmediate(() => this.theirs.readyState === 1 && this.theirs.emit('message', data))
    // The request is for the other tests: here it is taken as it comes.
    machine.keys = { ours: machineKey, theirs: pageKey }
    machine.alive()
  }

  // As a real one: what was sent before still arrives.
  close(code) {
    this.readyState = 3
    setImmediate(() => { this.theirs.readyState = 3; this.theirs.emit('close', code) })
  }
}

const later = (seconds) => { Date.now = () => day() + seconds * 1000 }
const typed = (size) => new Uint8Array(size).fill(120)
let open
beforeEach(() => { hears = null; later(0) })
after(() => { open?.leave(); Date.now = day })

// A shell that is open, with what it says to the page.
const begin = async () => {
  open?.leave()
  machine = new Machine({ passkeys: [makePasskey()] })
  const keys = { ours: await importKey(pageKey, 'encrypt'), theirs: await importKey(machineKey, 'decrypt') }
  const said = []
  const session = open = new Session({ session: machine.session, open: machine.ticket('open'), resume: machine.ticket('resume') }, {
    hello: () => { setImmediate(() => session.ask(Uint8Array.of(2), keys, 60)) },
    begun: () => session.resized({ cols: 80, rows: 24 }),
    output: () => {},
    clock: () => {},
    dropped: () => said.push('dropped'),
    back: () => said.push('back'),
    over: (why, isClosed) => said.push(isClosed ? `closed: ${why}` : why)
  })
  await machine.until(() => machine.count('alive') > 0)
  return { session, said, until: (word) => machine.until(() => said.includes(word), word) }
}

test('a frame that found its connection closed never left: a machine cannot say that it holds it', async () => {
  const { session, said, until } = await begin()
  socket.readyState = 2 // closing: the page is not told yet
  session.typed(typed(1))
  await new Promise((done) => setTimeout(done, 50))
  assert.equal(machine.count('typed'), 0)
  machine.received++
  socket.theirs.close(1006)
  await until('error')
  assert.deepEqual(said, ['dropped', 'error'])
})

test('a frame that left once may be held, even if the next connection never carried it', async () => {
  const { session, said, until } = await begin()
  machine.acksFrames = false
  session.typed(typed(1))
  await machine.until(() => machine.count('typed') === 1)
  const { received } = machine
  machine.received-- // it read the frame, and has not said so
  hears = ([type]) => { if (type === 0x11) { hears = null; socket.readyState = 2 } }
  const first = socket
  first.theirs.close(1006)
  await machine.until(() => socket !== first && socket.readyState === 2)
  const second = socket
  await new Promise((done) => setTimeout(done, 50))
  machine.received = received
  machine.acksFrames = true
  second.theirs.close(1006)
  await machine.until(() => socket !== second && said.filter((word) => word === 'back').length === 2)
  session.typed(typed(1))
  await machine.until(() => machine.count('typed') === 2)
  assert.deepEqual(said, ['dropped', 'back', 'dropped', 'back'])
})

// Everything that is asked of the session waits behind one encryption, until the test lets go.
const block = () => {
  let goOn
  const held = new Promise((go) => { goOn = go })
  SubtleCrypto.prototype.encrypt = async function (...given) { await held; return encrypt.apply(this, given) }
  return () => { SubtleCrypto.prototype.encrypt = encrypt; goOn() }
}
const beat = async (seconds) => {
  later(seconds)
  const answers = machine.count('alive')
  machine.alive()
  await machine.until(() => machine.count('alive') === answers + 1)
}

test('a minute of waiting counts from the key, whatever the page was doing, and whatever waits before it', async () => {
  const { session, said, until } = await begin()
  later(0)
  machine.acksFrames = false
  session.typed(typed(32_768))
  await machine.until(() => machine.count('typed') === 1)
  const goOn = block()
  session.stay()
  session.typed(typed(32_768)) // no room for it
  session.typed(typed(1))
  later(29)
  goOn()
  await machine.until(() => machine.count('stay') === 1)
  await beat(29)
  await beat(58)
  assert.deepEqual(said, [])
  later(61)
  machine.alive()
  await until('error')
  assert.deepEqual([said, machine.count('typed')], [['error'], 1])
})

test("the terminal's answers take half of the window: a key finds room beside them, and nothing ends", async () => {
  const { session, said } = await begin()
  later(0)
  machine.acksFrames = false // as a machine whose program reads nothing
  session.answered(typed(4097)) // more than the terminal gives at one time
  for (let at = 0; at < 300; at++) session.answered(typed(7))
  session.typed(typed(1))
  await machine.until(() => machine.count('typed') === 1)
  const size = machine.count('answer') * (9 + 128 + 16)
  assert.ok(size > 32_768 - 200 && size <= 32_768, `${size} bytes of answers`)
  assert.equal(machine.heard.find(({ kind }) => kind === 'answer').body.length, 7)
  for (const seconds of [29, 58, 87]) await beat(seconds)
  assert.deepEqual([said, machine.fault], [[], null])
})

test('a question asked during a long paste has its answer after it, the first one alone', async () => {
  const { session, said } = await begin()
  machine.acksFrames = false
  session.typed(typed(100_000))
  session.answered(Uint8Array.of(1))
  session.answered(Uint8Array.of(2))
  session.typed(typed(1))
  await machine.until(() => machine.count('typed') === 1)
  machine.acksFrames = true
  machine.acknowledge()
  await machine.until(() => machine.count('typed') === 5)
  assert.deepEqual(machine.heard.filter(({ kind }) => ['typed', 'answer'].includes(kind)).map(({ body }) => body.length > 1 ? 'paste' : body[0]), ['paste', 'paste', 'paste', 'paste', 1, 120])
  assert.deepEqual([said, machine.fault], [[], null])
})

test('an answer that waited a minute is thrown away, and what stood behind it leaves', async () => {
  const { session, said } = await begin()
  later(0)
  machine.acksFrames = false
  session.typed(typed(32_768))
  session.typed(typed(30_000)) // a key would still find room, this answer does not
  session.answered(typed(4096))
  later(20)
  session.typed(typed(1))
  await machine.until(() => machine.count('typed') === 2)
  for (const seconds of [29, 58]) await beat(seconds)
  assert.equal(machine.count('typed'), 2)
  await beat(61)
  await machine.until(() => machine.count('typed') === 3)
  assert.deepEqual([said, machine.count('answer'), machine.fault], [[], 0, null])
})

test('an ack that came in time, and is read too late, frees nothing', async () => {
  const { session, said, until } = await begin()
  machine.acksFrames = false
  session.typed(typed(32_768))
  session.typed(typed(32_768))
  await machine.until(() => machine.count('typed') === 1)
  await beat(29)
  await beat(58)
  const goOn = block()
  session.stay() // behind what waits: it seals nothing
  machine.alive()
  machine.acknowledge()
  await new Promise((done) => setTimeout(done, 50))
  later(61)
  goOn()
  await until('error')
  assert.deepEqual([said, machine.count('typed')], [['error'], 1])
})

test('a request that finds its connection closed has not left: nothing waits for its answer', async () => {
  open?.leave()
  machine = new Machine({ passkeys: [makePasskey()] })
  const said = []
  const session = open = new Session({ session: machine.session, open: machine.ticket('open'), resume: machine.ticket('resume') },
    { hello: () => { socket.readyState = 2; setImmediate(() => session.ask(Uint8Array.of(2), {}, 60)) }, over: (why) => said.push(why) })
  await machine.until(() => said.length > 0)
  assert.deepEqual([said, machine.connections], [['dropped_early'], 1])
})

test('a session that ended while it was sealing says nothing after its end', async () => {
  const { session, said, until } = await begin()
  machine.acksFrames = false
  session.typed(typed(32_768))
  session.typed(typed(32_768))
  await machine.until(() => machine.count('typed') === 1)
  machine.acksFrames = true
  SubtleCrypto.prototype.encrypt = async function (...given) {
    const sealed = await encrypt.apply(this, given)
    session.leave('error')
    return sealed
  }
  machine.drop()
  await until('error')
  await new Promise((done) => setTimeout(done, 50))
  SubtleCrypto.prototype.encrypt = encrypt
  assert.deepEqual(said, ['dropped', 'error'])
})

test("the page's last word is that it holds the machine's close, which the machine waits for", async () => {
  const { said, until } = await begin()
  // The output before it is not drawn yet: it is said held all the same.
  machine.output('the end')
  machine.close(1)
  await until('closed: exit')
  await machine.until(() => machine.closed !== null)
  assert.deepEqual([said, machine.closed, machine.unacknowledged, machine.fault], [['closed: exit'], 1000, 0, null])
})
