// One shell, from its link to its end: it connects to the relay, reads the machine's hello,
// sends the request that the passkey signed, then carries frames both ways, across the
// connections that drop. What it has to say goes to `heard`; it draws nothing.
import { lateness, now, since } from './clock.js'
import * as frames from './frames.js'
import { readHello } from './protocol.js'
import { ACK, FRAME, Incoming, Outgoing, REFUSAL, numbered, readMessage } from './transport.js'

const RELAY = 'wss://relay.fivenines.io/page'
const PROTOCOL = 'fn-shell.v1'
// Milliseconds.
const GIVE_UP = 180_000
const SILENT = 30_000
const LOOK = 1000
const ACK_SOON = 50
const FIRST_WAIT = 250
const LONGEST_WAIT = 5000

// Why the machine closed, by its number. One we do not know is no fault.
const CLOSES = ['ended', 'exit', 'closed', 'time_limit', 'idle', 'page_silent', 'recording_full', 'shell_off', 'key_removed', 'recording_not_stored', 'ended', 'machine_stopping', 'error']

// Why the machine said no, by its word. It is not signed, so it only chooses what is shown.
const REFUSALS = { off: 'off', no_key: 'key_unknown', key_unknown: 'key_unknown', machine_changed: 'machine_changed', busy: 'busy', timeout: 'not_signed' }
const REQUEST_CHANGED = /^(malformed|signature|challenge|webauthn_.*|request_.*)$/

const SERVER_REASONS = ['ended_by_admin', 'right_lost', 'member_removed', 'key_revoked', 'signed_out', 'plan', 'host_deleted', 'stopped', 'server_unreachable']
const LIMITS = ['machine_limit', 'organization_limit', 'relay_limit']

// Why it is over, from the code of the relay's close, or null for a connection that dropped.
const overBecause = (code, reason, begun) => {
  switch (code) {
    case 1000: case 1008: case 1009: return begun ? 'error' : 'dropped_early'
    case 4001: case 4002: return null
    case 4003: return reason === 'ended' ? 'ended_in_app' : SERVER_REASONS.includes(reason) ? reason : 'ended'
    case 4004: return !begun ? 'no_recording' : reason === 'too_big' ? 'recording_full' : 'recording_not_stored'
    case 4005: return begun ? 'page_silent' : 'machine_silent'
    case 4006: return 'used'
    case 4007: return 'wrong_key'
    case 4008: return LIMITS.includes(reason) ? reason : 'ended'
    case 4009: return 'replaced'
    case 4010: return begun ? 'error' : 'dropped_early'
    case 4011: return 'not_signed'
  }
  return code >= 4000 ? 'ended' : null
}

const u16 = (...numbers) => Uint8Array.from(numbers.flatMap((number) => [number >> 8, number & 255]))
const NOTHING = new Uint8Array(0)

export class Session {
  #link
  #heard
  #socket = null
  #work = Promise.resolve()
  #over = false
  #step = 'hello' // then 'signing', 'asked', 'begun'
  #resumed = false // this connection is not the first
  #reached = false // the relay answered once
  #hello
  #keys
  #outgoing = new Outgoing()
  #incoming = new Incoming()
  #sealed = 0n
  #opened = 0n
  #inTurn = frames.inTurn()
  #sized = false
  #unanswered = [] // the keepalives that came before the terminal had a size
  #closing = false
  #late
  #lastSign // when the last keepalive came, or the request left: the machine counts from there too
  #lastHeard
  #wait = 0
  #timers = { look: null, ack: null, dial: null }

  // `link`: { session, open, resume }, the two last are the relay's tickets.
  // `heard`: { hello(hello, at), begun(), output(bytes), clock({ idle, limit, late, at }), dropped(since), back(), over(why) }
  constructor(link, heard) {
    this.#link = link
    this.#heard = heard
    this.#dial(link.open)
    this.#timers.look = setInterval(() => this.#do(() => {}), LOOK)
  }

  // The request that the passkey signed, and the session's keys that go with it.
  ask(message, keys, longest) {
    this.#do(() => {
      if (this.#step !== 'signing') return
      this.#keys = keys
      this.#step = 'asked'
      this.#lastSign = this.#lastHeard = now()
      this.#late = lateness(this.#lastSign.steady / 1000, longest * 60)
      this.#send(message)
    })
  }

  // Nothing is taken from the person before the machine's first frame, nor while the connection
  // is down: what is typed blind arrives late, on another line.
  typed(bytes) { this.#do(() => this.#mayType() && this.#put(frames.TYPED, bytes)) }
  stay() { this.#do(() => this.#mayType() && this.#put(frames.STAY, NOTHING)) }
  answered(bytes) { this.#do(() => this.#sized && this.#put(frames.ANSWER, bytes)) }

  // The terminal's first size starts the shell.
  resized({ cols, rows }) {
    this.#do(async () => {
      if (this.#step !== 'begun') return
      this.#sized = true
      await this.#put(frames.RESIZE, u16(cols, rows))
      for (const left of this.#unanswered.splice(0)) await this.#put(frames.ALIVE, left, { hurry: true })
    })
  }

  drawn(bytes) { this.#do(() => { this.#incoming.drawn(bytes) }) }

  // The person ends it: the machine answers with its own close.
  close() {
    this.#do(async () => {
      if (this.#closing || !this.#sized) return
      this.#outgoing.forgetWaiting()
      await this.#put(frames.CLOSE, NOTHING, { hurry: true })
      this.#closing = true
    })
  }

  // The page has no more use for it, or cannot go on. The other side is told at once.
  leave(why) { this.#end(why) }

  #mayType() { return this.#sized && !this.#outgoing.resuming }

  // One thing at a time, in the order they came. Whatever fails ends the session: nothing the
  // machine, or anybody between, sends wrong is skipped.
  #do(act, at = now()) {
    this.#work = this.#work.then(async () => {
      if (this.#over || !await this.#inTime(at)) return
      await act(at)
      if (!this.#over) this.#acknowledge()
    }).catch(() => this.#end(this.#keys ? 'error' : 'request_changed'))
  }

  // The time is looked at before anything that arrives is used.
  async #inTime(at) {
    if (!this.#lastSign) return true
    if (since(this.#lastSign, at) >= GIVE_UP) return this.#end(this.#step === 'begun' ? 'page_silent' : 'dropped_early')
    if (this.#outgoing.isTooLate(at)) {
      this.#outgoing.forgetWaiting()
      await this.#put(frames.CLOSE, NOTHING, { hurry: true })
      return this.#end('error')
    }
    if (this.#socket && since(this.#lastHeard, at) >= SILENT) this.#drop()
    return true
  }

  #dial(ticket) {
    const socket = new WebSocket(RELAY, [PROTOCOL, ticket])
    socket.binaryType = 'arraybuffer'
    this.#socket = socket
    this.#lastHeard = now()
    const ours = (act) => () => { if (this.#socket === socket) act() }
    socket.addEventListener('open', () => this.#do(ours(() => {
      this.#reached = true
      if (this.#resumed) this.#send(numbered(ACK, this.#incoming.resume()))
    })))
    socket.addEventListener('message', ({ data }) => this.#do(async (at) => {
      if (this.#socket === socket) await this.#read(typeof data === 'string' ? NOTHING : new Uint8Array(data), at)
    }))
    socket.addEventListener('close', ({ code, reason }) => this.#do(ours(() => this.#closed(code, reason))))
  }

  #send(message) { if (this.#socket?.readyState === WebSocket.OPEN) this.#socket.send(message) }

  #closed(code, reason) {
    if (!this.#reached) return this.#end('relay_down')
    const why = overBecause(code, reason, this.#step === 'begun')
    if (why) return this.#end(why)
    if (!this.#keys) return this.#end('dropped_early')
    this.#drop()
  }

  // The next connection takes over: at once, then after a time that grows, never the same for
  // two pages that lost the relay together.
  #drop() {
    this.#socket?.close()
    this.#socket = null
    if (!this.#outgoing.resuming) this.#heard.dropped(this.#lastSign)
    this.#outgoing.drop()
    this.#resumed = true
    this.#timers.dial = setTimeout(() => this.#do(() => this.#dial(this.#link.resume)), this.#wait * (1 + Math.random()) / 2)
    this.#wait = Math.min(LONGEST_WAIT, this.#wait * 2 || FIRST_WAIT)
  }

  async #read(message, at) {
    this.#lastHeard = at
    if (this.#step === 'hello' && message[0] !== REFUSAL) {
      this.#hello = await readHello(message, this.#link.session)
      this.#step = 'signing'
      return this.#heard.hello(this.#hello, at)
    }
    const read = readMessage(message, { begun: this.#step === 'begun', resumed: this.#resumed })
    if (read.refusal) return this.#end(Object.hasOwn(REFUSALS, read.refusal) ? REFUSALS[read.refusal] : REQUEST_CHANGED.test(read.refusal) ? 'request_changed' : 'refused')
    if (!this.#keys) throw new Error('before the request')
    if (read.sealed) return this.#frame(read, message.length, at)

    const back = this.#outgoing.resuming
    const { again, frames: next } = this.#outgoing.acknowledged(read.acknowledged)
    for (const { message } of again) this.#send(message)
    await this.#seal(next)
    if (back) {
      this.#wait = 0
      this.#heard.back()
    }
  }

  async #frame({ number, sealed }, size, at) {
    if (this.#outgoing.resuming) throw new Error('before the ack')
    if (!this.#incoming.isNext(number)) return
    const { kind, body } = await frames.open(this.#keys.theirs, ++this.#opened, sealed)
    this.#inTurn(kind)
    this.#incoming.keep(size, kind === frames.OUTPUT ? body.length : 0, at)
    if (kind === frames.OUTPUT) return this.#heard.output(body)
    if (kind === frames.CLOSED) return this.#end(CLOSES[body[0]] ?? 'ended')

    const view = new DataView(body.buffer)
    const [idle, limit] = [view.getUint32(0), view.getUint32(4)]
    this.#lastSign = at
    if (this.#step === 'asked') {
      this.#step = 'begun'
      this.#heard.begun()
    }
    this.#heard.clock({ idle, limit, late: this.#late(at.steady / 1000, limit), at: at.steady })
    const answer = body.slice(4)
    if (this.#sized) await this.#put(frames.ALIVE, answer, { hurry: true })
    else this.#unanswered.push(answer)
  }

  async #put(kind, body, options) {
    if (this.#closing) return
    for (let at = 0; at === 0 || at < body.length; at += frames.BODY_MOST) {
      await this.#seal(this.#outgoing.add(kind, body.subarray(at, at + frames.BODY_MOST), options))
    }
  }

  // Sealed once, in their order: sent again, it is the same bytes.
  async #seal(numberedFrames) {
    for (const frame of numberedFrames) {
      frame.message = numbered(FRAME, frame.number, await frames.seal(this.#keys.ours, ++this.#sealed, frame.kind, frame.body))
      if (frame.left) this.#send(frame.message)
    }
  }

  #acknowledge(last = false) {
    if (this.#outgoing.resuming) return
    const number = this.#incoming.due({ last })
    if (number !== null) this.#send(numbered(ACK, number))
    if (this.#incoming.isReady) this.#timers.ack ??= setTimeout(() => { this.#timers.ack = null; this.#do(() => {}) }, ACK_SOON)
  }

  #end(why) {
    if (this.#over) return false
    if (this.#keys) this.#acknowledge(true)
    this.#over = true
    clearInterval(this.#timers.look)
    clearTimeout(this.#timers.ack)
    clearTimeout(this.#timers.dial)
    this.#keys = null
    this.#socket?.close(1000)
    if (why) this.#heard.over(why)
    return false
  }
}
