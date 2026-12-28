// How frames cross a connection that drops: section 8 of the protocol. This file counts. It
// neither connects, nor seals, nor knows what a frame says, but for the ones that never wait.
import { now, since } from './clock.js'
import { sealedSize } from './frames.js'

export const REFUSAL = 0x03
export const FRAME = 0x10
export const ACK = 0x11
const HEAD = 9
const MESSAGE_MOST = 65536
const WINDOW = 65536
const WAIT_MOST = 60_000 // milliseconds

const fault = (why) => { throw new Error(why) }

export const numbered = (type, number, rest = new Uint8Array(0)) => {
  const message = new Uint8Array(HEAD + rest.length)
  message[0] = type
  new DataView(message.buffer).setBigUint64(1, number)
  message.set(rest, HEAD)
  return message
}
const numberOf = (message) => new DataView(message.buffer, message.byteOffset).getBigUint64(1)

// What a message of the machine is once its hello is read: { refusal }, { acknowledged } or
// { number, sealed }. Anything else is a fault. `begun`: a frame of the machine came before.
// `resumed`: this connection takes over from one that dropped.
export const readMessage = (message, { begun = false, resumed = false } = {}) => {
  const [type] = message
  if (type === REFUSAL && !begun) {
    const word = String.fromCharCode(...message.subarray(1, 66))
    if (/^[a-z_]{1,64}$/.test(word)) return { refusal: word }
  }
  if (type === ACK && (begun || resumed) && message.length === HEAD) return { acknowledged: numberOf(message) }
  if (type === FRAME && message.length > HEAD && message.length <= MESSAGE_MOST) return { number: numberOf(message), sealed: message.subarray(HEAD) }
  return fault('not a message of the machine')
}

// Our frames, from the moment they are asked for until the machine holds them.
export class Outgoing {
  #waiting = [] // { kind, body, isAnswer, asked }: not numbered, not sealed
  #held = [] // { number, size, kind, body, isAnswer, left }: numbered, not acknowledged. `left`: did it ever leave?
  #next
  #acknowledged
  #resuming = false

  constructor(first = 1n) { this.#next = first; this.#acknowledged = first - 1n }

  // The frames to seal now, in their order: `frame` is { number, kind, body }. After a drop they
  // are kept, and leave with the others once the machine says what it holds.
  // `isAnswer`: it may be left out. Those take half of the window at most, so that a key finds
  // room beside them, and a single one of them waits, in its turn.
  add(kind, body, { hurry = false, isAnswer = false, at = now() } = {}) {
    if (isAnswer && !this.#fits(body.length, this.#held.filter((held) => held.isAnswer), WINDOW / 2)) return []
    if (!hurry && (this.#waiting.length > 0 || !this.#fits(body.length))) {
      if (!isAnswer || !this.#waiting.some((frame) => frame.isAnswer)) this.#waiting.push({ kind, body, isAnswer, asked: at })
      return []
    }
    return [this.#number(kind, body, isAnswer)]
  }

  // Those that waited, and have room now.
  ready() {
    const frames = []
    while (this.#waiting.length > 0 && this.#fits(this.#waiting[0].body.length)) {
      const { kind, body, isAnswer } = this.#waiting.shift()
      frames.push(this.#number(kind, body, isAnswer))
    }
    return frames
  }

  // A frame waits a minute at most. What a person typed then is old: it must not leave as new.
  // An answer is thrown away.
  isTooLate(at = now()) {
    const isOld = ({ asked }) => since(asked, at) >= WAIT_MOST
    this.#waiting = this.#waiting.filter((frame) => !frame.isAnswer || !isOld(frame))
    return this.#waiting.length > 0 && isOld(this.#waiting[0])
  }
  forgetWaiting() { this.#waiting = [] }

  get resuming() { return this.#resuming }
  drop() { this.#resuming = true }

  // The machine holds every frame up to `number`: { again, frames }, what to send again after a
  // drop, then what the window has room for. Whoever sends one writes down that it left.
  acknowledged(number) {
    const lastLeft = this.#held.findLast(({ left }) => left)?.number ?? this.#acknowledged
    if (number < this.#acknowledged || number > lastLeft) fault('an ack of nothing we sent')
    this.#acknowledged = number
    this.#held = this.#held.filter((held) => held.number > number)
    const again = this.#resuming ? [...this.#held] : []
    this.#resuming = false
    return { again, frames: this.ready() }
  }

  #fits(size, beside = this.#held, most = WINDOW) { return beside.reduce((sum, held) => sum + held.size, 0) + HEAD + sealedSize(size) <= most }

  #number(kind, body, isAnswer = false) {
    const held = { number: this.#next++, size: HEAD + sealedSize(body.length), kind, body, isAnswer, left: !this.#resuming }
    this.#held.push(held)
    return held
  }
}

const DRAWN_WITHIN = 60_000 // milliseconds
const ACK_WITHIN = 50
const WINDOW_THEIRS = 262144

// The machine's frames, from their arrival until we say that we hold them. Output is said held
// once the terminal has drawn it: a slow screen slows the machine, instead of filling the page.
export class Incoming {
  #received = 0n
  #pending = [] // { number, size, at, output }: not said yet; `output` is where its last byte stands, or 0
  // Bytes of output since the start: how many came, and how many the terminal has drawn.
  #output = 0
  #drawn = 0

  // Is it the next one? One already held is not, any other is a fault.
  isNext(number) {
    if (number === 0n || number > this.#received + 1n) fault('a frame out of its turn')
    if (number <= this.#received) return false
    this.#received = number
    return true
  }

  // `output`: how many bytes of it the terminal has to draw.
  keep(size, output, at = now()) {
    this.#output += output
    this.#pending.push({ number: this.#received, size, at, output: output && this.#output })
  }

  drawn(bytes) { this.#drawn += bytes }

  // Is there something to say, soon if not now?
  get isReady() { return this.#pending.length > 0 && this.#pending[0].output <= this.#drawn }

  // After a drop we say what we received, drawn or not: nothing of it is sent again.
  resume() {
    this.#pending = []
    return this.#received
  }

  // The number to say now, or null. What waited a minute is said drawn or not: a tab that is
  // hidden may draw nothing. `last`: nothing more will be drawn.
  due({ at = now(), last = false } = {}) {
    let ready = 0
    for (const frame of this.#pending) {
      if (frame.output > this.#drawn && !last && since(frame.at, at) < DRAWN_WITHIN) break
      ready++
    }
    if (ready === 0) return null
    const size = this.#pending.slice(0, ready).reduce((sum, frame) => sum + frame.size, 0)
    if (!last && size < WINDOW_THEIRS / 2 && since(this.#pending[0].at, at) < ACK_WITHIN) return null
    return this.#pending.splice(0, ready).at(-1).number
  }
}
