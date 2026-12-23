// What is sealed between the page and the machine: section 7 of the protocol. Each side seals
// each frame once, under a number of its own, and opens the other's in order.
import { join } from './protocol.js'

export const TYPED = 0x01
export const ANSWER = 0x02
export const RESIZE = 0x03
export const STAY = 0x04
export const ALIVE = 0x05
export const CLOSE = 0x06
export const OUTPUT = 0x81
export const KEEPALIVE = 0x82
export const CLOSED = 0x83

export const BODY_MOST = 32768
const BLOCK = 128
const TAG = 16
const THEIRS = { [OUTPUT]: [1, BODY_MOST], [KEEPALIVE]: [8, 8], [CLOSED]: [1, 1] }

const padded = (size) => Math.ceil((3 + size) / BLOCK) * BLOCK
// The size of the sealed bytes of a body.
export const sealedSize = (size) => padded(size) + TAG

const nonce = (counter) => {
  const bytes = new Uint8Array(12)
  new DataView(bytes.buffer).setBigUint64(4, counter)
  return bytes
}

// One frame of ours, whose place in its direction is `counter`.
export const seal = async (key, counter, kind, body) => {
  const plain = new Uint8Array(padded(body.length))
  plain.set(join(Uint8Array.of(kind, body.length >> 8, body.length & 255), body))
  return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce(counter) }, key, plain))
}

// { kind, body } of the machine's frame at that place, or an error for anything else.
export const open = async (key, counter, sealed) => {
  const plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce(counter) }, key, sealed))
  const kind = plain[0]
  const size = plain[1] << 8 | plain[2]
  const [least, most] = THEIRS[kind] ?? [1, 0]
  if (size < least || size > most || plain.length !== padded(size) || plain.subarray(3 + size).some((byte) => byte !== 0)) throw new Error('not a frame of the machine')
  return { kind, body: plain.slice(3, 3 + size) }
}

// The machine starts with a keepalive, and says nothing after its close.
export const inTurn = () => {
  let last = null
  return (kind) => {
    if ((last === null && kind !== KEEPALIVE) || last === CLOSED) throw new Error('out of its turn')
    last = kind
  }
}
