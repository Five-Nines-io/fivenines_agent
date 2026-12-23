// The shell's protocol as this page speaks it: docs/remote-shell-protocol.md, sections 2 to
// 6. The machine is the only one that can write a hello, and the relay between is a stranger.
import { fromBase64url, toBase64url } from './bytes.js'
import { isPoint, isUuid } from './link.js'

export const VERSION = 1
const MESSAGE_MOST = 8192
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'
const EC = { name: 'ECDSA', namedCurve: 'P-256' }
const ONCE = { name: 'ECDH', namedCurve: 'P-256' }
// `ignoreBOM` leaves the mark in the text, where JSON refuses it.
const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

export const utf8 = (text) => new TextEncoder().encode(text)
export const join = (...parts) => {
  const whole = new Uint8Array(parts.reduce((size, part) => size + part.length, 0))
  parts.reduce((at, part) => { whole.set(part, at); return at + part.length }, 0)
  return whole
}
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
const whole = (value, least, most) => Number.isInteger(value) && value >= least && value <= most

// What a machine is told by: the hash of its lasting key. A passkey too.
export const pointHash = async (point) => toBase64url(await sha256(fromBase64url(point)))

const isName = (value) => typeof value === 'string' && /^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$/.test(value)
const isUser = (value) => typeof value === 'string' && /^shell-[a-z][a-z0-9-]{0,23}$/.test(value)
const isHash = (value) => fromBase64url(value)?.length === 32
const isAccount = (value) => isHash(value?.key) && isUser(value.user) && typeof value.sudo === 'boolean'

// The one way in for a point. WebCrypto may also read a second spelling of it (65 bytes that
// begin with 06 or 07), and one key would then have two fingerprints.
const importPoint = async (point, algorithm, usages) => {
  if (!isPoint(point)) throw new Error('key')
  return crypto.subtle.importKey('raw', fromBase64url(point), algorithm, false, usages)
}

// The machine's hello, or an error whose message is the first rule it breaks.
export const readHello = async (message, session) => {
  const fault = (why) => { throw new Error(why) }
  if (message[0] !== 1 || message.length < 67 || message.length > MESSAGE_MOST) fault('size')
  const json = message.slice(65)
  let hello
  try { hello = JSON.parse(UTF8.decode(json)) } catch { fault('form') }
  if (hello === null || typeof hello !== 'object' || Array.isArray(hello) || !Number.isInteger(hello.v)) fault('form')
  if (hello.v < 1) fault('version')
  const { nonce, identity, once_key: onceKey, name, accounts, max_minutes: maxMinutes, idle_minutes: idleMinutes } = hello
  if (!isUuid(hello.session) || !isHash(nonce) || typeof identity !== 'string' || typeof onceKey !== 'string' || !isName(name) ||
    !Array.isArray(accounts) || !whole(accounts.length, 1, 50) || !accounts.every(isAccount) ||
    !whole(maxMinutes, 1, 1440) || !whole(idleMinutes, 1, 1440)) fault('form')
  let signer
  try {
    signer = await importPoint(identity, EC, ['verify'])
    await importPoint(onceKey, ONCE, [])
  } catch { fault('key') } // not a point, or not on the curve
  if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, signer, message.slice(1, 65), join(utf8('fivenines-shell/hello\0'), json))) fault('signature')
  if (hello.session !== session) fault('session')
  return { version: hello.v, session, nonce, identity, onceKey, name, accounts: accounts.map(({ key, user, sudo }) => ({ key, user, sudo })), maxMinutes, idleMinutes, hash: toBase64url(await sha256(json)) }
}

// The code a person compares: slow to make on purpose, so that nobody finds another key with
// the same one.
export const machineCode = async ({ identity, name }) => {
  const password = await crypto.subtle.importKey('raw', fromBase64url(identity), 'PBKDF2', false, ['deriveBits'])
  const raw = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: utf8(`fivenines-shell/code\0${name}`), iterations: 600_000 }, password, 64)
  const number = new DataView(raw).getBigUint64(0) >> 4n
  return Array.from({ length: 12 }, (_, at) => ALPHABET[Number(number >> BigInt(55 - 5 * at) & 31n)]).join('').replace(/(....)(....)/, '$1-$2-')
}

// A code as a person types it, in its one spelling, or null.
export const typedCode = (text) => {
  const code = text.replace(/[\s-]/g, '').toUpperCase().replaceAll('O', '0').replace(/[IL]/g, '1')
  return code.length === 12 && [...code].every((letter) => ALPHABET.includes(letter)) ? code.replace(/(....)(....)/, '$1-$2-') : null
}

// The request a passkey signs. Its bytes are what is hashed, and what is sent.
export const writeRequest = async (hello, account, pageKey) => {
  const bytes = utf8(JSON.stringify({
    v: Math.min(VERSION, hello.version),
    action: 'shell.open',
    session: hello.session,
    hello: hello.hash,
    nonce: hello.nonce,
    machine: await pointHash(hello.identity),
    once_key: hello.onceKey,
    page_key: pageKey,
    name: hello.name,
    user: account.user,
    sudo: account.sudo,
    max_minutes: hello.maxMinutes
  }))
  return { bytes, challenge: await sha256(join(utf8('fivenines-shell/request\0'), bytes)) }
}

const sized = (part) => join(Uint8Array.of(part.length >> 8, part.length & 255), part)
export const requestMessage = (key, { authenticatorData, clientDataJSON, signature }, bytes) =>
  join(Uint8Array.of(2), fromBase64url(key), ...[authenticatorData, clientDataJSON, signature, bytes].map((part) => sized(new Uint8Array(part))))

// A key used for one request: its private half never leaves WebCrypto.
export const makeOnceKey = async () => {
  const { privateKey, publicKey } = await crypto.subtle.generateKey(ONCE, false, ['deriveBits'])
  return { privateKey, point: toBase64url(await crypto.subtle.exportKey('raw', publicKey)) }
}

// The session's two keys, one for each direction.
export const sessionKeys = async (privateKey, onceKey, challenge) => {
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: await importPoint(onceKey, ONCE, []) }, privateKey, 256)
  const secret = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey'])
  const key = (direction, usage) => crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: challenge, info: utf8(`fivenines-shell/${VERSION} ${direction}`) }, secret, { name: 'AES-GCM', length: 256 }, false, [usage])
  return { ours: await key('page to machine', 'encrypt'), theirs: await key('machine to page', 'decrypt') }
}
