import { fromBase64url, toBase64url } from './bytes.js'
import { isCredential, isLabel, isPoint, isUuid } from './link.js'

const SITE = 'shell.fivenines.io'
const ES256 = -7
// What precedes the 65 bytes of a P-256 point where browsers give a public key (SPKI).
const BEFORE_POINT = [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00]
const random = () => crypto.getRandomValues(new Uint8Array(32))

// What went wrong here and not in the browser, each with a name of its own, which the card
// shows as it shows the browser's: a person without a console can read it to somebody.
const wrong = (name) => Object.assign(new Error(), { name })
// The browser says one thing, NotAllowedError, for a window closed, a time that ran out, a
// passkey that is not here and a password manager that failed.
export const nameOf = (error) => typeof error?.name === 'string' && /^[A-Za-z]{1,40}$/.test(error.name) ? error.name : 'Error'
// No other try would do better with this one.
export const cannotServe = (error) => ['UnusableKey', 'NoPasskeys', 'NotSupportedError'].includes(nameOf(error))

const passkeys = () => {
  if (!navigator.credentials) throw wrong('NoPasskeys')
  return navigator.credentials
}

// An answer may come from a password manager, which writes it as it likes: bytes, or a view on
// them. What is read loosely here is not trusted more: the machine checks the signature.
const bytesOf = (value) => {
  if (typeof value !== 'object') throw wrong('UnreadableAnswer')
  const bytes = ArrayBuffer.isView(value) ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength) : new Uint8Array(value)
  if (bytes.length === 0) throw wrong('UnreadableAnswer')
  return bytes
}
const credentialOf = ({ id, rawId }) => {
  try { return toBase64url(bytesOf(rawId)) } catch { /* its other writing */ }
  if (!isCredential(id)) throw wrong('UnreadableAnswer')
  return id
}

// A new passkey: { credential, key }. Its name is what a password manager lists it under, and
// may cut at the end: the device first, since the address is the same for all of a person's.
export const createKey = async ({ device, email }, signal) => {
  const name = device ? `${device}, ${email}` : email
  const answer = await passkeys().create({
    signal,
    publicKey: {
      rp: { id: SITE, name: 'Fivenines Shell' },
      // Random each time: with an id used before, the browser replaces the key that had it.
      user: { id: random(), name, displayName: name },
      challenge: random(), // nobody checks it: the machine checks each signature, later
      pubKeyCredParams: [{ type: 'public-key', alg: ES256 }],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      attestation: 'none'
    }
  })
  let credential, spki, flags, algorithm
  try {
    credential = credentialOf(answer)
    algorithm = answer.response.getPublicKeyAlgorithm()
    flags = bytesOf(answer.response.getAuthenticatorData())[32]
    const written = answer.response.getPublicKey() // null for an algorithm the browser does not know
    spki = written === null ? [] : bytesOf(written)
  } catch { throw wrong('UnreadableAnswer') }
  if (algorithm !== ES256 || !(flags & 4) || BEFORE_POINT.some((byte, at) => spki[at] !== byte)) throw wrong('UnusableKey')
  const key = toBase64url(spki.slice(BEFORE_POINT.length))
  if (!isPoint(key)) throw wrong('UnusableKey')
  return { credential, key }
}

// A signature of `challenge` by one of `credentials`. A password manager may give back another
// passkey of this site, and the browser does not look.
const signatureOf = async (challenge, credentials, signal) => {
  const answer = await passkeys().get({
    signal,
    publicKey: { rpId: SITE, challenge, allowCredentials: credentials.map((credential) => ({ type: 'public-key', id: fromBase64url(credential) })), userVerification: 'required' }
  })
  let credential, response
  try {
    const { authenticatorData, clientDataJSON, signature } = answer.response
    credential = credentialOf(answer)
    response = { authenticatorData: bytesOf(authenticatorData), clientDataJSON: bytesOf(clientDataJSON), signature: bytesOf(signature) }
  } catch { throw wrong('UnreadableAnswer') }
  if (!credentials.includes(credential)) throw wrong('KeyNotAsked')
  return { credential, response }
}

// WebAuthn writes a signature as DER, WebCrypto reads two numbers of 32 bytes.
export const rawSignature = (der) => {
  const number = (at) => {
    const bytes = der.slice(at + 2, at + 2 + der[at + 1])
    const digits = bytes.slice(bytes.findIndex((byte) => byte !== 0))
    return [[...Array(32 - digits.length).fill(0), ...digits], at + 2 + der[at + 1]]
  }
  const [r, next] = number(2)
  return new Uint8Array([...r, ...number(next)[0]])
}

// Does the person hold the passkey whose public key is `key`? Their browser signs for it.
export const holdsKey = async ({ credential, key }, signal) => {
  const { response } = await signatureOf(random(), [credential], signal)
  try {
    const signed = new Uint8Array([...response.authenticatorData, ...new Uint8Array(await crypto.subtle.digest('SHA-256', response.clientDataJSON))])
    const point = await crypto.subtle.importKey('raw', fromBase64url(key), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, point, rawSignature(response.signature), signed)
  } catch { return false }
}

// The person's signature of a request, by one of `keys`: { key, response }. Only the machine
// can say what it is worth.
export const signRequest = async (challenge, keys, signal) => {
  const { credential, response } = await signatureOf(challenge, keys.map((one) => one.credential), signal)
  return { key: keys.find((one) => one.credential === credential).key, response }
}

// The public half of the keys made in this browser. A browser that keeps nothing still makes
// keys: their command is shown later, with the passkey. `machine`: the instance the person came
// from when they made it, or null. `fresh`: they came from "Add instance".
export const keepKey = ({ credential, key, label, device, machine, fresh }) => {
  try { localStorage.setItem(`key:${credential}`, JSON.stringify({ key, label, device, machine, fresh })) } catch { /* nothing is kept */ }
}
export const keptKey = (credential) => {
  try {
    const { key, label, device, machine, fresh } = JSON.parse(localStorage.getItem(`key:${credential}`))
    return isCredential(credential) && isPoint(key) && isLabel(label) ? { credential, key, label, device: String(device ?? ''), machine: isUuid(machine) ? machine : null, fresh: fresh === true } : null
  } catch { return null }
}

// What a person compares by eye with what the machine prints.
export const fingerprint = async (key) => `SHA256:${toBase64url(await crypto.subtle.digest('SHA-256', fromBase64url(key)))}`

// The line root adds. Built from two values that match their grammar, and from nothing else:
// a quote in one of them would run a command as root.
export const keyLine = ({ key, label }) => {
  if (!isPoint(key) || !isLabel(label)) throw new TypeError('not a key and a name')
  return `p256:${btoa(String.fromCharCode(...fromBase64url(key)))} ${label}`
}
