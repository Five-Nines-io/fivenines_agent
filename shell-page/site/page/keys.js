import { fromBase64url, toBase64url } from './bytes.js'
import { isCredential, isLabel, isPoint, isUuid } from './link.js'

const SITE = 'shell.fivenines.io'
const ES256 = -7
// What precedes the 65 bytes of a P-256 point where browsers give a public key (SPKI).
const BEFORE_POINT = [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00]
const random = () => crypto.getRandomValues(new Uint8Array(32))

// The browser says one thing for a window closed, a time that ran out and a passkey that is
// not here: the person can try again.
export const isClosed = (error) => error?.name === 'NotAllowedError' || error?.name === 'AbortError'

// A new passkey: { credential, key }. Any error but the one above: it cannot serve here.
export const createKey = async (email, signal) => {
  const { rawId, response } = await navigator.credentials.create({
    signal,
    publicKey: {
      rp: { id: SITE, name: 'Fivenines Shell' },
      // Random each time: with an id used before, the browser replaces the key that had it.
      user: { id: random(), name: email, displayName: email },
      challenge: random(), // nobody checks it: the machine checks each signature, later
      pubKeyCredParams: [{ type: 'public-key', alg: ES256 }],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      attestation: 'none'
    }
  })
  const spki = new Uint8Array(response.getPublicKey() ?? [])
  const verified = new Uint8Array(response.getAuthenticatorData())[32] & 4
  if (response.getPublicKeyAlgorithm() !== ES256 || !verified || BEFORE_POINT.some((byte, at) => spki[at] !== byte)) throw new TypeError('not a key the machines can check')
  const key = toBase64url(spki.slice(BEFORE_POINT.length))
  if (!isPoint(key)) throw new TypeError('not a point')
  return { credential: toBase64url(rawId), key }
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
  const { response } = await navigator.credentials.get({
    signal,
    publicKey: { rpId: SITE, challenge: random(), allowCredentials: [{ type: 'public-key', id: fromBase64url(credential) }], userVerification: 'required' }
  })
  try {
    const signed = new Uint8Array([...new Uint8Array(response.authenticatorData), ...new Uint8Array(await crypto.subtle.digest('SHA-256', response.clientDataJSON))])
    const point = await crypto.subtle.importKey('raw', fromBase64url(key), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, point, rawSignature(new Uint8Array(response.signature)), signed)
  } catch { return false }
}

// The person's signature of a request, by one of `keys`: { key, response }, or null when they
// did not sign. Only the machine can say what it is worth.
export const signRequest = async (challenge, keys, signal) => {
  try {
    const { rawId, response } = await navigator.credentials.get({
      signal,
      publicKey: { rpId: SITE, challenge, allowCredentials: keys.map(({ credential }) => ({ type: 'public-key', id: fromBase64url(credential) })), userVerification: 'required' }
    })
    const used = keys.find(({ credential }) => credential === toBase64url(rawId))
    return used ? { key: used.key, response } : null
  } catch { return null }
}

// The public half of the keys made in this browser. A browser that keeps nothing still makes
// keys: their command is shown later, with the passkey. `machine`: the instance the person came
// from when they made it, or null.
export const keepKey = ({ credential, key, label, device, machine }) => {
  try { localStorage.setItem(`key:${credential}`, JSON.stringify({ key, label, device, machine })) } catch { /* nothing is kept */ }
}
export const keptKey = (credential) => {
  try {
    const { key, label, device, machine } = JSON.parse(localStorage.getItem(`key:${credential}`))
    return isCredential(credential) && isPoint(key) && isLabel(label) ? { credential, key, label, device: String(device ?? ''), machine: isUuid(machine) ? machine : null } : null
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
