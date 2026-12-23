import { fromBase64url } from './bytes.js'

// Our server writes the links, and this page trusts it with nothing: every value has a
// shape, and one that has another is not there. What only informs is cleaned and cut.
const LABEL = /^[a-z][a-z0-9-]{0,23}$/

export const isLabel = (value) => typeof value === 'string' && LABEL.test(value)
export const isPoint = (value) => fromBase64url(value)?.length === 65 && fromBase64url(value)[0] === 4
export const isCredential = (value) => typeof value === 'string' && value.length <= 1364 && fromBase64url(value) !== null
const isState = (value) => typeof value === 'string' && /^[A-Za-z0-9_.=-]{1,1024}$/.test(value)

// A name to show: no control character, none that is invisible or turns the text around.
const plain = (value, most) => typeof value === 'string' ? [...value.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, '')].slice(0, most).join('').trim() : ''

// What each link must carry, and what is made of the rest.
const LINKS = {
  new: ({ state, email, organization, label }) => isState(state) &&
    { state, email: plain(email, 254), organization: plain(organization, 100), label: isLabel(label) ? label : '' },
  saved: ({ credential }) => isCredential(credential) && { credential },
  refused: ({ credential, code, state }) =>
    ({ code: String(code), credential: isCredential(credential) ? credential : null, state: isState(state) ? state : null }),
  show: ({ credential, key, label }) => isCredential(credential) && isPoint(key) && isLabel(label) && { credential, key, label }
}

// { kind, locale, ... } or null. `hash` is what follows the "#": it reaches no server.
export const readLink = (hash) => {
  const [, kind, value] = /^#([a-z]+)=([A-Za-z0-9_-]{1,16384})$/.exec(hash) ?? []
  if (!Object.hasOwn(LINKS, kind)) return null
  try {
    const carried = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(fromBase64url(value)))
    const read = LINKS[kind](carried)
    return read ? { kind, locale: typeof carried.locale === 'string' ? carried.locale : undefined, ...read } : null
  } catch { return null }
}
