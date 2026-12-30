import { fromBase64url } from './bytes.js'

// Our server writes the links, and this page trusts it with nothing: every value has a
// shape, and one that has another is not there. What only informs is cleaned and cut.
const LABEL = /^[a-z][a-z0-9-]{0,23}$/

export const isLabel = (value) => typeof value === 'string' && LABEL.test(value)
export const isPoint = (value) => fromBase64url(value)?.length === 65 && fromBase64url(value)[0] === 4
export const isCredential = (value) => typeof value === 'string' && value.length <= 1364 && fromBase64url(value) !== null
export const isUuid = (value) => typeof value === 'string' && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value)
// The instance the person comes from, if the app says one: the way back is all it gives.
// `fresh`: they come from "Add instance", so the command is for a machine that has no agent yet.
const instanceOf = (machine) => isUuid(machine) ? machine : null
const isState = (value) => typeof value === 'string' && /^[A-Za-z0-9_.=-]{1,1024}$/.test(value)

// A name to show: no control character, none that is invisible or turns the text around.
const plain = (value, most) => typeof value === 'string' ? [...value.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, '')].slice(0, most).join('').trim() : ''

// What each link must carry, and what is made of the rest.
const LINKS = {
  new: ({ state, email, organization, label, machine, fresh }) => isState(state) &&
    { state, email: plain(email, 254), organization: plain(organization, 100), label: isLabel(label) ? label : '', machine: instanceOf(machine), fresh: fresh === true },
  saved: ({ credential }) => isCredential(credential) && { credential },
  refused: ({ credential, code, state }) =>
    ({ code: String(code), credential: isCredential(credential) ? credential : null, state: isState(state) ? state : null }),
  show: ({ credential, key, label, machine, fresh }) => isCredential(credential) && isPoint(key) && isLabel(label) && { credential, key, label, machine: instanceOf(machine), fresh: fresh === true }
}

const read = (value) => JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(fromBase64url(value)))
const localeOf = ({ locale }) => typeof locale === 'string' ? locale : undefined

// What opens a shell: the relay's two tickets, and the person's keys. The page cannot check
// a ticket, only the relay can. It takes from it which session the machine has to name.
const TICKET = String.raw`([0-9a-f]{8}\.[A-Za-z0-9_-]{1,3900}\.[A-Za-z0-9_-]{86})`
const OPEN = new RegExp(`^#o=${TICKET}&r=${TICKET}&k=([A-Za-z0-9_-]{1,65536})$`)
const KEYS_MOST = 20
const readOpen = ([, open, resume, value]) => {
  const [{ s: session, h: machine }, next] = [open, resume].map((ticket) => read(ticket.split('.')[1]))
  const carried = read(value)
  if (!isUuid(session) || !isUuid(machine) || next.s !== session || next.h !== machine || !Array.isArray(carried.keys)) return null
  const keys = carried.keys.filter((key) => isCredential(key?.credential) && isPoint(key.key)).slice(0, KEYS_MOST).map(({ credential, key }) => ({ credential, key }))
  return { kind: 'open', locale: localeOf(carried), open, resume, session, machine, keys }
}

// { kind, locale, ... } or null. `hash` is what follows the "#": it reaches no server.
export const readLink = (hash) => {
  try {
    const opening = OPEN.exec(hash)
    if (opening) return readOpen(opening)
    const [, kind, value] = /^#([a-z]+)=([A-Za-z0-9_-]{1,16384})$/.exec(hash) ?? []
    if (!Object.hasOwn(LINKS, kind)) return null
    const carried = read(value)
    const known = LINKS[kind](carried)
    return known ? { kind, locale: localeOf(carried), ...known } : null
  } catch { return null }
}
