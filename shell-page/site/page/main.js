import { linkButton, showCard } from './card.js'
import { HOME } from './addresses.js'
import { showEnd } from './end-cards.js'
import { keyCards } from './key-cards.js'
import { readLink } from './link.js'
import { openShell } from './open-cards.js'
import { stringsFor } from './strings.js'

const nothing = (t) => showCard(t, { eyebrow: t.shell, ...t.nothing, body: [linkButton(t.openFivenines, HOME, { primary: true })] })

let visit = new AbortController()

// A terminal is open: a reload would lose it, so the browser asks first, and the page that
// comes after a reload knows what was lost.
const LOST = 'shell'
let isLive = false
const ask = (event) => event.preventDefault()
const live = (now) => {
  isLive = now
  if (now) addEventListener('beforeunload', ask)
  else removeEventListener('beforeunload', ask)
  try { now ? sessionStorage.setItem(LOST, '1') : sessionStorage.removeItem(LOST) } catch { /* nothing is kept */ }
}
const wasLost = () => { try { return sessionStorage.getItem(LOST) !== null } catch { return false } }

const open = () => {
  const link = readLink(location.hash)
  // What the link carries leaves the address bar, and this tab's own history, at once. The
  // browser may still keep the address it was opened with, in the history of all its tabs.
  if (location.hash) history.replaceState(null, '', location.origin + location.pathname)
  if (isLive) return // another link does not end a shell
  // The passkey window of the link before, if one is open, closes with its card.
  visit.abort()
  visit = new AbortController()
  const t = stringsFor([link?.locale, ...navigator.languages])
  document.documentElement.lang = t.lang
  if (!link) return wasLost() ? showEnd(t, 'reloaded') : nothing(t)
  live(false)
  if (link.kind === 'open' && !globalThis.PublicKeyCredential) showEnd(t, 'no_passkeys')
  else if (link.kind === 'open') openShell(t, link, visit.signal, live)
  else keyCards[link.kind](t, link, visit.signal)
}

// A link opened over the page changes what follows the "#", and loads nothing.
addEventListener('hashchange', () => { if (location.hash) open() })
open()
