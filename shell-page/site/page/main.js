import { linkButton, showCard } from './card.js'
import { HOME } from './addresses.js'
import { keyCards } from './key-cards.js'
import { readLink } from './link.js'
import { stringsFor } from './strings.js'

const nothing = (t) => showCard(t, { eyebrow: t.shell, ...t.nothing, body: [linkButton(t.openFivenines, HOME, { primary: true })] })

let visit = new AbortController()

const open = () => {
  // The passkey window of the link before, if one is open, closes with its card.
  visit.abort()
  visit = new AbortController()
  const link = readLink(location.hash)
  // What the link carries leaves the address bar, and the tab's history, at once.
  if (location.hash) history.replaceState(null, '', location.origin + location.pathname)
  const t = stringsFor([link?.locale, ...navigator.languages])
  document.documentElement.lang = t.lang
  if (link) keyCards[link.kind](t, link, visit.signal)
  else nothing(t)
}

// A link opened over the page changes what follows the "#", and loads nothing.
addEventListener('hashchange', () => { if (location.hash) open() })
open()
