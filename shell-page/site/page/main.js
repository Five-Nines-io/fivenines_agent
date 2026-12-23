import { showCard } from './card.js'
import { HOME } from './addresses.js'
import { stringsFor } from './strings.js'

const t = stringsFor(navigator.languages)
document.documentElement.lang = t.lang

showCard(t, { eyebrow: t.shell, title: t.nothing.title, lead: t.nothing.lead, buttons: [{ label: t.openFivenines, href: HOME, primary: true }] })
