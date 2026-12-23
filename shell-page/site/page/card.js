import { h } from './dom.js'
import { SOURCE } from './addresses.js'

const button = ({ label, href, primary }) => h('a', { class: primary ? 'button primary' : 'button', href }, label)

// One card in the middle of the page, and the line saying what this site is.
export const showCard = (t, { eyebrow, title, lead, buttons = [] }) => {
  document.body.replaceChildren(
    h('main', { class: 'site' },
      h('div', { class: 'card' },
        h('img', { class: 'logo', src: '/logo.svg', alt: 'Fivenines' }),
        h('div', { class: 'heading' },
          h('span', { class: 'eyebrow' }, eyebrow),
          h('h1', {}, title),
          lead && h('p', {}, lead)),
        h('div', { class: 'body' }, buttons.map(button))),
      h('p', { class: 'about' }, t.separate, ' ', h('a', { href: SOURCE }, t.readSource))))
}
