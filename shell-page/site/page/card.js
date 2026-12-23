import { h } from './dom.js'
import { icon } from './icons.js'
import { SOURCE } from './addresses.js'

const buttonClass = (primary) => primary ? 'button primary' : 'button'

export const linkButton = (label, href, { primary = false } = {}) => h('a', { class: buttonClass(primary), href }, label)
export const submitButton = (label, { iconName = null } = {}) => h('button', { class: buttonClass(true), type: 'submit' }, iconName && icon(iconName, 14), label)

// Facts, each with its name.
export const facts = (rows) => h('dl', { class: 'facts' }, rows.map(([name, value]) => h('div', {}, h('dt', {}, name), h('dd', {}, value))))

// A field with its line below: a hint, or what is wrong, which takes its place.
export const field = ({ name, label, value = '', most, hint = '', plain = false }) => {
  const line = h('small', { id: `${name}-line`, role: 'status' }, hint)
  const input = h('input', { name, value, maxlength: most, 'aria-label': label, 'aria-describedby': line.id, autocomplete: 'off', ...(plain && { autocapitalize: 'none', autocorrect: 'off', spellcheck: 'false' }) })
  const say = (text, wrong) => {
    line.textContent = text
    line.classList.toggle('wrong', wrong)
    if (wrong) input.setAttribute('aria-invalid', 'true')
    else input.removeAttribute('aria-invalid')
  }
  return { element: h('label', { class: 'field' }, h('span', {}, label), input, line), input, hint: (text) => say(text, false), fault: (text) => say(text, true) }
}

// A form does one thing at a time: `act` runs once until it ends. The button is not disabled
// meanwhile, which would take the keyboard's place away from it.
export const form = (act, ...children) => {
  const element = h('form', { class: 'body', novalidate: true }, children)
  element.addEventListener('submit', async (event) => {
    event.preventDefault()
    if (element.hasAttribute('data-busy')) return
    element.setAttribute('data-busy', '')
    try { await act() } finally { element.removeAttribute('data-busy') }
  })
  return element
}

// One card in the middle of the page, and the line saying what this site is.
export const showCard = (t, { eyebrow, title, lead, body = [], foot = [], broad = false }) => {
  const heading = h('h1', { tabindex: -1 }, title)
  const replaces = document.querySelector('main') !== null
  document.body.replaceChildren(
    h('main', { class: 'site' },
      h('div', { class: broad ? 'card broad' : 'card' },
        h('img', { class: 'logo', src: '/logo.svg', alt: 'Fivenines' }),
        h('div', { class: 'heading' },
          h('span', { class: 'eyebrow' }, eyebrow),
          heading,
          h('p', {}, lead)),
        body instanceof Node ? body : h('div', { class: 'body' }, body),
        foot.map((line) => h('p', { class: 'foot' }, line))),
      h('p', { class: 'about' }, t.separate, ' ', h('a', { href: SOURCE }, t.readSource))))
  // The next card of a visit: whoever cannot see it change is brought to its title.
  if (replaces) heading.focus()
}
