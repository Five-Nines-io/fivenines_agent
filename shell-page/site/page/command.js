import { h } from './dom.js'
import { icon } from './icons.js'

const COPIED_FOR = 1600 // milliseconds

// "Copied" speaks of the command on the screen: `again` is for one that has changed.
export const copyButton = (t, text) => {
  const say = (name, word) => [icon(name, 13), h('span', {}, word)]
  const button = h('button', { type: 'button', 'aria-live': 'polite' }, say('copy', t.copy))
  let timer
  const again = () => { clearTimeout(timer); button.replaceChildren(...say('copy', t.copy)) }
  button.addEventListener('click', async () => {
    const copied = text()
    try { await navigator.clipboard.writeText(copied) } catch { return } // the command can still be selected
    if (copied !== text()) return
    button.replaceChildren(...say('check', t.copied))
    clearTimeout(timer)
    timer = setTimeout(again, COPIED_FOR)
  })
  return { button, again }
}

// A command that never changes, to paste as it is.
export const command = (t, text) => h('div', { class: 'command' }, h('code', {}, text), copyButton(t, () => text).button)
