import { h } from './dom.js'
import { banner, submitButton } from './card.js'
import { nameOf } from './keys.js'

// The technical name of an error, small. Its own sentence goes to the console.
export const errorName = (error) => {
  const name = nameOf(error)
  console.warn(`${name} ${error?.message ?? ''}`)
  return h('code', {}, name)
}

// What a passkey that did not answer leaves in the card, beside the rest. The browser's word
// for why says too little to repeat it as a reason: its name is there, small, for whoever helps
// the person, and the browser's own sentence in the console. Neither is sent anywhere.
export const unsignedPlace = (t) => {
  const element = h('div', { role: 'status', class: 'said' })
  return {
    element,
    clear: () => {
      // The button that goes away with it leaves the keyboard's place to the card's own.
      if (element.contains(document.activeElement)) element.closest('form').querySelector('.button.primary').focus({ preventScroll: true })
      element.replaceChildren()
    },
    say: (error, [title, text]) => {
      const said = banner('warn', 'warning', title, text, { action: submitButton(t.tryAgain, { small: true }) })
      said.querySelector('div').append(errorName(error))
      element.replaceChildren(said)
      element.scrollIntoView({ block: 'nearest' })
    }
  }
}
