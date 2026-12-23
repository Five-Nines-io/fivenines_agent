import { h } from './dom.js'
import { icon } from './icons.js'
import { linkButton, showCard } from './card.js'
import { HOME } from './addresses.js'
import { fingerprint, keyLine } from './keys.js'

const COPIED_FOR = 1600 // milliseconds

// An option is not cut at its hyphens at the end of a line.
const unbroken = (command) => command.split(/(--[a-z-]+)/).map((part) => part.startsWith('--') ? h('span', { class: 'unbroken' }, part) : part)

// "Copied" speaks of the command on the screen: `again` is for one that has changed.
const copyButton = (t, text) => {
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

// What root runs on a machine to let this key in. `sudo` starts off, on both kinds of machine.
export const showCommand = async (t, { key, label }) => {
  const words = t.key.command
  const line = keyLine({ key, label })
  const print = await fingerprint(key)
  const account = `shell-${label}`
  const command = () => fresh ? `--shell-key '${line}'${sudo.checked ? ' --shell-sudo' : ''}` : `sudo /opt/fivenines/fivenines_agent shell allow '${line}'${sudo.checked ? ' --sudo' : ''}`
  let fresh = false

  const [existing, fromNew] = [words.existing, words.fresh].map((text, at) => h('button', { type: 'button', role: 'tab', id: `tab-${at}`, 'aria-controls': 'panel' }, text))
  const instruction = h('p', { class: 'say' })
  const code = h('code', {})
  const whole = h('p', { class: 'note' }, words.whole, h('br'), h('code', {}))
  const sudo = h('input', { type: 'checkbox', role: 'switch', id: 'sudo', 'aria-label': words.giveSudo(account), 'aria-describedby': 'sudo-line' })
  const sudoLine = h('small', { id: 'sudo-line' })
  const warning = h('div', { class: 'warning', role: 'status' })
  const compare = h('span', {})
  const copy = copyButton(t, command)
  const panel = h('div', { class: 'body', id: 'panel', role: 'tabpanel' })

  const draw = () => {
    for (const [tab, open] of [[existing, !fresh], [fromNew, fresh]]) {
      tab.setAttribute('aria-selected', open)
      tab.tabIndex = open ? 0 : -1
    }
    panel.setAttribute('aria-labelledby', (fresh ? fromNew : existing).id)
    copy.again()
    instruction.textContent = fresh ? words.addAtEnd : words.run
    code.replaceChildren(...unbroken(command()))
    whole.hidden = !fresh
    whole.lastChild.replaceChildren(...unbroken(`fivenines_setup.sh TOKEN --shell-key 'p256:... ${label}'${sudo.checked ? ' --shell-sudo' : ''}`))
    sudoLine.textContent = sudo.checked ? words.withSudo : fresh ? words.withoutSudo : words.withoutSudoNow(account)
    warning.replaceChildren(...(sudo.checked ? [icon('warning', 16), h('div', {}, h('b', {}, words.warning), h('span', {}, words.warningWhy))] : []))
    compare.textContent = fresh ? words.compareNew : words.compare
  }
  const choose = (next) => { fresh = next; draw() }
  existing.addEventListener('click', () => choose(false))
  fromNew.addEventListener('click', () => choose(true))
  const tabs = h('div', { class: 'tabs', role: 'tablist', 'aria-label': words.which }, existing, fromNew)
  tabs.addEventListener('keydown', ({ key }) => {
    if (key !== 'ArrowLeft' && key !== 'ArrowRight') return
    choose(!fresh)
    ;(fresh ? fromNew : existing).focus()
  })
  sudo.addEventListener('change', draw)
  draw()

  const [before, after] = words.code
  panel.append(
    instruction,
    h('div', { class: 'command' }, code, copy.button),
    whole,
    h('label', { class: 'switch' }, sudo, h('span', {}, words.giveSudo(account), sudoLine)),
    warning,
    h('div', { class: 'answer' },
      h('h2', {}, words.answer),
      h('div', {}, compare, h('code', {}, print)),
      h('span', {}, before, h('code', {}, 'K7QF-2MXD-9TRA'), after)))
  showCard(t, {
    eyebrow: t.key.eyebrow,
    title: words.title,
    lead: words.lead,
    broad: true,
    body: [tabs, panel, linkButton(t.back, HOME)],
    foot: [words.again, words.otherWay]
  })
}
