import { h } from './dom.js'
import { copyButton } from './command.js'
import { banner, linkButton, showCard } from './card.js'
import { INSTANCES, instance } from './addresses.js'
import { fingerprint, keyLine } from './keys.js'

// An option is not cut at its hyphens at the end of a line.
const unbroken = (command) => command.split(/(--[a-z-]+)/).map((part) => part.startsWith('--') ? h('span', { class: 'unbroken' }, part) : part)

// What root runs on a machine to let this key in. `sudo` starts off, on both kinds of machine.
// `machine`: the instance the person comes from, or null. `fresh`: they come from "Add
// instance", so the card opens on a new machine; the other tab is one press away.
export const showCommand = async (t, { key, label, machine, fresh = false }) => {
  const words = t.key.command
  const line = keyLine({ key, label })
  const print = await fingerprint(key)
  const account = `shell-${label}`
  const command = () => fresh ? `--shell-key '${line}'${sudo.checked ? ' --shell-sudo' : ''}` : `sudo /opt/fivenines/fivenines_agent shell allow '${line}'${sudo.checked ? ' --sudo' : ''}`

  const [existing, fromNew] = [words.existing, words.fresh].map((text, at) => h('button', { type: 'button', role: 'tab', id: `tab-${at}`, 'aria-controls': 'panel' }, text))
  const instruction = h('p', { class: 'say' })
  const code = h('code', {})
  const whole = h('p', { class: 'note' }, words.whole, h('br'), h('code', {}))
  const noSudo = h('p', { class: 'note' }, words.noSudo)
  const sudo = h('input', { type: 'checkbox', role: 'switch', id: 'sudo', 'aria-label': words.giveSudo(account), 'aria-describedby': 'sudo-line' })
  const sudoLine = h('small', { id: 'sudo-line' })
  const warning = h('div', { class: 'said', role: 'status' })
  const compare = h('span', {})
  const copy = copyButton(t, command)
  const panel = h('div', { class: 'body', id: 'panel', role: 'tabpanel' })
  const back = linkButton('', INSTANCES)
  back.setAttribute('aria-describedby', 'next')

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
    noSudo.hidden = fresh
    whole.lastChild.replaceChildren(...unbroken(`fivenines_setup.sh TOKEN --shell-key 'p256:... ${label}'${sudo.checked ? ' --shell-sudo' : ''}`))
    sudoLine.textContent = sudo.checked ? words.withSudo : fresh ? words.withoutSudo : words.withoutSudoNow(account)
    warning.replaceChildren(...(sudo.checked ? [banner('warn', 'warning', words.warning, words.warningWhy)] : []))
    // On a new machine, the command did not run where the person comes from.
    const toOne = machine && !fresh
    back.textContent = toOne ? words.back : t.over.backToInstances
    back.href = toOne ? instance(machine) : INSTANCES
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
    noSudo,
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
    size: 'broad',
    body: [tabs, panel, h('p', { class: 'say', id: 'next' }, words.next), back],
    foot: [words.again, words.otherWay]
  })
}
