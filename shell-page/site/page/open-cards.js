// From the link to the terminal: the page calls the machine, says who answers, and has the
// person sign with their passkey for that machine and that account.
import { h } from './dom.js'
import { icon } from './icons.js'
import { banner, facts, field, form, linkButton, showCard, submitButton } from './card.js'
import { instance } from './addresses.js'
import { command } from './command.js'
import { showEnd } from './end-cards.js'
import { nameOf, signRequest } from './keys.js'
import { machineCode, makeOnceKey, pointHash, requestMessage, sessionKeys, typedCode, writeRequest } from './protocol.js'
import { recognize, remember } from './machines.js'
import { Session } from './session.js'
import { showTerminal } from './terminal-screen.js'
import { clockTime, countdown } from './time.js'
import { unsignedPlace } from './unsigned.js'

const SHOW_CODE = 'sudo /opt/fivenines/fivenines_agent shell list'
const CONFIG = '/etc/fivenines_shell/config'
const SIGN_WITHIN = 120 // seconds, the machine's
const SLOW = 5 // seconds
// The machine writes this right after its first lines when a shell cannot start
// (docs/remote-shell-protocol.md, section 7). It is looked for in the first bytes alone.
const CANNOT_START = '[fivenines] The shell cannot start:'
const HEAD_MOST = 4096
const LONG = 24 // characters: beyond, a name is not repeated in every sentence

const short = (name) => name.length > LONG ? null : name
const cancel = (t, link) => h('a', { href: instance(link.machine) }, t.open.cancel)

// Every second, for as long as `element` is on the page.
const each = (element, tick) => {
  tick()
  const timer = setInterval(() => element.isConnected ? tick() : clearInterval(timer), 1000)
}

const showContact = (t, link) => {
  const words = t.open
  const began = performance.now()
  const waited = h('small', {})
  const step = (state, title, meta = null) => h('li', { class: state, 'aria-current': state === 'running' && 'step' }, h('span', { class: 'mark' }, state === 'done' && icon('check', 11)), h('b', {}, title), meta)
  const { heading, below } = showCard(t, {
    eyebrow: words.eyebrow,
    ...words.contacting,
    body: [h('ol', { class: 'steps', 'aria-label': words.steps.label },
      step('done', words.steps.sent, h('small', {}, clockTime(t, new Date(), { seconds: true }))),
      step('running', words.steps.answers, waited),
      step('todo', words.steps.sign))],
    foot: [[words.changedMind, ' ', cancel(t, link)]]
  })
  below.setAttribute('role', 'status')
  each(waited, () => {
    const seconds = Math.round((performance.now() - began) / 1000)
    waited.textContent = `${seconds} s`
    if (seconds < SLOW || heading.textContent === words.waiting.title) return // said once
    heading.textContent = words.waiting.title
    below.textContent = words.waiting.lead
  })
}

// The name is not enough: the code read on the machine itself, typed here, says that its new
// key is right. The page never prints the code it was given, which would only be compared
// with half an eye.
const askCode = (t, link, { hello, machine, code, next }) => {
  const words = t.open
  const { name } = hello
  const typed = field({ name: 'code', label: words.typeCode(name), most: 24, plain: true, placeholder: 'XXXX-XXXX-XXXX' })
  const check = submitButton(words.check)
  check.disabled = true
  typed.input.addEventListener('input', () => { check.disabled = !typed.input.value.trim(); typed.hint('') })
  const [line, of, end] = words.twoMachines
  const changed = machine.is === 'changed'
  showCard(t, {
    ...(changed
      ? { eyebrow: words.stop, title: words.changed.title(name), lead: words.changed.lead }
      : { title: words.title, lead: words.lookalike(machine.like, name) }),
    size: 'medium',
    body: form(async () => {
      if (typedCode(typed.input.value) === await code) return next()
      typed.fault(words.wrongCode(name))
      typed.input.focus()
    },
    changed && banner('warn', 'warning', words.changed.question(name), words.changed.answer(name)),
    h('p', { class: 'say' }, words.readCode(name)),
    command(t, SHOW_CODE),
    typed.element,
    changed && h('p', { class: 'note' }, line, h('code', {}, 'name'), of, h('code', {}, CONFIG), end),
    check,
    linkButton(words.cancel, instance(link.machine)))
  })
}

// The accounts of the machine that the person's keys open, each with those keys. An ordinary
// one comes first: sudo is for whoever asks for it.
const accountsOf = async (hello, link) => {
  const keys = await Promise.all(link.keys.map(async (key) => ({ ...key, hash: await pointHash(key.key) })))
  const found = new Map()
  for (const { key, user, sudo } of hello.accounts) {
    const theirs = keys.find(({ hash }) => hash === key)
    if (!theirs) continue
    const id = `${user} ${sudo}`
    found.set(id, { user, sudo, keys: [...found.get(id)?.keys ?? [], theirs] })
  }
  return [...found.values()].sort((one, other) => one.sudo - other.sudo)
}

const showSign = (t, link, { hello, machine, code, accounts, until, prepare, sign }) => {
  const words = t.open
  const name = short(hello.name)
  let account = accounts[0]

  const sudo = h('span', { class: 'word warn' }, words.sudo)
  const says = h('dd', { class: 'say' })
  const choose = accounts.length > 1 && h('select', { 'aria-label': words.account }, accounts.map(({ user }) => h('option', {}, user)))
  const draw = () => {
    sudo.hidden = !account.sudo
    says.textContent = account.sudo ? words.withSudo(name) : words.ordinary
  }
  if (choose) choose.addEventListener('change', () => { if (!choose.disabled) { account = accounts[choose.selectedIndex]; draw(); write() } })
  draw()

  // Written before the touch, which then asks for the passkey itself: some browsers refuse one
  // that is asked for after a wait. Each serves once: another try has a key and a challenge of
  // its own.
  let request = null
  const write = async () => {
    const theirs = account
    request = null
    const written = await prepare(theirs).catch(() => null) // the touch then says why
    if (theirs === account) request = written
  }
  const unsigned = unsignedPlace(t)
  const left = h('span', { class: 'count' })
  const [before, after] = words.waits(name)
  showCard(t, {
    title: words.title,
    size: 'medium',
    body: form(async () => {
      unsigned.clear()
      // What is on the screen is what is being signed.
      if (choose) choose.disabled = true
      let signed = false
      try {
        await sign(account, request ?? await prepare(account), () => { signed = true })
      } catch (error) {
        write()
        if (choose) Object.assign(choose, { disabled: false, selectedIndex: accounts.indexOf(account) })
        return unsigned.say(error, signed ? words.notFinished : nameOf(error) === 'KeyNotAsked' ? words.notAllowed(name, account.user) : words.notSigned)
      }
      return new Promise(() => {}) // the terminal takes this card's place
    },
    unsigned.element,
    h('dl', { class: 'signed' },
      h('div', {},
        h('dt', {}, words.machine),
        h('dd', { class: name ? 'name' : 'name long' }, hello.name),
        machine.before && h('dd', { class: 'say' }, words.before(machine.before)),
        machine.is === 'new' && [
          h('dd', { class: 'code' }, h('span', {}, words.code), ' ', h('code', {}, code)),
          h('dd', { class: 'say' }, words.first(name)),
          h('dd', { class: 'note' }, words.again, ' ', h('code', {}, SHOW_CODE))
        ]),
      h('div', {},
        h('dt', {}, words.account),
        h('dd', { class: 'account' }, choose || account.user, sudo),
        says)),
    facts(words.facts(hello.maxMinutes, hello.idleMinutes)),
    submitButton(words.act(name), { iconName: 'key' }),
    h('p', { class: 'note centered' }, before, left, `${after} ${words.notRight} `, cancel(t, link)))
  })
  write()
  each(left, () => { left.textContent = countdown((until - performance.now()) / 1000) })
}

// A shell, from its link to its end. `live` says when a terminal is open, and when it is not
// any more: until then a reload, or another link, would lose it.
export const openShell = (t, link, signal, live) => {
  if (signal.aborted) return
  const { session: id, machine: machineId } = link
  let hello = null
  let screen = null
  let since
  let head = '' // the first bytes of its output
  let ended = null
  let isClosed = false
  let askingCode = false
  let user
  // The passkey window, if one is open, closes with its card.
  const card = new AbortController()
  signal.addEventListener('abort', () => card.abort())
  const over = () => showEnd(t, ended, {
    name: hello?.name,
    session: id,
    machine: machineId,
    opened: screen !== null,
    isClosed,
    most: hello?.maxMinutes,
    idle: hello?.idleMinutes,
    minutes: Math.max(1, Math.round((performance.now() - since) / 60_000)),
    at: clockTime(t)
  })

  const heard = {
    hello: async (said, at) => {
      hello = said
      const accounts = await accountsOf(hello, link)
      if (accounts.length === 0) { session.leave(); return heard.over('key_unknown') }
      const machine = await recognize(hello)
      // It takes a while, on purpose: it goes on while the person reads.
      const code = machine.is === 'known' ? null : machineCode(hello)
      if (signal.aborted) return
      const prepare = async (account) => {
        const once = await makeOnceKey()
        return { once, ...await writeRequest(hello, account, once.point) }
      }
      // `answered`: the key did its part. The card must not say after it that it did not.
      const sign = async (account, { once, bytes, challenge }, answered) => {
        const signed = await signRequest(challenge, account.keys, card.signal)
        card.signal.throwIfAborted()
        answered()
        // Whoever signs has read which machine it is for.
        await remember(hello)
        user = account.user
        session.ask(requestMessage(signed.key, signed.response, bytes), await sessionKeys(once.privateKey, hello.onceKey, challenge), hello.maxMinutes)
      }
      const ready = async (machine) => {
        askingCode = false
        if (signal.aborted) return
        if (ended) return over()
        const shown = await code
        if (!signal.aborted && !ended) showSign(t, link, { hello, machine, code: shown, accounts, until: at.steady + SIGN_WITHIN * 1000, prepare, sign })
      }
      if (machine.is === 'known' || machine.is === 'new') return ready(machine)
      askingCode = true
      askCode(t, link, { hello, machine, code, next: async () => { await remember(hello); return ready({ is: 'known' }) } })
    },
    begun: () => {
      since = performance.now()
      live(true)
      screen = showTerminal(t, { hello, session, user })
    },
    output: (bytes) => {
      if (head.length < HEAD_MOST) head += String.fromCharCode(...bytes.subarray(0, HEAD_MOST - head.length))
      screen.output(bytes)
    },
    clock: (clock) => screen.clock(clock),
    dropped: (last) => screen?.dropped(last),
    back: () => screen?.back(),
    over: (why, saidByMachine = false) => {
      if (signal.aborted) return
      isClosed = saidByMachine
      if (screen) live(false)
      end(why)
    }
  }
  const end = (why) => {
    ended = why
    card.abort()
    // What the machine wrote says why, and stays.
    if (why === 'exit' && isClosed && head.includes(CANNOT_START)) return screen.notStarted(machineId)
    screen?.close()
    // The code is worth typing even now: the next shell then opens without it.
    if (!askingCode) over()
  }
  showContact(t, link)
  const session = new Session(link, heard)
  signal.addEventListener('abort', () => { session.leave(); screen?.close() })
  // Whoever leaves the page ends the shell: nothing can take it back. The machine need not
  // wait three minutes to know it. The browser may keep the page as it was, and show it again:
  // it keeps this card, not the terminal and its text.
  addEventListener('pagehide', () => { session.leave(); if (!ended) end('reloaded'); screen?.forget() }, { signal })
  // Until then the tab is one that lost its shell, which a reload says.
  addEventListener('pageshow', ({ persisted }) => { if (persisted) live(false) }, { signal })
}
