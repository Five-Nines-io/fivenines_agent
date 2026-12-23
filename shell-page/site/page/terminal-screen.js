// The terminal and what the page says around it: whose machine, how long is left, and what
// the person should know before it closes. Every time comes from the machine's keepalives.
import { h } from './dom.js'
import { banner } from './card.js'
import { since } from './clock.js'
import { openTerminal } from './terminal-frame.js'
import { clockTime, countdown } from './time.js'

// Seconds.
const LAST_MINUTES = 300
const NOTICE = 120
const LATE = 30
const KEPT = 180
const PASSING = 8

export const showTerminal = (t, { hello, session, user }) => {
  const words = t.live
  const { name, idleMinutes } = hello
  // A limit of two minutes is not announced from its first second.
  const notice = idleMinutes > 2 ? NOTICE : idleMinutes === 2 ? 60 : 0
  let clock = null
  let cut = null // when the last keepalive came, while the connection is down

  const heading = h('h1', {}, name)
  const left = h('span', { class: 'left' })
  const late = h('span', { class: 'late left warn' })
  const refused = h('span', { class: 'left warn', 'aria-hidden': 'true' })
  const leave = h('span', { class: 'leave', id: 'leave' }, words.leave)
  const end = h('button', { class: 'button small', type: 'button' }, words.end)
  const said = h('div', { class: 'notice' })
  // The notice counts down, which is read once and not each second.
  const unseen = h('p', { class: 'unseen', role: 'status' })
  const box = h('div', { class: 'screen' })
  const cover = h('div', { class: 'cover', role: 'status' })
  document.body.replaceChildren(h('main', { class: 'shell' },
    h('header', {},
      h('img', { class: 'logo', src: '/logo.svg', alt: 'Fivenines' }),
      h('div', { class: 'who' }, heading, ' ', h('span', {}, words.as(user))),
      h('div', { class: 'state' }, leave, h('span', { class: 'word' }, words.recorded), refused, late, left, end),
      h('span', { class: 'narrow' }, words.recorded)),
    unseen, said,
    h('div', { class: 'ground' }, box, cover)))

  // A paste that was too long to take. It is said until the next key, or for a moment.
  let passing = null
  const refuse = (text) => {
    clearTimeout(passing)
    passing = text ? setTimeout(refuse, PASSING * 1000, '') : null
    refused.textContent = unseen.textContent = text
  }

  let isThere = false
  const terminal = openTerminal(box, {
    title: t.terminal,
    describedBy: leave.id,
    sized: (size) => {
      session.resized(size)
      if (!isThere) terminal.focus()
      isThere = true
    },
    typed: (bytes) => { if (passing) refuse(''); session.typed(bytes) },
    refused: () => refuse(words.tooLong),
    answered: (bytes) => session.answered(bytes),
    drawn: (count) => session.drawn(count),
    left: () => end.focus(),
    gone: () => session.leave('error')
  })

  // How to leave it is said only to whoever is in it. Styles cannot tell: a frame that has the
  // keyboard does not always match :focus.
  const watch = new AbortController()
  const tell = () => setTimeout(() => leave.classList.toggle('on', document.activeElement?.tagName === 'IFRAME'))
  for (const type of ['blur', 'focus']) addEventListener(type, tell, { capture: true, signal: watch.signal })

  end.addEventListener('click', () => { end.setAttribute('aria-disabled', 'true'); session.close() })

  // One notice at a time, by its name: the end of the hour before the lack of typing.
  let showing = null
  const say = (which, title, text, action = null) => {
    if (showing !== which) {
      showing = which
      said.replaceChildren(...(which ? [banner('warn', 'clock', title, text, { action })] : []))
      unseen.textContent = which ? `${title}. ${text}` : ''
    }
    if (which) for (const [part, now] of [['b', title], ['div > span', text]]) said.querySelector(part).textContent = now
  }
  const keep = () => {
    const button = h('button', { class: 'button small', type: 'button' }, words.keep)
    button.addEventListener('click', () => { session.stay(); terminal.focus() })
    return button
  }

  let panelLeft
  const draw = () => {
    const passed = (performance.now() - clock.at) / 1000
    const [limit, idle] = [clock.limit - passed, clock.idle - passed]
    left.textContent = words.left(countdown(limit))
    left.classList.toggle('warn', limit <= LAST_MINUTES)
    late.textContent = clock.late > LATE ? words.late(Math.round(clock.late)) : ''
    let title = name
    if (limit <= LAST_MINUTES) {
      title = words.closesAt(clock.closes)
      say('limit', title, words.save)
    } else if (idle <= notice && !cut) {
      title = words.closesIn(countdown(idle))
      say('idle', title, words.nothingTyped(Math.floor((idleMinutes * 60 - Math.max(0, idle)) / 60)), showing === 'idle' ? null : keep())
    } else say(null)
    if (cut) panelLeft.textContent = words.left(countdown(KEPT - since(cut) / 1000))
    document.title = cut ? words.reconnecting : title
  }

  let timer = null
  return {
    output: (bytes) => terminal.write(bytes),
    clock: (now) => {
      // An hour does not move by a second from one keepalive to the next.
      const ends = Date.now() + now.limit * 1000
      const closes = clock && Math.abs(ends - clock.ends) < 3000 ? clock.ends : ends
      clock = { ...now, ends: closes, closes: clockTime(t, new Date(closes)) }
      timer ??= setInterval(draw, 1000)
      draw()
    },
    dropped: (last) => {
      cut = last
      panelLeft = h('p', { class: 'kpi', 'aria-live': 'off' })
      box.classList.add('dim')
      cover.replaceChildren(h('div', { class: 'panel' },
        h('span', { class: 'word warn' }, words.reconnecting), ' ',
        h('b', {}, words.dropped(name)), ' ',
        h('span', {}, words.kept(name)),
        panelLeft,
        h('p', {}, words.blind)))
      draw()
    },
    back: () => {
      cut = null
      box.classList.remove('dim')
      cover.replaceChildren()
      draw()
    },
    close: () => {
      clearInterval(timer)
      clearTimeout(passing)
      watch.abort()
      terminal.close()
      document.title = 'Fivenines Shell'
    }
  }
}
