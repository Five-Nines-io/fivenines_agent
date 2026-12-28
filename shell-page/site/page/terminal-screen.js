// The terminal and what the page says around it: whose machine, how long is left, and what
// the person should know before it closes. Every time comes from the machine's keepalives.
import { h } from './dom.js'
import { banner, linkButton } from './card.js'
import { instance } from './addresses.js'
import { since } from './clock.js'
import { openTerminal } from './terminal-frame.js'
import { clockTime, countdown } from './time.js'

// Seconds.
const LAST_MINUTES = 300
const NOTICE = 120
const LATE = 30
const KEPT = 180
const PASSING = 8
const SAY_OPENING = 1

export const showTerminal = (t, { hello, session, user }) => {
  const words = t.live
  const { name, idleMinutes } = hello
  // A limit of two minutes is not announced from its first second.
  const notice = idleMinutes > 2 ? NOTICE : idleMinutes === 2 ? 60 : 0
  let clock = null
  let isHeld = false // the machine does not count the lack of typing: packages are being installed
  let cut = null // when the last keepalive came, while the connection is down

  const heading = h('h1', {}, name)
  const left = h('span', { class: 'left' })
  const late = h('span', { class: 'late left warn' })
  const refused = h('span', { class: 'refused', 'aria-hidden': 'true' })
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

  // On a slow connection the terminal itself takes its time.
  const opening = h('span', { class: 'word' }, t.open.steps.label)
  const coming = setTimeout(() => cut || cover.replaceChildren(opening), SAY_OPENING * 1000)
  let isThere = false
  let wayOut = end // where the keyboard goes when it leaves the terminal
  const terminal = openTerminal(box, {
    title: t.terminal,
    describedBy: leave.id,
    sized: (size) => {
      session.resized(size)
      if (!isThere) terminal.focus()
      clearTimeout(coming)
      opening.remove()
      isThere = true
    },
    typed: (bytes) => { if (passing) refuse(''); session.typed(bytes) },
    refused: () => refuse(words.tooLong),
    answered: (bytes) => session.answered(bytes),
    drawn: (count) => session.drawn(count),
    left: () => wayOut.focus(),
    gone: () => session.leave('error')
  })

  // How to leave it is said only to whoever is in it. Styles cannot tell: a frame that has the
  // keyboard does not always match :focus.
  const watch = new AbortController()
  const tell = () => setTimeout(() => leave.classList.toggle('on', document.activeElement?.tagName === 'IFRAME'))
  for (const type of ['blur', 'focus']) addEventListener(type, tell, { capture: true, signal: watch.signal })

  end.addEventListener('click', () => { end.setAttribute('aria-disabled', 'true'); session.close() })

  // To a title, as a card does: a key pressed a moment later must press no button.
  const readFrom = (title) => { title.tabIndex = -1; title.focus() }

  // One notice at a time, by its name: the end that comes first.
  let showing = null
  const say = (which, title, text, action = null) => {
    if (showing !== which) {
      showing = which
      const hadFocus = said.contains(document.activeElement)
      said.replaceChildren(...(which ? [banner('warn', 'clock', title, text, { action })] : []))
      if (hadFocus) action ? action.focus() : readFrom(said.querySelector('b') ?? heading)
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
    const isLast = limit <= LAST_MINUTES
    said.classList.toggle('long', isLast)
    if (!isHeld && idle < limit && (isLast || idle <= notice)) {
      title = words.closesIn(countdown(idle))
      const text = words.nothingTyped(Math.floor((idleMinutes * 60 - Math.max(0, idle)) / 60))
      const which = isLast ? 'idle-last' : 'idle'
      // Nothing can be typed, nor kept open, while the connection is down.
      if (cut) say('idle-cut', title, words.save)
      else say(which, title, isLast ? `${text} ${words.anyway(clock.closes)}` : text, showing === which ? null : keep())
    } else if (isLast) {
      title = words.closesAt(clock.closes)
      say('limit', title, words.save)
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
      isHeld = clock !== null && now.idle >= clock.idle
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
      cover.replaceChildren(...(isThere ? [] : [opening]))
      draw()
    },
    // The shell never started. The terminal stays, with what the machine wrote in it.
    notStarted: (machine) => {
      clearInterval(timer)
      clearTimeout(passing)
      for (const gone of [refused, late, left, end]) gone.remove()
      wayOut = linkButton(t.over.backTo(name), instance(machine), { primary: true })
      wayOut.classList.add('small')
      const title = document.title = words.notStarted(name)
      said.classList.add('long')
      said.replaceChildren(banner('warn', 'warning', title, words.notStartedWhy, { action: wayOut }))
      unseen.textContent = `${title}. ${words.notStartedWhy}`
      readFrom(said.querySelector('b'))
    },
    // The browser may keep the page as it is, and show it again to whoever comes next.
    forget: () => {
      terminal.close()
      unseen.textContent = ''
      said.querySelector('.banner div > span')?.remove() // it speaks of the reason below
    },
    close: () => {
      clearInterval(timer)
      clearTimeout(passing)
      clearTimeout(coming)
      watch.abort()
      terminal.close()
      document.title = 'Fivenines Shell'
    }
  }
}
