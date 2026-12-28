// The terminal, alone in a frame without an origin: what a hostile machine prints is
// read here, away from the page's keys, its storage and its passkey. It gets bytes to
// show, and gives back what is typed. One port to the page, handed over once.
//
//   from the page: { write: Uint8Array }
//   to the page:   { cols, rows } | { drawn: bytes } | { typed: Uint8Array } | { answered: Uint8Array } | { left: true }
//
// Both `typed` and `answered` go to the machine. The first is what a person did. The second is
// what the terminal says by itself (where its cursor is, that the mouse moved over it), which
// must not pass for a person: a program that asks every second would never look abandoned.
const FONT = '"JetBrains Mono"'
const THEME = {
  background: '#121214', foreground: '#edebe8', cursor: '#9b9bf4', cursorAccent: '#121214', selectionBackground: '#4a4a86',
  black: '#29292d', red: '#f29595', green: '#56d394', yellow: '#f2b862', blue: '#a9a9fb', magenta: '#c084fc', cyan: '#7dd3fc', white: '#d6d3cf',
  brightBlack: '#9a958f', brightRed: '#f87171', brightGreen: '#4ade80', brightYellow: '#fbbf24', brightBlue: '#a78bfa', brightMagenta: '#f472b6',
  brightCyan: '#2dd4bf', brightWhite: '#ffffff'
}

const MOST = 1000 // columns or rows, as the page takes them
const SCROLLBAR = 14 // drawn by xterm.js over its right edge
const PIECE = 256 // characters read at once
const ANSWERS = 4096 // bytes, as the page takes them
const FONTS_WITHIN = 5000 // milliseconds

// xterm.js does not say why it sends something. The event being handled does: it sends a key,
// a paste, a click or the wheel while it handles that event, and its answers while it reads
// what the machine wrote. A composed character comes after its events, but its answers are
// all sequences: they begin with an escape, which nobody composes.
const HAND = ['keydown', 'keypress', 'input', 'paste', 'mousedown', 'mouseup', 'wheel']
const byHand = (text) => {
  const event = window.event
  return HAND.includes(event?.type) || (event?.type === 'mousemove' && event.buttons > 0) || !text.startsWith('\x1b')
}
// Between the two marks of a paste (bracketed mode), an escape of its own could end it, and
// the rest would go on as keys: it is taken out. Without that mode there are no marks, nothing
// tells a paste from keys, and one that starts with an escape keeps that one.
const unescaped = (text) => window.event?.type === 'paste' ? text.replace(/(?!^)\x1b(?!\[201~$)/g, '') : text

// xterm.js repeats an order as many times as it is told, up to two thousand million times. A
// real terminal stops at the size of its screen, beyond which nothing changes. So does this
// one, and the library's own handler then runs: the parser it shows to all gives a copy of
// the numbers, the one inside gives them to correct. The other orders with a count (@, P, X
// and the moves) end at the edge by themselves. After a promise the library looks at its
// clock, and lets the browser breathe before the next order if it is time.
const clampCounts = (terminal) => {
  const clamp = (finals, most) => {
    for (const final of finals) {
      terminal._core.registerCsiHandler({ final }, ({ params }) => {
        params[0] = Math.min(params[0], most())
        return params[0] > 1 && Promise.resolve(false)
      })
    }
  }
  clamp('LMST', () => terminal.rows)
  clamp('IZ', () => terminal.cols)
  // A character counts with the marks put on it. In insert mode each one moves the rest of its
  // line, so a line of them is enough.
  clamp('b', () => {
    const { active } = terminal.buffer
    const { cursorX, cursorY, baseY } = active
    const line = active.getLine(baseY + cursorY)
    const longest = Math.max(1, ...[1, 2].map((back) => line.getCell(cursorX - back)?.getChars().length ?? 0))
    const room = terminal.modes.insertMode ? terminal.cols : terminal.rows * terminal.cols
    return Math.max(1, Math.floor(room / longest))
  })
}

// A cell takes every accent put on it, and drawing one that has a hundred thousand holds the
// browser for seconds. No writing puts 16 on a letter: those beyond are dropped, here and in
// the replay of a recording alike. BARE is all that xterm.js gives no width (or a newer table
// than its own). A control character does not start the count again, since it skips some.
const BARE = String.raw`\p{Mn}\p{Me}\p{Cf}\u1160-\u11ff\u06de\u1734\u302e\u302f`
const MOST_BARE = 16
const thinned = () => {
  const [run, one, last] = [new RegExp(`[${BARE}\\p{Cc}]+`, 'gu'), new RegExp(`[${BARE}]`, 'gu'), new RegExp(`[${BARE}\\p{Cc}]$`, 'u')]
  let count = 0
  return (text) => {
    const kept = text.replace(run, (found, at) => {
      if (at > 0) count = 0
      return found.replace(one, (character) => ++count > MOST_BARE ? '' : character)
    })
    if (text && !last.test(text)) count = 0
    return kept
  }
}

// An order that ends badly hides its letters from the library, which then goes on putting
// accents on the same cell. So they are counted a second time where it joins them: the parts
// of its answer that say nothing hold the count, and beyond 16 an accent no longer joins.
const JOINS = 1
const COUNT = 3 // the first of those bits
const limitJoins = (terminal) => {
  const widths = terminal._core.unicodeService._activeProvider
  const properties = widths.charProperties.bind(widths)
  widths.charProperties = (code, before) => {
    const value = properties(code, before)
    if (!(value & JOINS)) return value
    const marks = (before >> COUNT) + 1
    return marks > MOST_BARE ? 0 : value | marks << COUNT
  }
}

const MAC = /^(Mac|iP)/.test(navigator.platform)
// The keys that the terminal keeps for itself, by what they do.
const own = (event, terminal) => {
  if (event.type !== 'keydown' || event.altKey || event.metaKey || !event.ctrlKey) return null
  if (event.shiftKey && event.code === 'KeyF') return 'leave'
  if (event.shiftKey && event.code === 'KeyC') return 'copy'
  // With nothing selected, and always on a Mac, which copies with another key, it interrupts.
  if (!event.shiftKey && !MAC && event.key.toLowerCase() === 'c' && terminal.hasSelection()) return 'copy'
  return null
}

const start = async (port) => {
  const box = document.getElementById('terminal')
  // What is left for the text. Not more than 0: the frame is hidden.
  const room = () => {
    const style = getComputedStyle(box)
    const less = (side, ...paddings) => paddings.reduce((left, padding) => left - parseFloat(style[padding]), side)
    return [less(box.clientWidth, 'paddingLeft', 'paddingRight') - SCROLLBAR, less(box.clientHeight, 'paddingTop', 'paddingBottom')]
  }
  const shown = () => room().every((side) => side > 0)

  // A terminal opened before it is shown, or on another font, keeps the widths it measured
  // then. So one that comes too late is not used at all, and where fonts are blocked, the
  // browser's own does.
  if (!shown()) await new Promise((go) => new ResizeObserver(() => shown() && go()).observe(box))
  const fonts = Promise.allSettled([400, 700].map((weight) => document.fonts.load(`${weight} 13px ${FONT}`)))
  const isLate = await Promise.race([fonts.then(() => false), new Promise((go) => setTimeout(go, FONTS_WITHIN, true))])

  const terminal = new Terminal({
    fontFamily: `${isLate ? '' : `${FONT}, `}ui-monospace, Menlo, Consolas, monospace`,
    fontSize: 13,
    lineHeight: 1.18, // 20px, at every density
    scrollback: 5000,
    logLevel: 'off', // it says each order that ends badly, and a machine may print nothing else
    macOptionClickForcesSelection: true, // Shift does it elsewhere, when a program takes the mouse
    theme: THEME
  })
  // A machine names no address behind another text (OSC 8): the text is shown, as text.
  terminal.parser.registerOscHandler(8, () => true)
  clampCounts(terminal)
  limitJoins(terminal)

  terminal.open(box)

  let said
  const fit = () => {
    if (!shown()) return // the last size stays
    const [width, height] = room()
    // xterm.js rounds the width of all its columns together, so few of them tell the width
    // of one badly: the second pass measures on about as many as there will be.
    for (let pass = 0; pass < 2; pass++) {
      const screen = box.querySelector('.xterm-screen').getBoundingClientRect()
      const cols = Math.min(MOST, Math.floor(width / (screen.width / terminal.cols)))
      const rows = Math.min(MOST, Math.floor(height / (screen.height / terminal.rows)))
      if (cols >= 2 && rows >= 1) terminal.resize(cols, rows)
    }
    const { cols, rows } = terminal
    if (said !== `${cols}x${rows}`) port.postMessage({ cols, rows })
    said = `${cols}x${rows}`
  }
  fit()
  // All that it answers while it reads one piece leaves together, and before what a person does
  // next: a printed file can hold a question every three characters. Never one cut in two.
  let answers = []
  const answer = () => {
    if (answers.length > 0) port.postMessage({ answered: Uint8Array.from(answers) })
    answers = []
  }
  // A paste in one piece, however long: the page takes it whole or not at all.
  const say = (hand, bytes) => {
    if (hand) {
      answer()
      return port.postMessage({ typed: bytes })
    }
    if (answers.length + bytes.length > ANSWERS) answer()
    if (answers.length === 0) queueMicrotask(answer)
    for (const byte of bytes) answers.push(byte)
  }
  terminal.onData((text) => say(byHand(text), new TextEncoder().encode(unescaped(text))))
  // The oldest way to say where the mouse is: one byte for each character.
  terminal.onBinary((text) => say(byHand(text), Uint8Array.from(text, (character) => character.charCodeAt(0))))
  terminal.attachCustomKeyEventHandler((event) => {
    const act = own(event, terminal)
    if (!act) return true
    event.preventDefault()
    if (act === 'leave') port.postMessage({ left: true })
    else if (terminal.hasSelection()) {
      // xterm.js puts the selection in what is copied, a line that it had to fold in one piece.
      document.execCommand('copy')
      terminal.clearSelection() // the same keys then interrupt again
    }
    return false
  })
  new ResizeObserver(fit).observe(box)

  // The page gives the keyboard to the frame, and only then may the frame take it. WebKit lets
  // it do so once a person did something in the frame: the first key, which then goes on.
  addEventListener('focus', () => terminal.focus())
  addEventListener('keydown', (event) => {
    const isIn = () => document.activeElement === terminal.textarea
    if (isIn()) return
    terminal.focus()
    if (isIn() && !terminal.textarea.dispatchEvent(new KeyboardEvent(event.type, event))) event.preventDefault()
  }, true)

  // xterm.js drops a byte that is not UTF-8 without a word, where the recording writes U+FFFD:
  // the same bytes could hide a text here and show it there. So it gets text, decoded as the
  // machine does. What is said drawn is counted in bytes, even for a piece of a character.
  const decoder = new TextDecoder('utf-8', { ignoreBOM: true })
  const thin = thinned()
  port.onmessage = ({ data }) => {
    // Between two writes too, but never inside one, and a few characters may redraw the whole
    // screen. So each write holds few: the page, which shares its thread with the frame in some
    // browsers, keeps answering.
    const text = thin(decoder.decode(data.write, { stream: true }))
    for (let at = 0; at < text.length; at += PIECE) terminal.write(text.slice(at, at + PIECE))
    terminal.write('', () => port.postMessage({ drawn: data.write.length }))
  }
}

// From our page, at the top of its tab: a frame made inside this one gets no terminal.
// Nor does a document that has an origin: the headers of this address did not reach it.
addEventListener('message', function take(event) {
  if (event.source !== parent || parent !== top || self.origin !== 'null' || event.ports.length !== 1) return
  removeEventListener('message', take)
  start(event.ports[0])
})
