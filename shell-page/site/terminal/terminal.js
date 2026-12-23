// The terminal, alone in a frame without an origin: what a hostile machine prints is
// read here, away from the page's keys, its storage and its passkey. It gets bytes to
// show, and gives back what is typed. One port to the page, handed over once.
//
//   from the page: { write: Uint8Array } | { focus: true }
//   to the page:   { cols, rows } | { drawn: bytes } | { typed: text }
//
// `typed` is all that goes to the machine: a person's typing, and what the terminal answers
// by itself when the machine asks (where its cursor is, what it can do).
const FONT = '"JetBrains Mono"'
const THEME = {
  background: '#121214', foreground: '#edebe8', cursor: '#9b9bf4', cursorAccent: '#121214', selectionBackground: '#4a4a86',
  black: '#29292d', red: '#f29595', green: '#56d394', yellow: '#f2b862', blue: '#a9a9fb', magenta: '#c084fc', cyan: '#7dd3fc', white: '#d6d3cf',
  brightBlack: '#9a958f', brightRed: '#f87171', brightGreen: '#4ade80', brightYellow: '#fbbf24', brightBlue: '#a78bfa', brightMagenta: '#f472b6',
  brightCyan: '#2dd4bf', brightWhite: '#ffffff'
}

const MOST = 1000 // columns or rows, as the page takes them
const SCROLLBAR = 14 // drawn by xterm.js over its right edge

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
  // then. Where fonts are blocked, the browser's own does.
  if (!shown()) await new Promise((go) => new ResizeObserver(() => shown() && go()).observe(box))
  await Promise.allSettled([400, 700].map((weight) => document.fonts.load(`${weight} 13px ${FONT}`)))

  const terminal = new Terminal({
    fontFamily: `${FONT}, ui-monospace, Menlo, Consolas, monospace`,
    fontSize: 13,
    lineHeight: 1.18, // 20px, at every density
    scrollback: 5000,
    theme: THEME
  })
  // A machine names no address behind another text (OSC 8): the text is shown, as text.
  terminal.parser.registerOscHandler(8, () => true)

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
  terminal.onData((typed) => port.postMessage({ typed }))
  new ResizeObserver(fit).observe(box)

  port.onmessage = ({ data }) => {
    if (data.write) terminal.write(data.write, () => port.postMessage({ drawn: data.write.length }))
    if (data.focus) terminal.focus()
  }
}

// From our page, at the top of its tab: a frame made inside this one gets no terminal.
// Nor does a document that has an origin: the headers of this address did not reach it.
addEventListener('message', function take(event) {
  if (event.source !== parent || parent !== top || self.origin !== 'null' || event.ports.length !== 1) return
  removeEventListener('message', take)
  start(event.ports[0])
})
