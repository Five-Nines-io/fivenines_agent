// The terminal, alone in a frame without an origin: what a hostile machine prints is
// read here, away from the page's keys, its storage and its passkey. It gets bytes to
// show, and gives back what is typed. One port to the page, handed over once.
//
//   from the page: { write: Uint8Array } | { focus: true }
//   to the page:   { cols, rows } | { drawn: bytes } | { typed: text }
const FONT = '"JetBrains Mono"'
const THEME = {
  background: '#121214', foreground: '#edebe8', cursor: '#9b9bf4', cursorAccent: '#121214', selectionBackground: '#4a4a86',
  black: '#29292d', red: '#f29595', green: '#56d394', yellow: '#f2b862', blue: '#a9a9fb', magenta: '#c084fc', cyan: '#7dd3fc', white: '#d6d3cf',
  brightBlack: '#9a958f', brightRed: '#f87171', brightGreen: '#4ade80', brightYellow: '#fbbf24', brightBlue: '#a78bfa', brightMagenta: '#f472b6',
  brightCyan: '#2dd4bf', brightWhite: '#ffffff'
}

const start = async (port) => {
  // Measured before the first line: a terminal opened on another font keeps its widths.
  // Where fonts are blocked, the browser's own does.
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

  const box = document.getElementById('terminal')
  terminal.open(box)

  const fit = () => {
    const screen = box.querySelector('.xterm-screen').getBoundingClientRect()
    const style = getComputedStyle(box)
    const room = (side, ...paddings) => side - paddings.reduce((sum, name) => sum + parseFloat(style[name]), 0)
    const cols = Math.floor(room(box.clientWidth, 'paddingLeft', 'paddingRight') / (screen.width / terminal.cols))
    const rows = Math.floor(room(box.clientHeight, 'paddingTop', 'paddingBottom') / (screen.height / terminal.rows))
    // A frame not shown yet has no size: the last one stays.
    if (cols >= 2 && rows >= 1) terminal.resize(cols, rows)
  }
  fit()
  port.postMessage({ cols: terminal.cols, rows: terminal.rows })
  terminal.onResize(({ cols, rows }) => port.postMessage({ cols, rows }))
  terminal.onData((typed) => port.postMessage({ typed }))
  new ResizeObserver(fit).observe(box)

  port.onmessage = ({ data }) => {
    if (data.write) terminal.write(data.write, () => port.postMessage({ drawn: data.write.length }))
    if (data.focus) terminal.focus()
  }
}

// From our page, at the top of its tab: a frame made inside this one gets no terminal.
addEventListener('message', function take(event) {
  if (event.source !== parent || parent !== top || event.ports.length !== 1) return
  removeEventListener('message', take)
  start(event.ports[0])
})
