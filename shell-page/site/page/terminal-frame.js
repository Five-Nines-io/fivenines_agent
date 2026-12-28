import { h } from './dom.js'

// Bytes. A longer paste is refused whole: the machine takes no more while its program does not
// read, and what waits in the page for a minute ends the shell.
const MAX_TYPED = 1024 * 1024
// Milliseconds. The terminal comes first, which is long on a slow connection, and a second try
// would begin it again. The machine waits 60 seconds for the first size.
const START_WITHIN = 55_000
const isBytes = (value) => value instanceof Uint8Array && value.length > 0 && value.length <= MAX_TYPED
const whole = (value, least, most) => Number.isInteger(value) && value >= least && value <= most

// The terminal in its frame. `sandbox` without `allow-same-origin` takes the page's origin
// away from it, so the page listens to one port and to nothing else, and reads what comes
// out of it as it would read a stranger: these five facts, in these shapes, or nothing.
// The first `sized` says that it is there; `gone`, that it was closed: it did not start, or
// is no longer our document. A container that is hidden has no size, so nothing starts there.
export const openTerminal = (container, { title, describedBy, sized, typed, refused, answered, drawn, left, gone }) => {
  const frame = h('iframe', { class: 'terminal', src: '/terminal', sandbox: 'allow-scripts', title, 'aria-describedby': describedBy })
  const { port1: port, port2: theirs } = new MessageChannel()
  // Bytes given to the frame and not yet said drawn: it can never claim more.
  let waiting = 0

  port.onmessage = ({ data }) => {
    if (isBytes(data?.typed)) typed(data.typed)
    else if (data?.typed instanceof Uint8Array && data.typed.length > MAX_TYPED) refused()
    else if (isBytes(data?.answered)) answered(data.answered)
    else if (data?.left === true) left()
    else if (whole(data?.drawn, 0, waiting)) { waiting -= data.drawn; drawn(data.drawn) }
    else if (whole(data?.cols, 2, 1000) && whole(data?.rows, 1, 1000)) { clearTimeout(late); sized({ cols: data.cols, rows: data.rows }) }
  }

  const close = () => { clearTimeout(late); port.close(); frame.remove() }
  const lose = () => { close(); gone() }
  const late = setTimeout(lose, START_WITHIN)

  // No origin can be named for a frame that has none. The port goes to the first document
  // only: a second one means that the first was replaced, and is not our terminal.
  let loaded = false
  frame.addEventListener('load', () => {
    if (loaded) return lose()
    loaded = true
    frame.contentWindow.postMessage(null, '*', [theirs])
  })
  container.append(frame)

  return {
    write: (bytes) => { waiting += bytes.length; port.postMessage({ write: bytes }) },
    focus: () => frame.focus(),
    close
  }
}
