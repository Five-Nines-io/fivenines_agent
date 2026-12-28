import * as playwright from 'playwright-core'
import { NAME, startHost } from './host.mjs'

// Every engine by default; SHELL_PAGE_BROWSERS=chromium,firefox where one cannot run.
export const ENGINES = (process.env.SHELL_PAGE_BROWSERS ?? 'chromium,firefox,webkit').split(',')

export const SITE = `https://${NAME}`

// WebKit says so of a word that it does not know in the viewport, and that phones' other browsers do.
const UNKNOWN_WORD = /^Viewport argument key "interactive-widget" not recognized and ignored\.$/

// A browser whose only network is the test host, and a page that keeps what the content
// policy refused, in every frame.
export const startBrowser = async (engine, options = {}) => {
  const host = await startHost()
  const browser = await playwright[engine].launch({ proxy: { server: host.proxy }, ...options })

  const newPage = async (options = {}) => {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-US', ...options })
    await context.addInitScript(() => {
      globalThis.refusedByPolicy = []
      document.addEventListener('securitypolicyviolation', ({ effectiveDirective, blockedURI, sourceFile, lineNumber }) =>
        refusedByPolicy.push(`${effectiveDirective} ${blockedURI} ${sourceFile}:${lineNumber}`))
    })
    const page = await context.newPage()
    page.setDefaultTimeout(12_000) // what is not there by then will not come
    page.said = []
    page.on('console', (message) => ['error', 'warning'].includes(message.type()) && !UNKNOWN_WORD.test(message.text()) && page.said.push(message.text()))
    page.on('pageerror', (error) => page.said.push(String(error)))
    return page
  }

  return { host, newPage, close: async () => { await browser.close(); host.close() } }
}

export const refusals = async (page) => (await Promise.all(page.frames().map((frame) => frame.evaluate(() => refusedByPolicy)))).flat()

// The terminal in the real page, as the page will hold it: no code of the site is for tests.
export const mountTerminal = async (page, { width = 900, height = 500 } = {}) => {
  await page.evaluate(async ([width, height]) => {
    const { openTerminal } = await import('/page/terminal-frame.js')
    const box = document.createElement('div')
    Object.assign(box.style, { width: `${width}px`, height: `${height}px` })
    document.body.replaceChildren(box)
    Object.assign(globalThis, { box, heard: { typed: '', answered: '', sizes: [], drawn: 0, left: 0, refused: 0, gone: 0 } })
    const text = (bytes) => new TextDecoder().decode(bytes)
    globalThis.terminal = openTerminal(box, {
      title: 'Terminal',
      typed: (bytes) => { heard.typed += text(bytes); globalThis.said?.('typed', [...bytes]) },
      answered: (bytes) => { heard.answered += text(bytes); globalThis.said?.('answered', [...bytes]) },
      left: () => heard.left++,
      refused: () => heard.refused++,
      sized: (size) => heard.sizes.push(size),
      drawn: (count) => { heard.drawn += count },
      gone: () => heard.gone++
    })
  }, [width, height])
  await page.waitForFunction(() => heard.sizes.length)
  return page.frames().find((frame) => frame.parentFrame() === page.mainFrame())
}

// Writes what a machine prints, and waits until it is read, then painted.
export const print = async (page, frame, text) => {
  await page.evaluate(async (bytes) => {
    const all = heard.drawn + bytes.length
    terminal.write(new Uint8Array(bytes))
    while (heard.drawn < all) await new Promise((next) => setTimeout(next, 5))
  }, [...Buffer.from(text)])
  await frame.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))))
}
