// The terminal while it lives: what crosses, what the page says around it, the connection
// that drops, and what a reload or another link does. The machine is a stand-in.
import { after, before, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { ENGINES, refusals, startBrowser } from './browser.mjs'
import { atMachine } from './machine.mjs'

// Text without two parts alike, so that one lost, repeated or out of its place shows.
const numbers = (count) => Array.from({ length: count }, (_, at) => String(at).padStart(8, '.')).join('')

for (const engine of ENGINES) {
  describe(engine, () => {
    let browser
    before(async () => { browser = await startBrowser(engine) })
    after(() => browser?.close())
    const at = async (options) => {
      const it = await atMachine(browser, { known: true, ...options })
      await it.open()
      await it.enter()
      return it
    }
    const covered = (page) => page.waitForSelector('.panel b:has-text("The connection to web-1 dropped")')
    const uncovered = (page) => page.waitForSelector('.panel', { state: 'detached' })

    test('what is typed arrives, as a person\'s; what the terminal answers, as its own; and it ends when asked', async () => {
      const { page, machine, shows, titled } = await at()
      machine.output('$ \x1b[6n')
      await shows('$')
      await page.keyboard.type('ls')
      await page.keyboard.press('Enter')
      await machine.until(() => machine.text('typed') === 'ls\r' && machine.count('answer') === 1)
      assert.equal(machine.text('answer'), '\x1b[1;3R')
      const [cols, rows] = [0, 2].map((at) => machine.heard[0].body.readUInt16BE(at))
      assert.ok(cols > 80 && rows > 20, `${cols} by ${rows}`)
      await page.setViewportSize({ width: 700, height: 500 })
      await machine.until(() => machine.heard.at(-1).kind === 'resize' && machine.heard.at(-1).body.readUInt16BE(0) < cols)
      // A paste larger than a frame, and than what may be on its way at one time.
      const paste = numbers(24_000)
      await page.keyboard.insertText(paste)
      await machine.until(() => machine.text('typed').length === 3 + paste.length)
      assert.ok(machine.text('typed').slice(3) === paste)

      await page.click('text=End session')
      await titled('You ended the shell on web-1')
      await machine.until(() => machine.closed === 1000 && machine.unacknowledged === 0)
      assert.equal(await page.title(), 'Fivenines Shell')
      assert.deepEqual([machine.heard.at(-1).kind, await refusals(page), page.said, machine.fault], ['close', [], [], null])
      await page.context().close()
    })

    test('End session answers while the terminal reads the slowest output there is', async () => {
      const { page, machine, titled } = await at()
      const [cols, rows] = [0, 2].map((at) => machine.heard[0].body.readUInt16BE(at))
      const order = `x\x1b[${cols * rows}b`
      machine.output('\x1b[2147483647b'.concat(order.repeat(28_000 / order.length)).repeat(4))
      await page.waitForTimeout(300)
      const from = performance.now()
      await page.click('text=End session')
      await machine.until(() => machine.heard.at(-1).kind === 'close')
      const took = performance.now() - from
      assert.ok(took < 3000, `${took} ms`)
      assert.ok(machine.acks.length < 5, 'the output was not slow')
      await titled('You ended the shell on web-1')
      assert.deepEqual([page.said, machine.fault], [[], null])
      await page.context().close()
    })

    test('whoever ends it before the terminal is there is heard all the same', async () => {
      const it = await atMachine(browser, { known: true })
      const { page, machine } = it
      let show
      const shown = new Promise((go) => { show = go })
      await page.route('**/terminal', async (route) => { await shown; await route.continue() })
      await it.open()
      await it.sign()
      await page.click('text=End session')
      await page.waitForTimeout(100)
      assert.deepEqual(machine.heard, [])
      show()
      await it.titled('You ended the shell on web-1')
      assert.deepEqual([machine.heard.map(({ kind }) => kind), machine.fault], [['resize', 'alive', 'close'], null])
      await page.context().close()
    })

    test('a connection that drops before the machine\'s first word: the shell opens on the next one', async () => {
      const it = await atMachine(browser, { known: true })
      const { page, machine } = it
      await it.open()
      machine.starts = false
      await it.sign()
      await machine.until(() => machine.request)
      machine.drop()
      await machine.until(() => machine.connections === 2)
      machine.alive()
      await machine.until(() => machine.count('alive') === 1)
      machine.close(1)
      await it.titled('You left the shell on web-1')
      // Before it says what it holds, a machine has nothing else to say.
      await it.reopen()
      machine.starts = false
      await it.sign()
      await machine.until(() => machine.request)
      const { connected } = machine
      machine.connected = (next) => { machine.page = next; machine.refuse('busy') }
      machine.drop()
      await it.titled('The shell on web-1 was cut')
      machine.connected = connected
      await page.context().close()
    })

    test('a paste larger than the window arrives whole, and once, across a drop', async () => {
      const { page, machine } = await at()
      machine.acksFrames = false
      await page.keyboard.type('$')
      const paste = numbers(24_000)
      await page.keyboard.insertText(paste)
      await machine.until(() => machine.count('typed') === 2)
      machine.acksFrames = true
      machine.drop()
      await machine.until(() => machine.text('typed').length === 1 + paste.length)
      assert.ok(machine.text('typed') === `$${paste}`)
      await uncovered(page)
      await page.context().close()
    })

    test('ended while the connection is down: the machine hears it on the next one', async () => {
      const { page, machine, titled } = await at()
      browser.host.relay.isDown = true
      machine.drop()
      await covered(page)
      await page.click('text=End session')
      browser.host.relay.isDown = false
      await titled('You ended the shell on web-1')
      assert.deepEqual([machine.heard.at(-1).kind, machine.connections], ['close', 2])
      await page.context().close()
    })

    test('every frame waits its turn in the window, and a megabyte is drawn and said held', async () => {
      const { page, machine, shows } = await at()
      let line = 0
      let most = 0
      for (; machine.sent < 1_500_000;) {
        await machine.until(() => machine.unacknowledged < 262_144 - 40_000)
        machine.output(Array.from({ length: 400 }, () => `${String(++line).padStart(7)} ${'x'.repeat(70)}\r\n`).join(''))
        most = Math.max(most, machine.unacknowledged)
      }
      machine.output('the end')
      await shows('the end')
      await machine.until(() => machine.unacknowledged === 0)
      assert.ok(most > 100_000, 'the machine never had to wait')
      // The last lines, each one there, in its order.
      const rows = (await page.frameLocator('iframe').locator('.xterm-rows > div').allTextContents()).map((row) => row.trimEnd())
      const until = rows.indexOf('the end')
      assert.ok(until > 10, `${until} lines on the screen`)
      assert.deepEqual(rows.slice(0, until), Array.from({ length: until }, (_, at) => `${String(line - until + 1 + at).padStart(7)} ${'x'.repeat(70)}`))
      await page.context().close()
    })

    test('a connection that drops comes back with all that was shown, and with nothing typed meanwhile', async () => {
      const { page, machine, shows } = await at()
      machine.output('one ')
      await page.keyboard.type('a')
      await machine.until(() => machine.text('typed') === 'a')
      for (const [cut, code] of [[1], [2, 4001], [3, 4002]]) {
        browser.host.relay.isDown = true
        machine.drop(code)
        await covered(page)
        assert.equal(await page.title(), 'Reconnecting')
        machine.output(`while-${cut} `)
        machine.alive()
        await page.keyboard.type('blind')
        // The way out works too, and says nothing to the machine.
        await page.keyboard.press('Control+Shift+F')
        await page.waitForFunction(() => document.activeElement?.textContent === 'End session')
        browser.host.relay.isDown = false
        await uncovered(page)
        await shows(`while-${cut}`)
        await page.evaluate(() => document.querySelector('iframe').focus())
        await page.keyboard.type(String(cut))
        await machine.until(() => machine.text('typed').endsWith(String(cut)))
      }
      assert.equal(machine.text('typed'), 'a123')
      assert.match(await page.frameLocator('iframe').locator('.xterm-rows').textContent(), /^one while-1 while-2 while-3 /)
      assert.deepEqual([machine.connections, machine.fault], [4, null])
      await page.context().close()
    })

    test('what left before the drop and was not held arrives once, and in order', async () => {
      const { page, machine } = await at()
      machine.acksFrames = false
      await page.keyboard.type('abc')
      await machine.until(() => machine.text('typed') === 'abc')
      // The machine read two more frames than it says: as if the last ones were lost.
      machine.received -= 2
      machine.opened -= 2
      machine.heard.splice(-2)
      machine.drop()
      machine.acksFrames = true
      await machine.until(() => machine.connections === 2 && machine.text('typed') === 'abc')
      await uncovered(page)
      await page.keyboard.type('d')
      await machine.until(() => machine.text('typed') === 'abcd')
      await page.context().close()
    })

    test('three minutes without the machine, and the shell is lost', async () => {
      const { page, machine, titled } = await at({ clock: true })
      browser.host.relay.isDown = true
      machine.drop()
      await covered(page)
      await page.clock.runFor(60_000)
      assert.match(await page.textContent('.panel .kpi'), /^(2:00|1:5\d) left$/)
      await page.clock.runFor(110_000)
      await covered(page)
      await page.clock.runFor(12_000)
      await titled('The shell on web-1 was cut')
      assert.match(await page.textContent('.heading'), /did not come back within 3 minutes/)
      await page.context().close()
    })

    test('a connection that says nothing for 30 seconds is taken for a dead one', async () => {
      const { page, machine } = await at({ clock: true })
      const [first] = [machine.page]
      await page.clock.runFor(20_000)
      assert.equal(machine.connections, 1)
      await page.clock.runFor(13_000)
      await machine.until(() => machine.connections === 2 && machine.page !== first)
      await uncovered(page)
      await page.context().close()
    })

    test('what could not leave for a minute is thrown away, and the shell ends', async () => {
      const { page, machine, titled } = await at({ clock: true })
      machine.acksFrames = false
      await page.keyboard.type('$')
      await page.keyboard.insertText('x'.repeat(100_000))
      await machine.until(() => machine.count('typed') === 2)
      for (let beats = 1; beats <= 2; beats++) {
        await page.clock.runFor(20_500)
        machine.alive()
        await machine.until(() => machine.count('alive') === 1 + beats)
      }
      assert.equal(await page.title(), 'web-1')
      await page.clock.runFor(20_500)
      await titled('The shell on web-1 was cut')
      await machine.until(() => machine.heard.at(-1).kind === 'close')
      assert.equal(machine.count('typed'), 2)
      assert.match(await page.textContent('.heading'), /Something went wrong on the way/)
      await page.context().close()
    })

    test('before it closes for lack of typing, the page offers to keep it', async () => {
      const { page, machine } = await at()
      machine.alive([101, 1800])
      await page.waitForSelector('.banner b:has-text("This shell closes in 1:")')
      assert.match(await page.textContent('.banner span'), /^Nothing was typed for 13 minutes\./)
      assert.match(await page.title(), /^This shell closes in 1:/)
      await page.click('text=Keep it open')
      await machine.until(() => machine.count('stay') === 1)
      assert.equal(await page.evaluate(() => document.activeElement.tagName), 'IFRAME')
      assert.equal(machine.count('typed'), 0)
      machine.alive([900, 1790])
      await page.waitForSelector('.banner', { state: 'detached' })
      assert.equal(await page.title(), 'web-1')
      await page.context().close()
    })

    test('the last five minutes are said once, with the time of day, before anything else', async () => {
      const { page, machine } = await at({ clock: true })
      // It closes half a second after a minute began: told a little sooner, or later, it could
      // be another one.
      const now = Math.ceil(await page.evaluate(() => Date.now()) / 1000) * 1000 + 1500
      await page.clock.pauseAt(new Date(now))
      const limit = 291 - (Math.floor(now / 1000) + 291) % 60
      machine.alive([101, limit])
      await page.waitForSelector('.banner b:has-text("This shell closes at ")')
      assert.match(await page.textContent('.unseen'), /^This shell closes at \d\d:\d\d\. Save your work/)
      assert.match(await page.textContent('.left:not(.late)'), /^(4:[0-5]|3:5)\d left$/)
      assert.equal(await page.locator('.banner button').count(), 0)
      // An hour told in the notice does not move with each keepalive.
      const said = await page.textContent('.banner b')
      for (const [later, less] of [[1000, 0], [300, 2], [700, 1]]) {
        await page.clock.runFor(later)
        const alive = machine.count('alive')
        machine.alive([100, limit - less])
        await machine.until(() => machine.count('alive') === alive + 1)
        assert.equal(await page.textContent('.banner b'), said)
      }
      await page.context().close()
    })

    test('a display that is late says so', async () => {
      const { page, machine } = await at()
      machine.alive([900, 3000])
      machine.alive([900, 3020])
      await page.waitForFunction(() => document.querySelector('.left:not(.late)').textContent.startsWith('50:') || document.querySelector('.left:not(.late)').textContent.startsWith('49:'))
      assert.equal(await page.isVisible('.late'), false)
      machine.alive([900, 3045])
      await page.waitForFunction(() => /^The display is 4[5-9] seconds late\.$/.test(document.querySelector('.late').textContent))
      machine.alive([900, 2990])
      await page.waitForSelector('.late', { state: 'hidden' })
      await page.context().close()
    })

    test('how to leave the terminal is said to whoever is in it', async () => {
      const { page } = await at()
      await page.waitForSelector('.leave', { state: 'visible' })
      await page.keyboard.press('Control+Shift+F')
      await page.waitForFunction(() => document.activeElement?.textContent === 'End session')
      await page.waitForSelector('.leave', { state: 'hidden' })
      assert.equal(await page.getAttribute('iframe', 'aria-describedby'), 'leave')
      await page.context().close()
    })

    test('a reload is asked about, and the page that comes after says what was lost', async () => {
      const { page, machine, titled, reopen } = await at()
      const asked = []
      page.on('dialog', (dialog) => { asked.push(dialog.type()); return dialog.accept() })
      // Another link over an open shell does nothing to it.
      const { session } = machine
      await page.evaluate((hash) => { location.hash = hash }, new URL(machine.link()).hash)
      await page.waitForFunction(() => location.hash === '')
      assert.equal(await page.locator('iframe').count(), 1)
      await page.frameLocator('iframe').locator('.xterm-screen').click()
      await page.reload()
      await titled('This tab lost its shell')
      assert.deepEqual(asked, ['beforeunload'])
      await machine.until(() => machine.closed !== null)
      assert.equal(machine.session, session)
      // From there another shell opens, and its end is no loss.
      await reopen()
      await page.waitForSelector('.signed')
      await page.click('[type=submit]')
      await machine.until(() => machine.count('alive'))
      machine.close(1)
      await titled('You left the shell on web-1')
      await page.reload()
      await titled('Nothing to open here')
      assert.equal(asked.length, 1)
      await page.context().close()
    })

    test('a page that the browser brings back as it was says that its shell is lost', async () => {
      const { page, machine, titled, shows, reopen } = await at()
      machine.output('a secret on the screen')
      await shows('a secret')
      // What it keeps is what it shows then: not the terminal.
      const kept = await page.evaluate(() => {
        dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }))
        return [document.querySelector('h1').textContent, document.querySelectorAll('iframe').length]
      })
      assert.deepEqual(kept, ['This tab lost its shell', 0])
      await machine.until(() => machine.closed === 1000)
      await page.evaluate(() => dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })))
      await titled('This tab lost its shell')
      // From there another shell opens.
      await reopen()
      await page.waitForSelector('.signed')
      await page.context().close()
    })

    test('a paste over a megabyte is refused, which is said until the next key, or for a moment', async () => {
      const { page, machine } = await at({ clock: true })
      await page.keyboard.type('$')
      const paste = () => page.frames()[1].evaluate(() => {
        const paste = new ClipboardEvent('paste', { bubbles: true, cancelable: true })
        Object.defineProperty(paste, 'clipboardData', { value: { getData: () => 'x'.repeat(1024 * 1024 + 1) } })
        document.querySelector('textarea').dispatchEvent(paste)
      })
      const seen = page.locator('.state >> text=Nothing was pasted: it is over 1 MB.')
      await paste()
      await seen.waitFor()
      assert.equal(await page.textContent('[role=status].unseen'), 'Nothing was pasted: it is over 1 MB.')
      await page.keyboard.type('a')
      await seen.waitFor({ state: 'detached' })
      await paste()
      await seen.waitFor()
      await page.clock.runFor(8500)
      await seen.waitFor({ state: 'detached' })
      assert.deepEqual([machine.text('typed'), await page.textContent('.unseen')], ['$a', ''])
      await page.context().close()
    })

    test('a window made narrow by its zoom still says how to leave, in the three languages', async () => {
      for (const locale of ['en', 'fr', 'de']) {
        const it = await atMachine(browser, { known: true, page: { viewport: { width: 320, height: 640 } } })
        await it.open(it.machine.link({ locale }))
        await it.enter()
        await it.page.waitForSelector('.leave.on', { state: 'visible' })
        const [wide, cut] = await it.page.evaluate(() => {
          const leave = document.querySelector('.leave')
          const { left, right } = leave.getBoundingClientRect()
          return [document.documentElement.scrollWidth, leave.scrollWidth > leave.clientWidth && leave.clientWidth > 0 || left < 0 || right > innerWidth]
        })
        assert.deepEqual([wide, cut], [320, false], locale)
        await it.page.context().close()
      }
    })

    test('on a phone, the bar and the terminal fit, in the three languages', async () => {
      for (const locale of ['en', 'fr', 'de']) {
        const it = await atMachine(browser, { known: true, page: { viewport: { width: 360, height: 640 }, hasTouch: true, ...(engine !== 'firefox' && { isMobile: true }) } })
        await it.open(it.machine.link({ locale }))
        await it.enter()
        it.machine.alive([101, 1800])
        await it.page.waitForSelector('.banner')
        const [wide, high, ground] = await it.page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.scrollHeight, document.querySelector('.ground').clientHeight])
        assert.ok(wide <= 360 && high <= 640 && ground > 300, `${locale}: ${wide} by ${high}, ${ground} for the terminal`)
        // Not every engine plays a screen that has nothing but touch.
        const touch = await it.page.evaluate(() => matchMedia('(hover: none) and (pointer: coarse)').matches)
        if (engine === 'chromium') assert.ok(touch)
        assert.deepEqual([await it.page.isVisible('.leave'), await it.page.isVisible('.narrow')], [!touch, true])
        await it.page.context().close()
      }
    })
  })
}
