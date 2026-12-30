// From the app's link to the terminal: who answers, for which account, and what a person
// signs. The machine and the relay are stand-ins written from the protocol.
import { after, before, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { ENGINES, refusals, SITE, startBrowser } from './browser.mjs'
import { Machine, atMachine, codeOf, fingerprintOf, makePasskey } from './machine.mjs'

const APP = 'https://app.fivenines.io'

for (const engine of ENGINES) {
  describe(engine, () => {
    let browser
    before(async () => { browser = await startBrowser(engine) })
    after(() => browser?.close())
    const at = (options) => atMachine(browser, options)
    const texts = (page, selector) => page.$$eval(selector, (all) => all.map((one) => one.textContent))

    test('a first shell: the code is shown, the request says what was read, and the terminal opens', async () => {
      const { page, machine, open, titled, enter, shows, remembered } = await at({ answers: false, most: 45 })
      await open()
      assert.equal(page.url(), `${SITE}/`, 'the link stayed in the address bar')
      await titled('Contacting your machine')
      assert.deepEqual(await texts(page, '.steps b'), ['Request sent', 'The machine answers', 'You sign with your passkey'])
      assert.equal(await page.getAttribute('.foot a', 'href'), `${APP}/shell/instances/${machine.id}`)
      await machine.until(() => machine.page)
      machine.hello()
      await titled('You are about to open a shell')
      assert.deepEqual([await page.textContent('.name'), await page.textContent('.code code'), await page.textContent('.account')], ['web-1', codeOf(machine), 'shell-marcWith sudo'])
      assert.equal(await page.isVisible('.account .word'), false)
      assert.deepEqual(await texts(page, '.facts dd'), ['45 minutes, or 15 without typing', 'Ends the shell', 'What the terminal shows, kept one year', 'Not recorded, only what appears of it'])
      assert.deepEqual(await remembered(), {}, 'nothing is known of a machine before a person signs for it')

      await enter()
      assert.deepEqual(await remembered(), { 'web-1': fingerprintOf(machine) })
      const { user, sudo, max_minutes: most } = machine.request
      assert.deepEqual([user, sudo, most], ['shell-marc', false, 45])
      machine.output('\x1b[1mmarc@web-1\x1b[0m:~$ ')
      await shows('marc@web-1:~$')
      assert.deepEqual(machine.heard.map(({ kind }) => kind), ['resize', 'alive'])
      assert.deepEqual([await refusals(page), page.said, machine.fault], [[], [], null])
      await page.context().close()
    })

    test('a machine that this browser knows shows no code, and one that changed its name says the last', async () => {
      const { page, machine, open, reopen, enter, remembered } = await at({ known: true })
      await open()
      await page.waitForSelector('.signed')
      assert.equal(await page.locator('.code').count(), 0)
      for (const name of ['web1', 'db-1']) { // like its own last name, or not
        machine.name = name
        await reopen()
        await page.waitForSelector(`.name:text-is("${name}")`)
        await page.waitForSelector('.say:has-text("Last time, it was called web-1.")')
        assert.equal(await page.locator('.code').count(), 0)
      }
      await enter()
      assert.deepEqual(await remembered(), { 'db-1': fingerprintOf(machine) })
      await page.context().close()
    })

    test('a known name with another key opens nothing before the code read on the machine is typed', async () => {
      const { page, machine, open, titled, enter, remembered } = await at({ known: { 'web-1': 'A'.repeat(43) } })
      await open()
      await titled('This may not be web-1')
      const code = codeOf(machine)
      assert.ok(!(await page.textContent('body')).includes(code), 'the page gives away the code it asks for')
      assert.equal(await page.isDisabled('[type=submit]'), true)
      await page.fill('[name=code]', '7QK3-M2XD-94VT')
      await page.click('[type=submit]')
      await page.waitForSelector('.wrong:has-text("The machine that answered has another code.")')
      assert.deepEqual(await remembered(), { 'web-1': 'A'.repeat(43) })
      await page.fill('[name=code]', ` ${code.toLowerCase().replaceAll('-', ' ')} `)
      await page.click('[type=submit]')
      await titled('You are about to open a shell')
      assert.deepEqual(await remembered(), { 'web-1': fingerprintOf(machine) })
      assert.equal(await page.locator('.code').count(), 0)
      await enter()
      await page.context().close()
    })

    test('a name that looks like a known one asks for the code, one that only follows it does not', async () => {
      const { page, machine, open, titled, reopen } = await at({ name: 'web-l', known: { 'web-1': 'A'.repeat(43), 'db-0.io': 'B'.repeat(43) } })
      await open()
      for (const [name, known] of [['web-l', 'web-1'], ['web-i', 'web-1'], ['web.1', 'web-1'], ['db-o.io', 'db-0.io'], ['db0.l0', 'db-0.io']]) {
        machine.name = name
        await reopen()
        await page.waitForSelector(`p:has-text("This browser knows ${known}, and this machine calls itself ${name}.")`)
        await titled('You are about to open a shell')
        assert.equal(await page.locator('[name=code]').count(), 1)
      }
      machine.name = 'web-2'
      await reopen()
      await page.waitForSelector('.signed')
      await page.context().close()
    })

    test('a machine this browser knows cannot take the name of another, nor one like it, without the code', async () => {
      const { identity } = new Machine({ passkeys: [] })
      const { page, machine, open, titled, reopen, remembered } = await at({ identity, known: { 'web-1': fingerprintOf({ identity }), 'db-1': 'A'.repeat(43) } })
      await open()
      await page.waitForSelector('.signed')
      machine.name = 'db-1'
      await reopen()
      await titled('This may not be db-1')
      machine.name = 'db1'
      await reopen()
      await page.waitForSelector('p:has-text("This browser knows db-1, and this machine calls itself db1.")')
      assert.ok(!(await page.textContent('body')).includes('it was called'))
      await page.fill('[name=code]', codeOf(machine))
      await page.click('[type=submit]')
      await page.waitForSelector('.signed')
      assert.deepEqual(await remembered(), { 'db-1': 'A'.repeat(43), db1: fingerprintOf(machine) })
      await page.context().close()
    })

    test('the account cannot be changed while the passkey is asked for', async () => {
      const passkeys = [makePasskey()]
      const [{ hash: key }] = passkeys
      const { page, machine, open, sign } = await at({ passkeys, fault: 'held', accounts: [{ key, user: 'shell-marc', sudo: false }, { key, user: 'shell-root', sudo: true }] })
      await open()
      await sign()
      await page.waitForFunction(() => globalThis.passkeyGo)
      assert.equal(await page.isDisabled('.account select'), true)
      // A list that was already open may still change.
      const change = () => page.evaluate(() => {
        const list = document.querySelector('.account select')
        list.selectedIndex = 1
        list.dispatchEvent(new Event('change'))
      })
      const shown = async () => [await page.$eval('.account select', (list) => list.value), await page.isVisible('.account .word')]
      await change()
      assert.equal((await shown())[1], false)
      await page.evaluate(() => passkeyGo('closed'))
      await page.waitForSelector('.banner:has-text("Your key did not sign")')
      assert.deepEqual(await shown(), ['shell-marc', false])
      assert.equal(await page.isDisabled('.account select'), false)
      await change()
      assert.deepEqual(await shown(), ['shell-root', true])
      await page.evaluate(() => { globalThis.passkeyFault = null })
      await sign()
      await machine.until(() => machine.request)
      assert.deepEqual([machine.request.user, machine.request.sudo], ['shell-root', true])
      await page.context().close()
    })

    test('of several accounts, the ordinary one comes first, and only the keys of the one chosen are asked for', async () => {
      const passkeys = [makePasskey(), makePasskey(), makePasskey()]
      const [first, second, stranger] = passkeys
      const accounts = [{ key: first.hash, user: 'shell-seb', sudo: true }, { key: second.hash, user: 'shell-marc', sudo: false }, { key: stranger.hash, user: 'shell-else', sudo: false }]
      const { page, machine, open, sign } = await at({ passkeys, accounts })
      await open(machine.link({ keys: [first, second] }))
      await page.waitForSelector('.signed')
      assert.deepEqual(await texts(page, '.account option'), ['shell-marc', 'shell-seb'])
      assert.equal(await page.isVisible('.account .word'), false)
      await page.selectOption('.account select', { label: 'shell-seb' })
      assert.equal(await page.isVisible('.account .word'), true)
      await page.waitForSelector('.say:has-text("This shell can do everything root can on web-1.")')
      await page.selectOption('.account select', { label: 'shell-marc' })
      assert.equal(await page.isVisible('.account .word'), false)
      await page.selectOption('.account select', { label: 'shell-seb' })
      assert.equal(await page.isVisible('.account .word'), true)
      await sign()
      await machine.until(() => machine.request)
      assert.deepEqual([machine.request.user, machine.request.sudo], ['shell-seb', true])
      assert.deepEqual(await page.evaluate(() => passkeyAsked.map(({ allowCredentials, userVerification, rpId }) => [allowCredentials.length, userVerification, rpId])), [[1, 'required', 'shell.fivenines.io']])
      await page.context().close()
    })

    const NOT_SIGNED = ['Your key did not sign', 'Nothing is open yet. You can try again now. Your password manager must be up to date on this device: an old version shows the entry without the passkey.']
    const said = (page) => page.$$eval('.said .banner', (all) => all.map((one) => [...one.querySelectorAll('b, span, code')].map(({ textContent }) => textContent)))

    test('a key that did not sign: the card says so, with the technical name, and the person tries again', async () => {
      const cases = { closed: 'NotAllowedError', failed: 'UnknownError', nothing: 'Error', unreadable: 'UnreadableAnswer', empty: 'UnreadableAnswer' }
      const { page, machine, open, sign } = await at({ clock: true })
      await open()
      await page.waitForSelector('.signed')
      const shown = () => page.$$eval('.signed .name, .signed .account', (all) => all.map(({ textContent }) => textContent))
      const [before, count] = [await shown(), await page.textContent('.count')]
      for (const [fault, name] of Object.entries(cases)) {
        await page.evaluate((fault) => { globalThis.passkeyFault = fault }, fault)
        await sign()
        await page.waitForSelector(`.said code:text-is("${name}")`)
        assert.deepEqual(await said(page), [[...NOT_SIGNED, name]], fault)
        assert.equal(machine.request, null)
      }
      // Said in the browser's console too: a name and the browser's own words, nothing else.
      assert.deepEqual(page.said.filter((line) => line.includes('Error') || line.includes('Unreadable')), ['NotAllowedError closed', 'UnknownError the manager said no', 'Error ', 'UnreadableAnswer ', 'UnreadableAnswer '])
      await page.clock.runFor(7000)
      assert.deepEqual(await shown(), before)
      assert.notEqual(await page.textContent('.count'), count, 'the time left did not go on')
      await page.evaluate(() => { globalThis.passkeyFault = null })
      await page.click('.said button:text-is("Try again")')
      await machine.until(() => machine.request)
      const challenges = await page.evaluate(() => passkeyAsked.map(({ challenge }) => [...new Uint8Array(challenge)].join()))
      assert.deepEqual([challenges.length, new Set(challenges).size], [6, 6])
      await page.context().close()
    })

    test('a key that signed, and a page that cannot go on: the card does not blame the key', async () => {
      const { page, machine, open, sign } = await at({})
      await open()
      await page.waitForSelector('.signed')
      await page.evaluate(() => {
        globalThis.derive = SubtleCrypto.prototype.deriveBits
        SubtleCrypto.prototype.deriveBits = async () => { throw Object.freeze(new DOMException('no', 'OperationError')) }
      })
      await sign()
      await page.waitForSelector('.said code:text-is("OperationError")')
      assert.deepEqual(await said(page), [['Your key signed, but the shell did not open', 'Nothing is open yet. You can try again now.', 'OperationError']])
      assert.equal(machine.request, null)
      await page.evaluate(() => { SubtleCrypto.prototype.deriveBits = derive })
      await page.click('.said button:text-is("Try again")')
      await machine.until(() => machine.request)
      await page.context().close()
    })

    test('each try asks for the passkey from the touch itself, for the account on the screen', async () => {
      const passkeys = [makePasskey()]
      const [{ hash: key }] = passkeys
      const { page, machine, open } = await at({ passkeys, fault: 'closed', accounts: [{ key, user: 'shell-marc', sudo: false }, { key, user: 'shell-root', sudo: true }] })
      await open()
      // Before the touch ends, with nothing awaited.
      const touch = (button) => page.evaluate((button) => {
        const before = passkeyAsked.length
        document.querySelector(button).click()
        return passkeyAsked.length - before
      }, button)
      await page.waitForSelector('.signed')
      await page.waitForTimeout(300)
      assert.equal(await touch('.button.primary'), 1)
      await page.waitForSelector('.said code')
      await page.selectOption('.account select', { label: 'shell-root' })
      await page.waitForTimeout(300)
      assert.equal(await touch('.said button'), 1)
      await page.waitForFunction(() => document.querySelector('.said code') && !document.querySelector('[data-busy]'))
      await page.waitForTimeout(300)
      await page.evaluate(() => { globalThis.passkeyFault = null })
      assert.equal(await touch('.said button'), 1)
      await machine.until(() => machine.request)
      assert.deepEqual([machine.request.user, machine.request.sudo], ['shell-root', true])
      await page.context().close()
    })

    test('a request that took long to write is never signed for the account chosen since', async () => {
      const passkeys = [makePasskey()]
      const [{ hash: key }] = passkeys
      const { page, machine, open, sign } = await at({ passkeys, accounts: [{ key, user: 'shell-marc', sudo: false }, { key, user: 'shell-root', sudo: true }] })
      await open()
      await page.waitForSelector('.signed')
      await page.waitForTimeout(300)
      await page.evaluate(() => {
        const make = crypto.subtle.generateKey.bind(crypto.subtle)
        let first = true
        crypto.subtle.generateKey = async (...given) => {
          if (first) { first = false; await new Promise((go) => { globalThis.goOn = go }) }
          return make(...given)
        }
      })
      await page.selectOption('.account select', { label: 'shell-root' })
      await page.waitForFunction(() => globalThis.goOn)
      await page.selectOption('.account select', { label: 'shell-marc' })
      await page.waitForTimeout(300)
      await page.evaluate(() => goOn())
      await page.waitForTimeout(300)
      await sign()
      await machine.until(() => machine.request)
      assert.deepEqual([machine.request.user, machine.request.sudo], ['shell-marc', false])
      await page.context().close()
    })

    test('whoever tries again from the keyboard keeps their place', async () => {
      const { page, open, sign } = await at({ fault: 'closed' })
      await open()
      await sign()
      await page.waitForSelector('.said code')
      await page.evaluate(() => { globalThis.passkeyFault = 'held' })
      await page.focus('.said button')
      await page.keyboard.press('Enter')
      await page.waitForFunction(() => globalThis.passkeyGo)
      assert.deepEqual(await page.evaluate(() => [document.activeElement.type, document.activeElement.className]), ['submit', 'button primary'])
      await page.context().close()
    })

    test('a key that this machine does not take is said as such', async () => {
      const [mine, other] = [makePasskey(), makePasskey()]
      const { page, machine, open, sign } = await at({ passkeys: [mine], held: [mine, other], fault: 'other' })
      await open()
      await sign()
      await page.waitForSelector('.said code')
      assert.deepEqual(await said(page), [['This key is not allowed on web-1', 'It is not one of the keys of shell-marc there. Try again with another one, or create a key in Fivenines: root adds it with the command you then get.', 'KeyNotAsked']])
      assert.equal(machine.request, null)
      await page.context().close()
    })

    test('a good answer opens the shell in whatever shape its bytes come', async () => {
      for (const fault of ['views', 'text', 'hollow']) {
        const { page, open, enter } = await at({ fault })
        await open()
        await enter()
        await page.context().close()
      }
    })

    test('a machine that stops waiting closes the passkey window, and what was signed too late goes nowhere', async () => {
      const { page, machine, open, sign, titled } = await at({ fault: 'late' })
      await open()
      await sign()
      await page.waitForFunction(() => passkeyAsked.length)
      machine.refuse('timeout')
      await titled('web-1 stopped waiting')
      await page.waitForTimeout(200)
      assert.deepEqual([await page.evaluate(() => passkeyClosed), machine.request], [1, null])
      await titled('web-1 stopped waiting')
      await page.context().close()
    })

    test('a hello that is not whole, not for this session or not from the holder of its key opens nothing', async () => {
      const { page, machine, open, titled, reopen } = await at({ answers: false })
      await open()
      const wrongs = [
        () => machine.hello({ session: machine.id }),
        () => machine.hello({ name: 'Web 1' }),
        () => machine.hello({ accounts: [] }),
        () => { const send = machine.page.send; machine.page.send = (message) => { message[80] ^= 1; send.call(machine.page, message) }; machine.hello() },
        () => machine.page.send('hello'),
        () => machine.page.send(Buffer.of(0x10, 0, 0, 0, 0, 0, 0, 0, 1, 5))
      ]
      for (const wrong of wrongs) {
        await machine.until(() => machine.page)
        wrong()
        await titled('The request changed on its way')
        await machine.until(() => machine.closed === 1000)
        await reopen()
        await titled('Contacting your machine')
      }
      await page.context().close()
    })

    test('no key of this person on the machine: nothing to sign', async () => {
      const { page, machine, open, titled } = await at({ accounts: [{ key: 'A'.repeat(43), user: 'shell-else', sudo: false }] })
      await open()
      await titled('web-1 does not trust your key')
      await machine.until(() => machine.closed === 1000)
      assert.deepEqual(await page.$$eval('.button', (all) => all.map((one) => [one.textContent, one.href])), [['Show my command', `${APP}/shell/instances/${machine.id}`], ['Back to web-1', `${APP}/shell/instances/${machine.id}`]])
      await page.context().close()
    })

    test('a machine slow to answer, then a relay that cannot be reached', async () => {
      const { page, open, titled } = await at({ answers: false, clock: true })
      await open()
      await titled('Contacting your machine')
      await page.clock.runFor(3000)
      await titled('Contacting your machine')
      await page.clock.fastForward(4000) // a slow tab does not count every second
      await titled('Waiting for your machine')
      browser.host.relay.isDown = true
      await page.goto('about:blank')
      await open()
      await titled('Fivenines cannot carry shells right now')
      await page.context().close()
    })

    test('nobody waits for ever: neither for a machine, nor in front of one that has stopped waiting', async () => {
      const { page, machine, open, reopen, titled } = await at({ answers: false, clock: true })
      await open()
      await machine.until(() => machine.page)
      await page.clock.runFor(85_000)
      await titled('Waiting for your machine')
      await page.clock.runFor(8000)
      await titled('The machine did not answer')
      await machine.until(() => machine.closed === 1000)
      machine.answers = true
      await reopen()
      await page.waitForSelector('.signed')
      await page.clock.runFor(125_000)
      assert.equal(await page.textContent('.count'), '0:00')
      await page.clock.runFor(8000)
      await titled('web-1 stopped waiting')
      await page.context().close()
    })

    test('a machine that stops waiting while the code is typed: the code still counts, then the page says it', async () => {
      const { page, machine, open, remembered, titled } = await at({ known: { 'web-1': 'A'.repeat(43) } })
      await open()
      await page.waitForSelector('[name=code]')
      machine.refuse('timeout')
      await machine.until(() => machine.closed !== null)
      await titled('This may not be web-1')
      await page.fill('[name=code]', codeOf(machine))
      await page.click('[type=submit]')
      await titled('web-1 stopped waiting')
      assert.deepEqual(await remembered(), { 'web-1': fingerprintOf(machine) })
      await page.context().close()
    })

    test('another link takes the place of one not open yet, whatever was on its way', async () => {
      const { page, machine: first, open, sign } = await at()
      await open()
      const follow = async (machine) => {
        browser.host.relay.machine = machine
        await page.evaluate((hash) => { location.hash = hash }, new URL(machine.link()).hash)
        await page.waitForFunction((name) => document.querySelector('.name')?.textContent === name, machine.name)
      }
      await page.waitForSelector('.signed')
      const second = new Machine({ passkeys: first.passkeys, name: 'web-2' })
      await follow(second)
      await first.until(() => first.closed === 1000)

      // The first frame of the second is still being opened when the third comes.
      await page.evaluate(() => {
        const { decrypt } = SubtleCrypto.prototype
        SubtleCrypto.prototype.decrypt = async function (...given) {
          globalThis.opening = true
          await new Promise((go) => { globalThis.goOn = go })
          return decrypt.apply(this, given)
        }
      })
      await sign()
      await page.waitForFunction(() => globalThis.opening)
      const third = new Machine({ passkeys: first.passkeys, name: 'web-3' })
      await follow(third)
      await second.until(() => second.closed === 1000)
      await page.evaluate(() => goOn())
      await page.waitForTimeout(200)
      assert.deepEqual([await page.textContent('.name'), await page.locator('iframe').count(), page.said], ['web-3', 0, []])
      await page.context().close()
    })

    test('the longest names fit the narrowest screen, in the three languages', async () => {
      for (const name of ['w'.repeat(24), 'w'.repeat(64)]) {
        for (const locale of ['en', 'fr', 'de']) {
          const { page, machine, open } = await at({ name, page: { viewport: { width: 320, height: 640 } } })
          const wide = () => page.evaluate(() => [document.documentElement, ...document.querySelectorAll('.button')].filter((one) => one.scrollWidth > one.clientWidth).map((one) => one.className || one.tagName))
          await open(machine.link({ locale }))
          await page.waitForSelector('.signed')
          assert.deepEqual(await wide(), [], `${locale}: the request`)
          machine.drop(4011)
          await page.waitForSelector('.signed', { state: 'detached' })
          assert.deepEqual(await wide(), [], `${locale}: its end`)
          await page.context().close()
        }
      }
    })

    test('a browser without passkeys is told so before anything is asked of the machine', async () => {
      const { page, machine } = await at()
      await page.context().addInitScript(() => { delete globalThis.PublicKeyCredential })
      await page.goto(machine.link())
      await page.waitForSelector('h1:has-text("This browser has no passkeys")')
      assert.equal(machine.connections, 0)
      await page.context().close()
    })
  })
}
