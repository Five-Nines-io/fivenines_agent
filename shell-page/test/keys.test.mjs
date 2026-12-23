// A key, from the app's link to the command root runs. The app is a stand-in that answers
// as the test says; the passkey is made in software, and once by Chromium's own.
import { after, before, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { ENGINES, refusals, SITE, startBrowser } from './browser.mjs'
import { softPasskey } from './passkey.mjs'

const link = (kind, carried) => `${SITE}/#${kind}=${Buffer.from(JSON.stringify(carried)).toString('base64url')}`
const NEW = { state: 'state-1', email: 'marc@lark.example', organization: 'Larkfield', label: 'marc', locale: 'en' }
const STRANGER = 'BPmnQ8SFVW0TRGoJ-i97_GjEyaaECxlMVIg8psWhosWYU8dVif-4nbbljInQtrjEZ_C05hgr9pPIojD1vs9t67E'
const line = (key, label) => `p256:${Buffer.from(key, 'base64url').toString('base64')} ${label}`

for (const engine of ENGINES) {
  describe(engine, () => {
    let browser
    before(async () => { browser = await startBrowser(engine) })
    after(() => browser?.close())

    const open = async (kind, carried, { fault = null, soft = true } = {}) => {
      const page = await browser.newPage()
      browser.host.app.asked.length = 0
      browser.host.app.answer = () => null
      if (soft) {
        await page.context().addInitScript((fault) => { globalThis.passkeyFault = fault }, fault)
        await page.context().addInitScript(softPasskey)
      }
      await page.goto(link(kind, carried))
      await page.waitForSelector('h1')
      return page
    }
    const title = (page) => page.textContent('h1')
    const waitTitle = (page, text) => page.waitForFunction((text) => document.querySelector('h1')?.textContent === text, text)
    const asked = async (page, count = 1) => {
      for (const from = Date.now(); browser.host.app.asked.length < count;) {
        assert.ok(Date.now() - from < 15_000, `the app was asked ${browser.host.app.asked.length} times, not ${count}`)
        await page.waitForTimeout(20)
      }
      const { pathname, searchParams } = browser.host.app.asked[count - 1]
      return { path: pathname, ...Object.fromEntries(searchParams) }
    }
    // Makes a key, and lets the app send the tab back with `answer`, given what it was sent.
    const makeKey = async (page, answer) => {
      browser.host.app.answer = ({ searchParams }) => link(...answer(Object.fromEntries(searchParams)))
      await page.fill('[name=device]', 'ThinkPad')
      await page.click('[type=submit]')
      return asked(page)
    }
    const passkeys = (page) => page.evaluate(() => Object.keys(JSON.parse(localStorage.getItem('test:passkeys'))).length)
    const command = (page) => page.textContent('.command code')
    // Chromium advises a second algorithm, RS256: a machine reads ES256 only.
    const ADVICE = /^publicKey\.pubKeyCredParams is missing at least one of the default algorithm identifiers/
    const quiet = async (page) => assert.deepEqual([await refusals(page), page.said.filter((line) => !ADVICE.test(line))], [[], []])

    const wholeJourney = async (page) => {
      assert.equal(page.url(), `${SITE}/`, 'the link stayed in the address bar')
      assert.deepEqual(await page.$$eval('.facts dd', (all) => all.map((one) => one.textContent)), ['marc@lark.example', 'Larkfield'])
      const sent = await makeKey(page, ({ credential }) => ['saved', { credential, locale: 'en' }])
      await waitTitle(page, 'Your key is ready')
      assert.deepEqual([sent.path, sent.state, sent.label, sent.device], ['/shell/keys/created', 'state-1', 'marc', 'ThinkPad'])
      assert.match(sent.key, /^B[A-Za-z0-9_-]{86}$/)
      assert.equal(await command(page), `sudo /opt/fivenines/fivenines_agent shell allow '${line(sent.key, 'marc')}'`)
      assert.equal(await page.textContent('.answer div code'), `SHA256:${createHash('sha256').update(Buffer.from(sent.key, 'base64url')).digest('base64url')}`)
      const text = await page.textContent('body')
      for (const free of ['lark', 'Lark', 'ThinkPad']) assert.ok(!text.includes(free), `${free} is shown beside the command`)
      assert.equal(page.url(), `${SITE}/`)
      await quiet(page)
      return sent
    }

    test('a key is made, saved by the app, and its command shown', async () => {
      const page = await open('new', NEW)
      await wholeJourney(page)
      await page.context().close()
    })

    if (engine === 'chromium') {
      test('in a contrast theme, every control keeps its edge', async () => {
        const page = await browser.newPage({ forcedColors: 'active' })
        const edges = (selector, side) => page.$$eval(selector, (all, side) => all.map((one) => [getComputedStyle(one)[`border${side}Width`], getComputedStyle(one)[`border${side}Color`]].join(' ')), side)
        await page.goto(link('new', NEW))
        await page.waitForSelector('h1')
        for (const edge of [...await edges('.button', 'Top'), ...await edges('input', 'Top')]) assert.ok(!edge.startsWith('0px'), edge)
        await page.evaluate((key) => localStorage.setItem('key:AAAA', JSON.stringify({ key, label: 'marc' })), STRANGER)
        await page.goto(link('saved', { credential: 'AAAA' }))
        await page.waitForSelector('[role=tab]')
        const [open, closed] = await edges('[role=tab]', 'Bottom')
        assert.notEqual(open, closed)
        assert.equal(await page.$eval('#sudo', (one) => getComputedStyle(one).appearance), 'auto')
        await page.context().close()
      })

      test("the same, then the command shown again, with the browser's own passkeys", async () => {
        const page = await open('saved', {}, { soft: false })
        const devtools = await page.context().newCDPSession(page)
        await devtools.send('WebAuthn.enable')
        await devtools.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } })
        await page.goto(link('new', NEW))
        await waitTitle(page, 'Create your key')
        const { credential, key } = await wholeJourney(page)
        for (const [given, expected] of [[key, 'Your key is ready'], [STRANGER, 'This key is not yours']]) {
          await page.goto(link('show', { credential, key: given, label: 'marc' }))
          await waitTitle(page, 'Show your command')
          await page.click('[type=submit]')
          await waitTitle(page, expected)
        }
        await page.context().close()
      })
    }

    test('the passkey asked for is ES256, verified, for this site, and never takes the place of another', async () => {
      const page = await open('new', NEW, { fault: 'closed' })
      for (let time = 1; time <= 2; time++) {
        await page.click('[type=submit]')
        await page.waitForFunction((time) => passkeyAsked.length === time && !document.querySelector('[data-busy]'), time)
      }
      const [first, second] = await page.evaluate(() => passkeyAsked.map(({ rp, user, challenge, ...rest }) => ({ rp: rp.id, user: [...user.id], challenge: [...challenge], name: user.name, ...rest })))
      assert.deepEqual([first.rp, first.name, first.pubKeyCredParams, first.authenticatorSelection, first.attestation],
        ['shell.fivenines.io', 'marc@lark.example', [{ type: 'public-key', alg: -7 }], { residentKey: 'preferred', userVerification: 'required' }, 'none'])
      assert.equal(first.user.length, 32)
      assert.notDeepEqual(first.user, second.user)
      assert.notDeepEqual(first.challenge, second.challenge)
      // The window closed: the same screen, and the button works again.
      assert.equal(await title(page), 'Create your key')
      assert.equal(browser.host.app.asked.length, 0)
      assert.equal(await page.evaluate(() => document.activeElement.type), 'submit', 'the keyboard lost its place')
      await page.context().close()
    })

    test('a name the machines would refuse is refused here, before any passkey', async () => {
      const page = await open('new', { ...NEW, label: "marc'; id #" })
      assert.equal(await page.inputValue('[name=label]'), '')
      for (const label of ['', 'Marc', '1marc', "marc'", 'marc d']) {
        await page.fill('[name=label]', label)
        assert.equal(await page.getAttribute('[name=label]', 'aria-invalid'), null)
        await page.press('[name=label]', 'Enter')
        await page.waitForSelector('[name=label][aria-invalid]')
        assert.match(await page.textContent('#label-line'), /^A small letter first/)
      }
      assert.equal(await page.evaluate(() => passkeyAsked.length), 0)
      await page.fill('[name=label]', 'marc-d')
      assert.match(await page.textContent('#label-line'), /^Your account there: shell-marc-d\./)
      await page.context().close()
    })

    test('a passkey that cannot serve is said, and what was typed is still there', async () => {
      for (const fault of ['algorithm', 'unverified', 'absent']) {
        const page = await open('new', NEW, { fault })
        await page.fill('[name=device]', 'ThinkPad')
        await page.fill('[name=label]', 'marc-d')
        await page.click('[type=submit]')
        await waitTitle(page, 'This passkey cannot be used')
        assert.equal(browser.host.app.asked.length, 0)
        await page.click('.button')
        await waitTitle(page, 'Create your key')
        assert.deepEqual([await page.inputValue('[name=label]'), await page.inputValue('[name=device]')], ['marc-d', 'ThinkPad'])
        await page.context().close()
      }
    })

    test('while the tab leaves for the app, a second press makes no second passkey', async () => {
      const page = await open('new', NEW)
      browser.host.app.wait = new Promise((resolve) => setTimeout(resolve, 1500)) // the tab leaves that slowly
      try {
        browser.host.app.answer = ({ searchParams }) => link('saved', { credential: searchParams.get('credential') })
        await page.evaluate(() => {
          const press = () => document.querySelector('form').requestSubmit()
          press()
          setInterval(press, 100)
        })
        await waitTitle(page, 'Your key is ready')
      } finally { browser.host.app.wait = null }
      assert.deepEqual([await passkeys(page), browser.host.app.asked.length], [1, 1])
      await page.context().close()
    })

    test('a person who stops the tab on its way tries again, with the same passkey', async () => {
      const page = await open('new', NEW)
      browser.host.app.wait = new Promise((resolve) => setTimeout(resolve, 3000))
      await page.evaluate(() => { document.querySelector('form').requestSubmit(); setTimeout(() => window.stop(), 1000) })
      const first = await asked(page)
      await browser.host.app.wait
      browser.host.app.wait = null
      await page.waitForFunction(() => !document.querySelector('[data-busy]'))
      assert.equal(await title(page), 'Create your key')
      await page.click('[type=submit]')
      assert.deepEqual(await asked(page, 2), first)
      await page.waitForURL('https://app.fivenines.io/**')
      await page.goto(SITE)
      assert.equal(await passkeys(page), 1)
      await page.context().close()
    })

    test('the passkey window of a link closes with its card, and says nothing over the next', async () => {
      for (const fault of ['open', 'late', 'broken']) {
        const page = await open('new', NEW, { fault })
        const next = (kind, carried) => page.evaluate((hash) => { location.hash = hash }, link(kind, carried).split('#')[1])
        const ask = async (time) => {
          await page.click('[type=submit]')
          await page.waitForFunction((time) => passkeyAsked.length === time, time)
        }
        await ask(1)
        await next('show', { credential: 'AAAA', key: STRANGER, label: 'marc', locale: 'en' })
        await waitTitle(page, 'Show your command')
        await ask(2)
        await next('new', { ...NEW, organization: 'Another' })
        await waitTitle(page, 'Create your key')
        await page.waitForTimeout(300)
        assert.deepEqual([await title(page), await page.textContent('.facts > :last-child dd'), await page.evaluate(() => passkeyClosed), browser.host.app.asked.length], ['Create your key', 'Another', 2, 0], fault)
        await page.context().close()
      }
    })

    test('a browser that keeps nothing still makes a key', async () => {
      const page = await browser.newPage()
      await page.context().addInitScript(softPasskey)
      await page.context().addInitScript(() => {
        const set = Storage.prototype.setItem
        Storage.prototype.setItem = function (name, value) {
          if (name.startsWith('key:')) throw new DOMException('no room', 'QuotaExceededError')
          set.call(this, name, value)
        }
      })
      browser.host.app.asked.length = 0
      await page.goto(link('new', NEW))
      const sent = await makeKey(page, ({ credential }) => ['saved', { credential, locale: 'en' }])
      assert.match(sent.key, /^B[A-Za-z0-9_-]{86}$/)
      await waitTitle(page, 'Show your command')
      await page.context().close()
    })

    test('a name that is taken is asked again, for the same passkey', async () => {
      const page = await open('new', NEW)
      const first = await makeKey(page, ({ credential }) => ['refused', { credential, code: 'label_taken', state: 'state-2', locale: 'en' }])
      await waitTitle(page, 'Choose another name')
      assert.deepEqual([await page.inputValue('[name=label]'), await page.textContent('#label-line')], ['marc', 'Somebody else in your organization has this name.'])
      // The app refuses the shape of the next one, which this page would not have sent.
      await page.goto(link('refused', { credential: first.credential, code: 'label_invalid', state: 'state-2', locale: 'en' }))
      await page.waitForFunction(() => document.querySelector('#label-line').textContent.startsWith('A small letter first'))
      browser.host.app.answer = ({ searchParams }) => link('saved', { credential: searchParams.get('credential') })
      await page.fill('[name=label]', 'marc-e')
      assert.deepEqual([await page.getAttribute('[name=label]', 'aria-invalid'), (await page.textContent('#label-line')).slice(0, 32)], [null, 'Your account there: shell-marc-e.'.slice(0, 32)])
      await page.fill('[name=label]', '9')
      await page.click('[type=submit]')
      assert.match(await page.textContent('#label-line'), /^A small letter first/)
      await page.fill('[name=label]', 'marc-d')
      await page.click('[type=submit]')
      assert.deepEqual(await asked(page, 2), { ...first, state: 'state-2', label: 'marc-d' })
      await waitTitle(page, 'Your key is ready')
      assert.ok((await command(page)).endsWith(` marc-d'`))
      await quiet(page)
      // The same refusal without a state to answer with: there is nothing to correct.
      await page.goto(link('refused', { credential: first.credential, code: 'label_taken', locale: 'en' }))
      await page.waitForFunction(() => document.querySelector('.button')?.textContent === 'Back to Fivenines')
      assert.equal(await page.locator('input').count(), 0)
      await page.context().close()
    })

    test('a refused name whose passkey was not kept says so, and what to do with the passkey', async () => {
      const page = await open('refused', { credential: 'AAAA', code: 'label_taken', state: 'x', locale: 'en' })
      const lines = async () => [await page.textContent('h1'), ...await page.locator('.heading p, .body > *').allTextContents()]
      const rest = ['Start again from Fivenines, with Create my key. The passkey you just made opens nothing: you can delete it.', 'Back to Fivenines']
      await waitTitle(page, 'Choose another name')
      assert.deepEqual(await lines(), ['Choose another name', 'Somebody else in your organization has this name.', ...rest])
      await page.goto(link('refused', { credential: 'AAAA', code: 'label_invalid', state: 'x', locale: 'en' }))
      await page.waitForFunction(() => document.querySelector('.heading p').textContent.startsWith('A small letter first'))
      assert.deepEqual((await lines()).slice(2), rest)
      await page.context().close()
    })

    test('every other refusal has its card, and leads back', async () => {
      const HOME = 'https://app.fivenines.io/'
      const KEYS = 'https://app.fivenines.io/shell/keys'
      const page = await open('refused', { credential: 'AAAA', code: 'expired' })
      const cards = {
        expired: ['The 10 minutes are over', HOME],
        key_invalid: ['This passkey cannot be used', KEYS],
        constructor: ['The 10 minutes are over', HOME], // a name every object has
        key_taken: ['This passkey is already a key', HOME],
        too_many_keys: ['You already have 20 keys', KEYS],
        not_allowed: ['Your role does not open shells', HOME],
        label_taken: ['Choose another name', HOME] // its passkey is not kept here
      }
      for (const [code, [expected, address]] of Object.entries(cards)) {
        // A link opened over the page: nothing is loaded again.
        await page.evaluate((hash) => { location.hash = hash }, link('refused', { credential: 'AAAA', code, state: 'x', locale: 'en' }).split('#')[1])
        await waitTitle(page, expected)
        await page.waitForFunction((address) => document.querySelector('.button').href === address, address)
      }
      await page.context().close()
    })

    test('the command is shown again to whoever holds the passkey, and to nobody else', async () => {
      const page = await open('new', NEW)
      const { credential, key } = await makeKey(page, ({ credential }) => ['saved', { credential }])
      await waitTitle(page, 'Your key is ready')

      const show = async (carried) => {
        await page.goto(`${SITE}/?${Math.random()}`)
        await page.goto(link('show', { credential, key, label: 'marc', email: 'marc@lark.example', organization: 'Run this first', device: 'ThinkPad', ...carried }))
        await waitTitle(page, 'Show your command')
        assert.deepEqual(await page.$$eval('.facts dd', (all) => all.map((one) => one.textContent)), [`shell-${carried?.label ?? 'marc'}`])
        assert.ok(!/Run this first|ThinkPad|@/.test(await page.textContent('body')))
        await page.click('[type=submit]')
      }
      await show()
      await waitTitle(page, 'Your key is ready')
      assert.equal(await page.evaluate(() => document.activeElement.tagName), 'H1')

      await show({ key: STRANGER })
      await waitTitle(page, 'This key is not yours')
      assert.equal(await page.getAttribute('.button', 'href'), 'https://app.fivenines.io/shell/keys')
      assert.ok(!(await page.textContent('body')).includes('p256:'))

      assert.deepEqual(await page.evaluate(() => [passkeyAsked.at(-1).rpId, passkeyAsked.at(-1).userVerification]), ['shell.fivenines.io', 'required'])

      // Not on the curve: no key of anybody.
      await show({ key: Buffer.from([4, ...Array(64).fill(1)]).toString('base64url') })
      await waitTitle(page, 'This key is not yours')

      // The window closed: the same card. A browser that cannot ask: it says so.
      await show()
      await waitTitle(page, 'Your key is ready')
      await page.context().addInitScript(() => { globalThis.passkeyFault = 'closed' })
      await page.context().addInitScript(softPasskey)
      await show()
      await page.waitForFunction(() => passkeyAsked.length === 1 && !document.querySelector('[data-busy]'))
      assert.equal(await title(page), 'Show your command')
      await page.evaluate(() => Object.defineProperty(navigator, 'credentials', { configurable: true, value: undefined }))
      await page.click('[type=submit]')
      await waitTitle(page, 'This passkey cannot be used')
      assert.equal(await page.getAttribute('.button', 'href'), 'https://app.fivenines.io/shell/keys')
      await page.context().close()
    })

    test('a hostile link never leaves an empty page, nor itself in the address bar', async () => {
      const page = await open('saved', { credential: 'AAAA', locale: { toString: 1 } })
      await page.goto('about:blank')
      await page.goto(`${SITE}//x${link('saved', { credential: 'AAAA', locale: 'en' }).slice(SITE.length + 1)}`)
      await waitTitle(page, 'Show your command')
      assert.equal(page.url(), `${SITE}//x`)
      await page.context().close()
    })

    test('a key that this browser does not hold is not shown', async () => {
      const page = await open('saved', { credential: 'AAAA', locale: 'fr' })
      assert.equal(await title(page), 'Afficher votre commande')
      assert.equal(await page.getAttribute('.button', 'href'), 'https://app.fivenines.io/shell/keys')
      for (const kept of ['{', 'null', JSON.stringify({ key: STRANGER, label: "marc'; id #" })]) {
        await page.evaluate((kept) => localStorage.setItem('key:AAAA', kept), kept)
        await page.goto(`${SITE}/?${Math.random()}`)
        await page.goto(link('saved', { credential: 'AAAA', locale: 'en' }))
        await waitTitle(page, 'Show your command')
      }
      await page.context().close()
    })

    test('the command follows the machine and the sudo chosen, and is copied whole', async () => {
      const page = await open('saved', { credential: 'AAAA' })
      await page.evaluate(([key]) => localStorage.setItem('key:AAAA', JSON.stringify({ key, label: 'marc' })), [STRANGER])
      await page.goto(`${SITE}/?again`)
      await page.goto(link('saved', { credential: 'AAAA', locale: 'en' }))
      await waitTitle(page, 'Your key is ready')
      const allow = `sudo /opt/fivenines/fivenines_agent shell allow '${line(STRANGER, 'marc')}'`
      const install = `--shell-key '${line(STRANGER, 'marc')}'`
      const seen = async () => [await command(page), await page.locator('.warning b').count(), await page.locator('.note').isVisible(), await page.textContent('#sudo-line'), await page.textContent('.answer div span')]
      const NOW = 'Off, it is an ordinary account: it can look around, not change the system.'
      const SUDO = 'It can then do everything root can, with every key you have on that machine.'
      const YES = 'The fingerprint of your key. Say yes only if it is this one:'
      const MUST = 'The fingerprint of your key. It must be this one:'
      assert.deepEqual(await seen(), [allow, 0, false, `${NOW} If shell-marc has sudo there today, this command takes it away.`, YES])
      await page.focus('#sudo')
      await page.keyboard.press('Space')
      assert.deepEqual(await seen(), [`${allow} --sudo`, 1, false, SUDO, YES])

      await page.focus('[role=tab][aria-selected=true]')
      await page.keyboard.press('ArrowRight')
      assert.equal(await page.evaluate(() => document.activeElement.textContent), 'A new machine')
      assert.deepEqual(await seen(), [`${install} --shell-sudo`, 1, true, SUDO, MUST])
      assert.equal(await page.textContent('.note code'), "fivenines_setup.sh TOKEN --shell-key 'p256:... marc' --shell-sudo")
      await page.uncheck('#sudo')
      assert.deepEqual(await seen(), [install, 0, true, NOW, MUST])

      await page.evaluate(() => { globalThis.copied = []; Object.defineProperty(navigator, 'clipboard', { value: { writeText: async (text) => { copied.push(text) } } }) })
      await page.click('.command button')
      await page.waitForFunction(() => document.querySelector('.command button').textContent === 'Copied')
      assert.deepEqual(await page.evaluate(() => copied), [install])
      // "Copied" is said of the command on the screen, not of the one before.
      await page.check('#sudo')
      assert.equal(await page.textContent('.command button'), 'Copy')
      await page.uncheck('#sudo')
      await page.click('.command button')
      await page.waitForFunction(() => document.querySelector('.command button').textContent === 'Copied')
      await page.waitForFunction(() => document.querySelector('.command button').textContent === 'Copy')
      for (const [tab, start] of [['A machine already in Fivenines', 'sudo '], ['A new machine', '--shell-key '], ['A machine already in Fivenines', 'sudo ']]) {
        await page.getByRole('tab', { name: tab }).click()
        assert.ok((await command(page)).startsWith(start))
        assert.equal(await page.getByRole('tabpanel', { name: tab }).count(), 1)
      }
      assert.equal(await page.getByRole('switch', { name: 'Give shell-marc sudo', exact: true }).count(), 1)
      assert.deepEqual(await page.$$eval('.foot', (all) => all.map((one) => one.textContent)), ['You can come back to this command from the app.', 'Keep another way into this machine, like SSH: a shell needs Fivenines.'])
      await page.context().close()
    })
  })
}
