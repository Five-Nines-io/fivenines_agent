// A key, from the app's link to the command root runs. The app is a stand-in that answers
// as the test says; the passkey is made in software, and once by Chromium's own.
import { after, before, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { ENGINES, refusals, SITE, startBrowser } from './browser.mjs'
import { softPasskey } from './passkey.mjs'

const link = (kind, carried) => `${SITE}/#${kind}=${Buffer.from(JSON.stringify(carried)).toString('base64url')}`
const NEW = { state: 'state-1', email: 'marc@lark.example', organization: 'Larkfield', label: 'marc', locale: 'en' }
const MACHINE = '6f1c2f5e-0b7a-4b0e-9d58-2f3a4c5d6e7f'
const INSTANCE = `https://app.fivenines.io/shell/instances/${MACHINE}`
const KEYS = 'https://app.fivenines.io/shell/keys'
const INSTANCES = 'https://app.fivenines.io/hosts'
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
    // What is said of a passkey that did not answer: two sentences, and the technical name.
    const said = (page) => page.$$eval('.said :is(b, span, code)', (all) => all.map(({ textContent }) => textContent))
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
    // The card's last button, after the sentence right above it, which is read aloud with it.
    const next = (page) => page.$eval('.body > .button:last-child', (one) => {
      const above = one.previousElementSibling
      return [above.id && above.id === one.getAttribute('aria-describedby') && above.textContent, one.textContent, one.href]
    })
    const THEN = "Once the command has run, open a shell from the instance's page."
    const TO_ALL = [THEN, 'Back to Instances', INSTANCES]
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

    test('the card of the command says what comes next, and goes back to the instance the person comes from, but for a new machine', async () => {
      const cases = [[MACHINE, 'Back to the instance', INSTANCE],
        ...[undefined, `${MACHINE}/../../keys`].map((bad) => [bad, 'Back to Instances', INSTANCES])]
      for (const [machine, label, address] of cases) {
        const page = await open('new', { ...NEW, machine })
        const sent = await makeKey(page, ({ credential }) => ['saved', { credential, locale: 'en' }])
        await waitTitle(page, 'Your key is ready')
        assert.deepEqual(await next(page), [THEN, label, address], String(machine))
        // A command run on a new machine did not run on the instance that the person comes from.
        await page.click('text=A new machine')
        assert.deepEqual(await next(page), TO_ALL, String(machine))
        await page.click('text=A machine already in Fivenines')
        assert.deepEqual(await next(page), [THEN, label, address], String(machine))
        assert.ok(!('machine' in sent), 'the app was told what it had said')
        await quiet(page)
        await page.context().close()
      }
    })

    test('the way back to the instance outlives a name that is refused, and a passkey that could not serve', async () => {
      const page = await open('new', { ...NEW, machine: MACHINE }, { fault: 'algorithm' })
      await page.click('[type=submit]')
      await waitTitle(page, 'This passkey cannot be used')
      await page.evaluate(() => { globalThis.passkeyFault = null })
      await page.click('.button')
      await waitTitle(page, 'Create your key')
      await makeKey(page, ({ credential }) => ['refused', { credential, code: 'label_taken', state: 'state-2', locale: 'en' }])
      await waitTitle(page, 'Choose another name')
      browser.host.app.answer = ({ searchParams }) => link('saved', { credential: searchParams.get('credential'), locale: 'en' })
      await page.fill('[name=label]', 'marc-d')
      await page.click('[type=submit]')
      await waitTitle(page, 'Your key is ready')
      assert.deepEqual(await next(page), [THEN, 'Back to the instance', INSTANCE])
      await page.context().close()
    })

    test('whoever comes from "Add instance" reads what to add for a new machine, and nobody else', async () => {
      const chosen = (page) => page.textContent('[role=tab][aria-selected=true]')
      for (const [fresh, tab, start] of [[true, 'A new machine', '--shell-key '], [undefined, 'A machine already in Fivenines', 'sudo ']]) {
        const page = await open('new', { ...NEW, fresh })
        // A name refused on the way changes nothing of it.
        await makeKey(page, ({ credential }) => ['refused', { credential, code: 'label_taken', state: 'state-2', locale: 'en' }])
        await waitTitle(page, 'Choose another name')
        browser.host.app.answer = ({ searchParams }) => link('saved', { credential: searchParams.get('credential'), locale: 'en' })
        await page.fill('[name=label]', 'marc-d')
        await page.click('[type=submit]')
        await waitTitle(page, 'Your key is ready')
        assert.equal(await chosen(page), tab)
        assert.ok((await command(page)).startsWith(start))
        await page.context().close()
      }
      // Shown again, the link decides, never the day the key was made.
      const page = await open('new', { ...NEW, fresh: true })
      const { credential, key } = await makeKey(page, ({ credential }) => ['saved', { credential, locale: 'en' }])
      await waitTitle(page, 'Your key is ready')
      for (const [fresh, tab] of [[undefined, 'A machine already in Fivenines'], [true, 'A new machine']]) {
        await page.goto(`${SITE}/?${fresh}`)
        await page.goto(link('show', { credential, key, label: 'marc', fresh, locale: 'en' }))
        await waitTitle(page, 'Show your command')
        await page.click('[type=submit]')
        await waitTitle(page, 'Your key is ready')
        assert.equal(await chosen(page), tab)
      }
      await quiet(page)
      await page.context().close()
    })

    test('an instance kept by the browser is checked again, and is not where a command shown again leads back', async () => {
      const page = await open('new', { ...NEW, machine: MACHINE })
      const { credential, key } = await makeKey(page, ({ credential }) => ['saved', { credential, locale: 'en' }])
      await waitTitle(page, 'Your key is ready')
      // Shown again: from the link's instance, or from none, never from the one the key was made at.
      const another = MACHINE.replace('6f', '70')
      for (const [machine, ...expected] of [[undefined, 'Back to Instances', INSTANCES], ['../keys', 'Back to Instances', INSTANCES], [another, 'Back to the instance', INSTANCE.replace(MACHINE, another)]]) {
        await page.goto(`${SITE}/?${machine}`)
        await page.goto(link('show', { credential, key, label: 'marc', machine, locale: 'en' }))
        await waitTitle(page, 'Show your command')
        await page.click('[type=submit]')
        await waitTitle(page, 'Your key is ready')
        assert.deepEqual(await next(page), [THEN, ...expected])
      }
      await page.evaluate((name) => localStorage.setItem(name, JSON.stringify({ ...JSON.parse(localStorage.getItem(name)), machine: '../keys' })), `key:${credential}`)
      await page.goto(`${SITE}/?changed`)
      await page.goto(link('saved', { credential, locale: 'en' }))
      await waitTitle(page, 'Your key is ready')
      assert.deepEqual(await next(page), TO_ALL)
      await page.context().close()
    })

    test('on a phone, in the three languages, the next step and its button are whole and within the screen', async () => {
      const words = {
        fr: ["Une fois la commande ex\u00e9cut\u00e9e, ouvrez un shell depuis la page de l'instance.", "Revenir \u00e0 l'instance", 'Revenir aux instances'],
        en: [THEN, 'Back to the instance', 'Back to Instances'],
        de: ['Sobald der Befehl ausgef\u00fchrt ist, \u00f6ffnen Sie eine Shell auf der Seite der Instanz.', 'Zur\u00fcck zur Instanz', 'Zur\u00fcck zu den Instanzen']
      }
      for (const [locale, [sentence, one, all]] of Object.entries(words)) {
        const page = await browser.newPage({ viewport: { width: 320, height: 640 } })
        await page.goto(SITE)
        await page.evaluate(([key, machine]) => localStorage.setItem('key:AAAA', JSON.stringify({ key, label: 'marc', device: '', machine })), [STRANGER, MACHINE])
        await page.goto(link('saved', { credential: 'AAAA', locale }))
        await page.waitForSelector('.command')
        for (const [tab, ...expected] of [[0, sentence, one, INSTANCE], [1, sentence, all, INSTANCES]]) {
          await page.click(`#tab-${tab}`)
          assert.deepEqual(await next(page), expected)
          const [wide, over] = await page.evaluate(() => {
            const button = document.querySelector('.body > .button:last-child')
            return [document.documentElement.scrollWidth, [button, button.previousElementSibling].filter((one) => one.scrollWidth > one.clientWidth || one.getBoundingClientRect().right > innerWidth).length]
          })
          assert.deepEqual([wide, over], [320, 0], `${locale}, tab ${tab}`)
        }
        await page.context().close()
      }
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
      for (const [time, device] of [[1, ' Work laptop '], [2, '']]) {
        await page.fill('[name=device]', device)
        await page.click('.button.primary')
        await page.waitForFunction((time) => passkeyAsked.length === time && !document.querySelector('[data-busy]'), time)
      }
      const [first, second] = await page.evaluate(() => passkeyAsked.map(({ rp, user, challenge, ...rest }) => ({ rp: rp.id, user: [...user.id], challenge: [...challenge], name: user.name, display: user.displayName, ...rest })))
      // The device first: a password manager cuts a long name at its end.
      assert.deepEqual([first, second].map(({ name, display }) => [name, display]), ['Work laptop, marc@lark.example', 'marc@lark.example'].map((name) => [name, name]))
      assert.deepEqual([first.rp, first.pubKeyCredParams, first.authenticatorSelection, first.attestation],
        ['shell.fivenines.io', [{ type: 'public-key', alg: -7 }], { residentKey: 'preferred', userVerification: 'required' }, 'none'])
      assert.equal(first.user.length, 32)
      assert.notDeepEqual(first.user, second.user)
      assert.notDeepEqual(first.challenge, second.challenge)
      // The window closed: the same screen, which says so, and the button works again.
      assert.equal(await title(page), 'Create your key')
      assert.deepEqual(await said(page), ['No key reached this page', 'Nothing was saved in Fivenines. You can try again now. If a passkey was saved on your device all the same, delete it: it opens nothing.', 'NotAllowedError'])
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

    test('a key made is read in whatever shape it comes, and one that did not come is said', async () => {
      const views = await open('new', NEW, { fault: 'views' })
      const sent = await makeKey(views, ({ credential }) => ['saved', { credential, locale: 'en' }])
      await waitTitle(views, 'Your key is ready')
      assert.match(sent.key, /^B[A-Za-z0-9_-]{86}$/)
      await views.context().close()

      const page = await open('new', NEW, { fault: 'failed' })
      await page.fill('[name=device]', 'ThinkPad')
      for (const [fault, name] of [['failed', 'UnknownError'], ['empty', 'UnreadableAnswer'], ['unreadable', 'UnreadableAnswer']]) {
        await page.evaluate((fault) => { globalThis.passkeyFault = fault }, fault)
        await page.click('.button.primary')
        await page.waitForSelector(`.said code:text-is("${name}")`)
        assert.deepEqual([await title(page), browser.host.app.asked.length], ['Create your key', 0], fault)
      }
      await page.evaluate(() => { globalThis.passkeyFault = 'text' })
      await page.click('.said button:text-is("Try again")')
      assert.equal((await asked(page)).device, 'ThinkPad')
      await page.context().close()
    })

    test('a passkey that cannot serve is said, and what was typed is still there', async () => {
      for (const [fault, name] of Object.entries({ algorithm: 'UnusableKey', unverified: 'UnusableKey', absent: 'NoPasskeys' })) {
        const page = await open('new', NEW, { fault })
        await page.fill('[name=device]', 'ThinkPad')
        await page.fill('[name=label]', 'marc-d')
        await page.click('[type=submit]')
        await waitTitle(page, 'This passkey cannot be used')
        assert.deepEqual([browser.host.app.asked.length, await page.textContent('.body code')], [0, name])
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

    test('a name that was sent stays, however late the app answers, until the app refuses it', async () => {
      const page = await open('new', NEW)
      const lines = () => page.evaluate(() => Object.entries(localStorage).filter(([name]) => name.startsWith('key:')).map(([, value]) => JSON.parse(value).label))
      // Sends, stops the tab on its way, then types another name and sends again.
      const sendTwice = async (sent) => {
        browser.host.app.wait = new Promise((resolve) => setTimeout(resolve, 2000))
        await page.evaluate(() => { document.querySelector('form').requestSubmit(); setTimeout(() => window.stop(), 700) })
        await asked(page, sent)
        await browser.host.app.wait
        browser.host.app.wait = null
        await page.waitForFunction(() => !document.querySelector('[data-busy]'))
        await page.focus('[name=label]')
        await page.keyboard.type('bob')
        await page.click('[type=submit]')
        return asked(page, sent + 1)
      }
      let code = 'label_taken'
      browser.host.app.answer = ({ searchParams }) => link('refused', { credential: searchParams.get('credential'), code, state: 'state-2', locale: 'en' })
      assert.equal((await sendTwice(1)).label, 'marc')
      await waitTitle(page, 'Choose another name')
      assert.deepEqual(await lines(), ['marc'])
      // Refused, it can be another one, which stays in its turn.
      await page.fill('[name=label]', 'anna')
      code = 'expired'
      assert.equal((await sendTwice(3)).label, 'anna')
      await waitTitle(page, 'The 10 minutes are over')
      assert.deepEqual(await lines(), ['anna'])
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

      const show = async (carried, label = carried?.label ?? 'marc') => {
        await page.goto(`${SITE}/?${Math.random()}`)
        await page.goto(link('show', { credential, key, label: 'marc', email: 'marc@lark.example', organization: 'Run this first', device: 'ThinkPad', ...carried }))
        await waitTitle(page, 'Show your command')
        assert.deepEqual(await page.$$eval('.facts dd', (all) => all.map((one) => one.textContent)), [`shell-${label}`])
        assert.ok(!/Run this first|ThinkPad|@/.test(await page.textContent('body')))
        await page.click('[type=submit]')
      }
      await show()
      await waitTitle(page, 'Your key is ready')
      assert.equal(await page.evaluate(() => document.activeElement.tagName), 'H1')

      // The passkey proves the key, not the name: here the browser knows it, whatever the link says.
      await show({ label: 'root-of-all' }, 'marc')
      await waitTitle(page, 'Your key is ready')
      assert.match(await page.textContent('.command code'), / marc'$/)
      assert.ok(!(await page.textContent('body')).includes('root-of-all'))
      // Another browser has the link's name alone, and shows it before and in the command.
      await page.evaluate((credential) => localStorage.removeItem(`key:${credential}`), credential)
      await show({ label: 'anna' })
      await waitTitle(page, 'Your key is ready')
      assert.match(await page.textContent('.command code'), / anna'$/)
      // A record that holds another key says nothing of this one: the command has the key that signed.
      await page.evaluate(([credential, key]) => localStorage.setItem(`key:${credential}`, JSON.stringify({ key, label: 'other', device: '' })), [credential, STRANGER])
      await show()
      await waitTitle(page, 'Your key is ready')
      assert.ok((await page.textContent('.command code')).includes(`'p256:${Buffer.from(key, 'base64url').toString('base64')} marc'`))
      await page.evaluate((credential) => localStorage.removeItem(`key:${credential}`), credential)

      await show({ key: STRANGER })
      await waitTitle(page, 'This key is not yours')
      assert.equal(await page.getAttribute('.button', 'href'), 'https://app.fivenines.io/shell/keys')
      assert.ok(!(await page.textContent('body')).includes('p256:'))

      assert.deepEqual(await page.evaluate(() => [passkeyAsked.at(-1).rpId, passkeyAsked.at(-1).userVerification]), ['shell.fivenines.io', 'required'])

      // Not on the curve: no key of anybody.
      await show({ key: Buffer.from([4, ...Array(64).fill(1)]).toString('base64url') })
      await waitTitle(page, 'This key is not yours')

      // The window closed, or an answer that says nothing: the same card, which says so. A browser
      // that cannot ask: another one.
      await show()
      await waitTitle(page, 'Your key is ready')
      await page.evaluate((credential) => {
        const kept = JSON.parse(localStorage.getItem('test:passkeys'))
        localStorage.setItem('test:passkeys', JSON.stringify({ ...kept, BBBB: kept[credential] }))
      }, credential)
      await page.context().addInitScript(() => { globalThis.passkeyFault = 'closed' })
      await page.context().addInitScript(softPasskey)
      await show()
      await page.waitForFunction(() => passkeyAsked.length === 1 && !document.querySelector('[data-busy]'))
      assert.equal(await title(page), 'Show your command')
      const silent = ['Your key did not sign', 'There is no command to show yet. You can try again now. Your password manager must be up to date on this device: an old version shows the entry without the passkey.']
      assert.deepEqual(await said(page), [...silent, 'NotAllowedError'])
      await page.evaluate(() => { globalThis.passkeyFault = 'unreadable' })
      await page.click('.said button:text-is("Try again")')
      await page.waitForSelector('.said code:text-is("UnreadableAnswer")')
      assert.deepEqual([await title(page), await said(page)], ['Show your command', [...silent, 'UnreadableAnswer']])
      // Another passkey of the person's answered: theirs, and not the one asked for.
      await page.evaluate(() => { globalThis.passkeyFault = 'other' })
      await page.click('.said button')
      await page.waitForSelector('.said code:text-is("KeyNotAsked")')
      // This browser has no record of the key asked for: it names none, whatever the link says.
      assert.deepEqual([await title(page), await said(page)], ['Show your command', ['Another key answered', 'This command is for another of your keys. Try again and choose that one.', 'KeyNotAsked']])
      // The browser that made it names it, as the person did.
      await page.evaluate(([credential, key]) => localStorage.setItem(`key:${credential}`, JSON.stringify({ key, label: 'marc', device: 'MacBook' })), [credential, key])
      await page.goto(`${SITE}/?another`)
      await page.goto(link('show', { credential, key, label: 'marc', device: 'ThinkPad' }))
      await waitTitle(page, 'Show your command')
      await page.evaluate(() => { globalThis.passkeyFault = 'other' })
      await page.click('[type=submit]')
      await page.waitForSelector('.said code:text-is("KeyNotAsked")')
      assert.deepEqual(await said(page), ['Another key answered', 'This command is for your key "MacBook". Try again and choose that one.', 'KeyNotAsked'])
      await page.evaluate(() => Object.defineProperty(navigator, 'credentials', { configurable: true, value: undefined }))
      await page.click('.button.primary')
      await waitTitle(page, 'This passkey cannot be used')
      assert.equal(await page.getAttribute('.button', 'href'), 'https://app.fivenines.io/shell/keys')
      assert.equal(await page.textContent('.body code'), 'NoPasskeys')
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
      await page.evaluate(([key]) => localStorage.setItem('key:AAAA', JSON.stringify({ key, label: 'marc', fresh: 'true' })), [STRANGER])
      await page.goto(`${SITE}/?again`)
      await page.goto(link('saved', { credential: 'AAAA', locale: 'en' }))
      await waitTitle(page, 'Your key is ready')
      const allow = `sudo /opt/fivenines/fivenines_agent shell allow '${line(STRANGER, 'marc')}'`
      const install = `--shell-key '${line(STRANGER, 'marc')}'`
      const seen = async () => [await command(page), await page.locator('.banner b').count(), await page.locator('.note:has(code)').isVisible(), await page.textContent('#sudo-line'), await page.textContent('.answer div span')]
      const NOW = 'Off, it is an ordinary account: it can look around, not change the system.'
      const SUDO = 'It can then do everything root can, with every key you have on that machine.'
      const YES = 'The fingerprint of your key. Say yes only if it is this one:'
      const MUST = 'The fingerprint of your key. It must be this one:'
      assert.deepEqual(await seen(), [allow, 0, false, `${NOW} If shell-marc has sudo there today, this command takes it away.`, YES])
      await page.focus('#sudo')
      await page.keyboard.press('Space')
      assert.deepEqual(await seen(), [`${allow} --sudo`, 1, false, SUDO, YES])
      assert.match(await page.textContent('.banner span'), /If your passkey is synced, it is on your other devices too/)

      const noSudo = page.getByText('No sudo on the machine, as on Proxmox VE? Open a root shell there, leave out the first word, and leave the switch below off.')
      assert.equal(await noSudo.isVisible(), true)

      await page.focus('[role=tab][aria-selected=true]')
      await page.keyboard.press('ArrowRight')
      assert.equal(await page.evaluate(() => document.activeElement.textContent), 'A new machine')
      assert.equal(await noSudo.isVisible(), false, 'what is added there does not start with sudo')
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
