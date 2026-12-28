// Each way a shell ends, or never opens: what the machine says, what the relay says, and what
// the page makes of a side that says something else. The words are the card's, in English.
import { after, before, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { ENGINES, startBrowser } from './browser.mjs'
import { atMachine } from './machine.mjs'

const APP = 'https://app.fivenines.io'
const SUPPORT = 'https://fivenines.io/contact'
const HELP = 'https://fivenines.io/docs/instances/remote-shell-cannot-open'
const TURN_ON = 'sudo /opt/fivenines/fivenines_agent shell on'
const UPDATE = 'A package update gets 10 minutes to finish.'

// Once the terminal is open: how it ends, then the title, the first button, the second, and
// whether an update that runs gets its 10 minutes.
// What only the machine's sealed close may say is "Shell closed". Two of its own reasons are cuts.
const CLOSES_IT = 'web-1 closes this shell by itself within 3 minutes.'
const machine = (why) => Object.assign(({ machine }) => machine.close(why), { isSealed: true, eyebrow: [5, 12].includes(why) ? 'Shell cut' : 'Shell closed' })
const relay = (code, reason) => ({ machine }) => machine.drop(code, reason)
const OPENED = [
  [machine(0), 'The shell on web-1 ended', 'Back to web-1', 'Replay it', false],
  [machine(1), 'You left the shell on web-1', 'Back to web-1', 'Replay it', true],
  [machine(2), 'You ended the shell on web-1', 'Back to web-1', 'Replay it', true],
  [machine(3), 'The 60 minutes are over', 'Back to web-1', 'Replay it', true],
  [machine(4), '15 minutes without typing', 'Back to web-1', 'Replay it', true],
  [machine(5), 'The shell on web-1 was cut', 'Back to web-1', 'Replay it', true],
  [machine(6), 'The recording is full', 'Back to web-1', 'Replay it', true],
  [machine(7), 'Root turned the shell off', 'Back to web-1', undefined, false, TURN_ON],
  [machine(8), 'Root removed your key', 'Show my command', 'Back to web-1', false],
  [machine(9), 'The shell could not be recorded', 'Back to web-1', 'Contact support', true],
  [machine(10), 'The shell on web-1 ended', 'Back to web-1', 'Replay it', false],
  [machine(11), 'web-1 is shutting down', 'Back to web-1', 'Replay it', false],
  [machine(12), 'The shell on web-1 was cut', 'Back to web-1', 'Contact support', true],
  [machine(77), 'The shell on web-1 ended', 'Back to web-1', 'Replay it', false],

  [relay(4003, 'ended'), 'The shell on web-1 was cut', 'Back to web-1', 'Replay it', true],
  [relay(4003, 'ended_by_admin'), 'An admin ended your shell', 'Back to web-1', 'Replay it', false],
  [relay(4003, 'right_lost'), 'Your access changed', 'Back to Fivenines', undefined, false],
  [relay(4003, 'member_removed'), 'Your access changed', 'Back to Fivenines', undefined, false],
  [relay(4003, 'key_revoked'), 'Your key was revoked', 'Back to Fivenines', undefined, false],
  [relay(4003, 'signed_out'), 'You signed out everywhere', 'Sign in again', undefined, false],
  [relay(4003, 'plan'), 'Your plan no longer includes shells', 'Back to web-1', undefined, true],
  [relay(4003, 'host_deleted'), 'web-1 was deleted', 'Back to Instances', 'Replay it', true],
  [relay(4003, 'stopped'), 'Fivenines stopped all shells', 'Back to web-1', 'Replay it', false],
  [relay(4003, 'server_unreachable'), 'Fivenines had a problem', 'Back to web-1', undefined, true],
  [relay(4003, 'constructor'), 'The shell on web-1 was cut', 'Back to web-1', 'Replay it', false],
  [relay(4004, 'too_big'), 'The recording is full', 'Back to web-1', 'Replay it', true],
  [relay(4004, 'disk_full'), 'The shell could not be recorded', 'Back to web-1', 'Contact support', true],
  [relay(4005), 'The shell on web-1 was cut', 'Back to web-1', 'Replay it', true],
  [relay(4009), 'Another page took this shell over', 'Back to web-1', undefined, false],
  [relay(4042, 'new'), 'The shell on web-1 was cut', 'Back to web-1', 'Replay it', false],
  [relay(1000), 'The shell on web-1 was cut', 'Back to web-1', 'Contact support', true],
  [relay(1008), 'The shell on web-1 was cut', 'Back to web-1', 'Contact support', true],

  // A machine that breaks the protocol: nothing it sent wrong is used.
  [({ machine }) => machine.frame(0x81, Buffer.alloc(0)), 'The shell on web-1 was cut', 'Back to web-1', 'Contact support', true],
  [({ machine }) => machine.frame(0x01, Buffer.of(65)), 'The shell on web-1 was cut', 'Back to web-1', 'Contact support', true],
  [({ machine }) => { machine.sealed++; machine.output('x') }, 'The shell on web-1 was cut', 'Back to web-1', 'Contact support', true],
  [({ machine }) => { machine.next++; machine.output('x') }, 'The shell on web-1 was cut', 'Back to web-1', 'Contact support', true],
  [({ machine }) => machine.page.send('text'), 'The shell on web-1 was cut', 'Back to web-1', 'Contact support', true]
]

// Before it: `said` comes in place of the hello, else as the answer to the request.
const refusal = (word) => ({ machine }) => machine.refuse(word)
const NEVER = [
  [refusal('off'), 'The shell is turned off', 'Back to Fivenines', undefined, TURN_ON],
  [refusal('machine_changed'), 'The shell is turned off', 'Back to Fivenines', undefined, TURN_ON],
  [refusal('no_key'), 'The machine does not trust your key', 'Show my command', 'Back to Fivenines'],
  [refusal('busy'), 'Too many shells at once', 'Back to Fivenines'],
  [refusal('cleaning'), 'The machine is still closing an earlier shell', 'Try again'],
  [refusal('not_cleaned'), 'The machine cannot open a shell for now', 'What root can do', 'Back to Fivenines'],
  [refusal('error'), 'The machine could not open the shell', 'Contact support', 'Back to Fivenines'],
  [refusal('constructor'), 'The machine could not open the shell', 'Contact support', 'Back to Fivenines'],
  [relay(4004, 'disk_full'), 'No recording, no shell', 'Back to Fivenines', 'Contact support'],
  [relay(4005), 'The machine did not answer', 'Back to Fivenines', undefined, 'sudo systemctl status fivenines-agent'],
  [relay(4006), 'This link was already used', 'Back to Fivenines'],
  [relay(4008, 'machine_limit'), 'Too many shells at once', 'Back to Fivenines'],
  [relay(4008, 'organization_limit'), 'Your organization has 50 shells open', 'Back to Fivenines'],
  [relay(4008, 'relay_limit'), 'Fivenines has no room right now', 'Back to Fivenines'],
  ...['ended', 'unknown', 'constructor'].map((reason) => [relay(4003, reason), 'The connection dropped too early', 'Back to Fivenines']),
  [relay(4008, 'new'), 'The connection dropped too early', 'Back to Fivenines'],
  [relay(4009), 'The connection dropped too early', 'Back to Fivenines'],
  [relay(4042, 'new'), 'The connection dropped too early', 'Back to Fivenines'],
  [relay(4010), 'The connection dropped too early', 'Back to Fivenines'],
  [relay(), 'The connection dropped too early', 'Back to Fivenines']
]
// After the request, before the machine's first word: only the machine can say that it opened.
const ASKED = [
  ...[relay(4003, 'ended'), relay(4003, 'unknown'), relay(4008, 'new'), relay(4009), relay(4042, 'new'), relay(1000), relay(1008),
    ({ machine }) => machine.page.send('text'),
    ({ machine }) => machine.close(1), // sealed, but no shell was opened
    ({ machine }) => { machine.sealed++; machine.alive() }].map((end) => [end, 'The connection dropped too early', 'Back to Fivenines']),
  [relay(4003, 'ended_by_admin'), 'An admin ended your shell', 'Back to web-1'],
  [relay(4004, 'disk_full'), 'No recording, no shell', 'Back to Fivenines', 'Contact support']
]
const SIGNED = [
  ['key_unknown', 'web-1 does not trust your key', 'Show my command', 'Back to web-1'],
  ['timeout', 'web-1 stopped waiting', 'Back to web-1'],
  ['busy', 'Too many shells at once', 'Back to Fivenines'],
  ['cleaning', 'web-1 is still closing an earlier shell', 'Try again'],
  ['not_cleaned', 'web-1 cannot open a shell for now', 'What root can do', 'Back to web-1'],
  ['account', 'web-1 could not open the shell', 'Contact support', 'Back to web-1'],
  ['challenge', 'The request changed on its way', 'Contact support', 'Back to web-1'],
  ['webauthn_origin', 'The request changed on its way', 'Contact support', 'Back to web-1'],
  ['request_user', 'The request changed on its way', 'Contact support', 'Back to web-1']
]

for (const engine of ENGINES) {
  describe(engine, () => {
    let browser
    before(async () => { browser = await startBrowser(engine) })
    after(() => browser?.close())

    // The addresses are the app's, built from ids: none comes whole from a link.
    const is = async ({ page, machine, titled }, title, first, second, run) => {
      await titled(title)
      const buttons = await page.$$eval('.button', (all) => all.map((one) => [one.textContent, one.href]))
      const instance = `${APP}/shell/instances/${machine.id}`
      const at = { 'Back to web-1': instance, 'Try again': instance, 'What root can do': HELP, 'Show my command': instance, 'Replay it': `${APP}/shell/sessions/${machine.session}`, 'Back to Instances': `${APP}/hosts`, 'Contact support': SUPPORT }
      assert.deepEqual(buttons.map(([label]) => label), [first, second].filter(Boolean), title)
      // Before the machine said its name, its page is only the way back: the second button.
      for (const [index, [label, href]] of buttons.entries()) assert.equal(href, at[label] ?? (index === 0 ? `${APP}/` : instance), title)
      assert.equal(run ? await page.textContent('.command code') : await page.locator('.command').count(), run ?? 0, title)
      assert.equal(await page.locator('iframe').count(), 0)
    }

    test('an open shell, by each reason', async () => {
      const it = await atMachine(browser, { known: true })
      await it.open()
      for (const [end, title, first, second, update, run] of OPENED) {
        await it.enter()
        await it.page.keyboard.type('x')
        await it.machine.until(() => it.machine.count('typed') === 1)
        await end(it)
        await is(it, title, first, second, run)
        const said = await it.page.textContent('.heading')
        assert.equal(said.includes(UPDATE), update, `${title}: the 10 minutes`)
        assert.equal(await it.page.textContent('.eyebrow'), end.eyebrow ?? 'Shell cut', said)
        // Said once, by the general sentence or by the card's own.
        assert.equal(said.split(CLOSES_IT).length - 1, !end.isSealed && !/took this shell|did not come back/.test(said) ? 1 : 0, said)
        if (!end.isSealed) assert.doesNotMatch(said, /\bclosed (it|this|your)|was closed|shells closed/, said)
        assert.equal(await it.page.title(), 'Fivenines Shell')
        await it.reopen()
      }
      await it.page.context().close()
    })

    test('a shell that never opened, by each reason', async () => {
      const it = await atMachine(browser, { known: true, answers: false })
      await it.open()
      for (const [end, title, first, second, run] of NEVER) {
        await it.titled('Contacting your machine')
        await it.machine.until(() => it.machine.page)
        // Cut without this wait, 4 times in 19 in Firefox on a loaded machine, the expected card did
        // not come; the one time we looked, it was the card of a relay that never answered.
        let isThere = false
        it.machine.page.once('pong', () => { isThere = true }).ping()
        await it.machine.until(() => isThere, 'a pong of the browser')
        await end(it)
        await is(it, title, first, second, run)
        assert.equal(await it.page.textContent('.eyebrow'), title === 'This link was already used' ? 'Shell' : 'No shell was opened', title)
        await it.reopen()
      }
      it.machine.answers = true
      await it.reopen()
      for (const [word, title, first, second] of SIGNED) {
        it.machine.refuses = word
        await it.sign()
        await is(it, title, first, second)
        assert.equal(await it.page.textContent('.eyebrow'), 'No shell was opened', title)
        await it.reopen()
      }
      it.machine.refuses = null
      for (const [end, title, first, second] of ASKED) {
        it.machine.starts = false
        await it.sign()
        await it.machine.until(() => it.machine.request)
        await end(it)
        await is(it, title, first, second)
        assert.equal(await it.page.textContent('.eyebrow'), 'No shell was opened', title)
        assert.doesNotMatch(await it.page.textContent('.heading'), /closed|was cut/)
        await it.reopen()
      }
      // The relay says that the key is another person's.
      await it.page.waitForSelector('.signed')
      it.machine.drop(4007)
      await is(it, 'This key is not yours', 'Back to web-1')
      await it.page.context().close()
    })
  })
}
