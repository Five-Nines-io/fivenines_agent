// A long and loud command in a tab that nobody looks at. A browser slows a hidden tab's timers
// to one a second, then to one a minute, and draws nothing there. The machine ends a shell
// when what it sent has waited 180 seconds, so what matters is how long the page stays silent.
//
// Chromium by itself, and not the way the other tests start it: that one never hides a tab,
// and lifts these limits. It then slows a tab after 10 seconds here, and not after 5 minutes.
import { after, before, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { chromium } from 'playwright-core'
import WebSocket from 'ws'
import { ENGINES } from './browser.mjs'
import { startHost } from './host.mjs'
import { Machine, fingerprintOf, makePasskey } from './machine.mjs'
import { softPasskey } from './passkey.mjs'

const LOUD = 80 // seconds
const sleep = (milliseconds) => new Promise((done) => setTimeout(done, milliseconds))

const startAlone = async (host) => {
  const folder = mkdtempSync(join(tmpdir(), 'shell-page-'))
  const chrome = spawn(chromium.executablePath(), ['--headless', '--no-sandbox', '--no-first-run', '--remote-debugging-port=0', `--user-data-dir=${folder}`,
    `--proxy-server=${host.proxy}`, '--ignore-certificate-errors', '--enable-features=IntensiveWakeUpThrottling:grace_period_seconds/10', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] })
  const address = await new Promise((done, failed) => {
    let said = ''
    chrome.stderr.on('data', (text) => { said += text; const [found] = /ws:\/\/\S+/.exec(said) ?? []; if (found) done(found) })
    chrome.on('exit', () => failed(new Error(said)))
  })
  const socket = new WebSocket(address)
  await new Promise((done) => socket.on('open', done))
  const waiting = new Map()
  socket.on('message', (data) => { const { id, result, error } = JSON.parse(data); waiting.get(id)?.({ result, error }) })
  let last = 0
  const send = async (method, params = {}, sessionId) => {
    const id = ++last
    const { result, error } = await new Promise((done) => { waiting.set(id, done); socket.send(JSON.stringify({ id, method, params, sessionId })) })
    if (error || result.exceptionDetails) throw new Error(JSON.stringify(error ?? result.exceptionDetails))
    return result
  }
  const newTab = async (script = '') => {
    const { targetId } = await send('Target.createTarget', { url: 'about:blank' })
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true })
    await send('Page.enable', {}, sessionId)
    await send('Page.addScriptToEvaluateOnNewDocument', { source: script }, sessionId)
    const run = async (expression) => (await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: true }, sessionId)).result.value
    const until = async (expression) => { for (const from = Date.now(); !await run(expression); await sleep(100)) assert.ok(Date.now() - from < 20_000, expression) }
    return { run, until, go: (url) => send('Page.navigate', { url }, sessionId), front: () => send('Target.activateTarget', { targetId }) }
  }
  const close = async () => {
    socket.close()
    const gone = new Promise((done) => chrome.once('exit', done))
    chrome.removeAllListeners('exit').once('exit', () => {})
    chrome.kill()
    await Promise.race([gone, sleep(3000)])
    rmSync(folder, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
  }
  return { newTab, close }
}

describe('chromium', { skip: !ENGINES.includes('chromium') }, () => {
  let host
  let alone
  before(async () => {
    assert.ok(existsSync(chromium.executablePath()), 'the whole Chromium is needed: npm run browsers -- chromium')
    host = await startHost()
    alone = await startAlone(host)
  })
  after(async () => { await alone?.close(); host?.close() })

  test(`${LOUD} seconds of output in a hidden tab: nothing is lost, and the page is never silent for long`, async (t) => {
    const passkey = makePasskey()
    const machine = host.relay.machine = new Machine({ passkeys: [passkey] })
    const kept = { 'test:passkeys': JSON.stringify({ [passkey.credential]: passkey.jwk }), 'machine:web-1': fingerprintOf(machine) }
    const tab = await alone.newTab(`if (self === top && location.origin !== 'null') { for (const [key, value] of Object.entries(${JSON.stringify(kept)})) localStorage.setItem(key, value) }; (${softPasskey})()`)
    await tab.front()
    await tab.go(machine.link())
    await tab.until('document.querySelector(".signed") !== null')
    await tab.run('document.querySelector("[type=submit]").click()')
    await machine.until(() => machine.count('alive') > 0, 'the terminal')

    const other = await alone.newTab()
    await other.front()
    await tab.until('document.visibilityState === "hidden"')

    // The window, filled at once and drained, each time from still.
    const drains = []
    const began = performance.now()
    const passed = () => (performance.now() - began) / 1000
    let beat = 0
    let line = 0
    while (passed() < LOUD) {
      if (passed() >= beat * 10) { machine.alive(); beat++ }
      if (machine.unacknowledged === 0) {
        const from = performance.now()
        while (machine.unacknowledged < 262_144 - 33_000) machine.output(Array.from({ length: 300 }, () => `Unpacking package ${String(++line).padStart(7)} ${'.'.repeat(70)}\r\n`).join(''))
        while (machine.unacknowledged > 0 && passed() < LOUD + 60) {
          if (passed() >= beat * 10) { machine.alive(); beat++ }
          await sleep(5)
        }
        drains.push((performance.now() - from) / 1000)
      }
      await sleep(5)
    }
    assert.equal(machine.fault, null)
    assert.equal(await tab.run('document.visibilityState'), 'hidden')
    const at = [began, ...machine.acks.map((ack) => ack.at).filter((at) => at > began), performance.now()]
    const silence = Math.max(...at.slice(1).map((time, index) => time - at[index])) / 1000
    const said = (seconds) => seconds.toFixed(2)
    const sorted = drains.toSorted((one, two) => one - two)
    t.diagnostic(`longest silence between two acks: ${said(silence)} s; the window drained ${drains.length} times, in ${said(sorted[sorted.length >> 1])} s, ${said(sorted.at(-1))} s at most; ${line} lines`)
    assert.ok(silence < 65, `${silence} seconds without an ack`)
    assert.equal(machine.count('alive'), beat + 1)

    await tab.front()
    machine.output('the end')
    await machine.until(() => machine.unacknowledged === 0)
    assert.equal(await tab.run('document.querySelector("h1").textContent'), 'web-1')
  })
})
