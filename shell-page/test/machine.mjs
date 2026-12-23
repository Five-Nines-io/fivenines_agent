// A machine, with the relay in front of it, for the tests: written from the protocol's
// document on Node's own cryptography, and from none of the page's files.
import { createCipheriv, createDecipheriv, createECDH, createHash, generateKeyPairSync, hkdfSync, pbkdf2Sync, randomBytes, sign, verify } from 'node:crypto'
import { NAME } from './host.mjs'
import { softPasskey } from './passkey.mjs'

const base64url = (bytes) => Buffer.from(bytes).toString('base64url')
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts.map((part) => Buffer.from(part)))).digest()
const u64 = (number) => { const bytes = Buffer.alloc(8); bytes.writeBigUInt64BE(BigInt(number)); return bytes }
const u32 = (number) => { const bytes = Buffer.alloc(4); bytes.writeUInt32BE(number); return bytes }
const ecKey = () => {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  return { privateKey, publicKey, point: publicKey.export({ type: 'spki', format: 'der' }).subarray(-65) }
}

export const uuid = () => randomBytes(16).toString('hex').replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-')

// A person's passkey: what the soft passkey keeps, and what a link says of it.
export const makePasskey = () => {
  const { privateKey, publicKey, point } = ecKey()
  return { credential: base64url(randomBytes(16)), key: base64url(point), hash: base64url(sha256(point)), jwk: privateKey.export({ format: 'jwk' }), publicKey }
}

const KINDS = { 1: 'typed', 2: 'answer', 3: 'resize', 4: 'stay', 5: 'alive', 6: 'close' }

export class Machine {
  // `passkeys`: whose accounts it has. `answers`: false for one that never says hello.
  constructor({ name = 'web-1', passkeys, accounts, most = 60, idle = 15, identity = ecKey(), answers = true, refuses = null, keepalive = [900, 3600] }) {
    Object.assign(this, { name, passkeys, most, idle, identity, answers, refuses, keepalive })
    this.accounts = accounts ?? passkeys.map(({ hash }) => ({ key: hash, user: 'shell-marc', sudo: false }))
    this.id = uuid()
    this.reset()
  }

  reset() {
    this.page = null // what the page of the session before still says is not for this one
    this.session = uuid()
    this.heard = [] // { kind, body }, from the page, opened
    this.acks = [] // { number, at }
    this.closed = null // how the page left
    this.request = null
    this.fault = null // what the page did that a machine refuses
    this.held = [] // { number, message }
    this.sent = 0
    this.next = 1
    this.sealed = 0
    this.opened = 0
    this.received = 0
    this.connections = 0
    this.acksFrames = true
    this.starts = true // false for one that takes the request and says nothing yet
  }

  ticket(kind) { return `0a1b2c3d.${base64url(JSON.stringify({ k: kind, s: this.session, h: this.id, g: 'g', iat: 1, exp: 2 }))}.${'A'.repeat(86)}` }
  link({ locale = 'en', keys = this.passkeys } = {}) {
    return `https://${NAME}/#o=${this.ticket('open')}&r=${this.ticket('resume')}&k=${base64url(JSON.stringify({ keys: keys.map(({ credential, key }) => ({ credential, key })), locale }))}`
  }

  connected(page, ticket) {
    // The page of a test that failed may still be calling.
    if (![this.ticket('open'), this.ticket('resume')].includes(ticket)) return page.close(1008)
    this.page = page
    this.connections++
    this.resuming = ticket === this.ticket('resume')
    page.on('message', (data) => {
      if (this.page !== page) return
      try { this.#read(data) } catch (error) { this.fault ??= error; page.close(1008) }
    })
    page.on('close', (code) => { if (this.page === page) { this.closed = code; this.page = null } })
    if (this.resuming) this.#send(Buffer.concat([Buffer.of(0x11), u64(this.received)]))
    else if (this.answers) this.hello()
  }

  hello(changed = {}) {
    this.once = createECDH('prime256v1')
    this.said = {
      v: 1, session: this.session, nonce: base64url(randomBytes(32)), identity: base64url(this.identity.point), once_key: base64url(this.once.generateKeys()),
      name: this.name, accounts: this.accounts, max_minutes: this.most, idle_minutes: this.idle, ...changed
    }
    this.json = Buffer.from(JSON.stringify(this.said))
    const signature = sign('sha256', Buffer.concat([Buffer.from('fivenines-shell/hello\0'), this.json]), { key: this.identity.privateKey, dsaEncoding: 'ieee-p1363' })
    this.#send(Buffer.concat([Buffer.of(1), signature, this.json]))
  }

  refuse(word) { this.#send(Buffer.concat([Buffer.of(3), Buffer.from(word)])); this.page.close(1000) }

  #send(message) { if (this.page?.readyState === 1) this.page.send(message) }

  #read(data) {
    const type = data[0]
    if (type === 2) return this.#asked(data)
    if (type === 0x11) {
      const number = Number(data.readBigUInt64BE(1))
      const before = this.acks.at(-1)?.number ?? 0
      if (data.length !== 9 || number < before || number > this.next - 1) throw new Error(`an ack of ${number} after ${before}`)
      this.acks.push({ number, at: performance.now() })
      this.held = this.held.filter((frame) => frame.number > number)
      if (this.resuming) { this.resuming = false; for (const { message } of this.held) this.#send(message) }
      this.wake?.()
      return
    }
    if (type !== 0x10 || this.resuming || !this.keys) throw new Error(`a message of type ${type}`)
    const number = Number(data.readBigUInt64BE(1))
    if (number > this.received + 1) throw new Error(`frame ${number} after ${this.received}`)
    if (number <= this.received) return
    this.received = number
    const plain = this.#open(data.subarray(9))
    const size = plain.readUInt16BE(1)
    if (plain.length !== Math.ceil((3 + size) / 128) * 128 || plain.subarray(3 + size).some((byte) => byte)) throw new Error('the padding')
    const frame = { kind: KINDS[plain[0]], body: plain.subarray(3, 3 + size) }
    if (!this.heard.length && frame.kind !== 'resize') throw new Error(`${frame.kind} first`)
    if (this.heard.at(-1)?.kind === 'close') throw new Error('a frame after the close')
    this.heard.push(frame)
    if (this.acksFrames) this.acknowledge()
    if (frame.kind === 'close') this.close(2)
  }

  acknowledge() { this.#send(Buffer.concat([Buffer.of(0x11), u64(this.received)])) }

  #asked(data) {
    const point = data.subarray(1, 66)
    const parts = []
    for (let at = 66; at < data.length;) { const size = data.readUInt16BE(at); parts.push(data.subarray(at + 2, at + 2 + size)); at += 2 + size }
    const [authenticator, client, signature, text] = parts
    const challenge = sha256('fivenines-shell/request\0', text)
    const passkey = this.passkeys.find(({ key }) => key === base64url(point))
    const request = JSON.parse(text)
    const { type, origin, challenge: signed } = JSON.parse(client)
    const account = this.accounts.find(({ key, user, sudo }) => key === passkey?.hash && user === request.user && sudo === request.sudo)
    const right = parts.length === 4 && account && verify('sha256', Buffer.concat([authenticator, sha256(client)]), passkey.publicKey, signature) &&
      type === 'webauthn.get' && origin === `https://${NAME}` && signed === base64url(challenge) && (authenticator[32] & 5) === 5 && authenticator.subarray(0, 32).equals(sha256(NAME)) &&
      request.v === 1 && request.action === 'shell.open' && request.hello === base64url(sha256(this.json)) && request.machine === base64url(sha256(this.identity.point)) &&
      ['session', 'nonce', 'once_key', 'name', 'max_minutes'].every((member) => request[member] === this.said[member])
    if (!right) throw new Error('the request')
    this.request = request
    if (this.refuses) return this.refuse(this.refuses)
    const shared = this.once.computeSecret(Buffer.from(request.page_key, 'base64url'))
    const key = (direction) => Buffer.from(hkdfSync('sha256', shared, challenge, `fivenines-shell/1 ${direction}`, 32))
    this.keys = { ours: key('machine to page'), theirs: key('page to machine') }
    if (this.starts) this.alive()
  }

  #nonce(counter) { return Buffer.concat([Buffer.alloc(4), u64(counter)]) }
  #open(sealed) {
    const cipher = createDecipheriv('aes-256-gcm', this.keys.theirs, this.#nonce(++this.opened))
    cipher.setAuthTag(sealed.subarray(-16))
    return Buffer.concat([cipher.update(sealed.subarray(0, -16)), cipher.final()])
  }

  // One frame. It is kept until the page holds it, and leaves when there is a connection.
  frame(kind, body) {
    const plain = Buffer.alloc(Math.ceil((3 + body.length) / 128) * 128)
    Buffer.concat([Buffer.of(kind, body.length >> 8, body.length & 255), body]).copy(plain)
    const cipher = createCipheriv('aes-256-gcm', this.keys.ours, this.#nonce(++this.sealed))
    const message = Buffer.concat([Buffer.of(0x10), u64(this.next), cipher.update(plain), cipher.final(), cipher.getAuthTag()])
    this.held.push({ number: this.next++, message })
    this.sent += message.length
    if (!this.resuming) this.#send(message)
  }

  output(text) {
    const bytes = Buffer.from(text)
    for (let at = 0; at < bytes.length; at += 32768) this.frame(0x81, bytes.subarray(at, at + 32768))
  }
  alive([idle, limit] = this.keepalive) { this.frame(0x82, Buffer.concat([u32(idle), u32(limit)])) }
  close(why) { this.frame(0x83, Buffer.of(why)) }
  // The relay's own words, or a cut cable.
  drop(code, reason) { code ? this.page.close(code, reason) : this.page.terminate() }

  get unacknowledged() { return this.held.reduce((sum, { message }) => sum + message.length, 0) }
  text(kind) { return Buffer.concat(this.heard.filter((frame) => frame.kind === kind).map(({ body }) => body)).toString() }
  count(kind) { return this.heard.filter((frame) => frame.kind === kind).length }

  async until(isSo, what = String(isSo)) {
    for (const from = Date.now(); !isSo();) {
      if (this.fault) throw this.fault
      if (Date.now() - from > 15_000) throw new Error(`never: ${what}`)
      await new Promise((next) => setTimeout(next, 10))
    }
  }
}

// The code root reads on the machine, as a person compares it.
export const codeOf = ({ identity, name }) => {
  const number = pbkdf2Sync(identity.point, `fivenines-shell/code\0${name}`, 600_000, 8, 'sha256').readBigUInt64BE() >> 4n
  const letters = Array.from({ length: 12 }, (_, at) => '0123456789ABCDEFGHJKMNPQRSTVWXYZ'[Number(number >> BigInt(55 - 5 * at) & 31n)]).join('')
  return letters.match(/..../g).join('-')
}
export const fingerprintOf = ({ identity }) => base64url(sha256(identity.point))

// A person at their browser, and a machine that knows their passkey. `known`: what the browser
// remembers of machines. `fault`: what goes wrong with the passkey.
export const atMachine = async (browser, { passkeys = [makePasskey()], held = passkeys, known, fault = null, page: options, clock = false, ...machine } = {}) => {
  const it = browser.host.relay.machine = new Machine({ passkeys, ...machine })
  browser.host.relay.isDown = false
  const page = await browser.newPage(options)
  const kept = Object.fromEntries(held.map(({ credential, jwk }) => [credential, jwk]))
  const remembered = known === true ? { [it.name]: fingerprintOf(it) } : known ?? {}
  await page.context().addInitScript(([kept, remembered, fault]) => {
    if (self !== top) return
    globalThis.passkeyFault = fault
    if (localStorage.length) return // a second page of the same browser
    localStorage.setItem('test:passkeys', JSON.stringify(kept))
    for (const [name, hash] of Object.entries(remembered)) localStorage.setItem(`machine:${name}`, hash)
  }, [kept, remembered, fault])
  await page.context().addInitScript(softPasskey)
  if (clock) await page.clock.install()
  return {
    page,
    machine: it,
    title: () => page.textContent('h1'),
    titled: (text) => page.waitForFunction((text) => document.querySelector('h1')?.textContent === text, text),
    remembered: () => page.evaluate(() => Object.fromEntries(Object.entries(localStorage).filter(([key]) => key.startsWith('machine:')).map(([key, value]) => [key.slice(8), value]))),
    // Each on a new session, as each click in the app makes one.
    open: async (link) => { await page.goto(link ?? it.link()); await page.waitForSelector('h1') },
    reopen: async () => {
      it.reset()
      await page.evaluate((hash) => { location.hash = hash }, new URL(it.link()).hash)
    },
    sign: async () => { await page.waitForSelector('.signed'); await page.click('[type=submit]') },
    // Until the terminal is there, and has answered the machine.
    enter: async () => {
      await page.waitForSelector('.signed')
      await page.click('[type=submit]')
      await it.until(() => it.count('alive') > 0, 'an answer to the first keepalive')
      await page.waitForFunction(() => document.activeElement?.tagName === 'IFRAME')
    },
    frame: () => page.frames().find((frame) => frame.parentFrame()),
    shows: (text) => page.frames().find((frame) => frame.parentFrame()).waitForFunction((text) => document.querySelector('.xterm-rows').textContent.includes(text), text)
  }
}
