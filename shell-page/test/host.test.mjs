import { after, before, test } from 'node:test'
import assert from 'node:assert/strict'
import { request } from 'node:https'
import { headersFor, readRules } from './answers.mjs'
import { NAME, startHost } from './host.mjs'

let host
before(async () => { host = await startHost() })
after(() => host?.close())

const get = (path) => new Promise((done, failed) => {
  request({ host: '127.0.0.1', port: host.port, path, headers: { host: NAME }, rejectUnauthorized: false }, (response) => {
    response.resume().on('end', () => done(response))
  }).on('error', failed).end()
})

const COMMON = {
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
  'strict-transport-security': 'max-age=63072000',
  'cache-control': 'no-cache, no-transform',
  'cross-origin-opener-policy': 'same-origin'
}
const has = (response, headers) => {
  for (const [name, value] of Object.entries(headers)) assert.equal(response.headers[name], value, name)
}

test('the page runs its own files, connects to the relay alone, and no site may frame it', async () => {
  for (const [path, status] of [['/', 200], ['/page/main.js', 200], ['/no/such/page', 404]]) {
    const response = await get(path)
    assert.equal(response.statusCode, status)
    has(response, {
      ...COMMON,
      'cache-control': status === 404 ? 'no-store' : COMMON['cache-control'],
      'origin-agent-cluster': '?1',
      'access-control-allow-origin': undefined,
      'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src wss://relay.fivenines.io; frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'"
    })
  }
})

test("the terminal's frame has no origin, connects to nothing, and only our page may hold it", async () => {
  const response = await get('/terminal')
  assert.equal(response.statusCode, 200)
  has(response, {
    ...COMMON,
    'access-control-allow-origin': undefined,
    'content-security-policy': "sandbox allow-scripts; default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
  })
})

test('a font may be read by the frame, which has no origin', async () => {
  has(await get('/fonts/JetBrainsMono-Regular.woff2'), { ...COMMON, 'access-control-allow-origin': '*', 'content-type': 'font/woff2' })
})

test('one address for each page, and a real 404 where another site asks to use our passkeys', async () => {
  const moved = await get('/terminal.html')
  assert.deepEqual([moved.statusCode, moved.headers.location], [308, '/terminal'])
  assert.equal((await get('/terminal/')).headers.location, '/terminal')
  for (const path of ['/index', '/index.html']) assert.equal((await get(path)).headers.location, '/', path)
  for (const path of ['/.well-known/webauthn', '/_headers', '/index/x']) assert.equal((await get(path)).statusCode, 404, path)
})

test('two rules for one address are joined, unless the second removes the first', () => {
  const rules = readRules('/*\n  A: 1\n  B: 1\n# a comment\n/x\n  A: 2\n  ! B\n  B: 2\n')
  const { a, b } = headersFor(rules, '/x')
  assert.deepEqual([a, b], ['1, 2', '2'])
  assert.equal(headersFor(rules, '/y').a, '1')
})
