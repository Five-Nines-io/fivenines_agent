// The check that is run on the real site after a publication: it finds nothing on a host
// that answers as it should, and finds each thing that a host could do otherwise.
import { after, before, test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { check } from '../publish/check.mjs'
import { answerTo } from './answers.mjs'

let change
let server
let site
before(async () => {
  server = createServer((request, response) => {
    const answer = answerTo(request.url)
    change(request.url, answer)
    response.writeHead(answer.status, answer.headers).end(answer.body)
  })
  await new Promise((done) => server.listen(0, '127.0.0.1', done))
  site = `http://127.0.0.1:${server.address().port}`
})
after(() => { server.closeAllConnections(); server.close() })

const faultsWhen = (changed, plain, gone) => { change = changed; return check(site, plain, gone) }

test('a host that serves this folder has no fault, whatever it says of itself', async () => {
  assert.deepEqual(await faultsWhen((path, { headers }) => Object.assign(headers, { server: 'x', 'cf-ray': '1', etag: '"1"' })), [])
})

const WRONG = {
  'one byte of one file': ['/page/main.js', (answer) => { answer.body[0] ^= 1 }, /^SHA-256: /],
  'two rules joined for the frame': ['/terminal', ({ headers }) => { headers['content-security-policy'] = `default-src 'none', ${headers['content-security-policy']}` }, /^content-security-policy: /],
  'a policy left out': ['/', ({ headers }) => { delete headers['content-security-policy'] }, /^content-security-policy: none, not /],
  'the first page where another site asks to use our passkeys': ['/.well-known/webauthn', (answer) => { answer.status = 200 }, /^status: 200, not 404$/],
  'a cookie': ['/', ({ headers }) => { headers['set-cookie'] = 'a=1' }, /^set-cookie: "a=1", not any$/],
  'a page to load in advance': ['/', ({ headers }) => { headers['speculation-rules'] = '"/x"' }, /^speculation-rules: /],
  'a file any site may read': ['/logo.svg', ({ headers }) => { headers['access-control-allow-origin'] = '*' }, /^access-control-allow-origin: /],
  'a page at a second address': ['/terminal.html', ({ headers }) => { headers.location = '/elsewhere' }, /^location: /]
}
for (const [name, [where, spoil, fault]] of Object.entries(WRONG)) {
  test(`it finds ${name}`, async () => {
    const faults = await faultsWhen((path, answer) => { if (path === where) spoil(answer) })
    assert.equal(faults.length, 1, faults.join('\n'))
    const [address, said] = faults[0].split(/ {2}(.*)/s)
    assert.equal(address, where)
    assert.match(said, fault)
  })
}

test('it finds a file taken away that is still served, when it is named', async () => {
  const old = (path, answer) => { if (path === '/page/old.js') Object.assign(answer, { status: 200, body: Buffer.from('old') }) }
  assert.deepEqual(await faultsWhen(old), [])
  assert.match((await faultsWhen(old, null, ['/page/old.js']))[0], /^\/page\/old\.js {2}status: 200, not 404$/)
  assert.deepEqual(await faultsWhen(() => {}, null, ['/page/old.js']), [])
  assert.deepEqual(await faultsWhen(() => {}, null, ['/page/main.js']), ['/page/main.js  is still in this folder'])
})

test('it finds a site that answers without TLS, and one that does not answer', async () => {
  assert.deepEqual(await faultsWhen(() => {}, site), [`${site}  200 to nowhere, not to ${site}/`])
  const nobody = await check('http://127.0.0.1:1')
  assert.match(nobody[0], /^\/404\.html {2}no answer: /)
})
