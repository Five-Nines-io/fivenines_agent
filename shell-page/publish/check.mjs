// Compares what a site answers with this folder: node publish/check.mjs [site [address ...]]
// An address more is asked for too: a file taken away must answer 404.
// Every file byte for byte, every address with its exact headers, and no header that this
// folder does not know. Build dist/ first, from the commit that was published.
import { createHash } from 'node:crypto'
import { readdirSync, realpathSync } from 'node:fs'
import { join, relative } from 'node:path'
import { answerTo, DIST } from '../test/answers.mjs'

// The host's own, which change nothing a browser does with the page. Any other is a fault:
// a cookie, a page to load in advance or an order to forget the keys kept here.
const HARMLESS = new Set(['age', 'alt-svc', 'cf-cache-status', 'cf-ray', 'connection', 'content-length', 'date', 'etag',
  'keep-alive', 'last-modified', 'nel', 'report-to', 'server', 'server-timing', 'transfer-encoding', 'vary', 'x-server-env'])

const addresses = () => {
  const files = readdirSync(DIST, { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile())
    .map((entry) => `/${relative(DIST, join(entry.parentPath, entry.name))}`).filter((path) => path !== '/_headers').sort()
  const pages = files.filter((path) => path.endsWith('.html')).map((path) => path.slice(0, -5))
  return [...files, '/', ...pages, '/terminal/', '/page/', '/no/such/page', '/.well-known/webauthn']
}

const ask = async (url) => {
  const response = await fetch(url, { redirect: 'manual', cache: 'no-store', headers: { 'accept-encoding': 'identity' }, signal: AbortSignal.timeout(20_000) })
  return { status: response.status, headers: Object.fromEntries(response.headers), body: Buffer.from(await response.arrayBuffer()) }
}

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex')

const faultsOf = (expected, answer) => {
  const faults = []
  const compare = (what, wanted, got) => { if (wanted !== got) faults.push(`${what}: ${JSON.stringify(got) ?? 'none'}, not ${JSON.stringify(wanted) ?? 'any'}`) }
  compare('status', expected.status, answer.status)
  for (const name of new Set([...Object.keys(expected.headers), ...Object.keys(answer.headers)])) {
    if (name in expected.headers || !HARMLESS.has(name)) compare(name, expected.headers[name], answer.headers[name])
  }
  if (!expected.headers.location) compare('SHA-256', sha256(expected.body), sha256(answer.body))
  return faults
}

// The faults, one line each. `plain`, when there is one, is the same site without TLS.
export const check = async (site, plain, gone = []) => {
  const faults = []
  const about = async (name, look) => {
    try {
      for (const fault of await look()) faults.push(`${name}  ${fault}`)
    } catch (error) {
      faults.push(`${name}  no answer: ${error.cause?.code ?? error.name}`)
    }
  }
  for (const path of gone.filter((path) => answerTo(path).status !== 404)) faults.push(`${path}  is still in this folder`)
  for (const path of [...addresses(), ...gone]) await about(path, async () => faultsOf(answerTo(path), await ask(site + path)))
  if (plain) {
    await about(plain, async () => {
      const { status, headers } = await ask(`${plain}/`)
      return [301, 308].includes(status) && headers.location === `${site}/` ? [] : [`${status} to ${headers.location ?? 'nowhere'}, not to ${site}/`]
    })
  }
  return faults
}

if (realpathSync(process.argv[1]) === import.meta.filename) {
  const site = new URL(process.argv[2] ?? 'https://shell.fivenines.io').origin
  const faults = await check(site, site.startsWith('https:') ? site.replace('https:', 'http:') : null, process.argv.slice(3))
  console.log(faults.join('\n') || `${site} serves every file and every header of this folder.`)
  process.exitCode = faults.length ? 1 : 0
}
