// The host, as its documentation says it answers: the files of dist/, the headers of
// dist/_headers, over TLS. And the only way out a test browser has: a proxy that takes it
// to this server for shell.fivenines.io, and writes down, then refuses, every other name.
import { createServer as createTlsServer } from 'node:https'
import { createServer } from 'node:http'
import { connect } from 'node:net'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { extname, join, normalize } from 'node:path'
import { WebSocketServer } from 'ws'

export const NAME = 'shell.fivenines.io'
// An empty page with no policy, to see an attack work before seeing it fail.
export const OPEN = 'open.example'
// The app, in its place: it writes down where it is asked, and sends the tab where the test says.
const APP = 'app.fivenines.io'
// The relay, in its place: it hands each connection of the page to the test's machine.
const RELAY = 'relay.fivenines.io'
const DIST = join(import.meta.dirname, '../dist')
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.woff2': 'font/woff2', '.svg': 'image/svg+xml', '.txt': 'text/plain; charset=utf-8' }

// A rule: an address, exact or with one "*", then the headers it removes ("! Name") and
// the headers it sets. A header two matching rules set is joined, never replaced.
export const readRules = (text) => {
  const rules = []
  for (const line of text.split('\n').map((line) => line.trim())) {
    if (!line || line.startsWith('#')) continue
    if (line.startsWith('/')) rules.push({ path: line, unset: [], set: [] })
    else if (line.startsWith('! ')) rules.at(-1).unset.push(line.slice(2).toLowerCase())
    else rules.at(-1).set.push([line.slice(0, line.indexOf(':')).toLowerCase(), line.slice(line.indexOf(':') + 1).trim()])
  }
  return rules
}

const matches = (rule, path) => {
  const [start, end] = rule.split('*')
  return end === undefined ? rule === path : path.length >= start.length + end.length && path.startsWith(start) && path.endsWith(end)
}

export const headersFor = (rules, path) => {
  const headers = { 'access-control-allow-origin': '*', 'referrer-policy': 'strict-origin-when-cross-origin', 'x-content-type-options': 'nosniff' }
  const ours = new Set()
  for (const rule of rules.filter((rule) => matches(rule.path, path))) {
    for (const name of rule.unset) { delete headers[name]; ours.delete(name) }
    for (const [name, value] of rule.set) {
      headers[name] = ours.has(name) ? `${headers[name]}, ${value}` : value
      ours.add(name)
    }
  }
  return headers
}

// { status, file } or { status, location }: "/x" serves x.html, "/x.html" goes to "/x",
// and an address with nothing behind it gets 404.html.
const resolve = (path) => {
  const isFile = (name) => existsSync(join(DIST, name)) && statSync(join(DIST, name)).isFile()
  const name = normalize(decodeURIComponent(path)).slice(1)
  if (name === '_headers') return { status: 404, file: '404.html' }
  if (name === '') return { status: 200, file: 'index.html' }
  if (name.endsWith('.html') && isFile(name)) return { status: 308, location: name === 'index.html' ? '/' : `/${name.slice(0, -5)}` }
  if (isFile(name)) return { status: 200, file: name }
  if (isFile(`${name}.html`)) return { status: 200, file: `${name}.html` }
  return { status: 404, file: '404.html' }
}

const certificate = () => {
  const folder = mkdtempSync(join(tmpdir(), 'shell-page-'))
  try {
    const [key, cert] = ['key.pem', 'cert.pem'].map((name) => join(folder, name))
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2',
      '-subj', `/CN=${NAME}`, '-addext', `subjectAltName=DNS:${NAME}`, '-keyout', key, '-out', cert], { stdio: 'pipe' })
    return { key: readFileSync(key), cert: readFileSync(cert) }
  } finally {
    rmSync(folder, { recursive: true })
  }
}

const listen = (server) => new Promise((done) => server.listen(0, '127.0.0.1', () => done(server.address().port)))

export const startHost = async () => {
  const rules = readRules(readFileSync(join(DIST, '_headers'), 'utf8'))
  const requests = []
  const app = { asked: [], answer: () => null, wait: null }
  const site = createTlsServer(certificate(), async (request, response) => {
    const { pathname } = new URL(request.url, `https://${NAME}`)
    if (request.headers.host === OPEN) return response.writeHead(200, { 'content-type': TYPES['.html'] }).end('<!doctype html><title>Open</title>')
    if (request.headers.host === APP) {
      const asked = new URL(request.url, `https://${APP}`)
      app.asked.push(asked)
      await app.wait
      const location = app.answer(asked)
      return response.writeHead(location ? 302 : 200, { 'content-type': TYPES['.html'], ...(location && { location }) }).end('<!doctype html><title>App</title>')
    }
    requests.push(request.url)
    const { status, file, location } = resolve(pathname)
    const headers = headersFor(rules, pathname)
    if (location) return response.writeHead(status, { ...headers, location }).end()
    response.writeHead(status, { ...headers, 'content-type': TYPES[extname(file)] }).end(readFileSync(join(DIST, file)))
  })
  // As the real one: our page only, on its address, with the protocol's name and a ticket.
  const relay = { machine: null, isDown: false }
  const sockets = new WebSocketServer({ noServer: true, perMessageDeflate: false, handleProtocols: () => 'fn-shell.v1' })
  site.on('upgrade', (request, socket, head) => {
    const [protocol, ticket] = (request.headers['sec-websocket-protocol'] ?? '').split(', ')
    const isPage = request.headers.host === RELAY && request.url === '/page' && request.headers.origin === `https://${NAME}`
    if (relay.isDown || !relay.machine || !isPage || protocol !== 'fn-shell.v1' || !ticket) return socket.destroy()
    sockets.handleUpgrade(request, socket, head, (page) => relay.machine.connected(page, ticket))
  })
  const sitePort = await listen(site)

  const refused = []
  const clients = new Set()
  const proxy = createServer((request, response) => { refused.push(request.url); response.writeHead(403).end() })
  proxy.on('connect', (request, client) => {
    clients.add(client)
    client.on('error', () => {})
    if (![NAME, OPEN, APP, RELAY].some((name) => request.url === `${name}:443`)) { refused.push(request.url); return client.end('HTTP/1.1 403 Forbidden\r\n\r\n') }
    const upstream = connect(sitePort, '127.0.0.1', () => {
      client.write('HTTP/1.1 200 OK\r\n\r\n')
      client.pipe(upstream).pipe(client)
    })
    upstream.on('error', () => client.destroy())
  })
  const proxyPort = await listen(proxy)

  return {
    proxy: `http://127.0.0.1:${proxyPort}`,
    port: sitePort,
    app,
    relay,
    requests, // what this site was asked for
    refused, // every other name the browser asked for
    close: () => { clients.forEach((socket) => socket.destroy()); proxy.close(); site.closeAllConnections(); site.close() }
  }
}
