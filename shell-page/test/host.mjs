// The host's answers (answers.mjs) over TLS, for the name of the page. And the only way out a test browser has: a proxy that takes it
// to this server for shell.fivenines.io, and writes down, then refuses, every other name.
import { createServer as createTlsServer } from 'node:https'
import { createServer } from 'node:http'
import { connect } from 'node:net'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { WebSocketServer } from 'ws'
import { answerTo } from './answers.mjs'

export const NAME = 'shell.fivenines.io'
const HTML = 'text/html; charset=utf-8'
// An empty page with no policy, to see an attack work before seeing it fail.
export const OPEN = 'open.example'
// The app, in its place: it writes down where it is asked, and sends the tab where the test says.
const APP = 'app.fivenines.io'
// The relay, in its place: it hands each connection of the page to the test's machine.
const RELAY = 'relay.fivenines.io'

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
  const requests = []
  const app = { asked: [], answer: () => null, wait: null }
  const site = createTlsServer(certificate(), async (request, response) => {
    const { pathname } = new URL(request.url, `https://${NAME}`)
    if (request.headers.host === OPEN) return response.writeHead(200, { 'content-type': HTML }).end('<!doctype html><title>Open</title>')
    if (request.headers.host === APP) {
      const asked = new URL(request.url, `https://${APP}`)
      app.asked.push(asked)
      await app.wait
      const location = app.answer(asked)
      return response.writeHead(location ? 302 : 200, { 'content-type': HTML, ...(location && { location }) }).end('<!doctype html><title>App</title>')
    }
    requests.push(request.url)
    const { status, headers, body } = answerTo(pathname)
    response.writeHead(status, headers).end(body)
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
