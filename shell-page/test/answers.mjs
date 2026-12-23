// What the host answers for each address: the files of dist/, the headers of dist/_headers.
// The tests' host answers with it, and publish/check.mjs holds the real one to it.
import { existsSync, readFileSync, statSync } from 'node:fs'
import { extname, join, normalize } from 'node:path'

export const DIST = join(import.meta.dirname, '../dist')
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'application/javascript', '.css': 'text/css; charset=utf-8', '.woff2': 'font/woff2', '.svg': 'image/svg+xml', '.txt': 'text/plain; charset=utf-8' }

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

// { status, file } or { status, location }: "/x" serves x.html, "/x.html" and "/x/" go to
// "/x", the first page is at "/" alone, and an address with nothing behind it gets 404.html.
const resolve = (path) => {
  const isFile = (name) => existsSync(join(DIST, name)) && statSync(join(DIST, name)).isFile()
  const name = normalize(decodeURIComponent(path)).slice(1)
  if (name === '_headers') return { status: 404, file: '404.html' }
  if (name === '') return { status: 200, file: 'index.html' }
  if (name === 'index') return { status: 308, location: '/' }
  if (name.endsWith('.html') && isFile(name)) return { status: 308, location: name === 'index.html' ? '/' : `/${name.slice(0, -5)}` }
  if (name.endsWith('/') && isFile(`${name.slice(0, -1)}.html`)) return { status: 308, location: `/${name.slice(0, -1)}` }
  if (isFile(name)) return { status: 200, file: name }
  if (isFile(`${name}.html`)) return { status: 200, file: `${name}.html` }
  return { status: 404, file: '404.html' }
}

export const answerTo = (path) => {
  const { status, file, location } = resolve(path)
  const headers = headersFor(readRules(readFileSync(join(DIST, '_headers'), 'utf8')), path)
  if (location) return { status, headers: { ...headers, location }, body: Buffer.alloc(0) }
  // Nothing keeps the answer that an address has no page: it may have one tomorrow.
  if (status === 404) headers['cache-control'] = 'no-store'
  return { status, headers: { ...headers, 'content-type': TYPES[extname(file)] }, body: readFileSync(join(DIST, file)) }
}
