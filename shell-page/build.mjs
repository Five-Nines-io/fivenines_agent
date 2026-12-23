// Puts the page together in dist/: the files of site/ as they are written, and the
// terminal library as npm publishes it. Nothing is transformed, so what a browser
// receives can be compared, byte for byte, with what is read here.
import { cpSync, copyFileSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { join } from 'node:path'

const here = (...parts) => join(import.meta.dirname, ...parts)
const library = (name) => here('node_modules/@xterm/xterm', name)

rmSync(here('dist'), { recursive: true, force: true })
cpSync(here('site'), here('dist'), { recursive: true })
copyFileSync(library('lib/xterm.js'), here('dist/terminal/xterm.js'))
copyFileSync(library('css/xterm.css'), here('dist/terminal/xterm.css'))
copyFileSync(library('LICENSE'), here('dist/terminal/xterm-LICENSE.txt'))
// Without a page of its own for an unknown address, the host answers it with the first
// page and "200", an address asking who may use our passkeys included.
copyFileSync(here('site/index.html'), here('dist/404.html'))

const files = readdirSync(here('dist'), { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile())
for (const path of files.map((entry) => join(entry.parentPath, entry.name)).sort()) {
  const digest = createHash('sha256').update(readFileSync(path)).digest('hex')
  console.log(`${digest}  ${path.slice(here('dist').length + 1)}`)
}
