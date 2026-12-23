import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { extname, join } from 'node:path'
import { stringsFor } from '../site/page/strings.js'
import en from '../site/page/strings/en.js'
import fr from '../site/page/strings/fr.js'
import de from '../site/page/strings/de.js'

const ROOT = join(import.meta.dirname, '..')
const TEXT = ['.js', '.mjs', '.json', '.html', '.css', '.svg', '.md', '']
const SHARED = '\\u00a0\\u202f\\u2026'
// What the two languages need beyond ASCII, their letters and their quotation marks. An
// invisible character, one that turns the direction of the text, or another alphabet's
// letter that looks like one of these would let a sentence read otherwise than it is.
const LETTERS = {
  'site/page/strings/fr.js': `${SHARED}\\u00ab\\u00bb\\u00e0\\u00e2\\u00e6-\\u00eb\\u00ee\\u00ef\\u00f4\\u0153\\u00f9\\u00fb\\u00fc\\u00ff\\u00c0\\u00c2\\u00c6-\\u00cb\\u00ce\\u00cf\\u00d4\\u0152\\u00d9\\u00db\\u00dc\\u0178`,
  'site/page/strings/de.js': `${SHARED}\\u201e\\u201c\\u00e4\\u00f6\\u00fc\\u00df\\u00c4\\u00d6\\u00dc`
}

test('every file is ASCII, and a translation holds only the letters of its language', () => {
  const files = ['site', 'test'].flatMap((folder) => readdirSync(join(ROOT, folder), { recursive: true }).map((name) => join(folder, name)))
    .concat(readdirSync(ROOT)).filter((name) => !['node_modules', 'dist', '.browsers', '.npm-cache', 'site', 'test'].includes(name))
    .filter((name) => TEXT.includes(extname(name)) && !name.includes('fonts'))
  assert.ok(files.length > 20)
  for (const name of files.filter((name) => extname(name) || name.startsWith('.') || name.endsWith('_headers'))) {
    const strange = new RegExp(`[^\\n\\x20-\\x7e${LETTERS[name] ?? ''}]`, 'u').exec(readFileSync(join(ROOT, name), 'utf8'))
    assert.equal(strange?.[0].codePointAt(0).toString(16), undefined, name)
  }
})

const shape = (value) => typeof value === 'object' ? Object.fromEntries(Object.keys(value).sort().map((key) => [key, shape(value[key])])) : typeof value

test('the three languages say the same things', () => {
  assert.deepEqual(shape(fr), shape(en))
  assert.deepEqual(shape(de), shape(en))
})

test('the first language the page speaks, else English', () => {
  assert.equal(stringsFor(['fr-CA', 'en']), fr)
  assert.equal(stringsFor(['nl', 'de-AT']), de)
  assert.equal(stringsFor(['nl']), en)
  assert.equal(stringsFor(['__proto__', 'constructor']), en)
  assert.equal(stringsFor([undefined]), en)
})
