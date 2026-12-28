import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { stringsFor } from '../site/page/strings.js'
import en from '../site/page/strings/en.js'
import fr from '../site/page/strings/fr.js'
import de from '../site/page/strings/de.js'

const ROOT = join(import.meta.dirname, '..')
const SHARED = '\\u00a0\\u202f\\u2026'
// What the two languages need beyond ASCII, their letters and their quotation marks. An
// invisible character, one that turns the direction of the text, or another alphabet's
// letter that looks like one of these would let a sentence read otherwise than it is.
const LETTERS = {
  'site/page/strings/fr.js': `${SHARED}\\u00ab\\u00bb\\u00e0\\u00e2\\u00e6-\\u00eb\\u00ee\\u00ef\\u00f4\\u0153\\u00f9\\u00fb\\u00fc\\u00ff\\u00c0\\u00c2\\u00c6-\\u00cb\\u00ce\\u00cf\\u00d4\\u0152\\u00d9\\u00db\\u00dc\\u0178`,
  'site/page/strings/de.js': `${SHARED}\\u201e\\u201c\\u00e4\\u00f6\\u00fc\\u00df\\u00c4\\u00d6\\u00dc`
}

test('every file is ASCII, and a translation holds only the letters of its language', () => {
  const files = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard'], { cwd: ROOT, encoding: 'utf8' }).split('\n').filter((name) => name && !name.endsWith('.woff2'))
  assert.ok(files.length > 20)
  for (const name of files) {
    const strange = new RegExp(`[^\\n\\x20-\\x7e${LETTERS[name] ?? ''}]`, 'u').exec(readFileSync(join(ROOT, name), 'utf8'))
    assert.equal(strange?.[0].codePointAt(0).toString(16), undefined, name)
  }
})

const shape = (value) => typeof value === 'object' ? Object.fromEntries(Object.keys(value).sort().map((key) => [key, shape(value[key])])) : typeof value

test('the three languages say the same things', () => {
  assert.deepEqual(shape(fr), shape(en))
  assert.deepEqual(shape(de), shape(en))
})

// Every sentence as a person reads it: with a name and without, for one minute and for many.
const said = (value, path = []) => {
  if (typeof value === 'string') return [value]
  if (typeof value !== 'function') return Object.entries(value).flatMap(([key, inside]) => said(inside, [...path, key]))
  const facts = [{ name: 'web-1', most: 60, idle: 15, minutes: 23, at: '14:26' }, { most: 1, idle: 1, minutes: 1, at: '14:26' }, { name: 'web-1', at: '14:26', isClosed: true }]
  const calls = path[0] === 'over' && !['backTo', 'machineCloses'].includes(path[1]) ? facts.map((given) => [given]) : [['web-1', 'web-l'], [null, 1], [1, 1]]
  return calls.flatMap((given) => said(value(...given)))
}

test('in French, no line begins with a punctuation mark', () => {
  const sentences = said(fr)
  assert.ok(sentences.length > 200)
  for (const sentence of sentences) assert.equal(/ [:;?!\u00bb]|\u00ab |[a-z\u00e0-\u00ff][;?!]/.exec(sentence), null, sentence)
})

test('a shell that the machine did not say closed is never said to be', () => {
  for (const [t, closed] of [[en, /closed (it|this)|was closed/], [fr, /a ferm\u00e9 celui|a \u00e9t\u00e9 ferm\u00e9/], [de, /geschlossen/]]) {
    for (const why of ['notRecorded', 'broken']) {
      assert.match(t.over[why]({ name: 'web-1', isClosed: true })[1], closed)
      assert.doesNotMatch(t.over[why]({ name: 'web-1' })[1], closed)
    }
    for (const why of ['signedOut', 'deleted', 'serverProblem', 'admin']) assert.doesNotMatch(t.over[why]({ name: 'web-1', at: '14:26' })[1], /clos|ferm|schl[io]/, why)
  }
})

test('the first language the page speaks, else English', () => {
  assert.equal(stringsFor(['fr-CA', 'en']), fr)
  assert.equal(stringsFor(['nl', 'de-AT']), de)
  assert.equal(stringsFor(['nl']), en)
  assert.equal(stringsFor(['frp', 'de']), de)
  assert.equal(stringsFor(['__proto__', 'constructor']), en)
  assert.equal(stringsFor([undefined]), en)
})
