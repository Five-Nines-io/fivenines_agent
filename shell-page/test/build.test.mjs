import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

test('two builds give the same files, byte for byte', () => {
  const folder = mkdtempSync(join(tmpdir(), 'shell-page-'))
  const build = (name) => execFileSync(process.execPath, [join(import.meta.dirname, '../build.mjs'), join(folder, name)], { encoding: 'utf8' })
  try {
    const digests = build('one')
    assert.equal(build('two'), digests)
    assert.match(digests, /^[0-9a-f]{64} {2}terminal\/xterm\.js$/m)
  } finally {
    rmSync(folder, { recursive: true })
  }
})
