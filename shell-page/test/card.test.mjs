import { after, before, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { ENGINES, refusals, SITE, startBrowser } from './browser.mjs'

for (const engine of ENGINES) {
  describe(engine, () => {
    let browser
    before(async () => { browser = await startBrowser(engine) })
    after(() => browser?.close())

    const open = async (path, options) => {
      const page = await browser.newPage(options)
      await page.goto(SITE + path)
      await page.waitForSelector('h1')
      return page
    }

    test('an address with nothing to open says so, in the language of the browser', async () => {
      const titles = { 'de-DE': 'Hier gibt es nichts zu \u00f6ffnen', 'nl-NL': 'Nothing to open here' }
      for (const [locale, title] of Object.entries(titles)) {
        const page = await open('/', { locale })
        assert.equal(await page.textContent('h1'), title)
        assert.equal(await page.getAttribute('html', 'lang'), locale === 'nl-NL' ? 'en' : locale.slice(0, 2))
        assert.equal(await page.getAttribute('.button', 'href'), 'https://app.fivenines.io/')
        await page.context().close()
      }
    })

    test('an unknown address shows the same card, and takes nothing from its link', async () => {
      const page = await open('/no/such/page#new=<img src=x onerror=alert(1)>')
      assert.equal(await page.textContent('h1'), 'Nothing to open here')
      assert.equal(await page.locator('img').count(), 1)
      await page.context().close()
    })

    test('its fonts and its logo load, and the policy refuses nothing', async () => {
      const page = await open('/')
      assert.deepEqual(await page.evaluate(async () => {
        const logo = document.querySelector('.logo')
        await document.fonts.ready
        await Promise.all([400, 700].map((weight) => document.fonts.load(`${weight} 13px "JetBrains Mono"`)))
        await logo.decode()
        return [[...document.fonts].map(({ family, weight, status }) => `${family.replaceAll('"', '')} ${weight} ${status}`).sort(), logo.naturalWidth]
      }), [['Inter 100 900 loaded', 'JetBrains Mono 400 loaded', 'JetBrains Mono 700 loaded'], 68])
      assert.deepEqual([await refusals(page), page.said], [[], []])
      await page.context().close()
    })
  })
}
