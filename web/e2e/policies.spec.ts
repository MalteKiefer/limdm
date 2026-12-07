// The policy library against a real server: a bundle signed with the test
// policy key (global-setup) is uploaded in the console, a policy imported,
// then a newer bundle offers the update with its diff on the item page.
import { execFileSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, test, type Page } from '@playwright/test'
import { statePath } from './global-setup'

test.use({ storageState: statePath })
test.describe.configure({ mode: 'serial' })

const dir = join(import.meta.dirname, '..', 'test-results', 'e2e')
const stamp = Date.now().toString(36)
const id = `e2e.${stamp}.checkin`
const name = `E2E Check in ${stamp}`
// bundle versions only go up across runs of the same database
const base = Math.floor(Date.now() / 1000) - 1_700_000_000

/** Writes a policy repository with one policy, bundles and signs it as the release workflow does. */
function bundle(n: number, version: number, seconds: number) {
  const repo = join(dir, 'policies', `${stamp}-${n}`)
  mkdirSync(join(repo, 'policies'), { recursive: true })
  mkdirSync(join(repo, 'packs'), { recursive: true })
  const policy = { id, version, type: 'com.limdm.agent', name: { en: name, de: name }, description: { en: 'Check in interval', de: 'Check in Intervall' }, refs: { bsi: ['SYS.2.3.A1'] }, payload: { checkin_seconds: seconds } }
  writeFileSync(join(repo, 'policies', `${id}.json`), JSON.stringify(policy))
  const out = join(repo, 'out')
  mkdirSync(out, { recursive: true })
  const bin = join(dir, 'limdm-server')
  execFileSync(bin, ['policies', 'bundle', repo, String(n), out])
  const sums = join(out, `limdm-policies_${n}_SHA256SUMS`)
  writeFileSync(`${sums}.sig`, execFileSync(bin, ['policies', 'sign', '-key', join(dir, 'policy.key'), sums]))
  return [join(out, `limdm-policies_${n}.json`), sums, `${sums}.sig`]
}

async function upload(page: Page, n: number, version: number, seconds: number) {
  const [b, sums, sig] = bundle(n, version, seconds)
  await page.goto('/app/config?tab=policies')
  await page.getByRole('button', { name: 'Bundle hochladen' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Bundle (limdm-policies_<N>.json)').setInputFiles(b)
  await dialog.getByLabel('Prüfsummen (SHA256SUMS)').setInputFiles(sums)
  await dialog.getByLabel('Signatur (.sig)').setInputFiles(sig)
  await dialog.getByRole('button', { name: 'Bundle hochladen' }).click()
  await expect(page.getByText(`Bundle ${n} gespeichert`)).toBeVisible()
}

test('upload a bundle, import a policy and apply its update', async ({ page }) => {
  await upload(page, base, 1, 300)
  await page.getByRole('combobox', { name: 'Framework' }).selectOption('bsi')
  await page.getByRole('link', { name: new RegExp(name) }).click()
  await expect(page.getByRole('heading', { name })).toBeVisible()
  await expect(page.getByLabel('Einstellungen (Payload)')).toContainText('"checkin_seconds": 300')
  await page.getByRole('button', { name: 'Importieren' }).click()
  const results = page.getByRole('list', { name: 'Ergebnis des Imports' })
  await expect(results.getByText('angelegt')).toBeVisible()
  await results.getByRole('link', { name: 'Öffnen' }).click()
  await expect(page).toHaveURL(/\/config\/library\/\d+$/)
  await expect(page.getByText('aus der Policy Library v1')).toBeVisible()

  // a newer bundle: the item offers the update with its diff
  const item = page.url()
  await upload(page, base + 1, 2, 600)
  await page.goto(item)
  await expect(page.getByText('Update auf v2')).toBeVisible()
  await page.getByRole('button', { name: 'Änderungen anzeigen' }).click()
  await expect(page.getByRole('figure').getByText('"checkin_seconds": 600')).toBeVisible()
  await page.getByRole('button', { name: 'Update übernehmen' }).click()
  await expect(page.getByText('Auf Version 2 aktualisiert')).toBeVisible()
  await expect(page.getByText('aus der Policy Library v2')).toBeVisible()
})
