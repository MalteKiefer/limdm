// The add software stepper against a real server: a Flathub app saved into
// the shared Standard catalog a fresh install creates, an existing script
// app opened for a change (the preview must answer for it), and a preview
// error listed on the review step. Flathub itself is not contacted: the
// search answer is stubbed, the server does not ask Flathub when it saves.
import { expect, test, type APIRequestContext } from '@playwright/test'
import { baseURL } from '../playwright.config'
import { statePath } from './global-setup'
import { signIn } from './signin'

test.use({ storageState: statePath })
test.describe.configure({ mode: 'serial' })

const stamp = Date.now().toString(36)

async function csrf(ctx: APIRequestContext) {
  return ((await (await ctx.get('/api/v1/me')).json()) as { csrf_token: string }).csrf_token
}

test('Flathub app into the shared Standard catalog', async ({ page }) => {
  const id = `org.e2e.Calc${stamp}`
  const name = `E2E Rechner ${stamp}`
  await page.route('**/api/v1/software/flathub/search**', (r) => r.fulfill({ json: [{ id, name, summary: 'Rechnet', remote: 'flathub' }] }))
  await page.goto('/app/config/software/new')
  await page.getByLabel('In Flathub suchen').fill('rechner')
  await page.getByRole('button', { name: 'Suchen', exact: true }).click()
  await page.getByRole('button', { name: `${name} auswählen` }).click()
  await expect(page.getByRole('heading', { name: 'Woher kommt die Software?' })).toBeVisible()
  await expect(page.getByLabel(/Flatpak ID/)).toHaveValue(id)
  await page.getByRole('button', { name: 'Weiter' }).click()
  await page.getByLabel('Modus im Katalog Standard').selectOption('available')
  await page.getByRole('button', { name: 'Weiter' }).click()
  await expect(page.getByRole('heading', { name: 'Prüfen und speichern' })).toBeVisible()
  await expect(page.getByText('Die Vorschau ist nicht verfügbar')).toHaveCount(0)
  await page.getByRole('button', { name: /^(Speichern|Zur Freigabe einreichen)$/ }).click()
  await expect(page.getByRole('heading', { name: new RegExp(`^${name} (ist gespeichert|wartet auf Freigabe)$`) })).toBeVisible()

  const cats = ((await (await page.request.get('/api/v1/software/catalogs')).json()) as { items: { name: string; shared: boolean; tenant_id: number; entries: { app: string }[] }[] }).items
  const std = cats.find((c) => c.name === 'Standard' && c.shared && c.tenant_id === 1)
  expect(std, 'fresh install has the shared Standard catalog').toBeTruthy()
  const apps = (await (await page.request.get('/api/v1/software/catalog')).json()) as { items: { id: string; shared?: boolean; sources: { flatpak?: string }[] }[] }
  const app = apps.items.find((a) => a.sources.some((s) => s.flatpak === id))
  expect(app?.shared, 'an app in a shared catalog is shared').toBe(true)
  expect(std!.entries.map((e) => e.app)).toContain(app!.id)
})

test('an existing script app opens with a working preview', async ({ page }) => {
  const id = `e2e-script-${stamp}`
  // a second admin files the app, the signed in admin approves it
  const author = await signIn('e2eswauthor')
  const draft = { app: { id, name: `E2E Skript ${stamp}`, enabled: true, sources: [{ kind: 'script', install: { body: '#!/bin/sh\necho installed\n' } }] }, entries: [] }
  const res = await author.post('/api/v1/software/installers', { data: draft, headers: { 'X-CSRF-Token': await csrf(author), Origin: baseURL } })
  expect(res.ok(), await res.text()).toBe(true)
  const saved = (await res.json()) as { applied: boolean; approval_id?: number }
  if (!saved.applied) {
    const ok = await page.request.post(`/api/v1/approvals/${saved.approval_id}/approve`, { data: {}, headers: { 'X-CSRF-Token': await csrf(page.request), Origin: baseURL } })
    expect(ok.ok(), await ok.text()).toBe(true)
  }
  await author.dispose()

  await page.goto(`/app/config/software/${id}?step=review`)
  await expect(page.getByRole('heading', { name: 'Prüfen und speichern' })).toBeVisible()
  // the family matrix comes from the preview; a failed preview shows an error instead
  await expect(page.getByRole('table', { name: /Systeme/ })).toBeVisible()
  await expect(page.getByText('Die Vorschau ist nicht verfügbar')).toHaveCount(0)
  await expect(page.getByText('Noch bekommt niemand die Software. Sie können sie später unter Apps zuweisen.')).toBeVisible()
})

test('a preview error is listed on the review step and blocks the save', async ({ page }) => {
  await page.goto('/app/config/software/new')
  await page.getByRole('radio', { name: /App aus Flathub/ }).check()
  await page.getByRole('button', { name: 'Weiter' }).click()
  await page.getByLabel(/Flatpak ID/).fill('not a flatpak id')
  await page.getByLabel(/^Name/).fill(`E2E Fehler ${stamp}`)
  await page.getByRole('button', { name: 'Weiter' }).click()
  await page.getByRole('button', { name: 'Weiter' }).click()
  const box = page.getByRole('region', { name: 'Das muss noch geändert werden' })
  await expect(box).toBeVisible()
  await expect(box.getByRole('button', { name: 'Ändern' })).toBeVisible()
  await page.getByRole('button', { name: /^(Speichern|Zur Freigabe einreichen)$/ }).click()
  await expect(page.getByRole('alert').filter({ hasText: 'Die Prüfung hat Fehler gefunden' })).toBeVisible()
  await box.getByRole('button', { name: 'Ändern' }).click()
  await expect(page.getByRole('heading', { name: 'Woher kommt die Software?' })).toBeVisible()
})
