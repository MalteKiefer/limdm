// Main flows of the devices area against the real server: the list with
// German query terms, package filter, facets and side sheet; bulk actions;
// the device page with tabs and dialogs; retire and delete; enrollment.
import { execFileSync } from 'node:child_process'
import { join } from 'node:path'
import { expect, test, type Locator } from '@playwright/test'
import { statePath } from './global-setup'

test.use({ storageState: statePath, locale: 'de-DE' })

test.beforeAll(() => {
  const repo = join(import.meta.dirname, '..', '..')
  execFileSync('go', ['run', './scripts/e2eseed', join(import.meta.dirname, 'devices.seed.sql')], { cwd: repo, stdio: 'inherit', env: { ...process.env, CGO_ENABLED: '0' } })
})

test('list: query language, package filter, facets, side sheet', async ({ page }) => {
  await page.goto('/app/devices')
  const grid = page.getByRole('table', { name: 'Geräte' })
  await expect(grid.getByRole('link', { name: 'e2e-ws1' })).toBeVisible()
  await expect(grid.getByRole('link', { name: 'e2e-srv1' })).toBeVisible()

  // German status alias, server side
  const q = page.getByRole('combobox', { name: /Abfrage|Query/ })
  await q.fill('status:nicht-konform')
  await q.press('Enter')
  await expect(page).toHaveURL(/q=status%3Anicht-konform/)
  await expect(grid.getByRole('link', { name: 'e2e-ws2' })).toBeVisible()
  await expect(grid.getByRole('link', { name: 'e2e-ws1' })).toHaveCount(0)
  await page.getByRole('button', { name: /Filter zurücksetzen|Reset filter/ }).first().click()

  // package version filter: only the device with the old openssl
  await page.getByLabel('Paketfilter').fill('openssl < 3.0.13')
  await page.getByRole('button', { name: 'Filtern' }).click()
  await expect(grid.getByRole('link', { name: 'e2e-ws1' })).toBeVisible()
  await expect(grid.getByRole('link', { name: 'e2e-ws2' })).toHaveCount(0)
  await page.goto('/app/devices')

  // a facet adds a term
  await page.getByRole('navigation', { name: /Facetten|Facets/ }).getByRole('button', { name: /berlin/ }).click()
  await expect(page).toHaveURL(/tag%3Aberlin/)
  await expect(grid.getByRole('link', { name: 'e2e-ws2' })).toHaveCount(0)

  // the side sheet opens on a row click and closes with Escape
  await grid.getByRole('row', { name: /e2e-ws1/ }).click()
  const sheet = page.getByRole('complementary', { name: 'e2e-ws1' })
  await expect(sheet).toBeVisible()
  await expect(sheet.getByText('PF12345')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(sheet).toHaveCount(0)
})

test('bulk: sync and tag the selected devices', async ({ page }) => {
  await page.goto('/app/devices?q=tag%3Aprod')
  const grid = page.getByRole('table', { name: 'Geräte' })
  await expect(grid.getByRole('link', { name: 'e2e-ws1' })).toBeVisible()
  await grid.getByRole('row', { name: /e2e-ws1/ }).getByRole('checkbox').check()
  await grid.getByRole('row', { name: /e2e-ws2/ }).getByRole('checkbox').check()
  const bar = page.getByRole('region', { name: /2 ausgewählt|2 selected/ })
  await bar.getByRole('button', { name: 'Jetzt synchronisieren' }).click()
  await expect(page.getByText('An 2 Geräte gesendet')).toBeVisible()

  await grid.getByRole('row', { name: /e2e-ws1/ }).getByRole('checkbox').check()
  await page.getByRole('region', { name: /1 ausgewählt|1 selected/ }).getByRole('button', { name: 'Mehr' }).click()
  await page.getByRole('menuitem', { name: 'Tag hinzufügen oder entfernen' }).click()
  await page.getByRole('dialog').getByLabel('Tag').fill('e2etag')
  await page.getByRole('dialog').getByRole('button', { name: 'Hinzufügen' }).click()
  await expect(page.getByText('An 1 Gerät gesendet')).toBeVisible()
  await page.goto('/app/devices?q=tag%3Ae2etag')
  await expect(grid.getByRole('link', { name: 'e2e-ws1' })).toBeVisible()
})

test('bulk bar sits at the bottom of the content column and never covers the last row', async ({ page }) => {
  for (const scheme of ['light', 'dark'] as const) {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.emulateMedia({ colorScheme: scheme })
    await page.goto('/app/devices?q=tag%3Aprod')
    await page.getByRole('table', { name: 'Geräte' }).getByRole('row', { name: /e2e-ws1/ }).getByRole('checkbox').check()
    const bar = page.getByRole('region', { name: /1 ausgewählt/ })
    // phones show cards without checkboxes; the selection made wide stays when the window narrows
    for (const width of [1440, 390]) {
      await page.setViewportSize({ width, height: 900 })
      await expect(bar).toBeVisible()
      // flush with the viewport bottom once the fade in settled
      await expect.poll(async () => { const r = (await bar.boundingBox())!; return Math.round(r.y + r.height) }).toBe(900)
      const b = (await bar.boundingBox())!
      if (width === 1440) expect(b.x).toBeGreaterThanOrEqual(200) // right of the sidebar
      // scrolled to the end, the last row or card stays above the bar
      await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight))
      const rows = width === 1440 ? page.getByRole('table', { name: 'Geräte' }).getByRole('row') : page.getByRole('list', { name: 'Geräte' }).getByRole('listitem')
      const last = (await rows.last().boundingBox())!
      expect(last.y + last.height).toBeLessThanOrEqual((await bar.boundingBox())!.y + 1)
      await page.screenshot({ path: `test-results/bulk-${width}-${scheme}.png` })
    }
    await bar.getByRole('button', { name: 'Auswahl aufheben' }).click()
    await expect(bar).toHaveCount(0)
  }
})

test('device page: tabs, message, details, activity', async ({ page }) => {
  await page.goto('/app/devices/e2e-ws1')
  await expect(page.getByRole('heading', { level: 1, name: 'e2e-ws1' })).toBeVisible()
  for (const tab of ['Compliance', 'Konfiguration', 'Software', 'Inventar', 'Aktivität', 'Übersicht']) {
    await page.getByRole('tab', { name: new RegExp(`^${tab}`) }).click()
    await expect(page).toHaveURL(tab === 'Übersicht' ? /\/devices\/e2e-ws1$/ : /tab=/)
  }
  // health cards of the overview: words, not only colours
  await expect(page.getByRole('tabpanel').getByText('Firewall', { exact: true })).toBeVisible()
  await expect(page.getByText('Aktiv', { exact: true })).toBeVisible()
  await expect(page.getByText('Verbunden', { exact: true })).toBeVisible()

  await page.getByRole('tab', { name: 'Software' }).click()
  await expect(page.getByText('openssl')).toBeVisible()
  // removing asks in the console's dialog, not the browser's confirm()
  await page.getByRole('row', { name: /openssl/ }).getByRole('button', { name: 'Entfernen' }).click()
  await expect(page.getByRole('dialog', { name: 'openssl von diesem Gerät entfernen?' })).toBeVisible()
  await page.getByRole('dialog').getByRole('button', { name: 'Abbrechen' }).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)

  // send a message through the action menu
  await page.getByRole('button', { name: 'Aktionen für e2e-ws1' }).click()
  await page.getByRole('menuitem', { name: 'Nachricht senden' }).click()
  await page.getByRole('dialog').getByLabel('Nachricht', { exact: false }).last().fill('Bitte neu starten')
  await page.getByRole('dialog').getByRole('button', { name: 'Senden' }).click()
  await expect(page.getByText('An e2e-ws1 gesendet', { exact: false })).toBeVisible()

  // edit details: tags
  await page.getByRole('button', { name: 'Aktionen für e2e-ws1' }).click()
  await page.getByRole('menuitem', { name: 'Gerätedetails bearbeiten' }).click()
  await page.getByRole('dialog').getByLabel('Tags').fill('prod, berlin, edited')
  // a desktop user: the person, then the proposed user name
  await page.getByRole('dialog').getByRole('button', { name: 'Desktop Benutzer hinzufügen' }).click()
  await page.getByRole('dialog').getByLabel('Person 1 (E Mail Adresse)').fill('jane.doe@example.com')
  await page.getByRole('dialog').getByLabel('Benutzername 1').focus()
  await expect(page.getByRole('dialog').getByLabel('Benutzername 1')).toHaveValue('janedoe')
  await page.getByRole('dialog').getByRole('button', { name: 'Speichern' }).click()
  await expect(page.getByText('Gerätedetails gespeichert')).toBeVisible()
  await expect(page.getByRole('link', { name: '#edited' })).toBeVisible()

  // the activity shows the message command
  await page.getByRole('tab', { name: 'Aktivität' }).click()
  await expect(page.getByText('Nachricht', { exact: true }).first()).toBeVisible()
  await expect(page.getByText('checked in from the e2e seed')).toBeVisible()
  // compliance changes and audit entries of the device
  await page.getByRole('radio', { name: 'Compliance' }).click()
  await expect(page.getByText('Prüfung SSH root login disabled')).toBeVisible()
  await page.getByRole('radio', { name: 'Audit' }).click()
  await expect(page.getByRole('feed').getByRole('listitem').first()).toBeVisible()
  await page.getByRole('radio', { name: 'Alle' }).click()

  // reboot later validates its delay
  await page.getByRole('button', { name: 'Aktionen für e2e-ws1' }).click()
  await page.getByRole('menuitem', { name: 'Später neu starten' }).click()
  await page.getByRole('dialog').getByLabel('Verzögerung in Minuten').fill('0')
  await expect(page.getByRole('dialog').getByRole('button', { name: 'Planen' })).toBeDisabled()
  await page.keyboard.press('Escape')
})

test('device page: containers and VMs, actions off by policy', async ({ page }) => {
  await page.goto('/app/devices/e2e-ws1?tab=workloads')
  await expect(page.getByText('Docker 27.3.1')).toBeVisible()
  const row = page.getByRole('row', { name: /paperless-webserver-1/ })
  await expect(row.getByText('running', { exact: true })).toBeVisible()
  await expect(row.getByText('paperless-ngx:2.13')).toBeVisible()
  // the default policy allows no action: disabled, with the reason
  await expect(row.getByRole('button', { name: 'Herunterfahren: paperless-webserver-1' })).toBeDisabled()
  await expect(page.getByRole('row', { name: /win11/ }).getByRole('button', { name: 'Starten: win11' })).toBeDisabled()
  await expect(page.getByText('Die Richtlinie des Geräts erlaubt keine Aktionen', { exact: false }).first()).toBeVisible()
})

test('device page: a Proxmox VE node shows product, cluster and the guests a reboot stops', async ({ page }) => {
  await page.goto('/app/devices/e2e-srv1')
  await expect(page.getByText('Proxmox VE 8.4 (Debian GNU/Linux 12 (bookworm))')).toBeVisible()
  await expect(page.getByText('Knoten e2e-srv1 im Cluster lab')).toBeVisible()
  await page.getByRole('button', { name: 'Aktionen für e2e-srv1' }).click()
  await page.getByRole('menuitem', { name: 'Jetzt neu starten' }).click()
  await expect(page.getByRole('dialog').getByText('Proxmox VE Knoten: 2 laufende Gäste', { exact: false })).toBeVisible()
  await page.getByRole('dialog').getByRole('button', { name: 'Abbrechen' }).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
})

test('device page: a workload action shows progress until the agent reports, refresh has a cooldown', async ({ page }) => {
  // the agent is stubbed: the action is sent, then done with the new state
  let state = 'running'
  let syncWait = 0
  const polls: Record<number, number> = {}
  await page.route('**/api/v1/devices/e2e-ws1/workloads', (r) =>
    r.fulfill({
      json: {
        reports: true,
        updated_at: new Date().toISOString(),
        checked_at: new Date().toISOString(),
        sync_wait: syncWait,
        control: { policy: true, allowed: true, four_eyes: false },
        inventory: { tools: [{ kind: 'docker', version: '27.3.1' }], items: [{ kind: 'docker', id: 'a'.repeat(64), name: 'paperless-webserver-1', image: 'paperless-ngx:2.13', state }] },
      },
    }),
  )
  await page.route('**/api/v1/devices/e2e-ws1/commands', (r) => {
    const sync = r.request().postDataJSON().type === 'sync'
    if (sync) syncWait = 30
    return r.fulfill({ status: 202, json: { id: sync ? 99002 : 99001, device_id: 'e2e-ws1', type: sync ? 'sync' : 'workload_action', status: 'pending' } })
  })
  await page.route(/\/api\/v1\/commands\/9900[12]$/, (r) => {
    const id = Number(r.request().url().split('/').pop())
    polls[id] = (polls[id] ?? 0) + 1
    const done = polls[id] >= 2
    if (done && id === 99001) state = 'exited'
    return r.fulfill({ json: { id, device_id: 'e2e-ws1', status: done ? 'ok' : 'sent', output: id === 99001 ? 'stop docker paperless-webserver-1\nstate: exited' : 'ok' } })
  })

  await page.goto('/app/devices/e2e-ws1?tab=workloads')
  const row = page.getByRole('row', { name: /paperless-webserver-1/ })
  await row.getByRole('button', { name: 'Herunterfahren: paperless-webserver-1' }).click()
  await page.getByRole('dialog').getByRole('button', { name: 'Herunterfahren' }).click()
  await expect(row.getByRole('status')).toHaveText('Herunterfahren wird ausgeführt …')
  await expect(row.getByRole('button', { name: 'Neu starten: paperless-webserver-1' })).toBeDisabled()
  await expect(page.getByText('Herunterfahren von paperless-webserver-1 ausgeführt, Zustand: exited')).toBeVisible()
  await expect(row.getByText('exited', { exact: true })).toBeVisible()
  await expect(row.getByRole('status')).toHaveCount(0)
  await expect(row.getByRole('button', { name: 'Starten: paperless-webserver-1' })).toBeEnabled()

  // refresh asks the device to sync, then waits out the cooldown
  await expect(page.getByText(/^Stand: /)).toBeVisible()
  await page.getByRole('button', { name: 'Aktualisieren', exact: true }).click()
  await expect(page.getByText('e2e-ws1 hat synchronisiert.')).toBeVisible()
  await expect(page.getByRole('button', { name: /^Aktualisieren \(\d+ s\)$/ })).toBeDisabled()
})

// picks the global default blueprint for a new firewall item by its text
// (other specs add blueprints, so never by position) and confirms its reach
async function newItemOnDefault(dialog: Locator, name: string) {
  await dialog.getByLabel('Firewall Element').selectOption('new')
  await dialog.getByLabel('Name des neuen Elements').fill(name)
  const bp = dialog.getByRole('combobox', { name: /^Blueprint/ })
  const def = bp.locator('option', { hasText: /^default \(Standard der ganzen Installation\): \d+ Geräte$/ })
  await expect(def).toHaveCount(1)
  await bp.selectOption((await def.getAttribute('value')) ?? '')
  await expect(dialog.getByText('Standard Blueprint der ganzen Installation', { exact: false })).toBeVisible()
  await dialog.getByLabel('Ich will die Regel auf allen Geräten dieses Blueprints verwalten.').check()
}

test('activity: a removal that would take more packages lists them and removes all after a confirmation', async ({ page }) => {
  await page.goto('/app/devices/e2e-srv1?tab=activity')
  const card = page.getByTestId('also-removes')
  await expect(card.getByText('evince wurde nicht entfernt: Der Paketmanager würde 2 weitere Pakete mit entfernen.')).toBeVisible()
  await expect(card.getByText('gnome-core')).toBeVisible()
  await card.getByRole('button', { name: 'Alle 3 Pakete entfernen' }).click()
  const dialog = page.getByRole('dialog', { name: 'evince und diese 2 Pakete entfernen?' })
  await expect(dialog.getByText('libgxps')).toBeVisible()
  await dialog.getByRole('button', { name: 'Alle 3 Pakete entfernen' }).click()
  await expect(page.getByText('An e2e-srv1 gesendet', { exact: false })).toBeVisible()
})

test('firewall tab: groups, system rules locked, discard asks twice for a risky rule, adopt', async ({ page }) => {
  await page.goto('/app/devices/e2e-ws1?tab=firewall')
  await expect(page.getByRole('heading', { name: 'Host Firewall' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Fremde Regeln 2' })).toBeVisible()
  const system = page.getByRole('table', { name: 'Systemregeln' })
  await expect(system.getByText('-A FORWARD -o docker0 -j ACCEPT')).toBeVisible()
  await expect(system.getByRole('button')).toHaveCount(0) // no action on a system rule

  // the filter narrows every group
  await page.getByLabel('Regeln filtern').fill('8080')
  await expect(page.getByRole('heading', { name: 'Fremde Regeln 1' })).toBeVisible()
  await page.getByLabel('Regeln filtern').fill('')

  // discard writes the remove list of a firewall item; a rule that may cut SSH needs the second confirmation
  await page.getByRole('button', { name: 'Verwerfen: ufw allow 22/tcp' }).click()
  const dialog = page.getByRole('dialog', { name: 'Regel verwerfen' })
  await expect(dialog.getByText('ufw allow 22/tcp', { exact: true })).toBeVisible()
  await expect(dialog.getByText('auch nach einem Neustart', { exact: false })).toBeVisible()
  await newItemOnDefault(dialog, `e2e remove ${Date.now()}`)
  await expect(dialog.getByRole('button', { name: 'Verwerfen' })).toBeDisabled()
  await dialog.getByLabel('Ich habe das Risiko verstanden', { exact: false }).check()
  await expect(dialog.getByRole('button', { name: 'Verwerfen' })).toBeEnabled()
  await dialog.getByRole('button', { name: 'Abbrechen' }).click()

  // adopt into a new item of the device blueprint
  await page.getByRole('button', { name: 'Übernehmen: ufw allow 8080/tcp' }).click()
  const adopt = page.getByRole('dialog', { name: 'Regel übernehmen' })
  await adopt.getByLabel('Firewall Element').selectOption('new')
  await adopt.getByLabel('Name des neuen Elements').fill('x')
  // the device runs on the global default: nothing preselected, a second confirmation
  await expect(adopt.getByRole('button', { name: 'Übernehmen' })).toBeDisabled()
  await newItemOnDefault(adopt, `e2e firewall ${Date.now()}`)
  await adopt.getByRole('button', { name: 'Übernehmen' }).click()
  await expect(page.getByText('Regel übernommen')).toBeVisible()
})

test('phone width: cut off tabs show a hint that scrolls them', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 800 })
  await page.goto('/app/devices/e2e-ws1')
  const more = page.getByRole('button', { name: 'Weitere Einträge rechts' }).first()
  await expect(more).toBeVisible()
  await more.click()
  await expect(page.getByRole('button', { name: 'Weitere Einträge links' }).first()).toBeVisible()
})

test('shell transcript: replay in a read only terminal, plain text, downloads', async ({ page }) => {
  await page.goto('/app/devices/e2e-ws1/shell/e2e-sh1')
  await expect(page.getByRole('heading', { name: 'Mitschnitt' })).toBeVisible()
  // the replay is an xterm with the canvas renderer
  await expect(page.locator('.xterm canvas').first()).toBeVisible()
  await expect.poll(async () => (await page.locator('.xterm').boundingBox())!.height).toBeLessThan(200) // sized to the content
  await page.getByRole('radio', { name: 'Nur Text' }).click()
  const text = page.locator('pre')
  await expect(text).toContainText('malte@pc ~> ls\nDocuments  a.txt  b.txt\nmalte@pc ~> exit')
  await expect(text).not.toContainText('(B')
  await expect(text).not.toContainText('⏎')
  const dl = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Rohdaten (.log)' }).click()
  expect((await dl).suggestedFilename()).toBe('shell-e2e-sh1.log')
  const dl2 = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Text (.txt)' }).click()
  expect((await dl2).suggestedFilename()).toBe('shell-e2e-sh1.txt')
})

test('wipe dialog: shows the erase method before confirming, unknown for older agents', async ({ page }) => {
  await page.goto('/app/devices/e2e-ws2')
  await page.getByRole('button', { name: 'Aktionen für e2e-ws2' }).click()
  await page.getByRole('menuitem', { name: 'Gerät löschen (Wipe)' }).click()
  const method = page.getByRole('dialog').getByTestId('wipe-method')
  await expect(method).toContainText('Nach bestem Bemühen (Dateien löschen)')
  await expect(method).toContainText('Nicht forensisch sicher.')
  await expect(method).toContainText('/dev/sda: ATA security frozen')
  await expect(page.getByRole('dialog').getByRole('button', { name: 'Gerät löschen (Wipe)' })).toBeDisabled()
  await page.getByRole('dialog').getByRole('button', { name: 'Abbrechen' }).click()

  await page.goto('/app/devices/e2e-ws1')
  await page.getByRole('button', { name: 'Aktionen für e2e-ws1' }).click()
  await page.getByRole('menuitem', { name: 'Gerät löschen (Wipe)' }).click()
  await expect(page.getByRole('dialog').getByTestId('wipe-method')).toContainText('Agent älter als 0.26')
})

test('agent update: offered only while the agent is behind, settings read only with the outdated devices', async ({ page }) => {
  await page.goto('/app/devices/e2e-ws2')
  await page.getByRole('button', { name: 'Aktionen für e2e-ws2' }).click()
  await page.getByRole('menuitem', { name: 'Agent auf 0.17.0 aktualisieren' }).click()
  await page.getByRole('dialog').getByRole('button', { name: 'Aktualisieren' }).click()
  await expect(page.getByText('Update angefordert').first()).toBeVisible()

  await page.goto('/app/devices/e2e-ws1')
  await page.getByRole('button', { name: 'Aktionen für e2e-ws1' }).click()
  await expect(page.getByRole('menuitem', { name: 'Nachricht senden' })).toBeVisible()
  await expect(page.getByRole('menuitem', { name: /Agent auf/ })).toHaveCount(0)
  await page.keyboard.press('Escape')

  // no approval, policy or block: the page shows the fleet and links to the devices behind
  await page.goto('/app/settings?s=agents')
  await expect(page.getByRole('button', { name: 'Freigeben' })).toHaveCount(0)
  await expect(page.getByText('Update Richtlinie')).toHaveCount(0)
  await page.getByRole('link', { name: 'Veraltete Geräte in der Geräteliste' }).click()
  const grid = page.getByRole('table', { name: 'Geräte' })
  await expect(grid.getByRole('link', { name: 'e2e-ws2' })).toBeVisible()
  await expect(grid.getByRole('link', { name: 'e2e-ws1' })).toHaveCount(0)
})

test('wiped device: status shown, actions reduced to retire and details', async ({ page }) => {
  await page.goto('/app/devices/e2e-wiped')
  await expect(page.getByText(/Gelöscht .*\(nvme-sanitize-crypto\)/)).toBeVisible()
  await expect(page.getByText('Dieses Gerät wurde gelöscht und nimmt keine Befehle mehr an.', { exact: false })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Jetzt synchronisieren' })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Remote Shell' })).toHaveCount(0)
  await page.getByRole('button', { name: 'Aktionen für e2e-wiped' }).click()
  const items = page.getByRole('menuitem')
  await expect(items).toHaveCount(2)
  await expect(page.getByRole('menuitem', { name: 'Gerät ausmustern' })).toBeVisible()
  await expect(page.getByRole('menuitem', { name: 'Gerätedetails bearbeiten' })).toBeVisible()
  await page.keyboard.press('Escape')
  // the server refuses commands, also those sent past the console
  const status = await page.evaluate(async () => {
    const csrf = (await (await fetch('/api/v1/me')).json()).csrf_token as string
    return (await fetch('/api/v1/devices/e2e-wiped/commands', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: '{"type":"sync"}' })).status
  })
  expect(status).toBe(409)
})

test('retire and delete a device', async ({ page }) => {
  await page.goto('/app/devices/e2e-srv1')
  await page.getByRole('button', { name: 'Aktionen für e2e-srv1' }).click()
  await page.getByRole('menuitem', { name: 'Gerät ausmustern' }).click()
  const retire = page.getByRole('dialog')
  await expect(retire.getByRole('button', { name: 'Ausmustern und Zertifikat widerrufen' })).toBeDisabled()
  await retire.getByLabel(/Hostnamen/).fill('e2e-srv1')
  await retire.getByRole('button', { name: 'Ausmustern und Zertifikat widerrufen' }).click()
  await expect(page.getByText('Gerät ausgemustert')).toBeVisible()
  await page.getByRole('button', { name: 'Gerät löschen' }).click()
  const dlg = page.getByRole('dialog')
  await expect(dlg.getByRole('button', { name: 'Gerät löschen' })).toBeDisabled()
  await dlg.getByLabel(/Hostnamen/).fill('e2e-srv1')
  await dlg.getByRole('button', { name: 'Gerät löschen' }).click()
  await expect(page).toHaveURL(/\/app\/devices$/)
  await expect(page.getByRole('table', { name: 'Geräte' }).getByRole('link', { name: 'e2e-srv1' })).toHaveCount(0)
})

test('add device: token, install command, revoke', async ({ page }) => {
  await page.goto('/app/devices')
  await page.getByRole('link', { name: 'Gerät hinzufügen' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Gerät hinzufügen' })).toBeVisible()
  const note = `e2e batch ${Date.now()}`
  await page.getByLabel('Notiz').fill(note)
  await page.getByRole('button', { name: 'Token erstellen' }).click()
  const token = page.getByLabel('Registrierungstoken', { exact: true })
  await expect(token).toContainText('lmt_')
  const value = (await token.textContent())?.trim() ?? ''
  await expect(page.locator('#tok-install')).toContainText(`LIMDM_TOKEN=${value}`)
  await expect(page.locator('#tok-conf')).toContainText(`token = "${value}"`)
  const row = page.getByRole('row', { name: new RegExp(note) })
  await row.getByRole('button', { name: 'Token widerrufen' }).click()
  await page.getByRole('dialog').getByRole('button', { name: 'Token widerrufen' }).click()
  await expect(page.getByText('Token widerrufen', { exact: true }).first()).toBeVisible()
  await expect(page.getByRole('row', { name: new RegExp(note) })).toHaveCount(0)
})
