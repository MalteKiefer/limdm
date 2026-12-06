import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { Wizard } from '../../components/layout'
import { t } from '../../i18n'
import { setPrefs } from '../../lib/prefs'
import { toForm } from './software'
import { leaveBlocks, libraryFirst, SoftwareWizard } from './softwarewizard'
import { refuseKey } from './swlogic'
import { ApiError } from '../../api/client'

const search = vi.hoisted(() => ({ value: {} as Record<string, string> }))
const nav = vi.hoisted(() => vi.fn())
const blocker = vi.hoisted(() => ({ value: { status: 'idle' } as Record<string, unknown>, opts: undefined as unknown }))
vi.mock('@tanstack/react-router', async (orig) => ({
  ...(await orig<object>()),
  useNavigate: () => nav,
  useSearch: () => search.value,
  useBlocker: (opts: unknown) => {
    blocker.opts = opts
    return blocker.value
  },
  Link: ({ children, params, search, className }: { children: ReactNode; params?: { id?: string }; search?: object; className?: string }) => (
    <a href={params?.id ? `#${params.id}` : '#'} data-search={search ? JSON.stringify(search) : undefined} className={className}>
      {children}
    </a>
  ),
}))

type Route = (url: string, method: string, body: string) => Response | undefined
const json = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status, headers: { 'Content-Type': 'application/json' } })
const previewBody = { root_risk: false, needs_approval: false, families: [], targets: 0, targets_without_scripts: 0, agent_too_old: 0 }
let route: Route = () => undefined

setPrefs({ locale: 'en' })
beforeEach(() => {
  sessionStorage.clear()
  search.value = {}
  nav.mockReset()
  blocker.value = { status: 'idle' }
  route = () => undefined
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const r = input as Request
    const body = r.method === 'GET' ? '' : await r.clone().text()
    return route(r.url, r.method, body) ?? (r.url.includes('/preview') ? json({ ...previewBody, root_risk: true, needs_approval: true }) : json({ items: [], config: {} }))
  })
})
afterEach(() => vi.restoreAllMocks())

const admin = { role: 'software', permissions: ['read'], scope_tags: [], scope_groups: [], tenant: { id: 2, name: 'B' }, super: false, multi_tenant: true, four_eyes: false }
const cat = { id: 7, name: 'Office', tenant_id: 2, shared: false, description: '', entries: [], targets: { all_devices: true }, updated_at: '2026-12-01T10:00:00Z' }

function wrap(children: ReactNode, me: object = admin, cats: object[] = [cat]) {
  const qc = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } })
  qc.setQueryData(['me'], me)
  qc.setQueryData(['config', 'software', 'catalogs'], cats)
  return render(<QueryClientProvider client={qc}>{children}</QueryClientProvider>)
}

const upload = { sha256: 'a'.repeat(64), kind: 'deb', arch: 'x86_64', size: 10, families: ['debian'] }
const draft = (card: string, form: object, entries: object[] = []) => sessionStorage.setItem('limdm.sw.draft', JSON.stringify({ card, hooks: false, entries, form: { ...toForm(), ...form } }))
const zoom = { id: 'zoom', name: 'Zoom', flatpak: 'us.zoom.Zoom' }
const next = () => fireEvent.click(screen.getByRole('button', { name: 'Next' }))
const pills = () => within(screen.getByRole('navigation', { name: /steps/i })).getAllByRole('listitem')

describe('wizard', () => {
  it('keeps Next clickable with onInvalid, says why and jumps back to finished steps', () => {
    const onInvalid = vi.fn()
    const onJump = vi.fn()
    render(<Wizard step={1} onStep={() => {}} onFinish={() => {}} onJump={onJump} onInvalid={onInvalid} error="Name is missing" steps={[{ id: 'a', title: 'One', content: 'x' }, { id: 'b', title: 'Two', content: 'y', valid: false }, { id: 'c', title: 'Three', content: 'z' }]} />)
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(onInvalid).toHaveBeenCalledOnce()
    expect(screen.getByRole('alert').textContent).toBe('Name is missing')
    fireEvent.click(screen.getByRole('button', { name: /One/ }))
    expect(onJump).toHaveBeenCalledWith(0)
    expect(screen.queryByRole('button', { name: /Three/ })).toBeNull()
  })
})

describe('add software stepper', () => {
  it('clamps a deep link to the first invalid step', () => {
    search.value = { card: 'upload', step: 'review' }
    wrap(<SoftwareWizard />)
    expect(screen.getByRole('heading', { name: 'Where does it come from?' })).toBeTruthy()
  })
  it('disables On request for an upload, drops the per option note and lists only editable catalogs', () => {
    draft('upload', { id: 'tool', name: 'Tool', uploads: [upload] })
    search.value = { step: 'targets' }
    wrap(<SoftwareWizard />)
    expect(screen.getByRole('heading', { name: 'Who gets it?' })).toBeTruthy()
    const request = screen.getByRole('option', { name: /On request/ }) as HTMLOptionElement
    expect(request.disabled).toBe(true)
    expect(request.textContent).toContain('Not possible for software with scripts')
    expect(screen.getByRole('option', { name: /Available/ }).textContent).not.toContain('allow scripts')
  })
  it('never stores scripts in the browser', () => {
    wrap(<SoftwareWizard />)
    fireEvent.click(screen.getByRole('radio', { name: /Custom install with a script/ }))
    const stored = sessionStorage.getItem('limdm.sw.draft')!
    expect(JSON.parse(stored).card).toBe('script')
    expect(stored).not.toContain('#!/bin/sh')
  })

  // F2
  it('shows readers the review read only, without the stepper buttons', () => {
    const auditor = { ...admin, role: 'auditor', permissions: ['read', 'audit'] }
    const app = { ...zoom, tenant_id: 2, summary: '', sources: [{ kind: 'flatpak', flatpak: 'us.zoom.Zoom' }], catalogs: [{ id: 7, mode: 'available' }] }
    wrap(<SoftwareWizard app={app as never} />, auditor)
    expect(screen.getByText('Read only: you may not change this software.')).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'Check and save' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Next|Save|Submit/ })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Change' })).toBeNull()
  })
  // H1: a global software manager writes tenant 1 only and never shared catalogs or apps
  it('keeps a global software manager out of shared and other tenant rows', () => {
    const globalSw = { ...admin, tenant: null, multi_tenant: true }
    const cats = [
      { ...cat, id: 1, name: 'Standard', tenant_id: 1, shared: true },
      { ...cat, id: 2, name: 'Tenant one', tenant_id: 1 },
      { ...cat, id: 3, name: 'Tenant two', tenant_id: 2 },
    ]
    const app = (p: object) => ({ ...zoom, tenant_id: 1, summary: '', sources: [{ kind: 'flatpak', flatpak: 'us.zoom.Zoom' }], ...p })
    for (const a of [app({ shared: true }), app({ tenant_id: 2 })]) {
      const { unmount } = wrap(<SoftwareWizard app={a as never} />, globalSw, cats)
      expect(screen.getByText('Read only: you may not change this software.')).toBeTruthy()
      unmount()
    }
    draft('flathub', zoom)
    search.value = { step: 'targets' }
    const { unmount } = wrap(<SoftwareWizard />, globalSw, cats)
    expect(screen.getByRole('combobox', { name: /Tenant one/ })).toBeTruthy()
    expect(screen.queryByRole('combobox', { name: /Standard/ })).toBeNull()
    expect(screen.queryByRole('combobox', { name: /Tenant two/ })).toBeNull()
    unmount()
    // a global admin still writes the shared ones
    wrap(<SoftwareWizard />, { ...globalSw, role: 'admin', permissions: ['read', 'admin'] }, cats)
    expect(screen.getByRole('combobox', { name: /Standard/ })).toBeTruthy()
  })
  it('shows another tenant app read only to a software manager', () => {
    const app = { ...zoom, tenant_id: 3, summary: '', sources: [{ kind: 'flatpak', flatpak: 'us.zoom.Zoom' }] }
    wrap(<SoftwareWizard app={app as never} />)
    expect(screen.queryByRole('button', { name: /Next|Save/ })).toBeNull()
  })

  // F3, F15
  it('lists the preview errors on review in plain words with a Change link and blocks the save', async () => {
    draft('flathub', zoom, [{ catalog_id: 7, mode: 'available' }])
    search.value = { step: 'review' }
    route = (url) => (url.includes('/preview') ? json({ ...previewBody, targets: 3, errors: { 'app.sources.0.flatpak': 'Flathub has no app us.zoom.Zoom.' } }) : undefined)
    wrap(<SoftwareWizard />)
    const box = await screen.findByRole('region', { name: 'This still needs a change' })
    expect(within(box).getByText('Flathub has no app us.zoom.Zoom.')).toBeTruthy()
    expect(screen.getByText('Zoom reaches 3 devices.')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(screen.getByRole('alert').textContent).toContain('The check found problems')
    fireEvent.click(within(box).getByRole('button', { name: 'Change' }))
    expect(screen.getByRole('heading', { name: 'Where does it come from?' })).toBeTruthy()
  })
  it('points a whole app error at the step the server names first', async () => {
    draft('flathub', zoom)
    route = (url) => (url.includes('/preview') ? json({ ...previewBody, first_invalid_step: 'name', errors: { app: 'app zoom: invalid Flatpak ID' } }) : undefined)
    wrap(<SoftwareWizard />)
    next()
    next()
    next()
    const box = await screen.findByRole('region', { name: 'This still needs a change' })
    fireEvent.click(within(box).getByRole('button', { name: 'Change' }))
    expect(screen.getByRole('heading', { name: 'Where does it come from?' })).toBeTruthy()
  })
  it('says after approval and no device yet in the review sentence', async () => {
    draft('upload', { id: 'tool', name: 'Tool', uploads: [upload] }, [{ catalog_id: 7, mode: 'required' }])
    search.value = { step: 'review' }
    route = (url) => (url.includes('/preview') ? json({ ...previewBody, root_risk: true, needs_approval: true, targets: 2 }) : undefined)
    const { unmount } = wrap(<SoftwareWizard />)
    expect(await screen.findByText('Tool reaches 2 devices after approval.')).toBeTruthy()
    unmount()
    route = (url) => (url.includes('/preview') ? json({ ...previewBody, targets: 0 }) : undefined)
    wrap(<SoftwareWizard />)
    expect(await screen.findByText('No device is reached yet.')).toBeTruthy()
  })
  // M4: the sentence counts reached devices; the skip lines say who skips it
  it('names reached devices and the ones that skip it', async () => {
    draft('upload', { id: 'tool', name: 'Tool', uploads: [upload] }, [{ catalog_id: 7, mode: 'required' }])
    search.value = { step: 'review' }
    route = (url) => (url.includes('/preview') ? json({ ...previewBody, root_risk: true, targets: 1, targets_without_scripts: 1, agent_too_old: 2 }) : undefined)
    wrap(<SoftwareWizard />)
    expect(await screen.findByText('Tool reaches 1 device.')).toBeTruthy()
    expect(screen.getByText('1 device does not allow scripts and skips the software.')).toBeTruthy()
    expect(screen.getByText('2 devices skip the software: their agent is older than 0.49.')).toBeTruthy()
  })

  // F4
  it('does not bounce back after a quick Next, only a deep link is clamped', async () => {
    draft('flathub', zoom)
    route = (url) => (url.includes('/preview') ? json({ ...previewBody, first_invalid_step: 'source' }) : undefined)
    wrap(<SoftwareWizard />)
    next()
    next()
    expect(screen.getByRole('heading', { name: 'Who gets it?' })).toBeTruthy()
    await waitFor(() => expect((globalThis.fetch as unknown as { mock: { calls: unknown[] } }).mock.calls.length).toBeGreaterThan(0))
    await act(() => new Promise((r) => setTimeout(r, 20)))
    expect(screen.getByRole('heading', { name: 'Who gets it?' })).toBeTruthy()
  })
  it('clamps a deep link to the server first invalid step', async () => {
    draft('flathub', zoom)
    search.value = { step: 'targets' }
    route = (url) => (url.includes('/preview') ? json({ ...previewBody, first_invalid_step: 'source' }) : undefined)
    wrap(<SoftwareWizard />)
    expect(await screen.findByRole('heading', { name: 'Where does it come from?' })).toBeTruthy()
  })

  // F5, F11, F22
  it('puts library apps first with a link and writes the step of a chosen app into the URL', async () => {
    route = (url) => {
      if (url.includes('/flathub/search'))
        return json([
          { id: 'org.gimp.GIMP', name: 'GIMP', summary: 'Images' },
          { id: 'us.zoom.Zoom', name: 'Zoom', summary: 'Calls' },
        ])
      if (url.includes('/software/catalog')) return json({ items: [{ id: 'zoom', name: 'Zoom', sources: [{ kind: 'flatpak', flatpak: 'us.zoom.Zoom' }] }] })
      return undefined
    }
    wrap(<SoftwareWizard />)
    fireEvent.change(screen.getByLabelText('Search Flathub'), { target: { value: 'zo' } })
    fireEvent.submit(screen.getByLabelText('Search Flathub').closest('form')!)
    const link = await screen.findByRole('link', { name: 'Change who gets it' })
    expect(link.getAttribute('href')).toBe('#zoom')
    // M6: the stepper on the targets step, not the technical editor
    expect(JSON.parse(link.getAttribute('data-search')!)).toEqual({ wizard: '1', step: 'targets' })
    await waitFor(() => expect(screen.getByText('Zoom is already in your library.')).toBeTruthy())
    const items = screen.getAllByRole('listitem').filter((li) => li.closest('ul')?.className.includes('overflow-y-auto'))
    expect(items[0].textContent).toContain('Zoom')
    fireEvent.click(screen.getByRole('button', { name: 'Choose GIMP' }))
    await waitFor(() => expect(nav).toHaveBeenCalled())
    const arg = nav.mock.calls.at(-1)![0] as { search: (s: object) => { step: string; card: string } }
    expect(arg.search({})).toEqual({ step: 'source', card: 'flathub' })
  })
  it('marks server flagged hits too', () => {
    expect(libraryFirst([{ id: 'a', name: 'A' }, { id: 'b', name: 'B', in_catalog: true, app_id: 'bee' }], [])).toEqual([
      { id: 'b', name: 'B', in_catalog: true, app_id: 'bee' },
      { id: 'a', name: 'A', in_catalog: false, app_id: undefined },
    ])
  })
  it('offers the existing app on a 409 in the short flow', async () => {
    draft('flathub', zoom, [{ catalog_id: 7, mode: 'available' }])
    search.value = { step: 'review' }
    route = (url, method) => (url.endsWith('/software/installers') && method === 'POST' ? json({ error: 'an app with this ID exists' }, 409) : url.includes('/preview') ? json(previewBody) : url.endsWith('/software/catalog') ? json({ items: [{ id: 'zoom', name: 'Zoom' }] }) : undefined)
    wrap(<SoftwareWizard />)
    await act(() => new Promise((r) => setTimeout(r, 20)))
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    const open = await screen.findByRole('link', { name: 'Open the existing app' })
    expect(open.getAttribute('href')).toBe('#zoom')
  })
  // M7
  it('takes a package ID conflict back to the editable ID field', async () => {
    draft('package', { id: 'fx', name: 'Firefox', packages: { debian: 'firefox' } }, [{ catalog_id: 7, mode: 'available' }])
    search.value = { step: 'review' }
    route = (url, method) => (url.endsWith('/software/installers') && method === 'POST' ? json({ error: 'an app with this ID exists' }, 409) : url.includes('/preview') ? json(previewBody) : url.endsWith('/software/catalog') ? json({ items: [{ id: 'fx', name: 'Firefox' }] }) : undefined)
    wrap(<SoftwareWizard />)
    await act(() => new Promise((r) => setTimeout(r, 20)))
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('heading', { name: 'Where does it come from?' })).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Open the existing app' }).getAttribute('href')).toBe('#fx')
    const id = screen.getByLabelText(/^ID/) as HTMLInputElement
    expect(id.readOnly).toBe(false)
    expect(id.getAttribute('aria-invalid')).toBe('true')
    expect(id.closest('details')!.open).toBe(true)
    expect(screen.getByText('Another app already uses this ID. Enter a different ID or open the existing app.')).toBeTruthy()
    fireEvent.change(id, { target: { value: 'fx-esr' } })
    expect(screen.queryByText('Another app already uses this ID. Enter a different ID or open the existing app.')).toBeNull()
    // R3 novice 2: the conflict banner and its link go with the old ID
    expect(screen.queryByRole('link', { name: 'Open the existing app' })).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
  })
  // R3 novice 3: an app of another tenant the session cannot open gets no link, only the hint at the ID field
  it('offers no link to an existing app outside the app list', async () => {
    draft('package', { id: 'fx', name: 'Firefox', packages: { debian: 'firefox' } }, [{ catalog_id: 7, mode: 'available' }])
    search.value = { step: 'review' }
    route = (url, method) => (url.endsWith('/software/installers') && method === 'POST' ? json({ error: 'an app with this ID exists' }, 409) : url.includes('/preview') ? json(previewBody) : undefined)
    wrap(<SoftwareWizard />)
    await act(() => new Promise((r) => setTimeout(r, 20)))
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('heading', { name: 'Where does it come from?' })).toBeTruthy()
    expect(screen.getByRole('alert')).toBeTruthy()
    expect(screen.queryByRole('link', { name: 'Open the existing app' })).toBeNull()
    expect(screen.getByText('Another app already uses this ID. Enter a different ID or open the existing app.')).toBeTruthy()
  })
  // R2-M5 and R3 novice 5: the preview names a taken ID before Save; Change opens the ID field with the reason
  it('shows the preview ID conflict at the ID field after Change', async () => {
    draft('package', { id: 'fx', name: 'Firefox', packages: { debian: 'firefox' } }, [{ catalog_id: 7, mode: 'available' }])
    search.value = { step: 'review' }
    route = (url) => (url.includes('/preview') ? json({ ...previewBody, first_invalid_step: 'name', errors: { 'app.id': 'An app with this ID exists already.' } }) : undefined)
    wrap(<SoftwareWizard />)
    const box = await screen.findByRole('region', { name: 'This still needs a change' })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(screen.getByRole('alert').textContent).toContain('The check found problems')
    fireEvent.click(within(box).getByRole('button', { name: 'Change' }))
    expect(screen.getByRole('heading', { name: 'Where does it come from?' })).toBeTruthy()
    const id = screen.getByLabelText(/^ID/) as HTMLInputElement
    expect(id.getAttribute('aria-invalid')).toBe('true')
    expect(id.closest('details')!.open).toBe(true)
    expect(screen.getByText('An app with this ID exists already.')).toBeTruthy()
  })

  // F8
  it('says where the app appears after approval', async () => {
    draft('upload', { id: 'tool', name: 'Tool', uploads: [upload] }, [{ catalog_id: 7, mode: 'available' }])
    search.value = { step: 'review' }
    route = (url, method) => (url.endsWith('/software/installers') && method === 'POST' ? json({ app: 'tool', applied: false, approval_id: 5 }) : undefined)
    wrap(<SoftwareWizard />)
    await act(() => new Promise((r) => setTimeout(r, 20)))
    fireEvent.click(screen.getByRole('button', { name: 'Submit for approval' }))
    expect(await screen.findByText(/It appears under Apps once approved\./)).toBeTruthy()
  })

  // F9, F10
  it('names the search and the cards in plain words and shows only What before a card', () => {
    wrap(<SoftwareWizard />)
    expect((screen.getByLabelText('Search Flathub') as HTMLInputElement).placeholder).toBe('for example Zoom')
    expect(screen.getByRole('group', { name: 'Or choose where it comes from' })).toBeTruthy()
    expect(pills().map((li) => li.textContent)).toEqual(['1 What'])
    fireEvent.click(screen.getByRole('radio', { name: /App from Flathub/ }))
    expect(pills().length).toBe(4)
  })

  // F12, F19, F20, F21, F22
  it('opens the guide in a new tab, explains refusals and offers resume only after network errors', async () => {
    draft('upload', { id: 'tool', name: 'Tool', uploads: [{ ...upload, pkgname: 'tool' }] })
    search.value = { step: 'source' }
    let fail: 'windows' | 'net' = 'windows'
    route = (url, method) => {
      if (url.endsWith('/packages/uploads') && method === 'POST') {
        if (fail === 'net') throw new TypeError('Failed to fetch')
        return json({ error: 'not a package', code: 'windows' }, 400)
      }
      return undefined
    }
    wrap(<SoftwareWizard />)
    const guide = screen.getByRole('link', { name: 'Guide' })
    expect(guide.getAttribute('target')).toBe('_blank')
    expect(guide.getAttribute('rel')).toBe('noopener')
    expect(screen.getByRole('button', { name: 'Remove file tool' })).toBeTruthy()
    const drop = document.getElementById('sw-uploads')!
    expect(drop.className).toContain('focus-within:outline-2')
    const input = drop.querySelector('input[type=file]')!
    fireEvent.change(input, { target: { files: [new File(['MZ'], 'setup.exe')] } })
    const refusal = await screen.findByText(/This is a Windows file/)
    expect(refusal.textContent).not.toContain('Choose the same file again')
    fail = 'net'
    fireEvent.change(input, { target: { files: [new File(['x'], 'other.deb')] } })
    expect(await screen.findByText(/Choose the same file again to resume/)).toBeTruthy()
  })

  // F13, F14
  // R3 novice 6: the review column counts the fleet, not the reached devices
  it('heads the family table of the review with devices in fleet', async () => {
    draft('package', { id: 'fx', name: 'Firefox', packages: { debian: 'firefox' } }, [{ catalog_id: 7, mode: 'available' }])
    search.value = { step: 'review' }
    route = (url) => (url.includes('/preview') ? json({ ...previewBody, targets: 1, families: [{ family: 'debian', devices: 3, offered: true }] }) : undefined)
    wrap(<SoftwareWizard />)
    expect(await screen.findByRole('columnheader', { name: 'Devices in fleet' })).toBeTruthy()
  })
  it('shows the families of the fleet and hides the rest under Show all families', async () => {
    // M8: the source step asks for the preview itself, without entries and without passing targets first
    draft('package', { id: 'fx', name: 'Firefox', packages: { debian: 'firefox-esr', fedora: 'firefox' } })
    search.value = { step: 'source' }
    route = (url) => (url.includes('/preview') ? json({ ...previewBody, families: [{ family: 'debian', devices: 3, offered: true }] }) : undefined)
    wrap(<SoftwareWizard />)
    const debian = await screen.findByLabelText(/Debian and Ubuntu, 3 devices/)
    expect(debian.closest('details')).toBeNull()
    const all = screen.getByText('Show all families').closest('details')!
    expect(within(all).getByLabelText(/Fedora/)).toBeTruthy()
    fireEvent.click(screen.getByRole('checkbox', { name: 'Same name everywhere' }))
    expect(screen.getByText(/for example Debian: firefox-esr/)).toBeTruthy()
  })

  // F16, F22, F23
  it('explains jargon in plain words and marks the invalid field', () => {
    search.value = { card: 'flathub', step: 'source' }
    wrap(<SoftwareWizard />)
    expect(screen.getByText(/The address of the app on Flathub/)).toBeTruthy()
    next()
    expect(screen.getByLabelText(/Flatpak ID/).getAttribute('aria-invalid')).toBe('true')
    expect(screen.getAllByText('The Flatpak ID is missing. Search the app in Flathub above.').length).toBe(2)
  })
  it('explains the exit code and the interpreter and names hooks and variables for screen readers', () => {
    draft('script', { id: 'tool', name: 'Tool', params: [{ name: 'VERSION', value: '1' }] })
    search.value = { step: 'source' }
    wrap(<SoftwareWizard />)
    expect(screen.getByText(/the program that runs the script \(the interpreter\)/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: /Add Check whether installed/ }))
    expect(screen.getByText(/Exit code: the number a script ends with/)).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Remove Check whether installed (exit code 0 means installed)' })).toBeTruthy()
  })

  // F18
  it('asks before leaving with changes and lets step changes pass', () => {
    expect(leaveBlocks(() => true)({ current: { pathname: '/config/software/new' }, next: { pathname: '/config/software/new' } })).toBe(false)
    expect(leaveBlocks(() => true)({ current: { pathname: '/config/software/new' }, next: { pathname: '/config' } })).toBe(true)
    expect(leaveBlocks(() => false)({ current: { pathname: '/config/software/new' }, next: { pathname: '/config' } })).toBe(false)
    const proceed = vi.fn()
    blocker.value = { status: 'blocked', proceed, reset: vi.fn() }
    sessionStorage.setItem('limdm.sw.draft', '{}')
    wrap(<SoftwareWizard />)
    const dialog = screen.getByRole('dialog', { name: 'Leave without saving?' })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Leave' }))
    expect(proceed).toHaveBeenCalledOnce()
    expect(sessionStorage.getItem('limdm.sw.draft')).toBeNull()
  })

  // F27
  it('offers a new catalog when none is editable and announces the review summary', async () => {
    draft('flathub', zoom)
    search.value = { step: 'targets' }
    wrap(<SoftwareWizard />, admin, [])
    expect(screen.getByRole('link', { name: 'New catalog' })).toBeTruthy()
    next()
    expect(await screen.findByText('Nobody gets this yet. You can assign it later under Apps.')).toBeTruthy()
    expect(screen.getByText('Nobody gets this yet. You can assign it later under Apps.').closest('ul')!.getAttribute('aria-live')).toBe('polite')
  })
})

describe('software wording', () => {
  // F17, F20, F27
  it('maps refusal codes and keeps the agreed German terms', () => {
    expect(refuseKey(new ApiError(400, { code: 'agent_conflict' } as never, null))).toBe('config.sw.refuse.agent_conflict')
    expect(refuseKey(new ApiError(400, { code: 'other' } as never, null))).toBeUndefined()
    expect(refuseKey(new TypeError('x'))).toBeUndefined()
    setPrefs({ locale: 'de' })
    try {
      expect(t('config.sw.step.hooks')).toBe('Zusätzliche Anweisungen')
      expect(t('config.sw.hooksTitle')).toBe('Zusätzliche Anweisungen (optional)')
      expect(t('config.sw.step.source')).toBe('Quelle')
      expect(t('config.sw.singleApply')).toContain('Risiko eines einzelnen Admins')
      expect(t('config.sw.doneSingle')).toContain('Auditprotokoll')
      expect(t('config.sw.itTask')).toContain('Freigabe')
      expect(t('config.sw.familyN', { family: 'Fedora', count: 2 })).toBe('Fedora, 2 Geräte')
    } finally {
      setPrefs({ locale: 'en' })
    }
  })
})
