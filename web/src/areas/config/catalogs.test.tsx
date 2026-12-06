import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, renderHook, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ApiError } from '../../api/client'
import { setPrefs } from '../../lib/prefs'
import { deleteCatalog, saveCatalog, useRefresh } from './api'
import { AddApp, CatalogPick, reloadOnConflict, toCatalogInput, uninstallOnDelete, useNames } from './catalogs'

vi.mock('@tanstack/react-router', async (orig) => ({ ...(await orig<object>()), useNavigate: () => vi.fn() }))

setPrefs({ locale: 'en' })
afterEach(() => vi.restoreAllMocks())

const me = { permissions: ['admin'], scope_tags: [], scope_groups: [], tenant: null, super: true, multi_tenant: false, four_eyes: false }
const cat = (id: number, name: string, tenant_id = 1, shared = false) => ({ id, name, tenant_id, shared, description: '', entries: [], targets: {}, updated_at: '2026-12-01T10:00:00.123456Z' })

function wrap(children: ReactNode, cats = [cat(1, 'Alpha'), cat(2, 'Beta')]) {
  const qc = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } })
  qc.setQueryData(['me'], me)
  qc.setQueryData(['config', 'software', 'catalogs'], cats)
  return render(<QueryClientProvider client={qc}>{children}</QueryClientProvider>)
}

describe('catalog editor', () => {
  it('adds an app on the button only, not when the select changes (arrow keys)', () => {
    const onAdd = vi.fn()
    render(<AddApp offer={[{ id: 'gimp', name: 'GIMP' }, { id: 'vlc', name: 'VLC' }]} onAdd={onAdd} />)
    const add = screen.getByRole('button', { name: /Add app/ }) as HTMLButtonElement
    expect(add.disabled).toBe(true)
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'gimp' } })
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'vlc' } })
    expect(onAdd).not.toHaveBeenCalled()
    fireEvent.click(add)
    expect(onAdd).toHaveBeenCalledExactlyOnceWith('vlc')
  })

  it('saves and deletes with If-Match; a newer version answers 412', async () => {
    const seen: Request[] = []
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      seen.push(input as Request)
      return new Response('{"error":"catalog changed, reload"}', { status: 412, headers: { 'Content-Type': 'application/json' } })
    })
    const err = await saveCatalog({ id: 3, etag: '"abc"', c: toCatalogInput(cat(3, 'Design')) }).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(412)
    await deleteCatalog({ id: 3, etag: '"abc"' }).catch(() => undefined)
    expect(seen.map((r) => [r.method, r.headers.get('If-Match')])).toEqual([
      ['PUT', '"abc"'],
      ['DELETE', '"abc"'],
    ])
  })
})

describe('catalog delete', () => {
  it('names the Required apps whose uninstall script runs', () => {
    const apps: Record<string, { name: string; sources: { uninstall?: unknown }[] }> = {
      tool: { name: 'Tool', sources: [{ uninstall: { body: '#!/bin/sh\n' } }] },
      gimp: { name: 'GIMP', sources: [{}] },
      vpn: { name: 'VPN', sources: [{ uninstall: { body: '#!/bin/sh\n' } }] },
    }
    const names = uninstallOnDelete(
      [
        { app: 'tool', mode: 'required' },
        { app: 'gimp', mode: 'required' },
        { app: 'vpn', mode: 'available' },
      ],
      (id) => apps[id],
    )
    expect(names).toEqual(['Tool'])
  })
})

describe('catalog conflict', () => {
  it('loads the catalogs again on a 412 only, so Discard adopts the new version', () => {
    const qc = new QueryClient()
    qc.setQueryData(['config', 'software', 'catalogs'], [cat(1, 'Alpha')])
    const stale = () => qc.getQueryState(['config', 'software', 'catalogs'])?.isInvalidated
    expect(reloadOnConflict(qc, new ApiError(500, { title: 'x' }, null))).toBe(false)
    expect(stale()).toBe(false)
    expect(reloadOnConflict(qc, new ApiError(412, { title: 'catalog changed, reload' }, null))).toBe(true)
    expect(stale()).toBe(true)
  })
})

describe('catalog choice', () => {
  it('offers only catalogs that reach the device and says so when none does', () => {
    wrap(<CatalogPick open title="Pick" tenant={1} reach={[2]} onClose={() => {}} onPick={() => {}} />)
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['Choose a catalog', 'Beta'])
  })
  it('names the missing reach instead of missing rights', () => {
    wrap(<CatalogPick open title="Pick" tenant={1} reach={[]} onClose={() => {}} onPick={() => {}} />)
    expect(screen.getByText(/No catalog you may edit reaches this device/)).toBeTruthy()
  })
})

describe('catalog queries', () => {
  const client = () => {
    const qc = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } })
    return { qc, wrapper: ({ children }: { children: ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider> }
  }
  it('loads the whole device list only for host names', async () => {
    const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response('{"items":[]}', { status: 200, headers: { 'Content-Type': 'application/json' } }))
    const devices = () => fetch.mock.calls.filter(([r]) => (r as Request).url.includes('/api/v1/devices')).length
    renderHook(() => useNames(false), { wrapper: client().wrapper })
    await new Promise((r) => setTimeout(r, 10))
    expect(devices()).toBe(0)
    renderHook(() => useNames(true), { wrapper: client().wrapper })
    await new Promise((r) => setTimeout(r, 10))
    expect(devices()).toBe(1)
  })
  it('refreshes the devices and the inbox after a catalog change', async () => {
    const { qc, wrapper } = client()
    const inv = vi.spyOn(qc, 'invalidateQueries').mockResolvedValue()
    const { result } = renderHook(() => useRefresh(), { wrapper })
    await result.current()
    expect(inv.mock.calls.map(([f]) => f?.queryKey)).toEqual([['config'], ['approvals'], ['devices']])
  })
})
