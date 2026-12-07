import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { setPrefs } from '../../lib/prefs'
import { filterEntries, ImportResults, loc, PolicyLibraryTab, UpstreamPanel } from './policylib'

vi.mock('@tanstack/react-router', async (orig) => ({
  ...(await orig<object>()),
  Link: ({ children, params, search, className }: { children: ReactNode; params?: { id?: string }; search?: object; className?: string }) => (
    <a href={params?.id ? `#${params.id}` : '#'} data-search={search ? JSON.stringify(search) : undefined} className={className}>
      {children}
    </a>
  ),
}))

setPrefs({ locale: 'en' })
afterEach(() => vi.restoreAllMocks())

const admin = { role: 'admin', permissions: ['read', 'audit', 'admin'], scope_tags: [], scope_groups: [], tenant: null, super: true, multi_tenant: true, four_eyes: false }
const reader = { ...admin, role: 'auditor', permissions: ['read', 'audit'] }
const policy = (id: string, extra: object = {}) => ({ id, version: 2, type: 'com.limdm.agent', name: { en: `Name ${id}`, de: `Name DE ${id}` }, description: { en: 'Text' }, refs: {}, tags: [], payload: {}, status: 'available', forked: false, update_available: false, shared: false, ...extra })
const catalog = {
  bundle: { version: 4, generated: '2026-12-01', sha256: 'ab', source: 'upload', fetched_at: '2026-12-01T10:00:00Z' },
  fetch_enabled: false,
  key_missing: false,
  repo: 'owner/limdm-policies',
  policies: [policy('a', { refs: { cis: ['1.1'] } }), policy('b', { refs: { bsi: ['SYS.2.3.A1'] }, status: 'imported', local_id: 9, imported_version: 2 }), policy('c', { status: 'forked', local_id: 11, imported_version: 1, forked: true, update_available: true })],
  packs: [],
}

function wrap(children: ReactNode, me: object = admin) {
  const qc = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } })
  qc.setQueryData(['me'], me)
  qc.setQueryData(['config', 'policy-library'], catalog)
  qc.setQueryData(['config', 'types', 'en'], [])
  return render(<QueryClientProvider client={qc}>{children}</QueryClientProvider>)
}

describe('policy library', () => {
  it('shows names in the console language with English as fallback', () => {
    expect(loc({ en: 'Lock', de: 'Sperre' }, 'de')).toBe('Sperre')
    expect(loc({ en: 'Lock' }, 'fr')).toBe('Lock')
  })

  it('filters by framework, status and text; a type filter leaves out packs', () => {
    const list = catalog.policies as Parameters<typeof filterEntries>[0]
    expect(filterEntries(list, { fw: 'cis' }).map((p) => p.id)).toEqual(['a'])
    expect(filterEntries(list, { fw: 'bsi' }).map((p) => p.id)).toEqual(['b'])
    expect(filterEntries(list, { status: 'forked' }).map((p) => p.id)).toEqual(['c'])
    expect(filterEntries(list, { q: 'sys.2.3' }).map((p) => p.id)).toEqual(['b'])
    expect(filterEntries([{ id: 'pack', name: { en: 'Pack' } }], { type: 'com.limdm.agent' })).toEqual([])
  })

  it('warns when fetching is off and offers the upload only to global admins', () => {
    wrap(<PolicyLibraryTab f={{}} set={() => {}} />)
    expect(screen.getByText(/Hourly fetching is off/)).toBeTruthy()
    expect(screen.getByRole('button', { name: /Upload bundle/ })).toBeTruthy()
    expect(screen.getByText('Name a')).toBeTruthy()
  })

  it('shows no buttons to read only users', () => {
    wrap(<PolicyLibraryTab f={{}} set={() => {}} />, reader)
    expect(screen.queryByRole('button')).toBeNull()
  })

  it('explains each import result with its link', () => {
    wrap(
      <ImportResults
        results={[
          { kind: 'policy', id: 'a', name: 'A', status: 'created', local_id: 5 },
          { kind: 'policy', id: 'b', name: 'B', status: 'approval', approval_id: 7 },
          { kind: 'pack', id: 'p', name: 'P', status: 'waiting' },
        ]}
      />,
    )
    expect(screen.getByText('Open').getAttribute('href')).toBe('#5')
    expect(screen.getByText('To the approval').getAttribute('data-search')).toBe('{"item":"a7"}')
    expect(screen.getByText(/Import it again after the approval/)).toBeTruthy()
  })

  it('asks before an update overwrites local changes and sends confirm_forked', async () => {
    const sent: string[] = []
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const r = input as Request
      if (r.method === 'POST') sent.push(`${new URL(r.url).pathname} ${await r.clone().text()}`)
      return new Response(JSON.stringify({ status: 'updated', local_id: 11, version: 2 }), { status: 200, headers: { 'Content-Type': 'application/json' } })
    })
    wrap(<UpstreamPanel kind="items" id={11} />)
    expect(screen.getByText('from the policy library v1')).toBeTruthy()
    expect(screen.getByText('update to v2')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: /Apply update/ }))
    expect(sent).toEqual([])
    fireEvent.click(await screen.findByRole('button', { name: 'Overwrite' }))
    await waitFor(() => expect(sent).toEqual(['/api/v1/policy-library/items/11/update {"confirm_forked":true}']))
  })

  it('shows no update button on a read only row', () => {
    wrap(<UpstreamPanel kind="items" id={11} readOnly />)
    expect(screen.queryByRole('button', { name: /Apply update/ })).toBeNull()
  })
})
