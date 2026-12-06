import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { setPrefs } from '../../lib/prefs'
import type { DeviceDetail } from './api'
import { Requests } from './tabs'

const decide = vi.hoisted(() => vi.fn(() => new Promise(() => {}))) // never answers: the decision stays in flight
vi.mock('../config/api', async (orig) => ({ ...(await orig<object>()), decideRequest: decide }))

setPrefs({ locale: 'en' })

describe('device requests', () => {
  it('sends a decision once and disables the buttons while it runs', () => {
    const qc = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } })
    qc.setQueryData(['me'], { permissions: ['admin'], scope_tags: [], scope_groups: [], tenant: null, super: true, multi_tenant: false, four_eyes: false })
    qc.setQueryData(['config', 'software', 'catalogs'], [])
    const r = { id: 5, app: 'gimp', name: 'GIMP', flatpak: '', remote: '', username: 'ann', note: '', status: 'pending', install: false, install_state: '', install_error: '', created_at: '2026-12-01T10:00:00Z', meta_state: '', meta_name: '', meta_summary: '', meta_developer: '', meta_icon: false }
    const d = { id: 'd1', tenant_id: 1, catalog_requests: [r] } as unknown as DeviceDetail
    render(
      <QueryClientProvider client={qc}>
        <Requests d={d} />
      </QueryClientProvider>,
    )
    const approve = screen.getByRole('button', { name: 'Approve' }) as HTMLButtonElement
    fireEvent.click(approve)
    fireEvent.click(approve)
    expect(decide).toHaveBeenCalledTimes(1)
    expect(approve.disabled).toBe(true)
  })
})
