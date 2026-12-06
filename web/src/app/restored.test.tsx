import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { setPrefs } from '../lib/prefs'
import { OutboundPaused } from './restored'

const calls = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }))
vi.mock('../api/client', async (orig) => ({ ...(await orig<object>()), api: { GET: calls.get, POST: calls.post }, unwrap: (p: Promise<unknown>) => p }))

setPrefs({ locale: 'en' })

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  qc.setQueryData(['me'], { permissions: ['admin'], scope_tags: [], scope_groups: [], tenant: null, super: true, multi_tenant: false, four_eyes: false })
  return render(
    <QueryClientProvider client={qc}>
      <main id="main" tabIndex={-1}>
        <OutboundPaused />
      </main>
    </QueryClientProvider>,
  )
}

describe('restore banner', () => {
  it('says so when the pause state cannot be read', async () => {
    calls.get.mockRejectedValue(new Error('boom'))
    show()
    expect((await screen.findByRole('alert')).textContent).toMatch(/Could not read whether outbound jobs are paused/)
  })

  it('names the reason of a pause by hand', async () => {
    calls.get.mockResolvedValue({ outbound_paused: true, paused_reason: 'PITR', paused_at: '2026-12-06T10:00:00Z' })
    show()
    expect((await screen.findByRole('alert')).textContent).toMatch(/PITR · /)
  })

  it('keeps the focus on the page after the resume', async () => {
    calls.get.mockResolvedValueOnce({ outbound_paused: true, paused_at: '2026-12-06T10:00:00Z' }).mockResolvedValue({ outbound_paused: false })
    calls.post.mockResolvedValue({})
    show()
    fireEvent.click(await screen.findByRole('button', { name: 'Resume outbound jobs' }))
    const confirm = await screen.findAllByRole('button', { name: 'Resume outbound jobs' })
    fireEvent.click(confirm[confirm.length - 1])
    await waitFor(() => expect(screen.queryByRole('alert')).toBeNull())
    expect(document.activeElement?.id).toBe('main')
  })
})
