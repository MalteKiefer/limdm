import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { Wizard } from '../../components/layout'
import { setPrefs } from '../../lib/prefs'
import { toForm } from './software'
import { SoftwareWizard } from './softwarewizard'

const search = vi.hoisted(() => ({ value: {} as Record<string, string> }))
vi.mock('@tanstack/react-router', async (orig) => ({
  ...(await orig<object>()),
  useNavigate: () => vi.fn(),
  useSearch: () => search.value,
  Link: ({ children }: { children: ReactNode }) => <a>{children}</a>,
}))

setPrefs({ locale: 'en' })
beforeEach(() => {
  sessionStorage.clear()
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(JSON.stringify({ root_risk: true, needs_approval: true, families: [], targets: 0, targets_without_scripts: 0, agent_too_old: 0 }), { status: 200, headers: { 'Content-Type': 'application/json' } }))
})
afterEach(() => vi.restoreAllMocks())

const me = { role: 'software', permissions: ['read'], scope_tags: [], scope_groups: [], tenant: { id: 2, name: 'B' }, super: false, multi_tenant: true, four_eyes: false }
const cat = { id: 7, name: 'Office', tenant_id: 2, shared: false, description: '', entries: [], targets: { all_devices: true }, updated_at: '2026-12-01T10:00:00Z' }

function wrap(children: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } })
  qc.setQueryData(['me'], me)
  qc.setQueryData(['config', 'software', 'catalogs'], [cat])
  return render(<QueryClientProvider client={qc}>{children}</QueryClientProvider>)
}

const upload = { sha256: 'a'.repeat(64), kind: 'deb', arch: 'x86_64', size: 10, families: ['debian'] }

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
  it('disables On request for an upload and lists only editable catalogs', () => {
    sessionStorage.setItem('limdm.sw.draft', JSON.stringify({ card: 'upload', hooks: false, entries: [], form: { ...toForm(), id: 'tool', name: 'Tool', uploads: [upload] } }))
    search.value = { step: 'targets' }
    wrap(<SoftwareWizard />)
    expect(screen.getByRole('heading', { name: 'Who gets it?' })).toBeTruthy()
    const request = screen.getByRole('option', { name: /On request/ }) as HTMLOptionElement
    expect(request.disabled).toBe(true)
    expect(request.textContent).toContain('Not possible for software with scripts')
  })
  it('never stores scripts in the browser', () => {
    search.value = {}
    wrap(<SoftwareWizard />)
    fireEvent.click(screen.getByRole('radio', { name: /Custom install with a script/ }))
    const stored = sessionStorage.getItem('limdm.sw.draft')!
    expect(JSON.parse(stored).card).toBe('script')
    expect(stored).not.toContain('#!/bin/sh')
  })
})
