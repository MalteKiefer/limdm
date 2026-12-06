import { afterEach, describe, expect, it, vi } from 'vitest'
import { api, ApiError, setCsrfToken, unwrap } from './client'

afterEach(() => vi.restoreAllMocks())

describe('api client', () => {
  it('sends the CSRF header on state changes only', async () => {
    const seen: Request[] = []
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      seen.push(input as Request)
      return new Response('{"items":[]}', { status: 200, headers: { 'Content-Type': 'application/json' } })
    })
    setCsrfToken('tok')
    await api.GET('/api/v1/views')
    await api.POST('/api/v1/views', { body: { list: 'devices', name: 'x' } })
    expect(seen[0].headers.get('X-CSRF-Token')).toBeNull()
    expect(seen[1].headers.get('X-CSRF-Token')).toBe('tok')
  })
  it('turns problem details into an ApiError', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response('{"status":422,"detail":"1 to 100 characters","field":"name"}', {
        status: 422,
        headers: { 'Content-Type': 'application/problem+json', 'X-Request-ID': 'r1' },
      }),
    )
    const err = await unwrap(api.POST('/api/v1/views', { body: { list: 'devices', name: '' } })).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).problem.field).toBe('name')
    expect((err as ApiError).requestId).toBe('r1')
  })
  it('reloads a tab whose tenant view went stale (CSRF token changed)', async () => {
    const reload = vi.fn()
    vi.stubGlobal('location', { origin: 'http://x', reload, assign: vi.fn() })
    let token = 'new'
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const r = input as Request
      if (r.method === 'GET') return new Response(JSON.stringify({ csrf_token: token }), { status: 200, headers: { 'Content-Type': 'application/json' } })
      return new Response('{"detail":"csrf check failed"}', { status: 403, headers: { 'Content-Type': 'application/problem+json' } })
    })
    setCsrfToken('old')
    await api.POST('/api/v1/views', { body: { list: 'devices', name: 'x' } })
    expect(reload).toHaveBeenCalledTimes(1)
    // a refusal with the current token (missing permission) stays on the page
    token = 'old'
    await api.POST('/api/v1/views', { body: { list: 'devices', name: 'x' } })
    expect(reload).toHaveBeenCalledTimes(1)
    vi.unstubAllGlobals()
  })
})
