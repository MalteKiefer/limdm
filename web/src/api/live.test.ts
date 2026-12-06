import { QueryClient } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { startLive } from './live'

class FakeSource extends EventTarget {
  static CLOSED = 2
  static last: FakeSource
  readyState = 1
  onopen: (() => void) | null = null
  onerror: (() => void) | null = null
  constructor() {
    super()
    FakeSource.last = this
  }
  close() {}
}

class FakeES {
  static CLOSED = 2
  static all: FakeES[] = []
  readyState = 0
  closed = false
  onopen: (() => void) | null = null
  onerror: (() => void) | null = null
  constructor() {
    FakeES.all.push(this)
  }
  addEventListener() {}
  close() {
    this.closed = true
  }
}

afterEach(() => (vi.useRealTimers(), vi.unstubAllGlobals()))

describe('live stream', () => {
  it('refreshes only the queries of the devices that checked in, lists later', () => {
    vi.useFakeTimers()
    vi.stubGlobal('EventSource', FakeSource)
    const qc = new QueryClient()
    const keys = [['devices', 'detail', 'a'], ['devices', 'detail', 'b'], ['devices', 'shell', 'a'], ['devices', 'list', '', 'hostname']]
    for (const k of keys) qc.setQueryData(k, 1)
    const stale = () => keys.filter((k) => qc.getQueryState(k)?.isInvalidated).map((k) => k.join('/'))
    const stop = startLive(qc)
    FakeSource.last.dispatchEvent(new MessageEvent('device', { data: JSON.stringify({ id: 'a' }) }))
    vi.advanceTimersByTime(2000)
    expect(stale()).toEqual(['devices/detail/a'])
    vi.advanceTimersByTime(8000)
    expect(stale()).toEqual(['devices/detail/a', 'devices/list//hostname'])
    stop()
  })

  it('refreshes the backup state when outbound jobs are resumed', () => {
    vi.stubGlobal('EventSource', FakeSource)
    const qc = new QueryClient()
    qc.setQueryData(['backup', 'state'], { outbound_paused: true })
    const stop = startLive(qc)
    const ev = (action: string) => new MessageEvent('activity', { data: JSON.stringify({ id: 1, at: '', actor: 'a', action, target: '' }) })
    FakeSource.last.dispatchEvent(ev('device.retire'))
    expect(qc.getQueryState(['backup', 'state'])?.isInvalidated).toBe(false)
    FakeSource.last.dispatchEvent(ev('backup.resume_outbound'))
    expect(qc.getQueryState(['backup', 'state'])?.isInvalidated).toBe(true)
    stop()
  })

  it('opens a new stream after the old one closed for good', () => {
    vi.useFakeTimers()
    vi.stubGlobal('EventSource', FakeES)
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(new Response('{}', { status: 200 }))))
    const stop = startLive(new QueryClient())
    expect(FakeES.all).toHaveLength(1)
    FakeES.all[0].readyState = FakeES.CLOSED
    FakeES.all[0].onerror?.()
    expect(FakeES.all[0].closed).toBe(true)
    vi.advanceTimersByTime(2000)
    expect(FakeES.all).toHaveLength(2)
    stop()
    expect(FakeES.all[1].closed).toBe(true)
  })
})
