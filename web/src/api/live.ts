// Live updates from /api/v1/events/stream (server sent events). Events are
// hints: they invalidate the queries that show the data, the recent
// activity is kept for the home feed. Query keys feature streams use:
//   ['devices', ...]  ['stats', ...]  ['activity', ...]  ['approvals', ...]
import { QueryClient } from '@tanstack/react-query'
import { useSyncExternalStore } from 'react'
import { api, ApiError } from './client'

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      refetchOnWindowFocus: false,
      // a refused or missing resource does not get better by asking again
      retry: (n, err) => !(err instanceof ApiError && err.status >= 400 && err.status < 500) && n < 2,
    },
  },
})

export type ActivityEvent = { id: number; at: string; actor: string; action: string; target: string }
export type LiveState = 'connecting' | 'live' | 'offline'

let state: LiveState = 'connecting'
let recent: ActivityEvent[] = []
let pending: number | null = null
const listeners = new Set<() => void>()
const emit = () => listeners.forEach((l) => l())
const subscribe = (l: () => void) => {
  listeners.add(l)
  return () => {
    listeners.delete(l)
  }
}

export const useLiveState = () => useSyncExternalStore(subscribe, () => state)
/** The latest audit entries received live, newest first (admin and auditor). */
export const useLiveActivity = () => useSyncExternalStore(subscribe, () => recent)
/** Pending approvals and open software requests as the stream last reported them, null before the first event. */
export const useInboxCount = () => useSyncExternalStore(subscribe, () => pending)

function parse<T>(e: Event): T | null {
  try {
    return JSON.parse((e as MessageEvent<string>).data) as T
  } catch {
    return null
  }
}

/**
/**
 * Second parts of device query keys followed by an id: ['devices', kind, id, ...].
 * A check in refreshes only those of the devices it names; 'shell' is keyed
 * by session and polls by itself.
 */
const perDevice = new Set(['detail', 'packages', 'timeline', 'shells', 'firewall', 'workloads', 'updates', 'shell'])

/**
 * Opens the stream; the returned function closes it. EventSource retries a
 * dropped connection by itself, but an answer other than 200 (429, 502 in a
 * deploy, 401) closes it for good: then it is opened again after a backoff,
 * and a 401 found on the way sends the browser to the login page.
 */
export function startLive(qc: QueryClient = queryClient) {
  if (typeof EventSource === 'undefined') return () => {}
  let es: EventSource | undefined
  let timer: ReturnType<typeof setTimeout> | undefined
  let slow: ReturnType<typeof setTimeout> | undefined
  let retry: ReturnType<typeof setTimeout> | undefined
  let backoff = 2000
  const changed = new Set<string>()
  // check ins arrive in bursts: the queries of the devices that checked in
  // refetch at most every two seconds, lists and stats every ten
  const devicesChanged = (e: Event) => {
    const d = parse<{ id?: string }>(e)
    if (d?.id) changed.add(d.id)
    timer ??= setTimeout(() => {
      timer = undefined
      const ids = new Set(changed)
      changed.clear()
      void qc.invalidateQueries({ queryKey: ['devices'], predicate: (q) => q.queryKey[1] !== 'shell' && perDevice.has(String(q.queryKey[1])) && ids.has(String(q.queryKey[2])) })
    }, 2000)
    slow ??= setTimeout(() => {
      slow = undefined
      void qc.invalidateQueries({ queryKey: ['devices'], predicate: (q) => !perDevice.has(String(q.queryKey[1])) })
      void qc.invalidateQueries({ queryKey: ['stats'] })
    }, 10_000)
  }
  const open = () => {
    const s = new EventSource('/api/v1/events/stream')
    es = s
    s.onopen = () => {
      backoff = 2000
      state = 'live'
      emit()
    }
    s.onerror = () => {
      if (s.readyState !== EventSource.CLOSED) {
        state = 'connecting'
        emit()
        return
      }
      state = 'offline'
      emit()
      s.close()
      // the session middleware sends a 401 to the login page
      void api.GET('/api/v1/me').catch(() => {})
      retry = setTimeout(open, backoff)
      backoff = Math.min(backoff * 2, 60_000)
    }
    s.addEventListener('device', devicesChanged)
    s.addEventListener('activity', (e) => {
      const a = parse<ActivityEvent>(e)
      if (!a) return
      recent = [a, ...recent].slice(0, 30)
      emit()
      void qc.invalidateQueries({ queryKey: ['activity'] })
      // a resume in another tab or by another admin ends the restore banner
      if (a.action === 'backup.resume_outbound') void qc.invalidateQueries({ queryKey: ['backup', 'state'] })
    })
    s.addEventListener('inbox', (e) => {
      const v = parse<{ pending: number; requests?: number }>(e)
      if (!v) return
      pending = v.pending + (v.requests ?? 0)
      emit()
      void qc.invalidateQueries({ queryKey: ['approvals'] })
      void qc.invalidateQueries({ queryKey: ['stats', 'attention'] })
      void qc.invalidateQueries({ queryKey: ['config', 'software'] })
    })
  }
  open()
  return () => {
    clearTimeout(timer)
    clearTimeout(slow)
    clearTimeout(retry)
    es?.close()
  }
}
