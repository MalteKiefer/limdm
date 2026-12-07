// Queries and mutations of the settings area. Query keys start with
// "settings"; a successful change invalidates its own key.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, unwrap, type Schemas } from '../../api/client'
import { toast } from '../../components/toast'
import { errorText } from '../../components/states'
import { NOT_APPLIED } from '../../components/settingsform'
import { t } from '../../i18n'
import { runActive, verifyPending, type Checking } from './logic'

export type Settings = Schemas['Settings']
export type SettingsInput = Schemas['SettingsInput']
export type Section = 'general' | 'network' | 'security' | 'remote_shell' | 'sso' | 'monitoring' | 'branding' | 'operations' | 'retention' | 'enrollment' | 'cve_feeds'

export const useSettings = () => useQuery({ queryKey: ['settings', 'server'], queryFn: () => unwrap(api.GET('/api/v1/settings')) })

export function useSaveSection(section: Section | 'agents' | 'policy_library') {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (body: SettingsInput) => {
      const r = await unwrap(api.PATCH('/api/v1/settings/{section}', { params: { path: { section } }, body }))
      // four eyes: the change weakens dual control and waits in the inbox
      return queued(r) ? NOT_APPLIED : r
    },
    onSuccess: (data) => {
      if (data === NOT_APPLIED) return
      qc.setQueryData(['settings', 'server'], data)
      void qc.invalidateQueries({ queryKey: ['me'] })
    },
  })
}

/** Whether a change answered 202 and waits for a second admin (inbox); says so in a toast. */
export function queued(r: unknown) {
  if (typeof r !== 'object' || r === null || !('approval_id' in r)) return false
  toast(t('settings.pending'))
  return true
}

/** A mutation that refreshes the given query key and toasts the result. */
export function useAction<V, R>(key: unknown[], fn: (v: V) => Promise<R>, okText?: string | ((r: R) => string)) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: fn,
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: key })
      const text = typeof okText === 'function' ? okText(r) : okText
      if (text) toast(text)
    },
    onError: (e) => toast(errorText(e), 'error'),
  })
}

export const useUsers = () => useQuery({ queryKey: ['settings', 'users'], queryFn: () => unwrap(api.GET('/api/v1/users')) })
export const useTokens = () => useQuery({ queryKey: ['settings', 'tokens'], queryFn: () => unwrap(api.GET('/api/v1/tokens')) })
export const useTenantList = () => useQuery({ queryKey: ['settings', 'tenants'], queryFn: () => unwrap(api.GET('/api/v1/tenants')) })
export const useTenant = (id: number) => useQuery({ queryKey: ['settings', 'tenants', id], queryFn: () => unwrap(api.GET('/api/v1/tenants/{id}', { params: { path: { id } } })) })
export const useShared = (on: boolean) => useQuery({ queryKey: ['settings', 'shared'], enabled: on, queryFn: () => unwrap(api.GET('/api/v1/tenants/shared')) })
export const useKeys = () => useQuery({ queryKey: ['settings', 'keys'], queryFn: () => unwrap(api.GET('/api/v1/keys')) })
// refreshed every 5 s while a run is in progress or a verification was
// requested (checking), so the history shows its end; a running row past the run
// limit is a run cut off by a stop and is not polled
export const useBackup = (checking: Checking = {}) =>
  useQuery({ queryKey: ['settings', 'backup'], queryFn: () => unwrap(api.GET('/api/v1/backup')), refetchInterval: (q) => (q.state.data?.history.some((r) => runActive(r) || verifyPending(r, checking)) ? 5000 : false) })
export const useChannels = () => useQuery({ queryKey: ['settings', 'channels'], queryFn: () => unwrap(api.GET('/api/v1/notification-channels')) })
export const useDirectory = () => useQuery({ queryKey: ['settings', 'directory'], queryFn: () => unwrap(api.GET('/api/v1/directory')) })
export const useDirectoryUsers = (q: string) =>
  useQuery({ queryKey: ['settings', 'directory', 'users', q], queryFn: () => unwrap(api.GET('/api/v1/directory/users', { params: { query: { q } } })) })
export const useNetwork = () => useQuery({ queryKey: ['settings', 'network'], queryFn: () => unwrap(api.GET('/api/v1/network')) })
export const useAgents = () => useQuery({ queryKey: ['settings', 'agents'], queryFn: () => unwrap(api.GET('/api/v1/agents')) })
export const useProfile = () => useQuery({ queryKey: ['settings', 'profile'], queryFn: () => unwrap(api.GET('/api/v1/profile')) })
export const useBlueprintNames = () =>
  useQuery({ queryKey: ['settings', 'blueprints'], queryFn: () => unwrap(api.GET('/api/v1/blueprints', { params: { query: { limit: 500 } } })) })
export const useWireGuard = () => useQuery({ queryKey: ['settings', 'wireguard'], queryFn: () => unwrap(api.GET('/api/v1/wireguard')) })
export const useWGPeers = () => useQuery({ queryKey: ['settings', 'wireguard', 'peers'], queryFn: () => unwrap(api.GET('/api/v1/wireguard/admin-peers')) })
