// Tenant view: super admins switch between tenants and the global view.
// The switch goes through the admin API (audited); it changes the session.
import { useQuery } from '@tanstack/react-query'
import { useCallback } from 'react'
import { api, postForm, unwrap } from '../api/client'
import { useMe } from '../api/me'
import { useT } from '../i18n'

export function useTenants() {
  const me = useMe()
  return useQuery({
    queryKey: ['tenants'],
    enabled: me.multi_tenant && me.permissions.includes('tenants'),
    queryFn: () =>
      unwrap(api.GET('/api/v1/tenants')).then((p) => (p.items ?? []).flatMap((x) => (x.id != null && x.name && !x.disabled ? [{ id: x.id, name: x.name, devices: x.devices ?? 0 }] : []))),
  })
}

/**
 * Names a tenant id for super admins in the view of all tenants, where rows
 * of every tenant mix (null: the view shows one tenant, or there is only one).
 * A null or 0 id is a global object.
 */
export function useTenantName(): ((id: number | null | undefined) => string) | null {
  const t = useT()
  const me = useMe()
  const list = useTenants().data
  const name = useCallback((id: number | null | undefined) => (id ? (list?.find((x) => x.id === id)?.name ?? `#${id}`) : t('tenant.all')), [list, t])
  return me.multi_tenant && !me.tenant && me.super ? name : null
}

/** Where a new object lands in multi tenancy: the viewed tenant, or global in the view of all tenants. */
export function useTenantTarget() {
  const t = useT()
  const me = useMe()
  return me.multi_tenant ? `${t('tenant.label')}: ${me.tenant?.name ?? t('tenant.all')}` : ''
}

// Every tab shares the session: after a switch the other open tabs load
// again in the new view instead of showing the old one (their changes would
// be refused, the CSRF token is bound to the view).
const views = typeof BroadcastChannel === 'undefined' ? null : new BroadcastChannel('limdm-tenant-view')
if (views) views.onmessage = () => location.reload()

/** Switches the session to tenant id (0: all tenants) and reloads the app in that view. */
export async function switchTenant(id: number) {
  await unwrap(api.POST('/api/v1/tenants/switch', { body: { tenant: id } }))
  views?.postMessage(id)
  location.reload()
}

export async function signOut() {
  await postForm('/logout')
  location.assign('/login')
}
