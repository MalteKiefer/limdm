// The sections of the settings page, in navigation order. tenant:
// "only-global" hides a section from tenant accounts and accounts with a
// device scope (the server refuses them too), "multi" shows it only with
// multi tenancy; admin hides it from auditors. wireguard (console access)
// is personal, so tenant accounts see it with their own peers.
import type { Me } from '../../api/me'
import { Archive, Cable, Bell, Building2, Cpu, DatabaseBackup, Fingerprint, FolderTree, Gauge, Globe, KeyRound, LockKeyhole, Network, ScrollText, ShieldAlert, ShieldCheck, SquareTerminal, Stamp, TicketCheck, UserCog, Users, Wifi, type LucideIcon } from 'lucide-react'

export type SectionId =
  | 'general'
  | 'access'
  | 'privacy'
  | 'signin'
  | 'password'
  | 'approvals'
  | 'shell'
  | 'enroll'
  | 'keys'
  | 'wireguard'
  | 'users'
  | 'tenants'
  | 'tokens'
  | 'notifications'
  | 'backup'
  | 'retention'
  | 'operations'
  | 'directory'
  | 'network'
  | 'agents'
  | 'cve'
  | 'logs'

export type SectionMeta = { id: SectionId; icon: LucideIcon; group: 'base' | 'security' | 'people' | 'ops' | 'fleet'; tenant?: 'only-global' | 'multi'; admin?: boolean }

export const sections: SectionMeta[] = [
  { id: 'general', icon: Globe, group: 'base', tenant: 'only-global' },
  { id: 'access', icon: Network, group: 'base', tenant: 'only-global' },
  { id: 'privacy', icon: Fingerprint, group: 'base', tenant: 'only-global' },
  { id: 'signin', icon: ShieldCheck, group: 'security', tenant: 'only-global' },
  { id: 'password', icon: LockKeyhole, group: 'security', tenant: 'only-global' },
  { id: 'approvals', icon: Stamp, group: 'security', tenant: 'only-global' },
  { id: 'shell', icon: SquareTerminal, group: 'security', tenant: 'only-global' },
  { id: 'enroll', icon: TicketCheck, group: 'security', tenant: 'only-global' },
  { id: 'keys', icon: KeyRound, group: 'security', tenant: 'only-global', admin: true },
  { id: 'wireguard', icon: Cable, group: 'security' },
  { id: 'users', icon: Users, group: 'people' },
  { id: 'tenants', icon: Building2, group: 'people', tenant: 'multi' },
  { id: 'tokens', icon: UserCog, group: 'people' },
  { id: 'notifications', icon: Bell, group: 'ops' },
  { id: 'backup', icon: DatabaseBackup, group: 'ops', tenant: 'only-global', admin: true },
  { id: 'retention', icon: Archive, group: 'ops', tenant: 'only-global' },
  { id: 'operations', icon: Gauge, group: 'ops', tenant: 'only-global' },
  { id: 'directory', icon: FolderTree, group: 'fleet', tenant: 'only-global' },
  { id: 'network', icon: Wifi, group: 'fleet' },
  { id: 'agents', icon: Cpu, group: 'fleet', tenant: 'only-global' },
  { id: 'cve', icon: ShieldAlert, group: 'fleet', tenant: 'only-global' },
  { id: 'logs', icon: ScrollText, group: 'ops', tenant: 'only-global' },
]

/** The sections the signed in user may open, in navigation order. */
export function visibleSections(me: Me) {
  const tenantOnly = !!me.tenant && !me.super
  const scoped = me.role !== 'admin' && (me.scope_tags.length > 0 || me.scope_groups.length > 0)
  return sections.filter((x) => {
    if (x.tenant === 'only-global' && (tenantOnly || scoped)) return false
    if (x.tenant === 'multi' && !me.multi_tenant) return false
    if (x.admin && !me.permissions.includes('admin')) return false
    return true
  })
}
