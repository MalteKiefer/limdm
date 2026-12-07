// Fleet sections: directory (Google Workspace, SCIM, groups to
// blueprints), network certificates (network CA, CRL token) and agent
// updates (releases, spread in the fleet, outdated devices), console
// access through the WireGuard hub (own peers, configs shown once).
import { BookOpen, Cable, Download, ExternalLink, FolderTree, Plus, RefreshCw, Search, ShieldOff, Wifi } from 'lucide-react'
import { useDeferredValue, useState, type ReactNode } from 'react'
import { z } from '../../lib/zod'
import { api, unwrap, type Schemas } from '../../api/client'
import { useCan, useMe } from '../../api/me'
import { StackBar } from '../../components/charts'
import { DataGrid, type GridColumn } from '../../components/datagrid'
import { FormSection } from '../../components/form'
import { EmptyState, ErrorState, LoadingState } from '../../components/states'
import { Badge } from '../../components/ui'
import { ago, dateTime, fmt } from '../../i18n/format'
import { useT, type MessageKey } from '../../i18n'
import { useAction, useAgents, useBlueprintNames, useDirectory, useDirectoryUsers, useNetwork, useSaveSection, useSettings, useWGPeers, useWireGuard } from './api'
import { Confirm, Facts, ListField, OnceSecret, SectionHead, SelectField, SettingsForm, TextField, Toggle } from '../../components/settingsform'
import { holdMinutes, holdParts, maxHold, type HoldUnit } from './logic'

// ---- directory ----

export function Directory() {
  const t = useT()
  const admin = useCan('admin')
  const q = useDirectory()
  const bps = useBlueprintNames()
  const [token, setToken] = useState('')
  const [rotate, setRotate] = useState(false)
  const key = ['settings', 'directory']
  const scim = useAction(key, () => unwrap(api.POST('/api/v1/directory/scim-token')))
  const sync = useAction(key, () => unwrap(api.POST('/api/v1/directory/google/sync')), (r) => r.message)
  const google = useAction(key, (body: { admin_email: string; service_account: string }) => unwrap(api.PUT('/api/v1/directory/google', { body })))
  const assign = useAction(key, (v: { id: number; blueprint_id: number; priority: number }) => unwrap(api.PUT('/api/v1/directory/groups/{id}', { params: { path: { id: v.id } }, body: { blueprint_id: v.blueprint_id, priority: v.priority } })), t('settings.saved'))
  if (q.isPending) return <LoadingState rows={6} />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const d = q.data
  const blueprints = (bps.data?.items ?? []).filter((b) => b.id != null) as { id: number; name?: string }[]
  type G = Schemas['DirectoryGroup']
  const columns: GridColumn<G>[] = [
    { id: 'name', header: t('settings.dir.group'), cell: (c) => <span className="flex flex-col"><span className="font-medium">{c.row.original.name}</span><span className="text-meta text-muted">{c.row.original.source}</span></span> },
    { id: 'members', header: t('settings.dir.members'), cell: (c) => <span className="num">{fmt(c.row.original.members)}</span> },
    {
      id: 'bp',
      header: t('settings.dir.blueprint'),
      cell: (c) => {
        const g = c.row.original
        return (
          <select
            className="field max-w-56"
            aria-label={t('settings.dir.blueprintFor', { name: g.name })}
            disabled={!admin}
            value={g.blueprint_id ?? 0}
            onChange={(e) => void assign.mutate({ id: g.id, blueprint_id: Number(e.target.value), priority: g.priority ?? 100 })}
          >
            <option value={0}>{t('settings.none')}</option>
            {blueprints.map((b) => (
              <option key={b.id} value={b.id}>
                {b.name}
              </option>
            ))}
          </select>
        )
      },
    },
    {
      id: 'prio',
      header: t('settings.dir.priority'),
      cell: (c) => {
        const g = c.row.original
        return (
          <input
            type="number"
            min={0}
            max={10000}
            className="field w-24"
            aria-label={t('settings.dir.priorityFor', { name: g.name })}
            disabled={!admin || !g.blueprint_id}
            defaultValue={g.priority ?? 100}
            onBlur={(e) => {
              const p = Number(e.target.value)
              if (g.blueprint_id && p !== (g.priority ?? 100) && p >= 0 && p <= 10000) void assign.mutate({ id: g.id, blueprint_id: g.blueprint_id, priority: p })
            }}
          />
        )
      },
    },
  ]
  return (
    <>
      <SectionHead title={t('settings.nav.directory')} sub={t('settings.dir.sub')} />
      <FormSection title="Google Workspace" description={t('settings.dir.googleHelp')}>
        <Facts
          rows={[
            [t('settings.dir.state'), d.google.configured ? <Badge tone="ok">{t('settings.dir.configured')}</Badge> : <Badge tone="off">{t('settings.dir.notConfigured')}</Badge>],
            [t('settings.dir.lastSync'), d.google.last_sync ? `${dateTime(d.google.last_sync)} · ${d.google.last_result}` : t('settings.never')],
          ]}
        />
        {admin && (
          <SettingsForm
            schema={z.object({ admin_email: z.string().trim().email(t('settings.users.emailBad')), service_account: z.string().refine((v) => !v.trim() || v.includes('"private_key"'), t('settings.dir.keyBad')) })}
            values={{ admin_email: d.google.admin_email, service_account: '' }}
            okText={t('settings.dir.synced')}
            onSave={(v) => google.mutateAsync(v)}
          >
            {(f) => (
              <div className="flex flex-col gap-4">
                <TextField form={f} name="admin_email" label={t('settings.dir.adminEmail')} help={t('settings.dir.adminEmailHelp')} required />
                <ListField form={f} name="service_account" label={t('settings.dir.key')} help={d.google.configured ? t('settings.dir.keyKept') : t('settings.dir.keyHelp')} placeholder='{"type": "service_account", …}' rows={3} />
              </div>
            )}
          </SettingsForm>
        )}
        {admin && d.google.configured && (
          <button type="button" className="btn self-start" disabled={sync.isPending} onClick={() => void sync.mutate(undefined)}>
            <RefreshCw size={14} aria-hidden /> {t('settings.dir.syncNow')}
          </button>
        )}
      </FormSection>
      <FormSection title="SCIM" description={t('settings.dir.scimHelp')}>
        <Facts
          rows={[
            [t('settings.dir.scimUrl'), <code className="font-mono text-meta break-all">{d.scim.url}</code>],
            [t('settings.dir.state'), d.scim.configured ? <Badge tone="ok">{t('settings.dir.tokenSet')}</Badge> : <Badge tone="off">{t('settings.dir.noToken')}</Badge>],
          ]}
        />
        <p className="text-meta text-muted">{t('settings.dir.scimNets')}</p>
        {admin && (
          <button type="button" className="btn self-start" onClick={() => setRotate(true)}>
            {d.scim.configured ? t('settings.dir.rotate') : t('settings.dir.create')}
          </button>
        )}
      </FormSection>
      <section className="py-6">
        <h3 className="font-semibold">{t('settings.dir.groups')}</h3>
        <p className="mb-3 text-body text-muted">{t('settings.dir.groupsHelp')}</p>
        <DataGrid label={t('settings.dir.groups')} data={d.groups} columns={columns} getRowId={(g) => String(g.id)} maxHeight="420px" empty={<EmptyState icon={FolderTree} title={t('settings.dir.noGroups')}>{t('settings.dir.noGroupsBody')}</EmptyState>} card={(g) => <span>{g.name} · {fmt(g.members)}</span>} />
        <p className="mt-3 text-meta text-muted">
          {t('settings.dir.roleGroups', { n: d.role_groups.length })}{' '}
          <a className="text-accent underline-offset-2 hover:underline" href="/app/settings?s=signin">
            {t('settings.nav.signin')}
          </a>
        </p>
      </section>
      <People />
      <Confirm
        open={rotate}
        onClose={() => setRotate(false)}
        title={t('settings.dir.rotate')}
        body={t('settings.dir.rotateBody')}
        confirm={d.scim.configured ? t('settings.dir.rotate') : t('settings.dir.create')}
        danger={d.scim.configured}
        busy={scim.isPending}
        onConfirm={() =>
          void scim.mutateAsync(undefined).then((r) => {
            setRotate(false)
            setToken(r.token)
          })
        }
      />
      {token && <OnceSecret title={t('settings.dir.tokenTitle')} value={token} onClose={() => setToken('')} />}
    </>
  )
}

function People() {
  const t = useT()
  const [q, setQ] = useState('')
  const deferred = useDeferredValue(q)
  const users = useDirectoryUsers(deferred.trim())
  type U = Schemas['DirectoryUser']
  const columns: GridColumn<U>[] = [
    { id: 'name', header: t('settings.dir.person'), cell: (c) => <span className="flex flex-col"><span className="font-medium">{c.row.original.display_name || c.row.original.user_name}</span><span className="text-meta text-muted">{c.row.original.email}</span></span> },
    { id: 'dept', header: t('settings.dir.department'), cell: (c) => [c.row.original.department, c.row.original.title].filter(Boolean).join(' · ') },
    { id: 'groups', header: t('settings.dir.groups'), cell: (c) => c.row.original.groups.join(', ') },
    { id: 'state', header: t('settings.tokens.state'), cell: (c) => (c.row.original.active ? <Badge tone="ok">{t('settings.tenants.active')}</Badge> : <Badge tone="off">{t('settings.users.disabled')}</Badge>) },
    { id: 'src', header: t('settings.dir.source'), cell: (c) => <span className="text-meta">{c.row.original.source} · {ago(c.row.original.updated_at)}</span> },
  ]
  return (
    <section className="pb-6">
      <h3 className="font-semibold">{t('settings.dir.people')}</h3>
      <label className="relative mt-2 mb-3 block max-w-md">
        <span className="sr-only">{t('settings.dir.search')}</span>
        <Search size={14} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-muted" aria-hidden />
        <input className="field pl-8" type="search" placeholder={t('settings.dir.search')} value={q} onChange={(e) => setQ(e.target.value)} />
      </label>
      {users.isError ? (
        <ErrorState error={users.error} />
      ) : (
        <DataGrid label={t('settings.dir.people')} data={users.data?.items ?? []} columns={columns} getRowId={(u) => String(u.id)} maxHeight="420px" empty={users.isPending ? <LoadingState rows={3} /> : <EmptyState title={t('settings.dir.noPeople')} />} card={(u) => <span>{u.display_name || u.email}</span>} />
      )}
    </section>
  )
}

// ---- network ----

const domainRe = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/

/** The DNS domain of the certificates' DNS SAN (global setting). */
function CertDomain() {
  const t = useT()
  const q = useSettings()
  const save = useSaveSection('network')
  if (q.isPending) return <LoadingState rows={2} />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  return (
    <SettingsForm
      schema={z.object({ network_cert_domain: z.string().trim().toLowerCase().refine((v) => !v || (v.length <= 200 && domainRe.test(v)), t('settings.net.domainBad')) })}
      values={{ network_cert_domain: q.data.network_cert_domain ?? '' }}
      onSave={(v) => save.mutateAsync(v)}
    >
      {(f) => (
        <FormSection title={t('settings.net.domain')} description={t('settings.net.domainHelp')}>
          <TextField form={f} name="network_cert_domain" label={t('settings.net.domainLabel')} placeholder="devices.example.com" mono />
        </FormSection>
      )}
    </SettingsForm>
  )
}

export function Network() {
  const t = useT()
  const admin = useCan('admin')
  const me = useMe()
  const global = admin && !(me.tenant && !me.super) && !me.scope_tags.length && !me.scope_groups.length
  const q = useNetwork()
  const [rotate, setRotate] = useState(false)
  const [token, setToken] = useState('')
  const crl = useAction(['settings', 'network'], () => unwrap(api.POST('/api/v1/network/crl-token')))
  if (q.isPending) return <LoadingState rows={6} />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const n = q.data
  type C = Schemas['NetworkCert']
  const tone = { valid: 'ok', expired: 'off', revoked: 'bad' } as const
  const columns: GridColumn<C>[] = [
    { id: 'host', header: t('settings.net.device'), cell: (c) => <a className="font-mono text-accent underline-offset-2 hover:underline" href={`/app/devices?sel=${encodeURIComponent(c.row.original.device_id)}`}>{c.row.original.hostname || c.row.original.device_id}</a> },
    { id: 'subject', header: t('settings.net.subject'), cell: (c) => <span className="flex flex-col"><span className="font-mono text-meta">{c.row.original.subject}</span><span className="text-meta text-muted">{c.row.original.sans}</span></span> },
    { id: 'valid', header: t('settings.net.valid'), cell: (c) => `${dateTime(c.row.original.not_before)} – ${dateTime(c.row.original.not_after)}` },
    { id: 'state', header: t('settings.tokens.state'), cell: (c) => <span className="flex flex-col"><Badge tone={tone[c.row.original.state]}>{t(`settings.net.state.${c.row.original.state}` as MessageKey)}</Badge>{c.row.original.reason && <span className="text-meta text-muted">{c.row.original.reason}</span>}</span> },
    { id: 'serial', header: t('settings.net.serial'), cell: (c) => <code className="font-mono text-micro">{c.row.original.serial}</code> },
  ]
  return (
    <>
      <SectionHead
        title={t('settings.nav.network')}
        sub={t('settings.net.sub')}
        actions={
          <a className="btn" href={n.ca_url} download>
            <Download size={14} aria-hidden /> {t('settings.net.caDownload')}
          </a>
        }
      />
      <FormSection title={t('settings.net.ca')} description={t('settings.net.caHelp')}>
        <Facts
          rows={[
            [t('settings.net.subject'), <span className="font-mono text-meta">{n.ca_subject}</span>],
            [t('settings.net.fingerprint'), <code className="font-mono text-meta break-all">{n.ca_fingerprint}</code>],
            [t('settings.net.until'), dateTime(n.ca_not_after)],
          ]}
        />
      </FormSection>
      {global && <CertDomain />}
      <FormSection title={t('settings.net.crl')} description={t('settings.net.crlHelp')}>
        <Facts
          rows={[
            ['URL', <code className="font-mono text-meta break-all">{n.crl_url}</code>],
            [t('settings.dir.state'), n.crl_token_set ? <Badge tone="ok">{t('settings.dir.tokenSet')}</Badge> : <Badge tone="off">{t('settings.dir.noToken')}</Badge>],
          ]}
        />
        {global && (
          <button type="button" className="btn self-start" onClick={() => setRotate(true)}>
            {n.crl_token_set ? t('settings.dir.rotate') : t('settings.dir.create')}
          </button>
        )}
      </FormSection>
      <section className="py-6">
        <h3 className="mb-3 font-semibold">{t('settings.net.certs')}</h3>
        <DataGrid label={t('settings.net.certs')} data={n.certs} columns={columns} getRowId={(c) => c.serial} maxHeight="520px" empty={<EmptyState icon={Wifi} title={t('settings.net.none')}>{t('settings.net.noneBody')}</EmptyState>} card={(c) => <span className="font-mono">{c.hostname} · {t(`settings.net.state.${c.state}` as MessageKey)}</span>} />
      </section>
      <Confirm
        open={rotate}
        onClose={() => setRotate(false)}
        title={t('settings.net.crlRotate')}
        body={t('settings.net.crlRotateBody')}
        confirm={t('settings.dir.rotate')}
        danger={n.crl_token_set}
        busy={crl.isPending}
        onConfirm={() =>
          void crl.mutateAsync(undefined).then((r) => {
            setRotate(false)
            setToken(r.token)
          })
        }
      />
      {token && <OnceSecret title={t('settings.net.crlToken')} value={token} onClose={() => setToken('')} />}
    </>
  )
}

// ---- agents ----

/** How long a new release waits after it was published before the server fetches it (global setting). */
function ReleaseHold({ readOnly }: { readOnly: boolean }) {
  const t = useT()
  const q = useSettings()
  const save = useSaveSection('agents')
  if (q.isPending) return <LoadingState rows={2} />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const schema = z
    .object({ agent_release_hold: z.boolean(), value: z.string(), unit: z.enum(['minutes', 'hours', 'days']) })
    .superRefine((v, ctx) => {
      const m = holdMinutes(v.value, v.unit)
      if (v.agent_release_hold && !(m >= 1 && m <= maxHold)) ctx.addIssue({ code: 'custom', path: ['value'], message: t('settings.agents.holdBad') })
    })
  const units: HoldUnit[] = ['minutes', 'hours', 'days']
  return (
    <SettingsForm
      readOnly={readOnly}
      schema={schema}
      values={{ agent_release_hold: !!q.data.agent_release_hold, ...holdParts(q.data.agent_release_hold_minutes ?? 10) }}
      onSave={(v) => {
        const m = holdMinutes(v.value, v.unit)
        // off keeps the stored length when the field holds nothing valid
        return save.mutateAsync({ agent_release_hold: v.agent_release_hold, ...(m >= 1 && m <= maxHold && { agent_release_hold_minutes: m }) })
      }}
    >
      {(f) => {
        const on = f.watch('agent_release_hold')
        return (
          <FormSection title={t('settings.agents.hold')} description={t('settings.agents.holdHelp')}>
            <Toggle form={f} name="agent_release_hold" label={t('settings.agents.holdOn')} />
            {on && (
              <div className="grid gap-3 sm:grid-cols-2">
                <TextField form={f} name="value" type="number" label={t('settings.agents.holdLength')} />
                <SelectField form={f} name="unit" label={t('settings.agents.holdUnit')} options={units.map((u) => ({ value: u, label: t(`settings.agents.unit.${u}` as MessageKey) }))} />
              </div>
            )}
          </FormSection>
        )
      }}
    </SettingsForm>
  )
}

/** Whether the server fetches the policy library bundle every hour (global setting). */
function PolicyFetch({ readOnly }: { readOnly: boolean }) {
  const t = useT()
  const q = useSettings()
  const save = useSaveSection('policy_library')
  if (q.isPending) return <LoadingState rows={2} />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  return (
    <SettingsForm readOnly={readOnly} schema={z.object({ policy_fetch: z.boolean() })} values={{ policy_fetch: q.data.policy_fetch ?? true }} onSave={(v) => save.mutateAsync(v)}>
      {(f) => (
        <FormSection title={t('settings.agents.policyFetch')} description={t('settings.agents.policyFetchHelp')}>
          <Toggle form={f} name="policy_fetch" label={t('settings.agents.policyFetchOn')} />
        </FormSection>
      )}
    </SettingsForm>
  )
}

// Every release that is not blocked reaches the devices on its own (spread
// over 6 hours) once the server fetched it after the hold; besides the hold
// the only control is the update per device, one at a time or as a bulk
// action in the device list.
export function Agents() {
  const t = useT()
  const admin = useCan('admin')
  const q = useAgents()
  const [older, setOlder] = useState(false)
  const key = ['settings', 'agents']
  const fetchR = useAction(key, () => unwrap(api.POST('/api/v1/agents/fetch')), t('settings.agents.checked'))
  if (q.isPending) return <LoadingState rows={6} />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const a = q.data
  const rels = older ? a.releases : a.releases.filter((r) => !r.older)
  const total = a.fleet.reduce((s, f) => s + f.devices, 0)
  type R = Schemas['AgentRelease']
  const columns: GridColumn<R>[] = [
    { id: 'v', header: t('settings.agents.version'), cell: (c) => <span className="flex items-center gap-1.5 font-mono">{c.row.original.version}{c.row.original.version === a.latest && <Badge tone="accent">{t('settings.agents.latest')}</Badge>}</span> },
    { id: 'pub', header: t('settings.agents.published'), cell: (c) => <span className="flex flex-col"><span>{dateTime(c.row.original.published_at)}</span>{c.row.original.signed && <span className="text-meta text-muted">{t('settings.agents.signed')}</span>}</span> },
    {
      id: 'state',
      header: t('settings.tokens.state'),
      cell: (c) => {
        const r = c.row.original
        if (r.blocked) return <span className="flex flex-col"><Badge tone="bad">{t('settings.agents.blocked')}</Badge><span className="text-meta text-muted">{r.blocked_reason}</span></span>
        return <span className="flex flex-col"><Badge tone="ok">{t('settings.agents.available')}</Badge><span className="text-meta text-muted">{ago(r.fetched_at)}</span></span>
      },
    },
    { id: 'dev', header: t('settings.agents.devices'), cell: (c) => <span className="flex flex-col"><span className="num">{fmt(c.row.original.devices)}</span>{c.row.original.failed > 0 && <span className="text-meta text-bad">{t('settings.agents.failed', { n: c.row.original.failed })}</span>}</span> },
  ]
  const palette = ['var(--c-s1)', 'var(--c-s2)', 'var(--c-s3)', 'var(--c-s4)', 'var(--c-s5)']
  return (
    <>
      <SectionHead
        title={t('settings.nav.agents')}
        sub={t('settings.agents.sub', { repo: a.repo })}
        actions={
          admin && (
            <button type="button" className="btn" disabled={fetchR.isPending} onClick={() => void fetchR.mutate(undefined)}>
              <RefreshCw size={14} aria-hidden /> {t('settings.agents.fetch')}
            </button>
          )
        }
      />
      {total > 0 && (
        <FormSection title={t('settings.agents.fleet')} description={a.outdated.length ? t('settings.agents.outdated', { n: a.outdated.length, v: a.latest }) : t('settings.agents.current')}>
          <StackBar label={t('settings.agents.fleet')} parts={a.fleet.map((x, i) => ({ label: x.version || t('settings.agents.unknown'), value: x.devices, color: palette[i % palette.length], note: fmt(x.devices) }))} />
          {a.outdated.length > 0 && (
            <>
              <a className="btn self-start" href={`/app/devices?q=${encodeURIComponent(`agent:<${a.latest}`)}`}>
                <Search size={14} aria-hidden /> {t('settings.agents.showOutdated')}
              </a>
              <ul className="flex max-h-40 flex-col gap-0.5 overflow-y-auto text-body">
                {a.outdated.slice(0, 50).map((d) => (
                  <li key={d.id}>
                    <a className="font-mono text-accent underline-offset-2 hover:underline" href={`/app/devices?sel=${encodeURIComponent(d.id)}`}>{d.hostname}</a> <span className="text-muted">{d.version || '?'}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
        </FormSection>
      )}
      <ReleaseHold readOnly={!admin} />
      <PolicyFetch readOnly={!admin} />
      <section className="py-6">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-semibold">{t('settings.agents.releases')}</h3>
          {a.releases.some((r) => r.older) && (
            <button type="button" className="btn btn-ghost" onClick={() => setOlder((v) => !v)}>
              {older ? t('settings.agents.hideOlder') : t('settings.agents.showOlder', { n: a.releases.filter((r) => r.older).length })}
            </button>
          )}
        </div>
        <DataGrid label={t('settings.agents.releases')} data={rels} columns={columns} getRowId={(r) => r.version} maxHeight="520px" empty={<EmptyState title={t('settings.agents.none')}>{t('settings.agents.noneBody')}</EmptyState>} card={(r) => <span className="font-mono">{r.version}</span>} />
      </section>
    </>
  )
}

// ---- console access (WireGuard) ----

/** The file name of a console access config: wg-quick names the interface after the file, which allows at most 15 letters, digits, _ = + . and - (never the login). */
export const confName = () => 'limdm.conf'

export function ConsoleAccess() {
  const t = useT()
  const me = useMe()
  const hub = useWireGuard()
  const peers = useWGPeers()
  const [note, setNote] = useState('')
  const [conf, setConf] = useState<{ login: string; config: string }>()
  const [revoke, setRevoke] = useState<Peer | null>(null)
  const key = ['settings', 'wireguard']
  const add = useAction(key, (n: string) => unwrap(api.POST('/api/v1/wireguard/admin-peers', { body: { note: n } })))
  const del = useAction(key, (id: number) => unwrap(api.DELETE('/api/v1/wireguard/admin-peers/{id}', { params: { path: { id } } })), t('settings.wg.revoked'))
  if (hub.isPending || peers.isPending) return <LoadingState rows={6} />
  if (hub.isError) return <ErrorState error={hub.error} onRetry={() => void hub.refetch()} />
  if (peers.isError) return <ErrorState error={peers.error} onRetry={() => void peers.refetch()} />
  const h = hub.data
  const p = peers.data
  type Peer = (typeof p.items)[number]
  const yesNo = (v: boolean) => <Badge tone={v ? 'ok' : 'off'}>{t(v ? 'settings.wg.yes' : 'settings.wg.no')}</Badge>
  const columns: GridColumn<Peer>[] = [
    ...(p.all ? [{ id: 'login', header: t('settings.wg.login'), cell: (c: { row: { original: Peer } }) => c.row.original.login } as GridColumn<Peer>] : []),
    { id: 'note', header: t('settings.wg.note'), cell: (c) => c.row.original.note || <span className="text-muted">–</span> },
    { id: 'address', header: t('settings.wg.address'), cell: (c) => <code className="font-mono text-meta">{c.row.original.address}</code> },
    { id: 'created', header: t('settings.wg.created'), cell: (c) => dateTime(c.row.original.created_at) },
    { id: 'handshake', header: t('settings.wg.handshake'), cell: (c) => (c.row.original.last_handshake ? ago(c.row.original.last_handshake) : t('settings.never')) },
    {
      id: 'act',
      header: '',
      cell: (c) => (
        <button type="button" className="btn btn-ghost" onClick={() => setRevoke(c.row.original)} aria-label={`${t('settings.wg.revoke')} ${c.row.original.address}`}>
          <ShieldOff size={14} aria-hidden /> {t('settings.wg.revoke')}
        </button>
      ),
    },
  ]
  return (
    <>
      <SectionHead
        title={t('settings.nav.wireguard')}
        sub={t('settings.wg.sub')}
        actions={
          <a className="btn btn-ghost" href={h.enabled ? 'https://docs.limdm.com/wireguard/console-access/' : 'https://docs.limdm.com/wireguard/server/'} target="_blank" rel="noopener noreferrer">
            <BookOpen size={14} aria-hidden /> {t('settings.help.docs')}<span className="sr-only"> {t('settings.help.newTab')}</span> <ExternalLink size={12} aria-hidden />
          </a>
        }
      />
      <FormSection title={t('settings.wg.hub')} description={h.enabled ? t('settings.wg.hubHelp') : t('settings.wg.off')}>
        <Facts
          rows={
            h.enabled
              ? [
                  [t('settings.wg.endpoint'), <code className="font-mono text-meta">{h.endpoint}</code>],
                  [t('settings.wg.hubAddress'), <code className="font-mono text-meta">{h.hub_address}</code>],
                  [t('settings.wg.pool'), <code className="font-mono text-meta">{h.pool}</code>],
                  [t('settings.wg.interface'), <span className="flex flex-wrap items-center gap-2"><code className="font-mono text-meta">{h.interface}</code><Badge tone={h.interface_up ? 'ok' : 'bad'}>{t(h.interface_up ? 'settings.wg.up' : 'settings.wg.down')}</Badge></span>],
                  [t('settings.wg.consoleOnly'), yesNo(h.console_only)],
                  [t('settings.wg.publicKey'), <code className="font-mono text-meta break-all">{h.hub_public_key}</code>],
                  ...(h.peers ? [[t('settings.wg.peers'), t('settings.wg.peerCounts', { devices: fmt(h.peers.device ?? 0), bootstrap: fmt(h.peers.bootstrap ?? 0), admins: fmt(h.peers.admin ?? 0) })] as [string, string]] : []),
                  ...(h.devices_without_tunnel != null
                    ? [[t('settings.wg.untunneled'), h.devices_without_tunnel > 0 ? <Badge tone="bad">{t('settings.wg.untunneledHelp', { count: fmt(h.devices_without_tunnel) })}</Badge> : fmt(0)] as [string, ReactNode]]
                    : []),
                ]
              : [[t('settings.wg.state'), <Badge tone="off">{t('settings.wg.disabled')}</Badge>]]
          }
        />
      </FormSection>
      {h.enabled && (
        <FormSection title={t('settings.wg.create')} description={t('settings.wg.createHelp', { login: me.login })}>
          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              void add.mutateAsync(note.trim()).then((r) => (setConf({ login: r.login, config: r.config }), setNote('')))
            }}
          >
            <label className="flex min-w-60 flex-1 flex-col gap-1 text-body font-medium">
              {t('settings.wg.note')}
              <input className="field font-normal" value={note} maxLength={200} onChange={(e) => setNote(e.target.value)} placeholder={t('settings.wg.notePlaceholder')} />
            </label>
            <button type="submit" className="btn btn-primary" disabled={add.isPending}>
              <Plus size={14} aria-hidden /> {t('settings.wg.create')}
            </button>
          </form>
        </FormSection>
      )}
      <section className="py-6">
        <h3 className="mb-3 font-semibold">{p.all ? t('settings.wg.allPeers') : t('settings.wg.ownPeers')}</h3>
        <DataGrid
          label={t('settings.wg.ownPeers')}
          data={p.items}
          columns={columns}
          getRowId={(x) => String(x.id)}
          maxHeight="520px"
          empty={<EmptyState icon={Cable} title={t('settings.wg.none')}>{t('settings.wg.noneBody')}</EmptyState>}
          card={(x) => <span className="font-mono">{x.address} · {x.note || x.login}</span>}
        />
      </section>
      <Confirm
        open={!!revoke}
        onClose={() => setRevoke(null)}
        title={t('settings.wg.revoke')}
        body={t('settings.wg.revokeBody', { address: revoke?.address ?? '' })}
        confirm={t('settings.wg.revoke')}
        danger
        busy={del.isPending}
        onConfirm={() => revoke && void del.mutateAsync(revoke.id).then(() => setRevoke(null))}
      />
      {conf && <OnceSecret title={t('settings.wg.config')} note={t('settings.wg.configNote')} value={conf.config} file={confName()} onClose={() => setConf(undefined)} />}
    </>
  )
}
