// Software catalogs: the list (default sub view of the software tab), the
// editor (/config/software/catalogs/$id) with entries and targets, and the
// catalog choice for approvals and Flathub adds. Targets are not signed;
// the server validates tenant, shared and group rules again.
import { Link, useNavigate, useParams } from '@tanstack/react-router'
import { ArrowLeft, FolderTree, Plus, Trash2, TriangleAlert, X } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useCan, useMe } from '../../api/me'
import { useTenantName } from '../../app/tenants'
import { Field } from '../../components/form'
import { Confirm } from '../../components/settingsform'
import { EmptyState, ErrorState, LoadingState, errorText } from '../../components/states'
import { toast } from '../../components/toast'
import { Badge, Card, Modal, PageHeader, Switch } from '../../components/ui'
import { useT, type MessageKey } from '../../i18n'
import { ago } from '../../i18n/format'
import {
  useBlueprints,
  useCatalog,
  useCatalogGroups,
  useCatalogs,
  useDeleteCatalog,
  useDevicePick,
  useDirectoryUsers,
  useSaveCatalog,
  useTags,
  type CatalogApp,
  type CatalogInput,
  type CatalogTargets,
  type Mode,
  type SoftwareCatalog,
} from './api'

const modes: Mode[] = ['available', 'request', 'required']
export const modeTone = { available: 'ok', request: 'info', required: 'accent' } as const

/** Catalogs and software requests: catalog admins without device scope; tenant bound sessions allowed (catalogAPI). */
export function useCatalogAdmin() {
  const me = useMe()
  return useCan('admin') && !me.scope_tags.length && !me.scope_groups.length
}

/** Sessions outside a tenant view: remotes, settings, import, shared rows. */
export function useGlobal() {
  const me = useMe()
  return (me.super || !me.tenant) && !me.scope_tags.length && !me.scope_groups.length
}

/** Whether the session may change a catalog: its own tenant's, every one for global sessions (the server checks again). */
export function useCanEdit() {
  const me = useMe()
  const admin = useCatalogAdmin()
  return (c: Pick<SoftwareCatalog, 'tenant_id' | 'targets'>) => admin && !c.targets.redacted && (!me.tenant || c.tenant_id === me.tenant.id)
}

export const emptyTargets = (): CatalogInput['targets'] => ({ all_devices: false, devices: [], blueprints: [], tags: [], groups: [], users: [] })

export function toCatalogInput(c?: SoftwareCatalog, tenant = 1): CatalogInput {
  const tg = c?.targets ?? {}
  return {
    tenant_id: c?.tenant_id ?? tenant,
    name: c?.name ?? '',
    description: c?.description ?? '',
    shared: !!c?.shared,
    entries: (c?.entries ?? []).map(({ app, mode }) => ({ app, mode })),
    targets: { all_devices: !!tg.all_devices, devices: tg.devices ?? [], blueprints: tg.blueprints ?? [], tags: tg.tags ?? [], groups: tg.groups ?? [], users: tg.users ?? [] },
  }
}

export const hasUserTargets = (tg: CatalogTargets) => !!(tg.users?.length || tg.groups?.length)
export const hasVendorRepo = (a?: Pick<CatalogApp, 'sources'>) => !!a?.sources.some((s) => (s.repos ?? []).length > 0)

/**
 * Client mirror of the catalog.assign rule (design 6): adding or raising a
 * required entry, adding an app with vendor repositories, or changing the
 * targets while the result holds a required or vendor repository app. The
 * server decides; this only picks the button label.
 */
export function catalogNeedsApproval(before: CatalogInput | undefined, after: CatalogInput, vendor: (app: string) => boolean): boolean {
  const old = new Map((before?.entries ?? []).map((e) => [e.app, e.mode]))
  for (const e of after.entries) {
    if (e.mode === 'required' && old.get(e.app) !== 'required') return true
    if (!old.has(e.app) && vendor(e.app)) return true
  }
  const sorted = (tg: CatalogInput['targets']) => JSON.stringify(Object.entries(tg).map(([k, v]) => [k, Array.isArray(v) ? [...(v as (string | number)[])].sort() : v]).sort())
  // sharing takes the catalog to every tenant: a change of reach like a target change
  const changed = !before || before.shared !== after.shared || sorted(before.targets) !== sorted(after.targets)
  return changed && after.entries.some((e) => e.mode === 'required' || vendor(e.app))
}

type Names = { blueprint: (id: number) => string; device: (id: string) => string; group: (id: number) => string }

/** One line of who a catalog reaches, like the update ring list. */
export function targetSummary(t: (k: MessageKey, v?: Record<string, string | number>) => string, tg: CatalogTargets, n: Names): string {
  if (tg.redacted) return t('config.cat.redacted')
  const parts = [
    ...(tg.all_devices ? [t('config.cat.allDevices')] : []),
    ...(tg.blueprints ?? []).map(n.blueprint),
    ...(tg.tags ?? []).map((x) => `#${x}`),
    ...(tg.devices ?? []).map(n.device),
    ...(tg.groups ?? []).map(n.group),
    ...(tg.users ?? []),
  ]
  return parts.length ? parts.join(', ') : t('config.cat.nobody')
}

/** A catalog as the inbox diff shows it: entries and targets with names instead of ids. */
export function readableCatalog(c: CatalogInput, n: Names) {
  const tg = c.targets
  return {
    name: c.name,
    description: c.description,
    shared: c.shared,
    entries: (c.entries ?? []).map((e) => `${e.app}: ${e.mode}`).sort(),
    targets: {
      all_devices: tg.all_devices,
      blueprints: (tg.blueprints ?? []).map(n.blueprint).sort(),
      tags: [...(tg.tags ?? [])].sort(),
      devices: (tg.devices ?? []).map(n.device).sort(),
      groups: (tg.groups ?? []).map(n.group).sort(),
      users: [...(tg.users ?? [])].sort(),
    },
  }
}

export function useNames(): Names {
  const bps = useBlueprints()
  const devs = useDevicePick()
  const groups = useCatalogGroups()
  return useMemo(
    () => ({
      blueprint: (id) => bps.data?.items.find((b) => b.id === id)?.name ?? `#${id}`,
      device: (id) => devs.data?.find((d) => d.id === id)?.hostname ?? id,
      group: (id) => groups.data?.find((g) => g.id === id)?.name ?? `#${id}`,
    }),
    [bps.data, devs.data, groups.data],
  )
}

export function CatalogsView() {
  const t = useT()
  const admin = useCatalogAdmin()
  const tenantName = useTenantName()
  const cats = useCatalogs()
  const names = useNames()
  if (cats.error) return <ErrorState error={cats.error} onRetry={() => void cats.refetch()} />
  if (!cats.data) return <LoadingState rows={5} />
  return (
    <Card
      title={t('config.swCatalogs')}
      sub={t('config.cat.sub')}
      bodyClass="!px-0 !py-0"
      action={
        admin && (
          <Link to="/config/software/catalogs/$id" params={{ id: 'new' }} className="btn btn-primary">
            <Plus size={14} aria-hidden /> {t('config.cat.new')}
          </Link>
        )
      }
    >
      {!cats.data.length ? (
        <EmptyState icon={FolderTree} title={t('config.cat.none')}>
          {t('config.cat.noneBody')}
        </EmptyState>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-left">
            <caption className="sr-only">{t('config.swCatalogs')}</caption>
            <thead className="text-meta text-muted">
              <tr className="border-b border-line">
                <th className="px-[var(--pad-card)] py-2 font-medium">{t('config.name')}</th>
                {tenantName && <th className="font-medium">{t('tenant.label')}</th>}
                <th className="num font-medium">{t('config.swApps')}</th>
                <th className="num font-medium">{t('config.mode.required')}</th>
                <th className="font-medium">{t('config.cat.targets')}</th>
                <th className="pr-[var(--pad-card)] font-medium">{t('config.updated')}</th>
              </tr>
            </thead>
            <tbody>
              {cats.data.map((c) => (
                <tr key={c.id} className="row-h border-b border-line align-top last:border-0">
                  <td className="px-[var(--pad-card)] py-1.5">
                    <Link to="/config/software/catalogs/$id" params={{ id: String(c.id) }} className="font-medium hover:text-accent">
                      {c.name}
                    </Link>
                    {c.shared && (
                      <span className="ml-2">
                        <Badge tone="info">{t('config.cat.shared')}</Badge>
                      </span>
                    )}
                    {c.description && <div className="text-meta text-muted">{c.description}</div>}
                  </td>
                  {tenantName && <td className="py-1.5 text-meta">{tenantName(c.tenant_id)}</td>}
                  <td className="num py-1.5">{c.entries.length}</td>
                  <td className="num py-1.5">{c.entries.filter((e) => e.mode === 'required').length}</td>
                  <td className="py-1.5 text-meta text-muted">{targetSummary(t, c.targets, names)}</td>
                  <td className="pr-[var(--pad-card)] py-1.5 text-meta text-muted">{ago(c.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  )
}

export function CatalogPage() {
  const { id } = useParams({ strict: false }) as { id: string }
  const t = useT()
  const cats = useCatalogs()
  if (cats.error) return <ErrorState error={cats.error} onRetry={() => void cats.refetch()} />
  if (!cats.data) return <LoadingState rows={8} />
  const c = cats.data.find((x) => String(x.id) === id)
  if (id !== 'new' && !c) return <EmptyState title={t('state.notFoundTitle')}>{t('state.notFoundBody')}</EmptyState>
  return <CatalogEditor key={id} cat={c} />
}

const list = (s: string) => [...new Set(s.split(',').map((x) => x.trim()).filter(Boolean))]

function CatalogEditor({ cat }: { cat?: SoftwareCatalog }) {
  const t = useT()
  const nav = useNavigate()
  const me = useMe()
  const global = useGlobal()
  const admin = useCatalogAdmin()
  const canEdit = useCanEdit()
  const allTenants = me.multi_tenant && !me.tenant
  const tenant = me.tenant?.id ?? 1
  const apps = useCatalog()
  const bps = useBlueprints()
  const tags = useTags()
  const devs = useDevicePick()
  const groups = useCatalogGroups()
  const users = useDirectoryUsers(global)
  const names = useNames()
  const save = useSaveCatalog()
  const del = useDeleteCatalog()
  const initial = useMemo(() => toCatalogInput(cat, tenant), [cat, tenant])
  const [v, setV] = useState(initial)
  const [tagText, setTagText] = useState(initial.targets.tags.join(', '))
  const [userText, setUserText] = useState(initial.targets.users.join(', '))
  const [host, setHost] = useState('')
  const [hostErr, setHostErr] = useState<string>()
  const [err, setErr] = useState<string>()
  const [drop, setDrop] = useState(false)
  // in the view of all tenants only tenant 1 rows are edited (tenant.pick)
  const pickTenant = allTenants && !!cat && cat.tenant_id !== 1
  const readOnly = (cat ? !canEdit(cat) : !admin) || pickTenant
  const redacted = !!cat?.targets.redacted
  const set = (p: Partial<CatalogInput>) => setV({ ...v, ...p })
  const setTargets = (p: Partial<CatalogInput['targets']>) => setV({ ...v, targets: { ...v.targets, ...p } })
  const allApps = apps.data?.items ?? []
  const appOf = (id: string) => allApps.find((a) => a.id === id)
  // a shared catalog takes tenant 1 shared apps only; others their tenant's and shared ones
  const offer = allApps.filter((a) => !v.entries.some((e) => e.app === a.id) && (a.shared || (!v.shared && (a.tenant_id ?? 1) === v.tenant_id)))
  const out = { ...v, targets: { ...v.targets, tags: list(tagText), users: list(userText).map((x) => x.toLowerCase()) } }
  const noFlatpak = hasUserTargets(out.targets) ? out.entries.filter((e) => !appOf(e.app)?.sources.some((s) => s.kind === 'flatpak')).map((e) => appOf(e.app)?.name ?? e.app) : []
  const notShared = out.shared ? out.entries.filter((e) => appOf(e.app) && !appOf(e.app)?.shared).map((e) => appOf(e.app)?.name ?? e.app) : []
  const approval = me.four_eyes && catalogNeedsApproval(cat && initial, out, (id) => hasVendorRepo(appOf(id)))
  const groupList = [...(groups.data ?? []), ...v.targets.groups.filter((g) => !groups.data?.some((x) => x.id === g)).map((id) => ({ id, name: `#${id}` }))]
  const back = () => void nav({ to: '/config', search: { tab: 'software' } })
  const hosts = (devs.data ?? []).filter((d) => d.tenant_id === v.tenant_id) // devices of the catalog's tenant only
  const addHost = () => {
    const d = hosts.find((x) => x.hostname.toLowerCase() === host.trim().toLowerCase())
    if (!d) return setHostErr(t('config.cat.unknownDevice'))
    setHostErr(undefined)
    setHost('')
    if (!v.targets.devices.includes(d.id)) setTargets({ devices: [...v.targets.devices, d.id] })
  }
  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    setErr(undefined)
    const body: CatalogInput = out.shared ? { ...out, targets: { ...out.targets, devices: [], users: [], groups: [] } } : out
    save.mutate(
      { id: cat?.id, c: body },
      {
        onSuccess: (r) => {
          toast(t(r.pending ? 'config.pendingToast' : 'config.savedToast', { name: v.name }))
          back()
        },
        onError: (e) => setErr(errorText(e)),
      },
    )
  }
  const chip = (key: string | number, label: string, onRemove: () => void) => (
    <li key={key} className="inline-flex items-center gap-1 rounded-md bg-surface-2 py-0.5 pr-0.5 pl-2 text-meta">
      {label}
      {!readOnly && (
        <button type="button" className="grid size-[24px] shrink-0 place-items-center rounded hover:bg-line" aria-label={t('config.cat.removeEntry', { name: label })} onClick={onRemove}>
          <X size={12} />
        </button>
      )}
    </li>
  )
  return (
    <form onSubmit={submit} className="pb-24" noValidate>
      <Link to="/config" search={{ tab: 'software' }} className="mb-3 inline-flex items-center gap-1 text-body text-muted hover:text-fg">
        <ArrowLeft size={14} aria-hidden /> {t('config.tabSoftware')}
      </Link>
      <PageHeader title={cat?.name ?? t('config.cat.new')} sub={cat && t('config.cat.entriesN', { count: cat.entries.length })} />
      {pickTenant && <p className="mb-3 text-meta text-muted">{t('tenant.pick')}</p>}
      {readOnly && !pickTenant && cat && <p className="mb-3 text-meta text-muted">{t('config.cat.readOnly')}</p>}
      <fieldset disabled={readOnly} className="grid gap-[var(--gap)] xl:grid-cols-[minmax(0,1fr)_360px]">
        <legend className="sr-only">{t('config.swCatalogs')}</legend>
        <div className="flex min-w-0 flex-col gap-[var(--gap)]">
          <Card title={t('config.appGeneral')}>
            <div className="grid gap-4">
              <Field label={t('config.name')} required>
                {({ id }) => <input id={id} className="field" maxLength={100} value={v.name} onChange={(e) => set({ name: e.target.value })} />}
              </Field>
              <Field label={t('config.description')}>
                {({ id }) => <textarea id={id} className="field" rows={2} maxLength={1000} value={v.description} onChange={(e) => set({ description: e.target.value })} />}
              </Field>
              {global && v.tenant_id === 1 && (
                <label className="flex items-center justify-between gap-4 text-body">
                  <span>
                    <span className="font-medium">{t('config.cat.shared')}</span>
                    <span className="block text-meta text-muted">{t('config.cat.sharedHelp')}</span>
                  </span>
                  <Switch checked={v.shared} onChange={(x) => set({ shared: x })} label={t('config.cat.shared')} />
                </label>
              )}
            </div>
          </Card>
          <Card title={t('config.cat.entriesTitle')} sub={t('config.cat.entriesSub')}>
            <ul className="mb-3 flex flex-col divide-y divide-line">
              {v.entries.map((e, i) => (
                <li key={e.app} className="flex flex-wrap items-center gap-2 py-1.5">
                  <span className="min-w-0 flex-1 font-medium">
                    {appOf(e.app)?.name ?? cat?.entries.find((x) => x.app === e.app)?.name ?? e.app}
                    <span className="ml-2 font-mono text-micro text-muted">{e.app}</span>
                  </span>
                  <select
                    className="field w-auto"
                    aria-label={t('config.cat.modeOf', { name: appOf(e.app)?.name ?? e.app })}
                    value={e.mode}
                    onChange={(x) => set({ entries: v.entries.map((y, j) => (j === i ? { ...y, mode: x.target.value as Mode } : y)) })}
                  >
                    {modes.map((m) => (
                      <option key={m} value={m}>
                        {t(`config.mode.${m}` as MessageKey)}
                      </option>
                    ))}
                  </select>
                  {!readOnly && (
                    <button type="button" className="btn btn-ghost !h-8 text-bad" aria-label={t('config.cat.removeEntry', { name: appOf(e.app)?.name ?? e.app })} onClick={() => set({ entries: v.entries.filter((_, j) => j !== i) })}>
                      <Trash2 size={14} aria-hidden />
                    </button>
                  )}
                </li>
              ))}
              {!v.entries.length && <li className="py-1.5 text-meta text-muted">{t('config.cat.noEntries')}</li>}
            </ul>
            {!readOnly && (
              <select className="field max-w-sm" aria-label={t('config.cat.addApp')} value="" onChange={(e) => e.target.value && set({ entries: [...v.entries, { app: e.target.value, mode: 'available' }] })}>
                <option value="">{t('config.cat.addApp')}</option>
                {offer.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
            )}
            {notShared.length > 0 && (
              <p role="alert" className="mt-3 flex gap-2 rounded-lg bg-warn-soft p-2 text-meta">
                <TriangleAlert size={14} className="mt-0.5 shrink-0 text-warn" aria-hidden />
                {t('config.cat.notShared', { names: notShared.join(', ') })}
              </p>
            )}
            {noFlatpak.length > 0 && (
              <p role="alert" className="mt-3 flex gap-2 rounded-lg bg-warn-soft p-2 text-meta">
                <TriangleAlert size={14} className="mt-0.5 shrink-0 text-warn" aria-hidden />
                {t('config.cat.noFlatpak', { names: noFlatpak.join(', ') })}
              </p>
            )}
          </Card>
        </div>
        <div className="flex flex-col gap-[var(--gap)]">
          <Card title={t('config.cat.targets')} sub={redacted ? undefined : t('config.cat.targetsSub')}>
            {redacted ? (
              <p className="text-body text-muted">{t('config.cat.redacted')}</p>
            ) : (
              <div className="flex flex-col gap-4">
                <label className="flex items-center justify-between gap-4 text-body">
                  <span className="font-medium">{t('config.cat.allDevices')}</span>
                  <Switch checked={v.targets.all_devices} onChange={(x) => setTargets({ all_devices: x })} label={t('config.cat.allDevices')} />
                </label>
                <fieldset>
                  <legend className="text-body font-medium">{t('config.cat.blueprints')}</legend>
                  <div className="mt-1 flex flex-wrap gap-2">
                    {(bps.data?.items ?? [])
                      // what the server accepts: the catalog's tenant's or shared ones, shared ones only for a shared catalog
                      .filter((b) => !b.pilot_of && (v.targets.blueprints.includes(b.id!) || (b.shared && (b.tenant_id ?? 1) === 1) || (!v.shared && (b.tenant_id ?? 1) === v.tenant_id)))
                      .map((b) => (
                        <label key={b.id} className="inline-flex items-center gap-1.5 rounded-md border border-line px-2 py-1 text-body">
                          <input
                            type="checkbox"
                            checked={v.targets.blueprints.includes(b.id!)}
                            onChange={(e) => setTargets({ blueprints: e.target.checked ? [...v.targets.blueprints, b.id!] : v.targets.blueprints.filter((x) => x !== b.id) })}
                          />
                          {b.name}
                        </label>
                      ))}
                  </div>
                </fieldset>
                <Field label={t('config.cat.tags')} help={t('config.cat.listHelp')}>
                  {({ id, describedBy }) => (
                    <>
                      <input id={id} aria-describedby={describedBy} className="field" list="cat-tags" value={tagText} onChange={(e) => setTagText(e.target.value)} />
                      <datalist id="cat-tags">
                        {(tags.data ?? []).map((x) => (
                          <option key={x} value={x} />
                        ))}
                      </datalist>
                    </>
                  )}
                </Field>
                {!v.shared && (
                  <>
                    <Field label={t('config.cat.devices')} help={t('config.cat.devicesHelp')} error={hostErr}>
                      {({ id, describedBy, invalid }) => (
                        <div className="flex flex-col gap-2">
                          <ul className="flex flex-wrap gap-1.5" aria-label={t('config.cat.devices')}>
                            {v.targets.devices.map((d) => chip(d, names.device(d), () => setTargets({ devices: v.targets.devices.filter((x) => x !== d) })))}
                          </ul>
                          {!readOnly && (
                            <div className="flex gap-2">
                              <input
                                id={id}
                                aria-describedby={describedBy}
                                aria-invalid={invalid || undefined}
                                className="field min-w-0 flex-1 font-mono"
                                list="cat-hosts"
                                value={host}
                                onChange={(e) => setHost(e.target.value)}
                                onKeyDown={(e) => {
                                  if (e.key === 'Enter') {
                                    e.preventDefault()
                                    addHost()
                                  }
                                }}
                              />
                              <datalist id="cat-hosts">
                                {hosts.map((d) => (
                                  <option key={d.id} value={d.hostname} />
                                ))}
                              </datalist>
                              <button type="button" className="btn" disabled={!host.trim()} onClick={addHost}>
                                {t('config.cat.addDevice')}
                              </button>
                            </div>
                          )}
                        </div>
                      )}
                    </Field>
                    <Field label={t('config.cat.users')} help={t('config.cat.usersHelp')}>
                      {({ id, describedBy }) => (
                        <>
                          <input id={id} aria-describedby={describedBy} className="field" type="text" autoComplete="off" list={global ? 'cat-users' : undefined} value={userText} onChange={(e) => setUserText(e.target.value)} />
                          {global && (
                            <datalist id="cat-users">
                              {(users.data ?? []).map((x) => (
                                <option key={x} value={x} />
                              ))}
                            </datalist>
                          )}
                        </>
                      )}
                    </Field>
                    <fieldset>
                      <legend className="text-body font-medium">{t('config.cat.groups')}</legend>
                      <p className="mb-1 text-meta text-muted">{t('config.cat.groupsHelp')}</p>
                      <div className="flex flex-wrap gap-2">
                        {groupList.map((g) => (
                          <label key={g.id} className="inline-flex items-center gap-1.5 rounded-md border border-line px-2 py-1 text-body">
                            <input type="checkbox" checked={v.targets.groups.includes(g.id)} onChange={(e) => setTargets({ groups: e.target.checked ? [...v.targets.groups, g.id] : v.targets.groups.filter((x) => x !== g.id) })} />
                            {g.name}
                          </label>
                        ))}
                        {!groupList.length && <span className="text-meta text-muted">{t('config.cat.noGroups')}</span>}
                      </div>
                    </fieldset>
                    <p className="text-meta text-muted">{t('config.cat.userLevel')}</p>
                  </>
                )}
              </div>
            )}
          </Card>
          {cat && !readOnly && (
            <Card title={t('config.cat.delete')}>
              <p className="mb-3 text-meta text-muted">{t('config.cat.deleteBody')}</p>
              <button type="button" className="btn text-bad" onClick={() => setDrop(true)}>
                <Trash2 size={14} aria-hidden /> {t('config.remove')}
              </button>
            </Card>
          )}
        </div>
      </fieldset>
      {err && (
        <p role="alert" className="mt-[var(--gap)] rounded-lg bg-bad-soft p-3 text-body text-bad">
          {err}
        </p>
      )}
      {!readOnly && (
        <div className="fixed inset-x-0 bottom-0 z-20 border-t border-line bg-surface/95 backdrop-blur lg:left-[var(--sb,244px)]">
          <div className="mx-auto flex max-w-[1600px] items-center justify-end gap-2 px-4 py-2.5 lg:px-6">
            <button
              type="button"
              className="btn"
              onClick={() => {
                setV(initial)
                setTagText(initial.targets.tags.join(', '))
                setUserText(initial.targets.users.join(', '))
              }}
            >
              {t('form.discard')}
            </button>
            <button type="submit" className="btn btn-primary" disabled={!v.name.trim() || save.isPending}>
              {t(approval ? 'config.submitApproval' : 'common.save')}
            </button>
          </div>
        </div>
      )}
      <Confirm
        open={drop}
        onClose={() => setDrop(false)}
        title={t('config.cat.deleteTitle', { name: cat?.name ?? '' })}
        body={t('config.cat.deleteBody')}
        confirm={t('config.remove')}
        danger
        busy={del.isPending}
        onConfirm={() =>
          del.mutate(cat!.id, {
            onSuccess: () => {
              toast(t('config.deletedToast', { name: cat!.name }))
              back()
            },
            onError: (e) => toast(errorText(e), 'error'),
          })
        }
      />
    </form>
  )
}

/**
 * Choice of a catalog the session may edit: approve-all, approving a Flatpak
 * outside the catalogs. tenant is the device's: only its catalogs and shared
 * ones of the default tenant reach it. Nothing is preselected unless the
 * request's own catalog (initial) is editable.
 */
export function CatalogPick({ open, title, initial, tenant, busy, onClose, onPick }: { open: boolean; title: string; initial?: number | null; tenant?: number; busy?: boolean; onClose: () => void; onPick: (id: number) => void }) {
  const t = useT()
  const cats = useCatalogs()
  const canEdit = useCanEdit()
  const editable = (cats.data ?? []).filter((c) => canEdit(c) && (tenant == null || c.tenant_id === tenant || (c.tenant_id === 1 && c.shared)))
  const [sel, setSel] = useState<number>()
  const own = editable.some((c) => c.id === initial)
  const value = sel ?? (own ? initial! : undefined)
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      description={t('config.cat.pickHelp')}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className="btn btn-primary" disabled={!value || busy} onClick={() => value && onPick(value)}>
            {t('config.approve')}
          </button>
        </>
      }
    >
      {cats.error && <ErrorState error={cats.error} />}
      {cats.data && !editable.length && <p className="text-body text-muted">{t('config.cat.noEditable')}</p>}
      {initial != null && !own && cats.data && <p className="mb-3 text-meta text-muted">{t('config.cat.pickManaged')}</p>}
      {editable.length > 0 && (
        <Field label={t('config.swCatalog')}>
          {({ id }) => (
            <select id={id} className="field" value={value ?? ''} onChange={(e) => setSel(Number(e.target.value) || undefined)}>
              {!own && <option value="">{t('config.cat.pickNone')}</option>}
              {editable.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </select>
          )}
        </Field>
      )}
    </Modal>
  )
}
