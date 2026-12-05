// Software: catalogs (catalogs.tsx), apps with sources, Flathub search,
// installed Flatpaks to take over, user requests with approve and deny,
// Flatpak remotes (allowed, blocked, catalog only) and the store settings.
// The app editor is its own page (/config/software/$id); modes and targets
// live in the catalogs.
import { Link, useNavigate, useParams } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { AppWindow, ArrowLeft, Check, Download, Inbox, Plus, RefreshCw, Search, ShieldBan, ShieldCheck, Trash2, X } from 'lucide-react'
import { useMemo, useState } from 'react'
import { ApiError } from '../../api/client'
import { useCan, useMe } from '../../api/me'
import { Field } from '../../components/form'
import { RequestApp, requestTitle } from '../../components/requestapp'
import { Confirm } from '../../components/settingsform'
import { EmptyState, ErrorState, LoadingState, errorText } from '../../components/states'
import { toast } from '../../components/toast'
import { Badge, Card, Modal, PageHeader, Segmented, Switch } from '../../components/ui'
import { useT, type MessageKey } from '../../i18n'
import { ago, fmt } from '../../i18n/format'
import { cx } from '../../lib/cx'
import { useTenantName, useTenants } from '../../app/tenants'
import { searchFlathub, useCatalog, useCatalogs, useRemotes, useRequests, useSoftware, useStoreSettings, type AppRequest, type CatalogApp, type CatalogAppInput, type Mode, type Remote } from './api'
import { CatalogPick, CatalogsView, modeTone, useCanEdit, useCatalogAdmin, useGlobal } from './catalogs'

type Sub = 'catalogs' | 'apps' | 'requests' | 'remotes' | 'settings'

const iconURL = (a: { id: string; icon_hash?: string }) => `/software/icons/${encodeURIComponent(a.id)}?v=${a.icon_hash ?? ''}`

export function SoftwareTab({ sub, setSub, q, setQ }: { sub?: string; setSub: (s?: string) => void; q: string; setQ: (q: string) => void }) {
  const t = useT()
  const cat = useCatalog()
  const global = useGlobal()
  const subs: Sub[] = ['apps', 'requests', ...(global ? (['remotes', 'settings'] as const) : [])]
  const cur = (subs.includes(sub as Sub) ? sub : 'catalogs') as Sub
  const pending = cat.data?.pending_requests ?? 0
  return (
    <div className="flex flex-col gap-[var(--gap)]">
      <Segmented
        label={t('config.softwareViews')}
        value={cur}
        onChange={(v) => setSub(v === 'catalogs' ? undefined : v)}
        options={[
          { value: 'catalogs', label: t('config.swCatalogs') },
          { value: 'apps', label: t('config.swApps') },
          { value: 'requests', label: pending ? t('config.swRequestsN', { count: pending }) : t('config.swRequests') },
          ...(global
            ? [
                { value: 'remotes' as Sub, label: t('config.swRemotes') },
                { value: 'settings' as Sub, label: t('config.swSettings') },
              ]
            : []),
        ]}
      />
      {cur === 'catalogs' && <CatalogsView />}
      {cur === 'apps' && <CatalogView q={q} setQ={setQ} />}
      {cur === 'requests' && <RequestsView />}
      {cur === 'remotes' && <RemotesView />}
      {cur === 'settings' && <SettingsView />}
    </div>
  )
}

function CatalogView({ q, setQ }: { q: string; setQ: (q: string) => void }) {
  const t = useT()
  const admin = useCatalogAdmin()
  const global = useGlobal()
  const tenantName = useTenantName()
  const cat = useCatalog()
  const sw = useSoftware()
  const [flathub, setFlathub] = useState(false)
  const [take, setTake] = useState<string[]>([])
  const cats = useCatalogs()
  const canEdit = useCanEdit()
  const into = (cats.data ?? []).filter(canEdit)
  // take over goes into the shared Standard unless another catalog is chosen
  const [intoSel, setIntoSel] = useState<number>()
  const intoId = intoSel ?? into.find((c) => c.tenant_id === 1 && c.shared && c.name === 'Standard')?.id
  if (cat.error) return <ErrorState error={cat.error} onRetry={() => void cat.refetch()} />
  if (!cat.data) return <LoadingState rows={6} />
  const apps = cat.data.items.filter((a) => `${a.name} ${a.id} ${a.summary ?? ''} ${a.category ?? ''}`.toLowerCase().includes(q.toLowerCase()))
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-full max-w-md">
          <Search size={15} className="absolute top-1/2 left-3 -translate-y-1/2 text-muted" aria-hidden />
          <input type="search" className="field !pl-9" placeholder={t('config.searchApps')} aria-label={t('config.searchApps')} value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        {admin && (
          <span className="ml-auto flex flex-wrap gap-2">
            {global && (
              <button
                type="button"
                className="btn"
                title={t('config.refreshMetaHelp')}
                aria-describedby="refresh-meta-help"
                disabled={sw.refreshMeta.isPending}
                onClick={() =>
                  sw.refreshMeta.mutate(undefined, {
                    onSuccess: (r) => toast(t('config.refreshedMeta', { checked: r.checked, updated: r.updated, failed: r.failed, requests: r.requests }), r.failed ? 'error' : 'ok'),
                    onError: (e) => toast(errorText(e), 'error'),
                  })
                }
              >
                <RefreshCw size={14} aria-hidden className={cx(sw.refreshMeta.isPending && 'animate-spin')} /> {t(sw.refreshMeta.isPending ? 'config.refreshingMeta' : 'config.refreshMeta')}
              </button>
            )}
            <button type="button" className="btn" onClick={() => setFlathub(true)}>
              <Download size={14} aria-hidden /> {t('config.fromFlathub')}
            </button>
            <Link to="/config/software/$id" params={{ id: 'new' }} className="btn btn-primary">
              <Plus size={14} aria-hidden /> {t('config.addApp')}
            </Link>
          </span>
        )}
        {admin && global && (
          <p id="refresh-meta-help" className="w-full text-meta text-muted">
            {t('config.refreshMetaHelp')}
          </p>
        )}
      </div>
      <Card bodyClass="!px-0 !py-0">
        {!apps.length ? (
          <EmptyState icon={AppWindow} title={t('config.noApps')}>
            {t('config.noAppsBody')}
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left">
              <caption className="sr-only">{t('config.swCatalog')}</caption>
              <thead className="text-meta text-muted">
                <tr className="border-b border-line">
                  <th className="w-12 px-[var(--pad-card)] py-2">
                    <span className="sr-only">{t('config.icon')}</span>
                  </th>
                  <th className="py-2 font-medium">{t('config.app')}</th>
                  <th className="font-medium">{t('config.swCatalogs')}</th>
                  {tenantName && <th className="font-medium">{t('tenant.label')}</th>}
                  <th className="font-medium">{t('config.sourcesCol')}</th>
                  <th className="num font-medium">{t('config.installs')}</th>
                  <th className="pr-[var(--pad-card)] font-medium">{t('config.updated')}</th>
                </tr>
              </thead>
              <tbody>
                {apps.map((a) => (
                  <tr key={a.id} className="row-h border-b border-line last:border-0">
                    <td className="px-[var(--pad-card)]">{a.has_icon ? <img src={iconURL(a)} alt="" width={28} height={28} className="rounded" /> : <AppWindow size={22} className="text-muted" aria-hidden />}</td>
                    <td className="py-1.5">
                      <Link to="/config/software/$id" params={{ id: a.id }} className="font-medium hover:text-accent">
                        {a.name}
                      </Link>
                      {!a.enabled && (
                        <Badge tone="off">
                          <span className="ml-1">{t('config.paused')}</span>
                        </Badge>
                      )}
                      <div className="text-meta text-muted">{a.summary || a.category}</div>
                    </td>
                    <td>
                      <span className="flex flex-wrap gap-1">
                        {(a.catalogs ?? []).map((c) => (
                          <Badge key={c.id} tone={modeTone[c.mode] ?? 'neutral'}>
                            {c.name}: {t(`config.mode.${c.mode}` as MessageKey)}
                          </Badge>
                        ))}
                        {a.shared && <Badge tone="info">{t('config.cat.shared')}</Badge>}
                      </span>
                    </td>
                    {tenantName && <td className="text-meta">{tenantName(a.tenant_id)}</td>}
                    <td className="font-mono text-meta text-muted">{a.sources.map((s) => (s.kind === 'flatpak' ? s.flatpak : [s.debian, s.fedora].filter(Boolean).join(' / '))).join(', ')}</td>
                    <td className="num">
                      {a.installs ? (
                        <Link to="/devices" search={{ q: `app:${a.id}` }} className="hover:text-accent">
                          {fmt(a.installs)}
                        </Link>
                      ) : (
                        <span className="text-muted">0</span>
                      )}
                    </td>
                    <td className="pr-[var(--pad-card)] text-meta text-muted">{ago(a.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {global && cat.data.fleet.length > 0 && (
        <Card title={t('config.fleetTitle')} sub={t('config.fleetSub')}>
          <ul className="mb-3 flex flex-col gap-1">
            {cat.data.fleet.map((f) => (
              <li key={f.id}>
                <label className="flex items-center gap-2 text-body">
                  {admin && <input type="checkbox" checked={take.includes(f.id)} onChange={(e) => setTake(e.target.checked ? [...take, f.id] : take.filter((x) => x !== f.id))} />}
                  <span className="font-medium">{f.name}</span>
                  <span className="font-mono text-meta text-muted">{f.id}</span>
                  {f.origin && f.origin !== 'flathub' && <Badge>{f.origin}</Badge>}
                  <span className="ml-auto text-meta text-muted">{t('config.devicesN', { count: f.devices })}</span>
                </label>
              </li>
            ))}
          </ul>
          {admin && (
            <div className="flex flex-wrap gap-2">
              <select className="field w-auto" aria-label={t('config.swCatalog')} value={intoId ?? ''} onChange={(e) => setIntoSel(Number(e.target.value) || undefined)}>
                {intoId == null && <option value="">{t('config.cat.pickNone')}</option>}
                {into.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn"
                disabled={!take.length || !intoId || sw.importFleet.isPending}
                onClick={() =>
                  sw.importFleet.mutate({ flatpaks: take, catalog: intoId! }, {
                    onSuccess: () => {
                      toast(t('config.imported', { count: take.length }))
                      setTake([])
                    },
                    onError: (e) => toast(errorText(e), 'error'),
                  })
                }
              >
                {t('config.takeOver', { count: take.length })}
              </button>
            </div>
          )}
        </Card>
      )}
      <FlathubSearch open={flathub} onClose={() => setFlathub(false)} />
    </>
  )
}

/** Flathub search through the server; adding takes name, summary, category and icon over. */
export function FlathubSearch({ open, onClose }: { open: boolean; onClose: () => void }) {
  const t = useT()
  const nav = useNavigate()
  const sw = useSoftware()
  const [draft, setDraft] = useState('')
  const [q, setQ] = useState('')
  const [mode, setMode] = useState<Mode>('available')
  const cats = useCatalogs()
  const canEdit = useCanEdit()
  const editable = (cats.data ?? []).filter(canEdit)
  // no preselection: a required app must not land in the alphabetically first catalog
  const [target, setCatalog] = useState<number>()
  const hits = useQuery({ queryKey: ['config', 'flathub', q], enabled: q.length >= 2, queryFn: () => searchFlathub(q), staleTime: 60_000 })
  return (
    <Modal open={open} onClose={onClose} title={t('config.fromFlathub')} description={t('config.flathubSub')} wide>
      <form
        className="mb-3 flex flex-wrap gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          setQ(draft.trim())
        }}
      >
        <input type="search" className="field min-w-0 flex-1" minLength={2} maxLength={80} placeholder={t('config.flathubPlaceholder')} aria-label={t('config.fromFlathub')} value={draft} onChange={(e) => setDraft(e.target.value)} autoFocus />
        <select className="field w-auto" aria-label={t('config.mode')} value={mode} onChange={(e) => setMode(e.target.value as Mode)}>
          {(['available', 'request', 'required'] as const).map((m) => (
            <option key={m} value={m}>
              {t(`config.modeLong.${m}` as MessageKey)}
            </option>
          ))}
        </select>
        <select className="field w-auto" aria-label={t('config.swCatalog')} value={target ?? ''} onChange={(e) => setCatalog(Number(e.target.value) || undefined)}>
          <option value="">{t(editable.length ? 'config.cat.pickNone' : 'config.cat.noEditable')}</option>
          {editable.map((c) => (
            <option key={c.id} value={c.id}>
              {c.name}
            </option>
          ))}
        </select>
        <button className="btn btn-primary">{t('config.search')}</button>
      </form>
      {hits.isFetching && <LoadingState rows={3} />}
      {hits.error && <ErrorState error={hits.error} />}
      {hits.data && !hits.data.length && <EmptyState title={t('config.flathubNone')} />}
      <ul className="flex max-h-[50vh] flex-col divide-y divide-line overflow-y-auto">
        {(hits.data ?? []).map((h) => (
          <li key={h.id} className="flex items-center gap-3 py-2">
            {h.icon ? <img src={`/software/flathub/icon?u=${encodeURIComponent(h.icon)}`} alt="" width={32} height={32} className="rounded" /> : <AppWindow size={28} className="text-muted" aria-hidden />}
            <div className="min-w-0 flex-1">
              <div className="font-medium">{h.name}</div>
              <div className="truncate text-meta text-muted">{h.summary}</div>
              <div className="font-mono text-micro text-muted">{h.id}</div>
            </div>
            <button
              type="button"
              className="btn"
              disabled={sw.addFlathub.isPending || !target}
              onClick={() =>
                sw.addFlathub.mutate(
                  { id: h.id, mode, catalog: target! },
                  {
                    onSuccess: (r) => {
                      onClose()
                      if (r.pending) toast(t('config.pendingToast', { name: h.name }))
                      else {
                        toast(t('config.savedToast', { name: h.name }))
                        if (r.id) void nav({ to: '/config/software/$id', params: { id: String(r.id) } })
                      }
                    },
                    onError: (e) => toast(e instanceof ApiError && e.status === 409 ? t('config.inCatalog') : errorText(e), 'error'),
                  },
                )
              }
            >
              <Plus size={14} aria-hidden /> {t('config.addToCatalog')}
            </button>
          </li>
        ))}
      </ul>
    </Modal>
  )
}

type Decide = { r: AppRequest; op: 'approve' | 'approve-all' | 'deny'; install?: boolean }

function RequestsView() {
  const t = useT()
  const admin = useCatalogAdmin()
  const reqs = useRequests()
  const sw = useSoftware()
  const [pick, setPick] = useState<Decide>()
  if (reqs.error) return <ErrorState error={reqs.error} onRetry={() => void reqs.refetch()} />
  if (!reqs.data) return <LoadingState rows={5} />
  const send = ({ r, op, install = false }: Decide, catalog?: number) =>
    sw.decide.mutate(
      { id: r.id, op, install, catalog },
      {
        onSuccess: (res) => {
          setPick(undefined)
          toast(res.pending ? t('config.pendingToast', { name: requestTitle(r) }) : t(op === 'deny' ? 'config.denied' : install ? 'config.approvedInstall' : 'config.approved'))
        },
        onError: (e) => toast(errorText(e), 'error'),
      },
    )
  // approve-all and a Flatpak outside the catalogs need the catalog the app goes into
  const decide = (d: Decide) => (d.op === 'approve-all' || (d.op !== 'deny' && d.r.flatpak && !d.r.app) ? setPick(d) : send(d))
  return (
    <Card bodyClass="!px-0 !py-0">
      <CatalogPick
        key={pick ? `${pick.r.id}-${pick.op}` : 'none'}
        open={!!pick}
        title={pick?.op === 'approve-all' ? t('config.approveAll') : t('config.cat.pick')}
        initial={pick?.r.catalog_id}
        tenant={pick?.r.tenant_id}
        reach={pick?.r.reaching_catalogs}
        busy={sw.decide.isPending}
        onClose={() => setPick(undefined)}
        onPick={(c) => pick && send(pick, c)}
      />
      {!reqs.data.length ? (
        <EmptyState icon={Inbox} title={t('config.noRequests')}>
          {t('config.noRequestsBody')}
        </EmptyState>
      ) : (
        <ul className="divide-y divide-line">
          {reqs.data.map((r) => (
            <li key={r.id} className="flex flex-wrap items-center gap-3 px-[var(--pad-card)] py-2.5">
              <div className="min-w-0 flex-1 basis-64">
                <RequestApp
                  r={r}
                  name={r.app_name || r.app || r.flatpak}
                  deviceId={r.device_id}
                  badges={
                    <>
                      <Badge tone={r.status === 'pending' ? 'warn' : r.status === 'approved' ? 'ok' : 'off'}>{t(`config.req.${r.status}` as MessageKey)}</Badge>
                      {r.flatpak && !r.app && <Badge>{t('config.outsideCatalog')}</Badge>}
                      {r.per_user && r.user && <Badge tone="info">{t('config.forUser', { user: r.user })}</Badge>}
                      {r.install && (
                        <Badge tone={r.install_state === 'installed' ? 'ok' : r.install_state === 'install_failed' ? 'bad' : 'info'}>
                          {t(`config.inst.${r.install_state || 'pending'}` as MessageKey)}
                        </Badge>
                      )}
                    </>
                  }
                />
                {r.install_error && <p className="text-meta text-bad">{r.install_error}</p>}
                <div className="text-meta text-muted">
                  {t('config.requestBy', { user: r.user || '·', host: r.hostname })} · {ago(r.created_at)}
                  {r.catalog && ` · ${t('config.viaCatalog', { name: r.catalog })}`}
                  {r.decided_by && ` · ${t('config.decidedBy', { by: r.decided_by })}`}
                </div>
                {r.note && <p className="mt-0.5 text-body">„{r.note}“</p>}
              </div>
              {admin && r.status === 'pending' && (
                <span className="flex flex-wrap gap-2">
                  <button type="button" className="btn" onClick={() => decide({ r, op: 'deny' })}>
                    <X size={14} aria-hidden /> {t('config.deny')}
                  </button>
                  <button type="button" className="btn" onClick={() => decide({ r, op: 'approve-all' })}>
                    {t('config.approveAll')}
                  </button>
                  <button type="button" className="btn" onClick={() => decide({ r, op: 'approve', install: true })}>
                    {t('config.approveInstall')}
                  </button>
                  <button type="button" className="btn btn-primary" onClick={() => decide({ r, op: 'approve' })}>
                    <Check size={14} aria-hidden /> {t('config.approve')}
                  </button>
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
    </Card>
  )
}

function RemotesView() {
  const t = useT()
  const admin = useCan('admin')
  const rs = useRemotes()
  const sw = useSoftware()
  const [edit, setEdit] = useState<Remote>()
  const [unmanage, setUnmanage] = useState<string>()
  if (rs.error) return <ErrorState error={rs.error} onRetry={() => void rs.refetch()} />
  if (!rs.data) return <LoadingState rows={5} />
  const op = (name: string, o: 'allow' | 'block' | 'filter' | 'unmanage') => sw.remoteOp.mutate({ name, op: o }, { onSuccess: () => toast(t('config.remoteSaved', { name })), onError: (e) => toast(errorText(e), 'error') })
  const managed = rs.data.filter((r) => r.managed)
  const found = rs.data.filter((r) => !r.managed)
  return (
    <>
      <Card title={t('config.managedRemotes')} sub={t('config.managedRemotesSub')} action={admin && <button type="button" className="btn" onClick={() => setEdit({ name: '', url: 'https://', title: '', state: 'allowed', catalog_only: false, devices: 0, managed: false })}><Plus size={14} aria-hidden /> {t('config.addRemote')}</button>} bodyClass="!px-0 !pb-1">
        <ul className="divide-y divide-line">
          {managed.map((r) => (
            <li key={r.name} className="flex flex-wrap items-center gap-3 px-[var(--pad-card)] py-2.5">
              <div className="min-w-0 flex-1 basis-64">
                <div className="flex flex-wrap items-center gap-2 font-medium">
                  {r.title || r.name}
                  <Badge tone={r.state === 'blocked' ? 'bad' : 'ok'}>{t(r.state === 'blocked' ? 'config.blocked' : 'config.allowed')}</Badge>
                  {r.catalog_only && <Badge tone="info">{t('config.catalogOnly')}</Badge>}
                </div>
                <div className="truncate font-mono text-meta text-muted">{r.url}</div>
                <div className="text-meta text-muted">{t('config.devicesN', { count: r.devices })}</div>
              </div>
              {admin && (
                <span className="flex flex-wrap gap-1.5">
                  {r.state === 'blocked' ? (
                    <button type="button" className="btn" onClick={() => op(r.name, 'allow')}>
                      <ShieldCheck size={14} aria-hidden /> {t('config.allow')}
                    </button>
                  ) : (
                    <button type="button" className="btn" onClick={() => op(r.name, 'block')}>
                      <ShieldBan size={14} aria-hidden /> {t('config.block')}
                    </button>
                  )}
                  <button type="button" className="btn" aria-pressed={r.catalog_only} onClick={() => op(r.name, 'filter')}>
                    {t('config.catalogOnly')}
                  </button>
                  <button type="button" className="btn" onClick={() => setEdit(r)}>
                    {t('config.edit')}
                  </button>
                  <button type="button" className="btn btn-ghost text-bad" aria-label={t('config.unmanage', { name: r.name })} onClick={() => setUnmanage(r.name)}>
                    <Trash2 size={14} aria-hidden />
                  </button>
                </span>
              )}
            </li>
          ))}
        </ul>
      </Card>
      <Confirm
        open={!!unmanage}
        onClose={() => setUnmanage(undefined)}
        title={t('config.unmanage', { name: unmanage ?? '' })}
        body={t('config.unmanageBody')}
        confirm={t('config.unmanage', { name: unmanage ?? '' })}
        danger
        busy={sw.remoteOp.isPending}
        onConfirm={() => {
          op(unmanage!, 'unmanage')
          setUnmanage(undefined)
        }}
      />
      {found.length > 0 && (
        <Card title={t('config.foundRemotes')} sub={t('config.foundRemotesSub')} bodyClass="!px-0 !pb-1">
          <ul className="divide-y divide-line">
            {found.map((r) => (
              <li key={r.name} className="flex flex-wrap items-center gap-3 px-[var(--pad-card)] py-2.5">
                <div className="min-w-0 flex-1 basis-64">
                  <div className="font-medium">{r.title || r.name}</div>
                  <div className="truncate font-mono text-meta text-muted">{r.url}</div>
                  <Link to="/devices" search={{ q: `remote:${r.name}` }} className="text-meta text-accent hover:underline">
                    {t('config.devicesN', { count: r.devices })}
                  </Link>
                </div>
                {admin && (
                  <span className="flex gap-1.5">
                    <button type="button" className="btn" onClick={() => sw.saveRemote.mutate({ ...r, state: 'allowed' }, { onSuccess: () => toast(t('config.remoteSaved', { name: r.name })), onError: (e) => toast(errorText(e), 'error') })}>
                      {t('config.manageAllowed')}
                    </button>
                    <button type="button" className="btn" onClick={() => sw.saveRemote.mutate({ ...r, state: 'blocked' }, { onSuccess: () => toast(t('config.remoteSaved', { name: r.name })), onError: (e) => toast(errorText(e), 'error') })}>
                      {t('config.manageBlocked')}
                    </button>
                  </span>
                )}
              </li>
            ))}
          </ul>
        </Card>
      )}
      {edit && <RemoteForm remote={edit} onClose={() => setEdit(undefined)} />}
    </>
  )
}

function RemoteForm({ remote, onClose }: { remote: Remote; onClose: () => void }) {
  const t = useT()
  const sw = useSoftware()
  const [r, setR] = useState(remote)
  const [err, setErr] = useState<string>()
  const isNew = !remote.name
  return (
    <Modal
      open
      onClose={onClose}
      title={t(isNew ? 'config.addRemote' : 'config.editRemote', { name: remote.name })}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={!r.name || sw.saveRemote.isPending}
            onClick={() =>
              sw.saveRemote.mutate(r, {
                onSuccess: () => {
                  toast(t('config.remoteSaved', { name: r.name }))
                  onClose()
                },
                onError: (e) => setErr(errorText(e)),
              })
            }
          >
            {t('common.save')}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <Field label={t('config.name')} required help={t('config.remoteNameHelp')}>
          {({ id, describedBy }) => <input id={id} aria-describedby={describedBy} className="field font-mono" readOnly={!isNew} value={r.name} onChange={(e) => setR({ ...r, name: e.target.value })} />}
        </Field>
        <Field label={t('config.url')} help={t('config.remoteUrlHelp')} error={err}>
          {({ id, describedBy, invalid }) => <input id={id} aria-describedby={describedBy} aria-invalid={invalid || undefined} className="field font-mono" value={r.url} onChange={(e) => setR({ ...r, url: e.target.value })} />}
        </Field>
        <Field label={t('config.remoteTitle')}>{({ id }) => <input id={id} className="field" maxLength={80} value={r.title} onChange={(e) => setR({ ...r, title: e.target.value })} />}</Field>
        <Segmented
          label={t('config.state')}
          value={r.state === 'blocked' ? 'blocked' : 'allowed'}
          onChange={(v) => setR({ ...r, state: v })}
          options={[
            { value: 'allowed', label: t('config.allowed') },
            { value: 'blocked', label: t('config.blocked') },
          ]}
        />
        <label className="flex items-center justify-between gap-4 text-body">
          <span>
            <span className="font-medium">{t('config.catalogOnly')}</span>
            <span className="block text-meta text-muted">{t('config.catalogOnlyHelp')}</span>
          </span>
          <Switch checked={r.catalog_only} onChange={(v) => setR({ ...r, catalog_only: v })} label={t('config.catalogOnly')} />
        </label>
      </div>
    </Modal>
  )
}

function SettingsView() {
  const t = useT()
  const admin = useCan('admin')
  const q = useStoreSettings()
  const sw = useSoftware()
  if (q.error) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  if (!q.data) return <LoadingState rows={3} />
  const set = q.data
  const rows = [
    ['restrict_flathub', 'config.setRestrict', 'config.setRestrictHelp'],
    ['stores_read_only', 'config.setReadOnly', 'config.setReadOnlyHelp'],
    ['only_managed_remotes', 'config.setManaged', 'config.setManagedHelp'],
  ] as const
  return (
    <Card title={t('config.swSettings')} sub={t('config.settingsSub')}>
      <ul className="flex flex-col gap-4">
        {rows.map(([k, label, help]) => (
          <li key={k} className="flex items-start justify-between gap-6">
            <div>
              <div className="text-body font-medium" id={`set-${k}`}>
                {t(label)}
              </div>
              <p className="text-meta text-muted">{t(help)}</p>
            </div>
            <Switch
              checked={set[k]}
              disabled={!admin || sw.saveSettings.isPending}
              label={t(label)}
              onChange={(v) => sw.saveSettings.mutate({ ...set, [k]: v }, { onSuccess: () => toast(t('config.settingsSaved')), onError: (e) => toast(errorText(e), 'error') })}
            />
          </li>
        ))}
      </ul>
    </Card>
  )
}

// ---- app editor ----

export type Form = {
  id: string
  name: string
  summary: string
  category: string
  enabled: boolean
  shared: boolean
  tenant?: number
  flatpak: string
  remote: string
  debian: string
  fedora: string
  prefer: 'flatpak' | 'package'
  detect: string
  repoName: string
  debUrl: string
  debSuite: string
  debComponents: string
  debKey: string
  rpmUrl: string
  rpmKey: string
  rpmSigned: boolean
  // what the form does not edit goes back unchanged: the repositories it
  // shows (name, key_file), other repositories (openSUSE, more of a family)
  // and further sources
  debBase?: Repo
  rpmBase?: Repo
  extraRepos: Repo[]
  extraSources: Source[]
}

type Source = CatalogApp['sources'][number]
type Repo = NonNullable<Source['repos']>[number]

export function toForm(a?: CatalogApp): Form {
  const f: Form = { id: a?.id ?? '', name: a?.name ?? '', summary: a?.summary ?? '', category: a?.category ?? '', enabled: a?.enabled ?? true, shared: !!a?.shared, flatpak: '', remote: 'flathub', debian: '', fedora: '', prefer: 'flatpak', detect: (a?.detect ?? []).join(' '), repoName: '', debUrl: '', debSuite: '', debComponents: '', debKey: '', rpmUrl: '', rpmKey: '', rpmSigned: false, extraRepos: [], extraSources: [] }
  let flatpak = false
  let pkg = false
  ;(a?.sources ?? []).forEach((s, i) => {
    if (s.kind === 'flatpak' && !flatpak) {
      flatpak = true
      f.flatpak = s.flatpak ?? ''
      f.remote = s.remote || 'flathub'
    } else if (s.kind === 'package' && !pkg) {
      pkg = true
      f.debian = s.debian ?? ''
      f.fedora = s.fedora ?? ''
      if (i === 0) f.prefer = 'package'
      for (const r of s.repos ?? []) {
        if (r.family === 'debian' && !f.debBase) {
          f.debBase = r
          f.repoName ||= r.name ?? ''
          Object.assign(f, { debUrl: r.url ?? '', debSuite: r.suites ?? '', debComponents: r.components ?? '', debKey: (r.key ?? '').trim() })
        } else if (r.family === 'fedora' && !f.rpmBase) {
          f.rpmBase = r
          f.repoName ||= r.name ?? ''
          Object.assign(f, { rpmUrl: r.url ?? '', rpmKey: (r.key ?? '').trim(), rpmSigned: !!r.signed_metadata })
        } else f.extraRepos.push(r)
      }
    } else f.extraSources.push(s)
  })
  return f
}

/** A repository the form shows: the stored one with the edited fields; a key_file stays until a key is pasted. */
function formRepo(base: Repo | undefined, name: string, edited: Repo): Repo {
  const r: Repo = { ...base, name: base?.name || name, ...edited }
  if (r.key) delete r.key_file
  else delete r.key
  return r
}

/** The catalog app as the API takes it; packages first, vendor repository named after the app. */
export function fromForm(f: Form, icon?: string, removeIcon?: boolean): CatalogAppInput {
  const words = (s: string) => s.split(/\s+/).filter(Boolean)
  const srcs: CatalogAppInput['sources'] = []
  if (f.flatpak.trim()) srcs.push({ kind: 'flatpak', flatpak: f.flatpak.trim(), ...(f.remote && f.remote !== 'flathub' ? { remote: f.remote } : {}) })
  const repos: Repo[] = []
  const repoName = f.repoName || f.id
  if (f.debUrl.trim()) repos.push(formRepo(f.debBase, repoName, { family: 'debian', url: f.debUrl.trim(), suites: f.debSuite.trim(), components: f.debComponents.trim(), key: f.debKey.trim() }))
  if (f.rpmUrl.trim()) repos.push(formRepo(f.rpmBase, repoName, { family: 'fedora', url: f.rpmUrl.trim(), key: f.rpmKey.trim(), signed_metadata: f.rpmSigned }))
  repos.push(...f.extraRepos)
  const deb = words(f.debian).join(' ')
  const rpm = words(f.fedora).join(' ')
  if (deb || rpm) {
    const pkg = { kind: 'package' as const, debian: deb || undefined, fedora: rpm || undefined, ...(repos.length ? { repos } : {}) }
    if (f.prefer === 'package') srcs.unshift(pkg)
    else srcs.push(pkg)
  }
  srcs.push(...f.extraSources)
  return { id: f.id.trim(), name: f.name.trim(), summary: f.summary.trim(), category: f.category.trim(), enabled: f.enabled, shared: f.shared, ...(f.tenant ? { tenant_id: f.tenant } : {}), sources: srcs, detect: words(f.detect), ...(icon ? { icon } : {}), remove_icon: !!removeIcon }
}

export function AppPage() {
  const { id } = useParams({ strict: false }) as { id: string }
  const t = useT()
  const cat = useCatalog()
  if (cat.error) return <ErrorState error={cat.error} onRetry={() => void cat.refetch()} />
  if (!cat.data) return <LoadingState rows={8} />
  const app = cat.data.items.find((a) => a.id === id)
  if (id !== 'new' && !app) return <EmptyState title={t('state.notFoundTitle')}>{t('state.notFoundBody')}</EmptyState>
  return <AppEditor key={id} app={app} />
}

function AppEditor({ app }: { app?: CatalogApp }) {
  const t = useT()
  const nav = useNavigate()
  const me = useMe()
  const global = useGlobal()
  const tenantName = useTenantName()
  const tenants = useTenants()
  const isNew = !app
  // a tenant 1 app is edited by global sessions only; tenant apps by their tenant
  const admin = useCatalogAdmin() && (isNew || (me.tenant ? app.tenant_id === me.tenant.id : true))
  const sw = useSoftware()
  const remotes = useRemotes()
  const initial = useMemo(() => toForm(app), [app])
  const [f, setF] = useState(initial)
  const [icon, setIcon] = useState<string>()
  const [removeIcon, setRemoveIcon] = useState(false)
  const [iconInput, setIconInput] = useState(0) // a new key empties the file input
  const [err, setErr] = useState<string>()
  const [confirm, setConfirm] = useState(false)
  const set = (p: Partial<Form>) => setF({ ...f, ...p })
  const needsPkgs = (f.debUrl.trim() || f.rpmUrl.trim()) && !f.debian.trim() && !f.fedora.trim()
  const valid = /^[a-z0-9][a-z0-9-]{0,47}$/.test(f.id) && f.name.trim() && (f.flatpak.trim() || f.debian.trim() || f.fedora.trim()) && !needsPkgs
  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    setErr(undefined)
    sw.saveApp.mutate(
      { isNew, app: fromForm(f, icon, removeIcon) },
      {
        onSuccess: (r) => {
          toast(t(r.pending ? 'config.pendingToast' : 'config.savedToast', { name: f.name }))
          void nav({ to: '/config', search: { tab: 'software' } })
        },
        onError: (e) => setErr(errorText(e)),
      },
    )
  }
  const field = (k: keyof Form, label: string, help?: string, mono = false) => (
    <Field label={label} help={help}>
      {({ id, describedBy }) => <input id={id} aria-describedby={describedBy} className={cx('field', mono && 'font-mono')} spellCheck={!mono} value={String(f[k])} onChange={(e) => set({ [k]: e.target.value } as Partial<Form>)} />}
    </Field>
  )
  return (
    <form onSubmit={submit} className="pb-24" noValidate>
      <Link to="/config" search={{ tab: 'software' }} className="mb-3 inline-flex items-center gap-1 text-body text-muted hover:text-fg">
        <ArrowLeft size={14} aria-hidden /> {t('config.tabSoftware')}
      </Link>
      <PageHeader title={app?.name ?? t('config.addApp')} sub={app && t('config.devicesN', { count: app.installs })} />
      <fieldset disabled={!admin} className="grid gap-[var(--gap)] xl:grid-cols-[minmax(0,1fr)_360px]">
        <legend className="sr-only">{t('config.app')}</legend>
        <div className="flex min-w-0 flex-col gap-[var(--gap)]">
          <Card title={t('config.appGeneral')}>
            <div className="grid gap-4 md:grid-cols-2">
              <Field label={t('config.appId')} required help={t('config.appIdHelp')} error={f.id && !/^[a-z0-9][a-z0-9-]{0,47}$/.test(f.id) ? t('config.appIdHelp') : undefined}>
                {({ id, describedBy, invalid }) => <input id={id} aria-describedby={describedBy} aria-invalid={invalid || undefined} className="field font-mono" readOnly={!isNew} value={f.id} onChange={(e) => set({ id: e.target.value })} />}
              </Field>
              <Field label={t('config.name')} required>
                {({ id }) => <input id={id} className="field" maxLength={80} value={f.name} onChange={(e) => set({ name: e.target.value })} />}
              </Field>
              <div className="md:col-span-2">{field('summary', t('config.summary'))}</div>
              <Field label={t('config.category')}>
                {({ id }) => (
                  <>
                    <input id={id} className="field" list="app-categories" maxLength={40} value={f.category} onChange={(e) => set({ category: e.target.value })} />
                    <datalist id="app-categories">
                      {['Internet', 'Office', 'Communication', 'Multimedia', 'Graphics', 'Development', 'Security', 'Utilities'].map((c) => (
                        <option key={c} value={c} />
                      ))}
                    </datalist>
                  </>
                )}
              </Field>
              {isNew && tenantName && (
                <Field label={t('tenant.label')}>
                  {({ id }) => (
                    <select id={id} className="field" value={f.tenant ?? 1} onChange={(e) => set({ tenant: Number(e.target.value), shared: Number(e.target.value) === 1 && f.shared })}>
                      {(tenants.data ?? [{ id: 1, name: tenantName(1) }]).map((x) => (
                        <option key={x.id} value={x.id}>
                          {x.name}
                        </option>
                      ))}
                    </select>
                  )}
                </Field>
              )}
            </div>
          </Card>
          <Card title={t('config.sourcesCol')} sub={t('config.howInstalls')}>
            <div className="grid gap-4 md:grid-cols-2">
              {field('flatpak', t('config.flatpakId'), t('config.flatpakIdHelp'), true)}
              <Field label={t('config.remote')}>
                {({ id }) => (
                  <select id={id} className="field" value={f.remote} onChange={(e) => set({ remote: e.target.value })}>
                    <option value="flathub">flathub</option>
                    {/* tenant sessions cannot list the remotes: the app's own one stays shown */}
                    {f.remote !== 'flathub' && !remotes.data?.some((r) => r.managed && r.name === f.remote) && <option value={f.remote}>{f.remote}</option>}
                    {(remotes.data ?? [])
                      .filter((r) => r.managed && r.name !== 'flathub')
                      .map((r) => (
                        <option key={r.name} value={r.name}>
                          {r.name}
                        </option>
                      ))}
                  </select>
                )}
              </Field>
              {field('debian', t('config.debian'), undefined, true)}
              {field('fedora', t('config.fedora'), undefined, true)}
              <Field label={t('config.prefer')}>
                {({ id }) => (
                  <select id={id} className="field" value={f.prefer} onChange={(e) => set({ prefer: e.target.value as Form['prefer'] })}>
                    <option value="flatpak">{t('config.preferFlatpak')}</option>
                    <option value="package">{t('config.preferPackage')}</option>
                  </select>
                )}
              </Field>
              {field('detect', t('config.detect'), t('config.detectHelp'), true)}
            </div>
            <details className="mt-4 rounded-lg border border-line p-3" open={!!(f.debUrl || f.rpmUrl)}>
              <summary className="cursor-pointer font-medium">{t('config.vendorRepo')}</summary>
              <p className="mt-1 mb-3 text-meta text-muted">{t('config.vendorRepoHelp')}</p>
              {needsPkgs && <p className="mb-2 text-meta font-medium text-bad">{t('config.vendorNeedsPkgs')}</p>}
              <div className="grid gap-4 md:grid-cols-3">
                {field('debUrl', t('config.debUrl'), undefined, true)}
                {field('debSuite', t('config.suite'), undefined, true)}
                {field('debComponents', t('config.components'), undefined, true)}
              </div>
              <Field label={t('config.debKey')} help={t('config.keyHelp')}>
                {({ id, describedBy }) => <textarea id={id} aria-describedby={describedBy} rows={3} spellCheck={false} className="field font-mono text-meta" value={f.debKey} onChange={(e) => set({ debKey: e.target.value })} />}
              </Field>
              <div className="mt-4 grid gap-4">
                {field('rpmUrl', t('config.rpmUrl'), t('config.rpmUrlHelp'), true)}
                <Field label={t('config.rpmKey')} help={t('config.keyHelp')}>
                  {({ id, describedBy }) => <textarea id={id} aria-describedby={describedBy} rows={3} spellCheck={false} className="field font-mono text-meta" value={f.rpmKey} onChange={(e) => set({ rpmKey: e.target.value })} />}
                </Field>
                <label className="flex items-center gap-2 text-body">
                  <input type="checkbox" checked={f.rpmSigned} onChange={(e) => set({ rpmSigned: e.target.checked })} /> {t('config.signedMetadata')}
                </label>
              </div>
            </details>
          </Card>
          <Card title={t('config.availability')}>
            <label className="mb-4 flex items-center justify-between gap-4 text-body">
              <span className="font-medium">{t('config.inCatalogLabel')}</span>
              <Switch checked={f.enabled} onChange={(v) => set({ enabled: v })} label={t('config.inCatalogLabel')} />
            </label>
            {global && (f.tenant ?? app?.tenant_id ?? me.tenant?.id ?? 1) === 1 && (
              <label className="mb-4 flex items-center justify-between gap-4 text-body">
                <span>
                  <span className="font-medium">{t('config.cat.shared')}</span>
                  <span className="block text-meta text-muted">{t('config.sharedAppHelp')}</span>
                </span>
                <Switch checked={f.shared} onChange={(v) => set({ shared: v })} label={t('config.cat.shared')} />
              </label>
            )}
            <div className="text-body font-medium">{t('config.cat.inCatalogs')}</div>
            {app?.catalogs?.length ? (
              <ul className="mt-1 flex flex-wrap gap-1.5">
                {app.catalogs.map((c) => (
                  <li key={c.id}>
                    <Link to="/config/software/catalogs/$id" params={{ id: String(c.id) }} className="hover:text-accent">
                      <Badge tone={modeTone[c.mode] ?? 'neutral'}>
                        {c.name}: {t(`config.mode.${c.mode}` as MessageKey)}
                      </Badge>
                    </Link>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-1 text-meta text-muted">{t('config.cat.inNoCatalog')}</p>
            )}
          </Card>
        </div>
        <div className="flex flex-col gap-[var(--gap)]">
          <Card title={t('config.icon')}>
            {app?.has_icon && !removeIcon && !icon && <img src={iconURL(app)} alt="" width={64} height={64} className="mb-3 rounded" />}
            <label className="btn w-fit cursor-pointer">
              {t('config.uploadIcon')}
              <input
                key={iconInput}
                type="file"
                accept="image/png"
                className="sr-only"
                onChange={async (e) => {
                  const file = e.target.files?.[0]
                  if (!file) return
                  const b = new Uint8Array(await file.arrayBuffer())
                  let bin = ''
                  b.forEach((x) => (bin += String.fromCharCode(x)))
                  setIcon(btoa(bin))
                }}
              />
            </label>
            {icon && <p className="mt-2 text-meta text-ok">{t('config.iconChosen')}</p>}
            <p className="mt-2 text-meta text-muted">{t('config.iconHelp')}</p>
            {app?.has_icon && (
              <label className="mt-2 flex items-center gap-2 text-body">
                <input type="checkbox" checked={removeIcon} onChange={(e) => setRemoveIcon(e.target.checked)} /> {t('config.removeIcon')}
              </label>
            )}
          </Card>
          <Card title={t('config.howTitle')}>
            <p className="text-meta text-muted">{t('config.howBody')}</p>
          </Card>
          {app && admin && (
            <Card title={t('config.removeApp')}>
              <p className="mb-3 text-meta text-muted">{t('config.removeAppHint')}</p>
              <button type="button" className="btn text-bad" onClick={() => setConfirm(true)}>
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
      {admin && (
        <div className="fixed inset-x-0 bottom-0 z-20 border-t border-line bg-surface/95 backdrop-blur lg:left-[var(--sb,244px)]">
          <div className="mx-auto flex max-w-[1600px] items-center justify-end gap-2 px-4 py-2.5 lg:px-6">
            <span className="mr-auto text-body text-muted">{t('config.appSaveHint')}</span>
            <button
              type="button"
              className="btn"
              onClick={() => {
                setF(initial)
                setIcon(undefined)
                setRemoveIcon(false)
                setIconInput((n) => n + 1)
              }}
            >
              {t('form.discard')}
            </button>
            <button type="submit" className="btn btn-primary" disabled={!valid || sw.saveApp.isPending}>
              {t((app?.catalogs?.some((c) => c.mode === 'required') || f.debUrl.trim() || f.rpmUrl.trim() || f.extraRepos.length > 0 || f.extraSources.some((x) => (x.repos ?? []).length > 0)) && me.four_eyes ? 'config.submitApproval' : 'common.save')}
            </button>
          </div>
        </div>
      )}
      <Modal
        open={confirm}
        onClose={() => setConfirm(false)}
        title={t('config.removeAppTitle', { name: app?.name ?? '' })}
        description={t('config.removeAppHint')}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setConfirm(false)}>
              {t('common.cancel')}
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() =>
                sw.deleteApp.mutate(app!.id, {
                  onSuccess: () => {
                    toast(t('config.deletedToast', { name: app!.name }))
                    void nav({ to: '/config', search: { tab: 'software' } })
                  },
                  onError: (e) => toast(errorText(e), 'error'),
                })
              }
            >
              {t('config.remove')}
            </button>
          </>
        }
      />
    </form>
  )
}
