// The policy library: signed policies and packs (blueprint templates) from
// the LiMDM policy repository. A tab lists them with their status in this
// tenant, a detail page imports one, and imported library items and
// blueprints show their link with a diff and the update.
import { Link, useParams } from '@tanstack/react-router'
import { AlertTriangle, ArrowLeft, Download, GitCompare, Library, Search, Upload } from 'lucide-react'
import { useState } from 'react'
import { useCan, useMe } from '../../api/me'
import { EmptyState, ErrorState, LoadingState, errorText } from '../../components/states'
import { toast } from '../../components/toast'
import { Badge, Card, Modal, PageHeader } from '../../components/ui'
import { currentLocale, useT, type MessageKey } from '../../i18n'
import { ago, dateTime } from '../../i18n/format'
import { previewItem, usePolicyActions, usePolicyDiff, usePolicyLibrary, useTypes, type ItemInput, type PackEntry, type PolicyEntry, type PolicyImport, type PolicyKind, type PolicyStatus } from './api'
import { Impact, LinesDiff } from './components'
import { usePreview } from './usePreview'

type Text = Record<string, string> | undefined
type Refs = PolicyEntry['refs']
type ImportResult = NonNullable<Awaited<ReturnType<typeof import('./api').importPolicies>>['results']>[number]
export type Framework = 'cis' | 'bsi' | 'iso'
export const statuses: PolicyStatus[] = ['available', 'pending', 'imported', 'update', 'forked', 'needs_newer_server']

/** A library text in the console language, English when it has none. */
export const loc = (text: Text, lang: string = currentLocale()) => text?.[lang] || text?.en || ''

/** Whether an entry references a framework (CIS counts its benchmark too). */
export const hasFramework = (refs: Refs, fw: Framework) => (fw === 'cis' ? !!refs?.cis?.length || !!refs?.cis_benchmark : !!refs?.[fw]?.length)

/** The entries that match the filters; a type filter leaves out packs, which have none. */
export function filterEntries<T extends { id?: string; type?: string; name?: Text; description?: Text; tags?: string[]; refs?: Refs; status?: PolicyStatus }>(
  list: T[],
  f: { q?: string; type?: string; fw?: string; status?: string },
): T[] {
  const q = (f.q ?? '').toLowerCase()
  return list.filter(
    (e) =>
      (!f.type || e.type === f.type) &&
      (!f.fw || hasFramework(e.refs, f.fw as Framework)) &&
      (!f.status || e.status === f.status) &&
      `${e.id} ${loc(e.name)} ${loc(e.description)} ${(e.tags ?? []).join(' ')} ${refList(e.refs).join(' ')}`.toLowerCase().includes(q),
  )
}

const refList = (r: Refs) => [...(r?.cis ?? []).map((x) => `CIS ${x}`), ...(r?.bsi ?? []).map((x) => `BSI ${x}`), ...(r?.iso ?? []).map((x) => `ISO ${x}`)]

const tone: Record<PolicyStatus, 'neutral' | 'info' | 'ok' | 'warn' | 'bad'> = { available: 'neutral', pending: 'info', imported: 'ok', update: 'warn', forked: 'warn', needs_newer_server: 'bad' }

export function StatusBadge({ status }: { status?: PolicyStatus }) {
  const t = useT()
  if (!status) return null
  return <Badge tone={tone[status]}>{t(`config.pl.status.${status}` as MessageKey)}</Badge>
}

function RefBadges({ refs }: { refs: Refs }) {
  const list = refList(refs)
  if (!list.length) return null
  return (
    <span className="flex flex-wrap gap-1">
      {list.map((r) => (
        <Badge key={r} tone="accent">
          {r}
        </Badge>
      ))}
    </span>
  )
}

/** Shared, upload and write rights of the session for the library (the server checks again). */
export function usePolicyRights() {
  const me = useMe()
  const admin = useCan('admin')
  return { admin, shared: admin && me.multi_tenant && !me.tenant, upload: admin && !me.tenant }
}

type Filters = { q?: string; type?: string; fw?: string; status?: string }

export function PolicyLibraryTab({ f, set }: { f: Filters; set: (s: Filters) => void }) {
  const t = useT()
  const lib = usePolicyLibrary()
  const types = useTypes()
  const rights = usePolicyRights()
  const [upload, setUpload] = useState(false)
  if (lib.error) return <ErrorState error={lib.error} onRetry={() => void lib.refetch()} />
  if (!lib.data) return <LoadingState rows={8} />
  const d = lib.data
  const title = new Map((types.data ?? []).map((x) => [x.type, x.title]))
  const policies = filterEntries(d.policies ?? [], f)
  const packs = f.type ? [] : filterEntries(d.packs ?? [], f)
  const present = [...new Set((d.policies ?? []).map((p) => p.type ?? ''))].sort((a, b) => (title.get(a) ?? a).localeCompare(title.get(b) ?? b))
  return (
    <div className="flex flex-col gap-[var(--gap)]">
      <Card
        title={t('config.pl.bundle')}
        action={
          rights.upload && (
            <button type="button" className="btn" onClick={() => setUpload(true)}>
              <Upload size={14} aria-hidden /> {t('config.pl.upload')}
            </button>
          )
        }
      >
        {d.bundle ? (
          <dl className="grid gap-x-6 gap-y-1 text-body sm:grid-cols-[auto_1fr]">
            <dt className="text-muted">{t('config.pl.version')}</dt>
            <dd className="num">{d.bundle.version}</dd>
            <dt className="text-muted">{t('config.pl.source')}</dt>
            <dd>{t(d.bundle.source === 'upload' ? 'config.pl.sourceUpload' : 'config.pl.sourceGithub')}</dd>
            <dt className="text-muted">{t('config.pl.fetchedAt')}</dt>
            <dd title={d.bundle.fetched_at && dateTime(d.bundle.fetched_at)}>{d.bundle.fetched_at && ago(d.bundle.fetched_at)}</dd>
            <dt className="text-muted">{t('config.pl.repo')}</dt>
            <dd className="font-mono text-meta">{d.repo}</dd>
          </dl>
        ) : (
          <p className="text-body text-muted">{t('config.pl.noBundle', { repo: d.repo ?? '' })}</p>
        )}
        {d.key_missing && <Warn>{t('config.pl.keyMissing')}</Warn>}
        {!d.fetch_enabled && <Warn>{t('config.pl.fetchOff')}</Warn>}
      </Card>
      {d.bundle && (
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-full max-w-md">
            <Search size={15} className="absolute top-1/2 left-3 -translate-y-1/2 text-muted" aria-hidden />
            <input type="search" className="field !pl-9" placeholder={t('config.pl.search')} aria-label={t('config.pl.search')} value={f.q ?? ''} onChange={(e) => set({ q: e.target.value || undefined })} />
          </div>
          <select className="field w-auto" aria-label={t('config.filterType')} value={f.type ?? ''} onChange={(e) => set({ type: e.target.value || undefined })}>
            <option value="">{t('config.allTypes')}</option>
            {present.map((x) => (
              <option key={x} value={x}>
                {title.get(x) ?? x}
              </option>
            ))}
          </select>
          <select className="field w-auto" aria-label={t('config.pl.framework')} value={f.fw ?? ''} onChange={(e) => set({ fw: e.target.value || undefined })}>
            <option value="">{t('config.pl.allFrameworks')}</option>
            <option value="cis">CIS</option>
            <option value="bsi">BSI</option>
            <option value="iso">ISO 27001</option>
          </select>
          <select className="field w-auto" aria-label={t('config.pl.statusFilter')} value={f.status ?? ''} onChange={(e) => set({ status: e.target.value || undefined })}>
            <option value="">{t('config.pl.allStatuses')}</option>
            {statuses.map((s) => (
              <option key={s} value={s}>
                {t(`config.pl.status.${s}` as MessageKey)}
              </option>
            ))}
          </select>
        </div>
      )}
      {d.bundle && !policies.length && !packs.length && (
        <Card>
          <EmptyState icon={Search} title={t('config.noMatch')} />
        </Card>
      )}
      {packs.length > 0 && <EntryList title={t('config.pl.packs')} kind="pack" list={packs} />}
      {policies.length > 0 && <EntryList title={t('config.pl.policies')} kind="policy" list={policies} typeTitle={title} />}
      <BundleUpload open={upload} onClose={() => setUpload(false)} />
    </div>
  )
}

function Warn({ children }: { children: React.ReactNode }) {
  return (
    <p className="mt-3 flex items-start gap-2 rounded-lg bg-warn-soft p-3 text-body">
      <AlertTriangle size={15} className="mt-0.5 shrink-0" aria-hidden /> {children}
    </p>
  )
}

function EntryList({ title, kind, list, typeTitle }: { title: string; kind: 'policy' | 'pack'; list: (PolicyEntry | PackEntry)[]; typeTitle?: Map<string, string> }) {
  return (
    <Card title={<span className="flex items-baseline gap-2">{title} <span className="num text-meta font-normal text-muted">{list.length}</span></span>} bodyClass="!px-0 !pt-2 !pb-1">
      <ul className="divide-y divide-line">
        {list.map((e) => (
          <li key={e.id}>
            <Link to="/config/policy-library/$kind/$id" params={{ kind, id: e.id ?? '' }} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-[var(--pad-card)] py-2.5 hover:bg-surface-2">
              <div className="min-w-0 flex-1 basis-56">
                <div className="flex flex-wrap items-center gap-2 font-medium">
                  {loc(e.name)} <StatusBadge status={e.status} />
                </div>
                <div className="truncate text-meta text-muted">
                  <span className="font-mono">{e.id}</span> v{e.version}
                  {'type' in e && e.type && <> · {typeTitle?.get(e.type) ?? e.type}</>}
                </div>
              </div>
              <RefBadges refs={e.refs} />
            </Link>
          </li>
        ))}
      </ul>
    </Card>
  )
}

/** Uploads an offline bundle: the three release files. */
export function BundleUpload({ open, onClose }: { open: boolean; onClose: () => void }) {
  const t = useT()
  const { upload } = usePolicyActions()
  const [files, setFiles] = useState<Partial<Record<'bundle' | 'sums' | 'sig', File>>>({})
  const [err, setErr] = useState<string>()
  const ready = !!(files.bundle && files.sums && files.sig)
  const close = () => {
    setFiles({})
    setErr(undefined)
    onClose()
  }
  const send = () => {
    const form = new FormData()
    for (const k of ['bundle', 'sums', 'sig'] as const) form.append(k, files[k]!)
    setErr(undefined)
    upload.mutate(form, {
      onSuccess: (r) => {
        toast(t('config.pl.uploaded', { version: String((r as { version?: number }).version ?? '') }))
        close()
      },
      onError: (e) => setErr(errorText(e)),
    })
  }
  const field = (k: 'bundle' | 'sums' | 'sig', accept?: string) => (
    <label className="flex flex-col gap-1 text-body">
      <span className="font-medium">{t(`config.pl.file.${k}` as MessageKey)}</span>
      <input type="file" className="field" accept={accept} onChange={(e) => setFiles({ ...files, [k]: e.target.files?.[0] })} />
    </label>
  )
  return (
    <Modal
      open={open}
      onClose={close}
      title={t('config.pl.uploadTitle')}
      description={t('config.pl.uploadBody')}
      footer={
        <>
          <button type="button" className="btn" onClick={close}>
            {t('common.cancel')}
          </button>
          <button type="button" className="btn btn-primary" disabled={!ready || upload.isPending} onClick={send}>
            <Upload size={14} aria-hidden /> {t('config.pl.upload')}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        {field('bundle', '.json,application/json')}
        {field('sums')}
        {field('sig', '.sig')}
        {err && (
          <p role="alert" className="rounded-lg bg-bad-soft p-3 text-body text-bad">
            {err}
          </p>
        )}
      </div>
    </Modal>
  )
}

// ---- detail ----

export function PolicyDetailPage() {
  const { kind, id } = useParams({ strict: false }) as { kind: string; id: string }
  const t = useT()
  const lib = usePolicyLibrary()
  if (lib.error) return <ErrorState error={lib.error} onRetry={() => void lib.refetch()} />
  if (!lib.data) return <LoadingState rows={8} />
  const policy = kind === 'policy' ? lib.data.policies?.find((p) => p.id === id) : undefined
  const pack = kind === 'pack' ? lib.data.packs?.find((p) => p.id === id) : undefined
  return (
    <div>
      <Link to="/config" search={{ tab: 'policies' }} className="mb-3 inline-flex items-center gap-1 text-body text-muted hover:text-fg">
        <ArrowLeft size={14} aria-hidden /> {t('config.tabPolicies')}
      </Link>
      {policy ? <PolicyDetail p={policy} /> : pack ? <PackDetail k={pack} policies={lib.data.policies ?? []} /> : <EmptyState title={t('state.notFoundTitle')}>{t('state.notFoundBody')}</EmptyState>}
    </div>
  )
}

function Header({ e, sub }: { e: PolicyEntry | PackEntry; sub?: React.ReactNode }) {
  return (
    <PageHeader
      title={loc(e.name)}
      sub={
        <span className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-meta">{e.id}</span>
          <span className="num">v{e.version}</span>
          {sub}
          <StatusBadge status={e.status} />
        </span>
      }
    />
  )
}

function About({ e }: { e: PolicyEntry | PackEntry }) {
  const t = useT()
  const r = e.refs
  const rows: [string, string | undefined][] = [
    ['CIS', [r?.cis_benchmark, ...(r?.cis ?? [])].filter(Boolean).join(', ') || undefined],
    ['BSI', r?.bsi?.join(', ')],
    ['ISO 27001', r?.iso?.join(', ')],
  ]
  return (
    <Card title={t('config.description')}>
      <p className="text-body whitespace-pre-line">{loc(e.description)}</p>
      <dl className="mt-3 grid gap-x-6 gap-y-1 text-body sm:grid-cols-[auto_1fr]">
        {rows.map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-muted">{k}</dt>
            <dd>{v || '·'}</dd>
          </div>
        ))}
        {!!e.tags?.length && (
          <>
            <dt className="text-muted">{t('config.pl.tags')}</dt>
            <dd className="flex flex-wrap gap-1">
              {e.tags.map((x) => (
                <Badge key={x}>{x}</Badge>
              ))}
            </dd>
          </>
        )}
        {e.min_server && (
          <>
            <dt className="text-muted">{t('config.pl.minServer')}</dt>
            <dd className="num">{e.min_server}</dd>
          </>
        )}
      </dl>
    </Card>
  )
}

/** Import button with the shared choice of the all tenants view, and the result per entry. */
function ImportBox({ e, body, label }: { e: PolicyEntry | PackEntry; body: PolicyImport; label: string }) {
  const t = useT()
  const rights = usePolicyRights()
  const { import: imp } = usePolicyActions()
  const [shared, setShared] = useState(false)
  const [results, setResults] = useState<ImportResult[]>()
  const [err, setErr] = useState<string>()
  const linked = e.local_id && e.status !== 'available' && e.status !== 'pending'
  const blocked = e.status === 'needs_newer_server'
  const run = () => {
    setErr(undefined)
    imp.mutate(
      { ...body, ...(shared && { shared: true }) },
      {
        onSuccess: (r) => {
          setResults(r.results ?? [])
          toast(t('config.pl.imported'))
        },
        onError: (x) => {
          setErr(errorText(x))
          toast(errorText(x), 'error')
        },
      },
    )
  }
  return (
    <Card title={t('config.pl.importTitle')}>
      {blocked && <p className="mb-3 text-body text-bad">{t('config.pl.tooNew', { version: e.min_server ?? '' })}</p>}
      {linked && (
        <p className="mb-3 text-body">
          <Link to={'tree' in e ? '/config/blueprints/$id' : '/config/library/$id'} params={{ id: String(e.local_id) }} className="text-accent hover:underline">
            {t('config.pl.openLocal')}
          </Link>{' '}
          {e.imported_version != null && <span className="text-muted">{t('config.pl.importedV', { version: e.imported_version })}</span>}
        </p>
      )}
      {rights.admin && !blocked && (
        <div className="flex flex-wrap items-center gap-3">
          <button type="button" className="btn btn-primary" disabled={imp.isPending} onClick={run}>
            <Download size={14} aria-hidden /> {label}
          </button>
          {rights.shared && (
            <label className="flex items-center gap-2 text-body">
              <input type="checkbox" checked={shared} onChange={(x) => setShared(x.target.checked)} /> {t('config.pl.shared')}
            </label>
          )}
        </div>
      )}
      {err && (
        <p role="alert" className="mt-3 rounded-lg bg-bad-soft p-3 text-body text-bad">
          {err}
        </p>
      )}
      {results && <ImportResults results={results} />}
    </Card>
  )
}

export function ImportResults({ results }: { results: ImportResult[] }) {
  const t = useT()
  return (
    <ul className="mt-3 divide-y divide-line rounded-lg border border-line" aria-label={t('config.pl.results')} aria-live="polite">
      {results.map((r) => (
        <li key={`${r.kind}-${r.id}`} className="flex flex-wrap items-center gap-2 px-3 py-2 text-body">
          <span className="font-medium">{r.name || r.id}</span>
          <Badge tone={r.status === 'created' ? 'ok' : r.status === 'exists' ? 'neutral' : 'info'}>{t(`config.pl.result.${r.status}` as MessageKey)}</Badge>
          {(r.status === 'created' || r.status === 'exists') && r.local_id && (
            <Link to={r.kind === 'pack' ? '/config/blueprints/$id' : '/config/library/$id'} params={{ id: String(r.local_id) }} className="text-accent hover:underline">
              {t('config.open')}
            </Link>
          )}
          {r.status === 'approval' && r.approval_id && (
            <Link to="/inbox" search={{ item: `a${r.approval_id}` }} className="text-accent hover:underline">
              {t('config.pl.toApproval')}
            </Link>
          )}
          {r.status === 'waiting' && <span className="basis-full text-meta text-muted">{t('config.pl.waitingHint')}</span>}
        </li>
      ))}
    </ul>
  )
}

function PolicyDetail({ p }: { p: PolicyEntry }) {
  const t = useT()
  const types = useTypes()
  const admin = useCan('admin')
  const info = types.data?.find((x) => x.type === p.type)
  // the effect as a new item, or against the imported row of this tenant
  const own = p.local_id && !p.shared ? p.local_id : undefined
  const input = admin && p.status !== 'needs_newer_server' ? ({ id: own, name: loc(p.name, 'en'), type: p.type ?? '', description: loc(p.description, 'en'), payload: p.payload } as ItemInput) : undefined
  const preview = usePreview(input, previewItem, 0)
  return (
    <>
      <Header e={p} sub={<span className="font-mono text-meta">{info?.title ?? p.type}</span>} />
      <div className="grid gap-[var(--gap)] xl:grid-cols-[minmax(0,1fr)_400px]">
        <div className="flex min-w-0 flex-col gap-[var(--gap)]">
          <About e={p} />
          <Card title={t('config.pl.payload')}>
            <pre className="max-h-[480px] overflow-auto rounded-lg bg-surface-2 p-3 font-mono text-meta" aria-label={t('config.pl.payload')}>
              {JSON.stringify(p.payload ?? {}, null, 2)}
            </pre>
          </Card>
        </div>
        <aside className="flex flex-col gap-[var(--gap)]" aria-label={t('config.review')}>
          <ImportBox e={p} body={{ policies: [p.id ?? ''] }} label={t('config.pl.import')} />
          {admin && (
            <Card title={t('config.impactTab')}>
              <Impact preview={preview.data} busy={preview.busy} error={preview.error} />
            </Card>
          )}
        </aside>
      </div>
    </>
  )
}

type TreeNode = { kind?: string; items?: string[]; branches?: { match?: string; rules?: { field: string; op: string; value: string }[]; nodes?: TreeNode[] }[]; else?: TreeNode[] }

function TreeView({ nodes, names }: { nodes: TreeNode[]; names: Map<string, string> }) {
  const t = useT()
  return (
    <ul className="flex flex-col gap-1.5 border-l border-line pl-3">
      {nodes.map((n, i) =>
        n.kind === 'if' ? (
          <li key={i} className="flex flex-col gap-1">
            {(n.branches ?? []).map((b, j) => (
              <div key={j}>
                <span className="font-medium">{t(j ? 'config.elseIf' : 'config.if')}</span>{' '}
                <span className="font-mono text-meta">{(b.rules ?? []).map((r) => `${r.field} ${r.op} ${r.value}`).join(b.match === 'any' ? ' | ' : ' & ')}</span>
                <TreeView nodes={b.nodes ?? []} names={names} />
              </div>
            ))}
            {n.else && (
              <div>
                <span className="font-medium">{t('config.else')}</span>
                <TreeView nodes={n.else} names={names} />
              </div>
            )}
          </li>
        ) : (
          <li key={i} className="flex flex-wrap gap-1">
            {(n.items ?? []).map((id) => (
              <Badge key={id}>{names.get(id) ?? id}</Badge>
            ))}
          </li>
        ),
      )}
    </ul>
  )
}

function PackDetail({ k, policies }: { k: PackEntry; policies: PolicyEntry[] }) {
  const t = useT()
  const byId = new Map(policies.map((p) => [p.id, p]))
  const names = new Map(policies.map((p) => [p.id ?? '', loc(p.name)]))
  return (
    <>
      <Header e={k} />
      <div className="grid gap-[var(--gap)] xl:grid-cols-[minmax(0,1fr)_400px]">
        <div className="flex min-w-0 flex-col gap-[var(--gap)]">
          <About e={k} />
          <Card title={t('config.pl.included')} bodyClass="!px-0 !pt-2 !pb-1">
            <ul className="divide-y divide-line">
              {(k.policies ?? []).map((id) => {
                const p = byId.get(id)
                return (
                  <li key={id} className="flex flex-wrap items-center gap-2 px-[var(--pad-card)] py-2">
                    <Link to="/config/policy-library/$kind/$id" params={{ kind: 'policy', id }} className="font-medium hover:text-accent">
                      {p ? loc(p.name) : id}
                    </Link>
                    <span className="font-mono text-meta text-muted">{id}</span>
                    <StatusBadge status={p?.status} />
                  </li>
                )
              })}
            </ul>
          </Card>
          <Card title={t('config.map')}>
            <TreeView nodes={(k.tree ?? []) as TreeNode[]} names={names} />
          </Card>
        </div>
        <aside className="flex flex-col gap-[var(--gap)]" aria-label={t('config.review')}>
          <ImportBox e={k} body={{ packs: [k.id ?? ''] }} label={t('config.pl.importPack')} />
        </aside>
      </div>
    </>
  )
}

// ---- link of an imported row ----

/** On a library item or blueprint imported from the library: version, update, local changes, diff and the update. */
export function UpstreamPanel({ kind, id, readOnly }: { kind: PolicyKind; id: number; readOnly?: boolean }) {
  const t = useT()
  const me = useMe()
  const admin = useCan('admin') && !readOnly
  const lib = usePolicyLibrary(!me.scope_tags.length && !me.scope_groups.length)
  const [showDiff, setShowDiff] = useState(false)
  const [confirm, setConfirm] = useState(false)
  const { update } = usePolicyActions()
  const e = ((kind === 'items' ? lib.data?.policies : lib.data?.packs) ?? []).find((x) => x.local_id === id && x.status !== 'available' && x.status !== 'pending')
  const diff = usePolicyDiff(kind, id, showDiff && !!e)
  if (!e) return null
  const apply = (forked: boolean) =>
    update.mutate(
      { kind, id, confirm: forked },
      {
        onSuccess: (r) => {
          setConfirm(false)
          toast(t(r.status === 'approval' ? 'config.pl.updatePending' : 'config.pl.updated', { version: r.version ?? 0 }))
        },
        onError: (x) => toast(errorText(x), 'error'),
      },
    )
  return (
    <Card title={t('config.pl.linkTitle')}>
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="info">
          <Library size={12} aria-hidden /> {t('config.pl.fromLibrary', { version: e.imported_version ?? 0 })}
        </Badge>
        {e.update_available && <Badge tone="warn">{t('config.pl.updateTo', { version: e.version ?? 0 })}</Badge>}
        {e.forked && <Badge tone="warn">{t('config.pl.forked')}</Badge>}
      </div>
      <p className="mt-2 text-meta text-muted">
        <Link to="/config/policy-library/$kind/$id" params={{ kind: kind === 'items' ? 'policy' : 'pack', id: e.id ?? '' }} className="font-mono hover:text-accent">
          {e.id}
        </Link>
      </p>
      <div className="mt-3 flex flex-wrap gap-2">
        <button type="button" className="btn" aria-expanded={showDiff} onClick={() => setShowDiff(!showDiff)}>
          <GitCompare size={14} aria-hidden /> {t('config.pl.showDiff')}
        </button>
        {admin && (e.update_available || e.forked) && (
          <button type="button" className="btn btn-primary" disabled={update.isPending} onClick={() => (e.forked ? setConfirm(true) : apply(false))}>
            <Download size={14} aria-hidden /> {t('config.pl.apply')}
          </button>
        )}
      </div>
      {showDiff && (
        <div className="mt-3">
          {diff.error ? <ErrorState error={diff.error} /> : !diff.data ? <LoadingState rows={3} /> : <LinesDiff lines={diff.data.diff ?? []} label={t('config.pl.diffLabel', { a: diff.data.imported_version ?? 0, b: diff.data.upstream_version ?? 0 })} />}
        </div>
      )}
      <Modal
        open={confirm}
        onClose={() => setConfirm(false)}
        title={t('config.pl.forkedTitle')}
        description={t('config.pl.forkedBody')}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setConfirm(false)}>
              {t('common.cancel')}
            </button>
            <button type="button" className="btn btn-primary" disabled={update.isPending} onClick={() => apply(true)}>
              {t('config.pl.overwrite')}
            </button>
          </>
        }
      />
    </Card>
  )
}
