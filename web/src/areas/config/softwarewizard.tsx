// Add software: the stepper on /config/software/new (and for apps with
// scripts or uploads on their own page). Step list per card (swlogic.ts):
// Flathub and distribution packages in 4 steps, vendor source, upload and
// custom script in 6. The server's preview checks every step again and
// counts targets; the save files one approval for apps with scripts or
// uploads. Hook bodies, params and secret values never go to sessionStorage.
import { Link, useNavigate, useSearch } from '@tanstack/react-router'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { AlertTriangle, AppWindow, ArrowLeft, Check, FileCode2, KeyRound, Package, PackageOpen, Search, ShieldAlert, Store, Trash2, Upload, X } from 'lucide-react'
import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { ApiError } from '../../api/client'
import { useMe } from '../../api/me'
import { Wizard, type WizardStep } from '../../components/layout'
import { Field } from '../../components/form'
import { Confirm } from '../../components/settingsform'
import { ErrorState, LoadingState, errorText } from '../../components/states'
import { Badge, Card, PageHeader, Switch } from '../../components/ui'
import { useT, type MessageKey } from '../../i18n'
import { bytes, dateTime, fmt } from '../../i18n/format'
import { cx } from '../../lib/cx'
import { useTenantName, useTenants } from '../../app/tenants'
import { previewInstaller, searchFlathub, uploadChunked, useAppSecrets, useCatalogs, usePackages, useSaveInstaller, useSingleAdminRisk, type CatalogApp, type InstallerPreview, type InstallerSaved, type Mode, type UploadResult } from './api'
import { modeTone, targetSummary, useCanEdit, useGlobal, useNames } from './catalogs'
import { fromForm, toForm, type Form, type Hook, type HookPhase } from './software'
import {
  bodySummary,
  builtins,
  cardOf,
  cards,
  clampStep,
  families,
  forStorage,
  fromStorage,
  hookSet,
  kindFamilies,
  normName,
  rootRisk,
  shebang,
  slug,
  stepProblem,
  stepsFor,
  toDraft,
  type Card as CardId,
  type Entry,
  type StepId,
} from './swlogic'

type SetForm = (u: Partial<Form> | ((f: Form) => Partial<Form>)) => void

const draftKey = 'limdm.sw.draft'
const cardIcon = { flathub: Store, package: Package, vendor: PackageOpen, upload: Upload, script: FileCode2 }

const storage = {
  get: () => {
    try {
      return sessionStorage.getItem(draftKey)
    } catch {
      return null
    }
  },
  set: (v: string | null) => {
    try {
      if (v == null) sessionStorage.removeItem(draftKey)
      else sessionStorage.setItem(draftKey, v)
    } catch {
      // private mode: the draft is not kept
    }
  },
}

/** The stepper; app set: change that app (its catalogs are the entries the session may edit). */
export function SoftwareWizard({ app }: { app?: CatalogApp }) {
  const t = useT()
  const nav = useNavigate()
  const search = useSearch({ strict: false }) as { step?: string; card?: string }
  const cats = useCatalogs()
  const canEdit = useCanEdit()
  const editable = useMemo(() => (cats.data ?? []).filter(canEdit), [cats.data, canEdit])
  const initial = useMemo(() => {
    if (app) {
      const form = toForm(app)
      const card = cardOf(form)
      return { card, hooks: card === 'flathub' || card === 'package' ? Object.keys(form.hooks).length > 0 : true, entries: (app.catalogs ?? []).map((c) => ({ catalog_id: c.id, mode: c.mode })), form }
    }
    const stored = fromStorage(storage.get())
    const card = cards.includes(search.card as CardId) ? (search.card as CardId) : stored?.card
    return stored ? { ...stored, card } : { card, hooks: false, entries: [] as Entry[], form: toForm() }
  }, [app]) // eslint-disable-line react-hooks/exhaustive-deps
  const [card, setCard] = useState<CardId | undefined>(initial.card)
  const [withHooks, setWithHooks] = useState(initial.hooks)
  const [f, setF] = useState<Form>(initial.form)
  const [entries, setEntries] = useState<Entry[]>(initial.entries)
  const [secretValues, setSecretValues] = useState<Record<string, string>>({})
  const [confirmNames, setConfirmNames] = useState(false)
  const [reason, setReason] = useState('')
  const [icon, setIcon] = useState<string>()
  const [idTouched, setIdTouched] = useState(!!app)
  const [showError, setShowError] = useState(false)
  const [leave, setLeave] = useState(false)
  const [done, setDone] = useState<InstallerSaved>()
  const [saveErr, setSaveErr] = useState<string>()
  const steps = stepsFor(card, withHooks)
  const [step, setStepRaw] = useState(() => clampStep(steps, search.step, initial.card, initial.form, initial.entries))
  const cur: StepId = steps[Math.min(step, steps.length - 1)]
  const save = useSaveInstaller()
  const dirty = !done && JSON.stringify({ card, f, entries }) !== JSON.stringify({ card: initial.card, f: initial.form, entries: initial.entries })

  const set = (u: Partial<Form> | ((f: Form) => Partial<Form>)) =>
    setF((o) => {
      const p = typeof u === 'function' ? u(o) : u
      const n = { ...o, ...p }
      if (!idTouched && !app && p.name !== undefined) n.id = slug(p.name)
      return n
    })
  const go = (n: number) => {
    setShowError(false)
    setSaveErr(undefined)
    setStepRaw(n)
    void nav({ to: '.', search: ((s: Record<string, unknown>) => ({ ...s, step: stepsFor(card, withHooks)[n], card })) as never, replace: true })
  }

  // the draft without scripts, params and secrets survives a reload of this tab
  useEffect(() => {
    if (!app && !done) storage.set(JSON.stringify(forStorage({ card, hooks: withHooks, entries, form: f })))
  }, [app, done, card, withHooks, entries, f])
  useEffect(() => {
    if (!dirty) return
    const warn = (e: BeforeUnloadEvent) => e.preventDefault()
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [dirty])

  // preview from the targets step on, debounced; never with secret values
  const draft = useMemo(() => toDraft(f, entries, { confirmSecretNames: confirmNames }), [f, entries, confirmNames])
  const [debounced, setDebounced] = useState(draft)
  useEffect(() => {
    const h = setTimeout(() => setDebounced(draft), 400)
    return () => clearTimeout(h)
  }, [draft])
  const wantPreview = !!card && steps.indexOf(cur) >= Math.max(1, steps.indexOf('targets'))
  const preview = useQuery({ queryKey: ['config', 'software', 'preview', app?.id, debounced], enabled: wantPreview, placeholderData: keepPreviousData, retry: false, queryFn: () => previewInstaller(debounced) })
  // a deep link past an invalid step lands on the first invalid one the server names (once, adjusted while rendering)
  const [clamped, setClamped] = useState(false)
  if (!clamped && preview.data) {
    setClamped(true)
    const n = clampStep(steps, cur, card, f, entries, preview.data.first_invalid_step)
    if (n < step) setStepRaw(n)
  }

  const risk = rootRisk(fromForm(f).sources)
  const problem = stepProblem(cur, card, f, entries)
  const newSecretMissing = cur === 'hooks' && f.secrets.some((s) => !s.version && !secretValues[s.name])
  const errorKey: MessageKey | undefined = problem?.msg ?? (newSecretMissing ? 'config.sw.err.secretValue' : undefined)
  const serverErrors = preview.data?.errors ?? {}
  const needsConfirm = (preview.data?.warnings ?? []).some((w) => w.code === 'secret_name')

  if (cats.error) return <ErrorState error={cats.error} onRetry={() => void cats.refetch()} />
  if (!cats.data) return <LoadingState rows={6} />

  const finish = () => {
    setSaveErr(undefined)
    save.mutate(
      { id: app?.id, draft: toDraft(f, entries, { secretValues, confirmSecretNames: confirmNames, reason, icon }) },
      {
        onSuccess: (r) => {
          storage.set(null)
          setSecretValues({})
          setDone(r)
        },
        onError: (e) => {
          setSaveErr(errorText(e))
          const field = e instanceof ApiError ? (e.problem as { field?: string }).field : undefined
          const at = field ? steps.indexOf(stepOfField(field, card)) : -1
          if (at >= 0 && at < step) {
            setStepRaw(at)
          }
        },
      },
    )
  }

  if (done) return <Done saved={done} name={f.name} />

  const content: Record<StepId, ReactNode> = {
    what: (
      <WhatStep
        card={card}
        onCard={(c) => {
          setCard(c)
          if (c === 'script' && !f.hooks.install) set({ hooks: { ...f.hooks, install: { body: shebang } } })
        }}
        onFlathub={(h, iconB64) => {
          setCard('flathub')
          set({ flatpak: h.id, name: h.name, summary: h.summary ?? '' })
          if (iconB64) setIcon(iconB64)
          setStepRaw(1)
        }}
      />
    ),
    source: <SourceStep card={card} f={f} set={set} preview={preview.data} />,
    name: <NameStep f={f} set={set} isNew={!app} onId={() => setIdTouched(true)} onIcon={setIcon} icon={!!icon} />,
    targets: <TargetsStep editable={editable} entries={entries} setEntries={setEntries} risk={risk} />,
    hooks: <HooksStep card={card} f={f} set={set} appId={app?.id} secretValues={secretValues} setSecretValues={setSecretValues} preview={preview.data} serverErrors={serverErrors} />,
    review: (
      <ReviewStep
        card={card}
        f={f}
        entries={entries}
        editable={editable}
        risk={risk}
        preview={preview}
        withHooks={withHooks}
        onHooks={() => {
          setWithHooks(true)
          setStepRaw(stepsFor(card, true).indexOf('hooks'))
        }}
        onJump={(s) => go(steps.indexOf(s))}
        needsConfirm={needsConfirm}
        confirmNames={confirmNames}
        setConfirmNames={setConfirmNames}
        reason={reason}
        setReason={setReason}
      />
    ),
  }
  const wsteps: WizardStep[] = steps.map((s) => ({ id: s, title: t(`config.sw.step.${s}` as MessageKey), content: content[s], valid: s === cur ? !errorKey && !(s === 'review' && needsConfirm && !confirmNames) : undefined }))
  const needsApproval = preview.data ? preview.data.needs_approval && !preview.data.single_admin_risk : risk
  return (
    <div className="pb-8">
      <button type="button" className="mb-3 inline-flex items-center gap-1 text-body text-muted hover:text-fg" onClick={() => (dirty ? setLeave(true) : void nav({ to: '/config', search: { tab: 'software', sub: 'apps' } }))}>
        <ArrowLeft size={14} aria-hidden /> {t('config.tabSoftware')}
      </button>
      <PageHeader title={app ? app.name : t('config.sw.title')} sub={t(app ? 'config.sw.editSub' : 'config.sw.sub')} />
      <SingleAdminBanner />
      <Card>
        <Wizard
          steps={wsteps}
          step={steps.indexOf(cur)}
          onStep={go}
          onJump={go}
          onInvalid={() => {
            setShowError(true)
            const el = document.getElementById(`sw-${problem?.field ?? 'params'}`)
            el?.focus()
          }}
          error={saveErr ?? (showError && (errorKey ? t(errorKey) : needsConfirm && !confirmNames ? t('config.sw.err.confirmNames') : undefined))}
          onFinish={finish}
          busy={save.isPending}
          finishLabel={t(needsApproval ? 'config.submitApproval' : 'common.save')}
        />
      </Card>
      <Confirm
        open={leave}
        onClose={() => setLeave(false)}
        title={t('config.sw.leave')}
        body={t('config.sw.leaveBody')}
        confirm={t('config.sw.leaveOk')}
        danger
        onConfirm={() => {
          storage.set(null)
          void nav({ to: '/config', search: { tab: 'software', sub: 'apps' } })
        }}
      />
    </div>
  )
}

/** The step a server field path belongs to (422 problem.field, preview errors). */
export function stepOfField(field: string, card: CardId | undefined): StepId {
  if (field.startsWith('entries')) return 'targets'
  const hook = /^app\.sources\.\d+\.(check|pre|post|uninstall|params|secrets|allow_reboot)/.exec(field)
  if (hook) return card === 'script' && hook[1] === 'check' ? 'source' : 'hooks'
  if (/^app\.sources/.test(field)) return 'source'
  if (/^app\.(name|id|summary|category|detect|icon|tenant_id|shared)/.test(field)) return card === 'flathub' || card === 'package' ? 'source' : 'name'
  return 'review'
}

function Done({ saved, name }: { saved: InstallerSaved; name: string }) {
  const t = useT()
  return (
    <Card>
      <div className="flex flex-col items-start gap-3 py-4">
        <Check size={28} className="text-ok" aria-hidden />
        <h2 className="text-title font-semibold">{t(saved.applied ? 'config.sw.doneSaved' : 'config.sw.donePending', { name })}</h2>
        <p className="text-body">{t(saved.single_admin_risk ? 'config.sw.doneSingle' : saved.applied ? 'config.sw.doneSavedBody' : 'config.sw.donePendingBody')}</p>
        <div className="flex flex-wrap gap-2">
          {!saved.applied && saved.approval_id && (
            <Link to="/inbox" search={{ item: `a${saved.approval_id}` }} className="btn">
              {t('config.sw.toApprovals')}
            </Link>
          )}
          <Link to="/config" search={{ tab: 'software', sub: 'apps' }} className="btn btn-primary">
            {t('config.sw.toApps')}
          </Link>
        </div>
      </div>
    </Card>
  )
}

/** Yellow banner on the software pages of a tenant that accepted the single admin risk. */
export function SingleAdminBanner() {
  const t = useT()
  const me = useMe()
  const q = useSingleAdminRisk(me.tenant?.id ?? 1)
  if (!q.data?.accepted) return null
  return (
    <div role="status" className="mb-[var(--gap)] flex items-start gap-2 rounded-lg border border-warn/40 bg-warn-soft p-3 text-body">
      <AlertTriangle size={16} className="mt-0.5 shrink-0" aria-hidden />
      {t('config.sw.singleBanner', { by: q.data.by ?? '·', at: q.data.at ? dateTime(q.data.at) : '·' })}
    </div>
  )
}

// ---- step 1 ----

type Hit = { id: string; name: string; summary?: string; icon?: string }

/** A Flathub icon as base64 PNG for the app (the server proxies Flathub); none when it fails. */
async function flathubIcon(url?: string): Promise<string | undefined> {
  if (!url) return undefined
  try {
    const r = await fetch(`/software/flathub/icon?u=${encodeURIComponent(url)}`, { credentials: 'same-origin' })
    if (!r.ok || r.headers.get('Content-Type') !== 'image/png') return undefined
    const b = new Uint8Array(await r.arrayBuffer())
    let bin = ''
    b.forEach((x) => (bin += String.fromCharCode(x)))
    return btoa(bin)
  } catch {
    return undefined
  }
}

function WhatStep({ card, onCard, onFlathub }: { card?: CardId; onCard: (c: CardId) => void; onFlathub: (h: Hit, icon?: string) => void }) {
  const t = useT()
  const [draft, setDraft] = useState('')
  const [q, setQ] = useState('')
  const hits = useQuery({ queryKey: ['config', 'flathub', q], enabled: q.length >= 2, queryFn: () => searchFlathub(q), staleTime: 60_000 })
  return (
    <div className="flex flex-col gap-5">
      <h2 className="text-title font-semibold">{t('config.sw.whatTitle')}</h2>
      <form
        className="flex flex-wrap gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          setQ(draft.trim())
        }}
      >
        <label htmlFor="sw-search" className="sr-only">
          {t('config.sw.searchLabel')}
        </label>
        <div className="relative min-w-0 flex-1">
          <Search size={15} className="absolute top-1/2 left-3 -translate-y-1/2 text-muted" aria-hidden />
          <input id="sw-search" type="search" className="field !pl-9" minLength={2} maxLength={80} placeholder={t('config.sw.searchLabel')} value={draft} onChange={(e) => setDraft(e.target.value)} autoFocus />
        </div>
        <button className="btn btn-primary">{t('config.search')}</button>
      </form>
      {hits.isFetching && <LoadingState rows={2} />}
      {hits.error && <ErrorState error={hits.error} />}
      {hits.data && !hits.data.length && <p className="text-meta text-muted">{t('config.flathubNone')}</p>}
      {!!hits.data?.length && (
        <ul className="flex max-h-[40vh] flex-col divide-y divide-line overflow-y-auto rounded-lg border border-line">
          {hits.data.map((h) => (
            <li key={h.id} className="flex items-center gap-3 px-3 py-2">
              {h.icon ? <img src={`/software/flathub/icon?u=${encodeURIComponent(h.icon)}`} alt="" width={32} height={32} className="rounded" /> : <AppWindow size={28} className="text-muted" aria-hidden />}
              <div className="min-w-0 flex-1">
                <div className="font-medium">{h.name}</div>
                <div className="truncate text-meta text-muted">{h.summary}</div>
              </div>
              <button type="button" className="btn" onClick={() => void flathubIcon(h.icon).then((ic) => onFlathub(h, ic))}>
                {t('config.sw.choose')}
              </button>
            </li>
          ))}
        </ul>
      )}
      <fieldset className="flex flex-col gap-2">
        <legend id="sw-card" tabIndex={-1} className="mb-2 text-body font-medium">
          {t('config.sw.ownFile')}
        </legend>
        <div className="grid gap-2 md:grid-cols-2">
          {cards.map((c) => {
            const I = cardIcon[c]
            return (
              <label key={c} className={cx('flex cursor-pointer items-start gap-3 rounded-lg border p-3', card === c ? 'border-accent bg-accent-soft' : 'border-line hover:bg-surface-2')}>
                <input type="radio" name="sw-card" className="mt-1" checked={card === c} onChange={() => onCard(c)} />
                <I size={18} className="mt-0.5 shrink-0 text-muted" aria-hidden />
                <span>
                  <span className="block font-medium">{t(`config.sw.card.${c}` as MessageKey)}</span>
                  <span className="block text-meta text-muted">{t(`config.sw.cardHelp.${c}` as MessageKey)}</span>
                  {c === 'vendor' && <span className="mt-1 block text-micro text-muted">Debian, Fedora, openSUSE</span>} {/* i18n-ok */}
                  {(c === 'upload' || c === 'script') && <span className="mt-1 block text-micro text-muted">{t('config.sw.itTask')}</span>}
                </span>
              </label>
            )
          })}
        </div>
      </fieldset>
    </div>
  )
}

// ---- step 2 ----

function TextIn({ id, label, value, onChange, help, mono, required, error }: { id: string; label: string; value: string; onChange: (v: string) => void; help?: string; mono?: boolean; required?: boolean; error?: string }) {
  return (
    <Field label={label} help={help} required={required} error={error} htmlFor={`sw-${id}`}>
      {({ id: fid, describedBy, invalid }) => <input id={fid} aria-describedby={describedBy} aria-invalid={invalid || undefined} className={cx('field', mono && 'font-mono')} spellCheck={!mono} value={value} onChange={(e) => onChange(e.target.value)} />}
    </Field>
  )
}

function SourceStep({ card, f, set, preview }: { card?: CardId; f: Form; set: SetForm; preview?: InstallerPreview }) {
  const t = useT()
  const [same, setSame] = useState(() => new Set(Object.values(f.packages)).size <= 1)
  const devices = (fam: string) => preview?.families.find((x) => x.family === fam)?.devices ?? 0
  return (
    <div className="flex flex-col gap-4">
      <h2 className="text-title font-semibold">{t('config.sw.sourceTitle')}</h2>
      {card === 'flathub' && (
        <div className="grid gap-4 md:grid-cols-2">
          <TextIn id="flatpak" label={t('config.flatpakId')} help={t('config.flatpakIdHelp')} value={f.flatpak} onChange={(v) => set({ flatpak: v })} mono required />
          <TextIn id="name" label={t('config.name')} value={f.name} onChange={(v) => set({ name: v })} required />
          <div className="md:col-span-2">
            <TextIn id="summary" label={t('config.summary')} value={f.summary} onChange={(v) => set({ summary: v })} />
          </div>
        </div>
      )}
      {card === 'package' && (
        <>
          <TextIn id="name" label={t('config.name')} value={f.name} onChange={(v) => set({ name: v })} required />
          <label className="flex items-center gap-2 text-body">
            <input
              type="checkbox"
              checked={same}
              onChange={(e) => {
                setSame(e.target.checked)
                if (e.target.checked) {
                  const one = Object.values(f.packages).find(Boolean) ?? ''
                  set({ packages: Object.fromEntries(families.map((x) => [x, one])) })
                }
              }}
            />
            {t('config.sw.sameName')}
          </label>
          {same ? (
            <TextIn id="packages" label={t('config.sw.packageName')} help={t('config.sw.packageNameHelp')} value={Object.values(f.packages).find(Boolean) ?? ''} onChange={(v) => set({ packages: Object.fromEntries(families.map((x) => [x, v])) })} mono required />
          ) : (
            <div id="sw-packages" tabIndex={-1} className="grid gap-4 md:grid-cols-2">
              {families.map((fam) => (
                <TextIn
                  key={fam}
                  id={`pkg-${fam}`}
                  label={devices(fam) ? t('config.sw.familyN', { family: t(`config.sw.family.${fam}` as MessageKey), count: devices(fam) }) : t(`config.sw.family.${fam}` as MessageKey)}
                  help={t('config.sw.emptyNotOffered', { family: t(`config.sw.family.${fam}` as MessageKey) })}
                  value={f.packages[fam] ?? ''}
                  onChange={(v) => set({ packages: { ...f.packages, [fam]: v } })}
                  mono
                />
              ))}
            </div>
          )}
        </>
      )}
      {card === 'vendor' && (
        <>
          <p className="text-meta text-muted">{t('config.vendorRepoHelp')}</p>
          <div className="grid gap-4 md:grid-cols-2">
            <TextIn id="debian" label={t('config.debian')} value={f.debian} onChange={(v) => set({ debian: v })} mono />
            <TextIn id="fedora" label={t('config.fedora')} value={f.fedora} onChange={(v) => set({ fedora: v })} mono />
          </div>
          <div className="grid gap-4 md:grid-cols-3">
            <TextIn id="debUrl" label={t('config.debUrl')} value={f.debUrl} onChange={(v) => set({ debUrl: v })} mono />
            <TextIn id="debSuite" label={t('config.suite')} value={f.debSuite} onChange={(v) => set({ debSuite: v })} mono />
            <TextIn id="debComponents" label={t('config.components')} value={f.debComponents} onChange={(v) => set({ debComponents: v })} mono />
          </div>
          <Field label={t('config.debKey')} help={t('config.keyHelp')}>
            {({ id, describedBy }) => <textarea id={id} aria-describedby={describedBy} rows={3} spellCheck={false} className="field font-mono text-meta" value={f.debKey} onChange={(e) => set({ debKey: e.target.value })} />}
          </Field>
          <TextIn id="rpmUrl" label={t('config.rpmUrl')} help={t('config.rpmUrlHelp')} value={f.rpmUrl} onChange={(v) => set({ rpmUrl: v })} mono />
          <Field label={t('config.rpmKey')} help={t('config.keyHelp')}>
            {({ id, describedBy }) => <textarea id={id} aria-describedby={describedBy} rows={3} spellCheck={false} className="field font-mono text-meta" value={f.rpmKey} onChange={(e) => set({ rpmKey: e.target.value })} />}
          </Field>
          <label className="flex items-center gap-2 text-body">
            <input type="checkbox" checked={f.rpmSigned} onChange={(e) => set({ rpmSigned: e.target.checked })} /> {t('config.signedMetadata')}
          </label>
        </>
      )}
      {card === 'upload' && <UploadStep f={f} set={set} />}
      {card === 'script' && (
        <>
          <p className="text-meta text-muted">{t('config.sw.scriptHelp')}</p>
          <HookEditor phase="install" hook={f.hooks.install} onChange={(h) => set({ hooks: { ...f.hooks, install: h } })} required />
          <HookEditor phase="check" hook={f.hooks.check} onChange={(h) => set({ hooks: { ...f.hooks, check: h } })} />
        </>
      )}
    </div>
  )
}

type Sending = { key: string; name: string; progress: number; error?: string; abort: AbortController }

/** One drop zone for several files; the server decides the kind and explains a refusal. */
function UploadStep({ f, set }: { f: Form; set: SetForm }) {
  const t = useT()
  const pk = usePackages()
  const [sending, setSending] = useState<Sending[]>([])
  const [over, setOver] = useState(false)
  const limit = pk.data?.config.max_upload_mb
  const send = (files: FileList | File[]) => {
    for (const file of Array.from(files)) {
      const key = `${file.name}.${file.size}.${file.lastModified}`
      const abort = new AbortController()
      const patch = (p: Partial<Sending>) => setSending((l) => l.map((x) => (x.key === key ? { ...x, ...p } : x)))
      if (limit && file.size > limit * 1024 * 1024) {
        setSending((l) => [...l.filter((x) => x.key !== key), { key, name: file.name, progress: 0, abort, error: t('config.tooBig', { mb: fmt(limit) }) }])
        continue
      }
      setSending((l) => [...l.filter((x) => x.key !== key), { key, name: file.name, progress: 0, abort }])
      uploadChunked(file, (p) => patch({ progress: p }), abort.signal).then(
        (r) => {
          setSending((l) => l.filter((x) => x.key !== key))
          add(r)
        },
        (e: unknown) => {
          if (e instanceof DOMException) setSending((l) => l.filter((x) => x.key !== key))
          else patch({ error: errorText(e) })
        },
      )
    }
  }
  const add = (r: UploadResult) => {
    const fams = kindFamilies(r.kind)
    const ref = { sha256: r.sha256, kind: r.kind as 'deb', arch: r.arch || 'any', size: r.size, families: r.families.length ? r.families : fams.length === 1 ? fams : [], ...(r.pkgname ? { pkgname: r.pkgname } : {}), ...(r.version ? { version: r.version } : {}) }
    // functional: several uploads finish while this render is stale
    set((cur) => (cur.uploads.some((u) => u.sha256 === r.sha256) ? {} : { uploads: [...cur.uploads, ref], ...(!cur.name && r.pkgname ? { name: r.pkgname } : {}) }))
    setMeta((m) => ({ ...m, [r.sha256]: r }))
  }
  const [meta, setMeta] = useState<Record<string, UploadResult>>({})
  const upd = (i: number, p: Partial<Form['uploads'][number]>) => set({ uploads: f.uploads.map((u, j) => (j === i ? { ...u, ...p } : u)) })
  return (
    <div className="flex flex-col gap-4">
      <label
        id="sw-uploads"
        tabIndex={-1}
        className={cx('flex cursor-pointer flex-col items-center gap-2 rounded-lg border-2 border-dashed p-6 text-center', over ? 'border-accent bg-accent-soft' : 'border-line')}
        onDragOver={(e) => {
          e.preventDefault()
          setOver(true)
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault()
          setOver(false)
          send(e.dataTransfer.files)
        }}
      >
        <Upload size={22} className="text-muted" aria-hidden />
        <span className="font-medium">{t('config.sw.drop')}</span>
        {limit != null && <span className="text-meta text-muted">{t('config.sw.upTo', { mb: fmt(limit) })}</span>}
        <input type="file" multiple className="sr-only" onChange={(e) => e.target.files && send(e.target.files)} />
      </label>
      <p className="text-meta text-muted">
        {t('config.sw.pkgbuild')}{' '}
        <a className="text-accent hover:underline" href="https://docs.limdm.com/console/software/custom-installs/">
          {t('config.sw.docs')}
        </a>
      </p>
      {sending.map((s) => (
        <div key={s.key} className="flex flex-col gap-1 rounded-lg border border-line p-3">
          <div className="flex items-center gap-2">
            <span className="min-w-0 flex-1 truncate font-medium">{s.name}</span>
            {!s.error && <span className="num text-meta">{Math.round(s.progress * 100)} %</span>}
            <button type="button" className="btn btn-ghost px-1.5" aria-label={t('config.sw.cancelUpload', { name: s.name })} onClick={() => (s.error ? setSending((l) => l.filter((x) => x.key !== s.key)) : s.abort.abort())}>
              <X size={14} aria-hidden />
            </button>
          </div>
          {s.error ? (
            <p role="alert" className="text-meta text-bad">
              {s.error} {t('config.sw.resumeHint')}
            </p>
          ) : (
            <progress className="w-full" max={1} value={s.progress} aria-label={t('config.sw.progress', { name: s.name })} />
          )}
        </div>
      ))}
      {f.uploads.length > 0 && (
        <ul className="flex flex-col gap-2">
          {f.uploads.map((u, i) => {
            const m = meta[u.sha256]
            const choices = kindFamilies(u.kind)
            return (
              <li key={u.sha256} className="rounded-lg border border-line p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{u.pkgname || u.kind}</span>
                  {u.version && <span className="font-mono text-meta">{u.version}</span>}
                  <Badge>{u.kind}</Badge>
                  <span className="text-meta text-muted">{bytes(u.size)}</span>
                  {m?.status === 'pending' && <Badge tone="warn">{t('config.sw.uploadPending')}</Badge>}
                  <button type="button" className="btn btn-ghost ml-auto px-1.5 text-bad" aria-label={t('config.sw.removeUpload')} onClick={() => set({ uploads: f.uploads.filter((_, j) => j !== i) })}>
                    <Trash2 size={14} aria-hidden />
                  </button>
                </div>
                <div className="mt-2 grid gap-3 md:grid-cols-2">
                  <fieldset>
                    <legend className="text-body font-medium">{t('config.sw.uploadFamilies')}</legend>
                    <div className="mt-1 flex flex-wrap gap-3">
                      {(choices.length ? choices : u.families).map((fam) => (
                        <label key={fam} className="flex items-center gap-1.5 text-body">
                          <input type="checkbox" checked={u.families.includes(fam)} disabled={choices.length === 1} onChange={(e) => upd(i, { families: e.target.checked ? [...u.families, fam] : u.families.filter((x) => x !== fam) })} />
                          {t(`config.sw.family.${fam}` as MessageKey)}
                        </label>
                      ))}
                    </div>
                  </fieldset>
                  <Field label={t('config.sw.arch')} help={t('config.sw.archHelp')}>
                    {({ id, describedBy }) => (
                      <select id={id} aria-describedby={describedBy} className="field" value={u.arch} onChange={(e) => upd(i, { arch: e.target.value })}>
                        {[...new Set(['x86_64', 'aarch64', 'any', u.arch])].map((a) => (
                          <option key={a} value={a}>
                            {a === 'any' ? t('config.sw.archAny') : a}
                          </option>
                        ))}
                      </select>
                    )}
                  </Field>
                </div>
                {m && !m.meta_checked && <p className="mt-2 text-meta text-muted">{t('config.sw.metaOnDevice')}</p>}
                <details className="mt-2 text-meta">
                  <summary className="cursor-pointer text-muted">{t('config.sw.details')}</summary>
                  <span className="font-mono break-all">SHA-256 {u.sha256}</span>
                </details>
              </li>
            )
          })}
        </ul>
      )}
    </div>
  )
}

// ---- step name ----

function NameStep({ f, set, isNew, onId, onIcon, icon }: { f: Form; set: SetForm; isNew: boolean; onId: () => void; onIcon: (b64: string) => void; icon: boolean }) {
  const t = useT()
  const global = useGlobal()
  const tenantName = useTenantName()
  const tenants = useTenants()
  return (
    <div className="flex flex-col gap-4">
      <h2 className="text-title font-semibold">{t('config.sw.nameTitle')}</h2>
      <div className="grid gap-4 md:grid-cols-2">
        <TextIn id="name" label={t('config.name')} value={f.name} onChange={(v) => set({ name: v })} required />
        <TextIn id="category" label={t('config.category')} value={f.category} onChange={(v) => set({ category: v })} />
        <div className="md:col-span-2">
          <TextIn id="summary" label={t('config.summary')} value={f.summary} onChange={(v) => set({ summary: v })} />
        </div>
      </div>
      <label className="btn w-fit cursor-pointer">
        {t('config.uploadIcon')}
        <input
          type="file"
          accept="image/png"
          className="sr-only"
          onChange={async (e) => {
            const file = e.target.files?.[0]
            if (!file) return
            const b = new Uint8Array(await file.arrayBuffer())
            let bin = ''
            b.forEach((x) => (bin += String.fromCharCode(x)))
            onIcon(btoa(bin))
          }}
        />
      </label>
      {icon && <p className="text-meta text-ok">{t('config.iconChosen')}</p>}
      <details className="rounded-lg border border-line p-3" open={!/^[a-z0-9][a-z0-9-]{0,47}$/.test(f.id) && !!f.name}>
        <summary className="cursor-pointer font-medium">{t('config.sw.advanced')}</summary>
        <div className="mt-3 grid gap-4 md:grid-cols-2">
          <Field label={t('config.appId')} help={t('config.appIdHelp')} htmlFor="sw-id">
            {({ id, describedBy }) => (
              <input
                id={id}
                aria-describedby={describedBy}
                className="field font-mono"
                readOnly={!isNew}
                value={f.id}
                onChange={(e) => {
                  onId()
                  set({ id: e.target.value })
                }}
              />
            )}
          </Field>
          <TextIn id="detect" label={t('config.detect')} help={t('config.detectHelp')} value={f.detect} onChange={(v) => set({ detect: v })} mono />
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
          {global && (f.tenant ?? 1) === 1 && (
            <label className="flex items-center justify-between gap-4 text-body">
              <span>
                <span className="font-medium">{t('config.cat.shared')}</span>
                <span className="block text-meta text-muted">{t('config.sharedAppHelp')}</span>
              </span>
              <Switch checked={f.shared} onChange={(v) => set({ shared: v })} label={t('config.cat.shared')} />
            </label>
          )}
        </div>
      </details>
    </div>
  )
}

// ---- step who gets it ----

function TargetsStep({ editable, entries, setEntries, risk }: { editable: { id: number; name: string; targets: Parameters<typeof targetSummary>[1] }[]; entries: Entry[]; setEntries: (e: Entry[]) => void; risk: boolean }) {
  const t = useT()
  const names = useNames(false)
  const mode = (id: number) => entries.find((e) => e.catalog_id === id)?.mode
  const setMode = (id: number, m?: Mode) => setEntries([...entries.filter((e) => e.catalog_id !== id), ...(m ? [{ catalog_id: id, mode: m }] : [])])
  return (
    <div className="flex flex-col gap-4">
      <h2 className="text-title font-semibold">{t('config.sw.targetsTitle')}</h2>
      {risk && <p className="rounded-lg bg-info-soft p-3 text-body">{t('config.sw.riskTargets')}</p>}
      {!editable.length && <p className="text-body text-muted">{t('config.cat.noEditable')}</p>}
      <ul id="sw-entries" tabIndex={-1} className="flex flex-col divide-y divide-line rounded-lg border border-line">
        {editable.map((c) => (
          <li key={c.id} className="flex flex-wrap items-center gap-3 px-3 py-2.5">
            <div className="min-w-0 flex-1 basis-56">
              <div className="font-medium">{c.name}</div>
              <div className="truncate text-meta text-muted">{targetSummary(t, c.targets, names)}</div>
            </div>
            <select className="field w-auto" aria-label={t('config.sw.modeFor', { name: c.name })} value={mode(c.id) ?? ''} onChange={(e) => setMode(c.id, (e.target.value || undefined) as Mode | undefined)}>
              <option value="">{t('config.sw.notHere')}</option>
              {(['available', 'request', 'required'] as const).map((m) => (
                <option key={m} value={m} disabled={risk && m === 'request'}>
                  {t(`config.modeLong.${m}` as MessageKey)}
                  {risk && m === 'request' ? ` (${t('config.sw.requestOff')})` : ''}
                  {risk && m === 'available' ? ` (${t('config.sw.onlyScripts')})` : ''}
                </option>
              ))}
            </select>
          </li>
        ))}
      </ul>
      <p className="text-meta text-muted">{t('config.sw.noAssign')}</p>
    </div>
  )
}

// ---- step extra instructions ----

const phaseKey = (p: HookPhase) => `config.sw.phase.${p}` as MessageKey

/** One hook: monospace body with the shebang prefilled, load from file, timeout and the package manager flag. */
export function HookEditor({ phase, hook, onChange, required, warnings, error }: { phase: HookPhase; hook?: Hook; onChange: (h?: Hook) => void; required?: boolean; warnings?: string[]; error?: string }) {
  const t = useT()
  if (!hook)
    return (
      <button type="button" className="btn w-fit" onClick={() => onChange({ body: shebang })}>
        {t('config.sw.addHook', { phase: t(phaseKey(phase)) })}
      </button>
    )
  const timeouts = phase !== 'check'
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line p-3">
      <Field label={t(phaseKey(phase))} help={t(`config.sw.phaseHelp.${phase}` as MessageKey)} required={required} error={error} htmlFor={`sw-hook-${phase}`}>
        {({ id, describedBy, invalid }) => <textarea id={id} aria-describedby={describedBy} aria-invalid={invalid || undefined} rows={8} spellCheck={false} className="field font-mono text-meta" value={hook.body} onChange={(e) => onChange({ ...hook, body: e.target.value })} />}
      </Field>
      {warnings?.map((w) => (
        <p key={w} className="flex items-center gap-1 text-meta text-warn">
          <AlertTriangle size={13} aria-hidden /> {w}
        </p>
      ))}
      <div className="flex flex-wrap items-end gap-3">
        <label className="btn cursor-pointer">
          {t('config.sw.loadFile')}
          <input type="file" className="sr-only" onChange={(e) => void e.target.files?.[0]?.text().then((body) => onChange({ ...hook, body }))} />
        </label>
        {timeouts && (
          <Field label={t('config.sw.timeout')}>
            {({ id }) => (
              <input
                id={id}
                type="number"
                min={1}
                max={hook.pkg_manager ? 15 : 60}
                className="field w-24"
                placeholder={phase === 'install' ? '30' : '10'}
                value={hook.timeout_minutes ?? ''}
                onChange={(e) => onChange({ ...hook, timeout_minutes: e.target.value ? Number(e.target.value) : undefined })}
              />
            )}
          </Field>
        )}
        {timeouts && phase !== 'install' && (
          <label className="flex items-center gap-2 text-body">
            <input type="checkbox" checked={!!hook.pkg_manager} onChange={(e) => onChange({ ...hook, pkg_manager: e.target.checked || undefined })} /> {t('config.sw.pkgManager')}
          </label>
        )}
        {!required && (
          <button type="button" className="btn btn-ghost ml-auto text-bad" onClick={() => onChange(undefined)}>
            <Trash2 size={14} aria-hidden /> {t('config.sw.removeHook')}
          </button>
        )}
      </div>
    </div>
  )
}

function HooksStep({
  card,
  f,
  set,
  appId,
  secretValues,
  setSecretValues,
  preview,
  serverErrors,
}: {
  card?: CardId
  f: Form
  set: SetForm
  appId?: string
  secretValues: Record<string, string>
  setSecretValues: (v: Record<string, string>) => void
  preview?: InstallerPreview
  serverErrors: Record<string, string>
}) {
  const t = useT()
  const status = useAppSecrets(appId)
  const phases: HookPhase[] = card === 'script' ? ['pre', 'post', 'uninstall'] : ['check', 'pre', 'post', 'uninstall']
  const lint = (p: HookPhase) => (preview?.warnings ?? []).filter((w) => w.field.endsWith(`.${p}.body`)).map((w) => t(`config.sw.lint.${w.code}` as MessageKey) + (w.line ? ` (${t('config.sw.line', { n: w.line })})` : ''))
  const errOf = (p: HookPhase) => Object.entries(serverErrors).find(([k]) => k.endsWith(`.${p}.body`) || k.endsWith(`.${p}`))?.[1]
  const paramLint = (preview?.warnings ?? []).filter((w) => w.code === 'secret_name')
  return (
    <div className="flex flex-col gap-4">
      <h2 className="text-title font-semibold">{t('config.sw.hooksTitle')}</h2>
      <div role="note" className="flex items-start gap-2 rounded-lg border border-warn/40 bg-warn-soft p-3 text-body">
        <ShieldAlert size={16} className="mt-0.5 shrink-0" aria-hidden />
        {t('config.sw.rootBanner')}
      </div>
      {phases.map((p) => (
        <HookEditor key={p} phase={p} hook={f.hooks[p]} onChange={(h) => set({ hooks: { ...f.hooks, [p]: h } })} warnings={lint(p)} error={errOf(p)} />
      ))}
      <section aria-labelledby="sw-params-h" className="flex flex-col gap-2">
        <h3 id="sw-params-h" className="text-body font-semibold">
          {t('config.sw.params')}
        </h3>
        <p className="rounded-lg bg-info-soft p-3 text-meta">{t('config.sw.paramsWarn')}</p>
        <div id="sw-params" tabIndex={-1} className="flex flex-col gap-2">
          {f.params.map((p, i) => (
            <div key={i} className="grid items-start gap-2 md:grid-cols-[minmax(0,1fr)_minmax(0,2fr)_auto]">
              <div>
                <input className="field font-mono" aria-label={t('config.sw.paramName')} value={p.name} onChange={(e) => set({ params: f.params.map((x, j) => (j === i ? { ...x, name: normName(e.target.value) } : x)) })} />
                {p.name && <code className="text-micro text-muted">"$PARAM_{p.name}"</code>}
              </div>
              <input className="field" aria-label={t('config.sw.paramValue', { name: p.name })} value={p.value} onChange={(e) => set({ params: f.params.map((x, j) => (j === i ? { ...x, value: e.target.value } : x)) })} />
              <button type="button" className="btn btn-ghost px-1.5 text-bad" aria-label={t('config.sw.removeParam', { name: p.name })} onClick={() => set({ params: f.params.filter((_, j) => j !== i) })}>
                <Trash2 size={14} aria-hidden />
              </button>
            </div>
          ))}
          {paramLint.length > 0 && <p className="text-meta text-warn">{t('config.sw.lint.secret_name')}</p>}
          <button type="button" className="btn w-fit" onClick={() => set({ params: [...f.params, { name: '', value: '' }] })}>
            {t('config.sw.addParam')}
          </button>
        </div>
      </section>
      <section aria-labelledby="sw-secrets-h" className="flex flex-col gap-2">
        <h3 id="sw-secrets-h" className="flex items-center gap-1.5 text-body font-semibold">
          <KeyRound size={14} aria-hidden /> {t('config.sw.secrets')}
        </h3>
        <p className="text-meta text-muted">{t('config.sw.secretsHelp')}</p>
        {f.secrets.map((s, i) => {
          const st = status.data?.find((x) => x.name === s.name)
          const isNew = !s.version
          return (
            <div key={i} className="grid items-start gap-2 md:grid-cols-[minmax(0,1fr)_minmax(0,2fr)_auto]">
              <div>
                <input className="field font-mono" readOnly={!isNew} aria-label={t('config.sw.paramName')} value={s.name} onChange={(e) => set({ secrets: f.secrets.map((x, j) => (j === i ? { ...x, name: normName(e.target.value) } : x)) })} />
                {s.name && <code className="text-micro text-muted">"$PARAM_{s.name}"</code>}
              </div>
              <div>
                <input
                  type="password"
                  autoComplete="new-password"
                  className="field font-mono"
                  aria-label={t(isNew ? 'config.sw.secretValue' : 'config.sw.secretReplace', { name: s.name })}
                  placeholder={isNew ? '' : '••••••••'}
                  value={secretValues[s.name] ?? ''}
                  onChange={(e) => setSecretValues({ ...secretValues, [s.name]: e.target.value })}
                />
                <span className="text-micro text-muted">
                  {isNew
                    ? t('config.sw.secretNew')
                    : st?.set
                      ? t('config.sw.secretSet', { version: s.version, by: st.updated_by ?? '·', at: st.updated_at ? dateTime(st.updated_at) : '·' })
                      : t('config.sw.secretVersion', { version: s.version })}
                </span>
              </div>
              <button
                type="button"
                className="btn btn-ghost px-1.5 text-bad"
                aria-label={t('config.sw.removeSecret', { name: s.name })}
                onClick={() => {
                  setSecretValues(Object.fromEntries(Object.entries(secretValues).filter(([k]) => k !== s.name)))
                  set({ secrets: f.secrets.filter((_, j) => j !== i) })
                }}
              >
                <Trash2 size={14} aria-hidden />
              </button>
            </div>
          )
        })}
        <button type="button" className="btn w-fit" onClick={() => set({ secrets: [...f.secrets, { name: '', version: 0 }] })}>
          {t('config.sw.addSecret')}
        </button>
      </section>
      <details className="rounded-lg border border-line p-3">
        <summary className="cursor-pointer font-medium">{t('config.sw.builtins')}</summary>
        <p className="mt-2 text-meta text-muted">{t('config.sw.builtinsHelp')}</p>
        <ul className="mt-2 flex flex-wrap gap-2 font-mono text-micro">
          {builtins.map((b) => (
            <li key={b}>
              <code>"${b}"</code>
            </li>
          ))}
        </ul>
      </details>
      <label className="flex items-start justify-between gap-4 text-body">
        <span>
          <span className="font-medium">{t('config.sw.reboot')}</span>
          <span className="block text-meta text-muted">{t('config.sw.rebootHelp')}</span>
        </span>
        <Switch checked={f.allowReboot} onChange={(v) => set({ allowReboot: v })} label={t('config.sw.reboot')} />
      </label>
    </div>
  )
}

// ---- step check and save ----

function ReviewStep({
  card,
  f,
  entries,
  editable,
  risk,
  preview,
  withHooks,
  onHooks,
  onJump,
  needsConfirm,
  confirmNames,
  setConfirmNames,
  reason,
  setReason,
}: {
  card?: CardId
  f: Form
  entries: Entry[]
  editable: { id: number; name: string }[]
  risk: boolean
  preview: { data?: InstallerPreview; error: unknown; isFetching: boolean }
  withHooks: boolean
  onHooks: () => void
  onJump: (s: StepId) => void
  needsConfirm: boolean
  confirmNames: boolean
  setConfirmNames: (v: boolean) => void
  reason: string
  setReason: (v: string) => void
}) {
  const t = useT()
  const p = preview.data
  const hooks = (['install', 'check', 'pre', 'post', 'uninstall'] as const).filter((h) => hookSet(f.hooks[h]))
  const change = (s: StepId) => (
    <button type="button" className="text-meta text-accent hover:underline" onClick={() => onJump(s)}>
      {t('config.sw.change')}
    </button>
  )
  const required = entries.some((e) => e.mode === 'required')
  return (
    <div className="flex flex-col gap-4">
      <h2 className="text-title font-semibold">{t('config.sw.reviewTitle')}</h2>
      {preview.error ? <ErrorState error={preview.error} title={t('config.sw.previewFailed')} /> : null}
      {!p && preview.isFetching && <LoadingState rows={3} />}
      <ul className="flex flex-col gap-2 text-body">
        <li className="flex flex-wrap items-baseline gap-2">
          <span>{!entries.length ? t('config.sw.nobody') : t(required ? 'config.sw.sumRequired' : 'config.sw.sumAvailable', { name: f.name || f.id, count: p?.targets ?? 0 })}</span>
          {change('targets')}
        </li>
        {entries.map((e) => (
          <li key={e.catalog_id} className="ml-4">
            <Badge tone={modeTone[e.mode] ?? 'neutral'}>
              {editable.find((c) => c.id === e.catalog_id)?.name ?? `#${e.catalog_id}`}: {t(`config.mode.${e.mode}` as MessageKey)}
            </Badge>
          </li>
        ))}
        {p && risk && p.targets_without_scripts > 0 && <li>{t('config.sw.withoutScripts', { count: p.targets_without_scripts })}</li>}
        {p && p.agent_too_old > 0 && <li>{t('config.sw.agentOld', { count: p.agent_too_old })}</li>}
      </ul>
      {p && p.families.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[420px] text-left">
            <caption className="mb-1 text-left text-meta font-semibold text-muted">
              {t('config.sw.matrix')} {change('source')}
            </caption>
            <thead className="text-meta text-muted">
              <tr className="border-b border-line">
                <th className="py-1.5 font-medium">{t('config.sw.familyCol')}</th>
                <th className="num font-medium">{t('config.sw.devicesCol')}</th>
                <th className="font-medium">{t('config.sw.offeredCol')}</th>
              </tr>
            </thead>
            <tbody>
              {p.families.map((x) => (
                <tr key={x.family} className="border-b border-line last:border-0">
                  <td className="py-1.5">{t(`config.sw.family.${x.family}` as MessageKey)}</td>
                  <td className="num">{fmt(x.devices)}</td>
                  <td>{x.offered ? <Badge tone="ok">{t('config.sw.offered')}</Badge> : <span className="text-meta">{t(`config.sw.fit.${x.reason ?? 'no_name'}` as MessageKey)}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {f.uploads.length > 0 && (
        <section>
          <h3 className="mb-1 text-meta font-semibold text-muted">
            {t('config.sw.uploadsTitle')} {change('source')}
          </h3>
          <ul className="flex flex-col gap-1 text-meta">
            {f.uploads.map((u) => (
              <li key={u.sha256} className="break-all">
                <span className="font-medium">{u.pkgname || u.kind}</span> {u.version} · {u.arch} · {u.families.map((x) => t(`config.sw.family.${x}` as MessageKey)).join(', ')} · <span className="font-mono">{u.sha256.slice(0, 16)}…</span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {hooks.length > 0 && (
        <section>
          <h3 className="mb-1 text-meta font-semibold text-muted">
            {t('config.sw.hooksSummary')} {change(card === 'script' ? 'source' : 'hooks')}
          </h3>
          <ul className="flex flex-col gap-1">
            {hooks.map((h) => (
              <HookLine key={h} phase={h} hook={f.hooks[h]!} />
            ))}
          </ul>
          {(f.params.length > 0 || f.secrets.length > 0) && (
            <p className="mt-1 text-meta">
              {t('config.sw.paramsSummary', { params: f.params.map((x) => x.name).join(', ') || '·', secrets: f.secrets.map((x) => x.name).join(', ') || '·' })}
            </p>
          )}
          {f.allowReboot && <p className="text-meta">{t('config.sw.rebootOn')}</p>}
        </section>
      )}
      {(card === 'flathub' || card === 'package') && !withHooks && (
        <details className="rounded-lg border border-line p-3">
          <summary className="cursor-pointer font-medium">{t('config.sw.advancedScripts')}</summary>
          <p className="mt-2 text-meta text-muted">{t('config.sw.advancedScriptsHelp')}</p>
          <button type="button" className="btn mt-2" onClick={onHooks}>
            {t('config.sw.addScripts')}
          </button>
        </details>
      )}
      {needsConfirm && (
        <label className="flex items-start gap-2 rounded-lg bg-warn-soft p-3 text-body">
          <input id="sw-confirm" type="checkbox" className="mt-1" checked={confirmNames} onChange={(e) => setConfirmNames(e.target.checked)} />
          {t('config.sw.confirmNames')}
        </label>
      )}
      {p?.single_admin_risk ? (
        <p className="rounded-lg bg-warn-soft p-3 text-body">{t('config.sw.singleApply')}</p>
      ) : (
        (p?.needs_approval ?? risk) && (
          <>
            <p className="rounded-lg bg-info-soft p-3 text-body">{t('config.sw.needsApproval')}</p>
            <Field label={t('config.sw.reason')} help={t('config.sw.reasonHelp')}>
              {({ id, describedBy }) => <textarea id={id} aria-describedby={describedBy} rows={2} maxLength={500} className="field" value={reason} onChange={(e) => setReason(e.target.value)} />}
            </Field>
          </>
        )
      )}
    </div>
  )
}

/** A hook collapsed: phase, line count and SHA-256 of the body; the approver sees it expanded. */
function HookLine({ phase, hook }: { phase: HookPhase; hook: Hook }) {
  const t = useT()
  const [sum, setSum] = useState<{ lines: number; sha256: string }>()
  useEffect(() => {
    let live = true
    void bodySummary(hook.body).then((s) => live && setSum(s))
    return () => {
      live = false
    }
  }, [hook.body])
  return (
    <li className="text-meta">
      <span className="font-medium">{t(phaseKey(phase))}</span>
      {sum && (
        <>
          {' '}
          · {t('config.sw.lines', { count: sum.lines })} · <span className="font-mono break-all">SHA-256 {sum.sha256}</span>
        </>
      )}
      {hook.pkg_manager && <Badge tone="warn">{t('config.sw.pkgManager')}</Badge>}
    </li>
  )
}
