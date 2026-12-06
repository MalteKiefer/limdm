// The approval view of a software change (installer approvals): the app as
// requested against the app as stored now (the last approved version), with
// every hook body expanded, the SHA-256 of bodies and uploads, params,
// secret versions (never values), the package manager and reboot flags and
// the catalog entries. The approver must not approve blind (C16).
// The diff text itself (app:, source 1 flatpak:, hook bodies) is a technical
// view and stays English in every console language on purpose: field names
// match the API and the signed app, and two approvers compare the same text.
import { useEffect, useState } from 'react'
import { DiffViewer } from '../../components/diff'
import { LoadingState } from '../../components/states'
import { useT } from '../../i18n'
import { useCatalog, useCatalogs } from './api'
import { hookPhases, type Source } from './software'
import { bodySummary, rootRisk, type Entry } from './swlogic'

type App = { id?: string; name?: string; summary?: string; category?: string; detect?: string[]; shared?: boolean; sources?: Source[] }

/** The app as plain text lines, hook bodies expanded and indented, so a line diff reads like a script diff. */
export function appText(app: App | undefined, entries: { name: string; mode: string }[] = [], hashes: Record<string, string> = {}): string {
  if (!app) return ''
  const out = [`app: ${app.id ?? ''}`, `name: ${app.name ?? ''}`]
  if (app.summary) out.push(`summary: ${app.summary}`)
  if (app.category) out.push(`category: ${app.category}`)
  if (app.detect?.length) out.push(`detect: ${app.detect.join(' ')}`)
  if (app.shared) out.push('shared: yes')
  ;(app.sources ?? []).forEach((s, i) => {
    const p = `source ${i + 1}`
    out.push(`${p}: ${s.kind}`)
    if (s.flatpak) out.push(`${p} flatpak: ${s.flatpak}${s.remote ? ` (${s.remote})` : ''}`)
    if (s.debian) out.push(`${p} debian: ${s.debian}`)
    if (s.fedora) out.push(`${p} fedora: ${s.fedora}`)
    for (const [fam, names] of Object.entries(s.packages ?? {}).sort()) out.push(`${p} packages ${fam}: ${names}`)
    for (const r of s.repos ?? []) out.push(`${p} repository ${r.family ?? ''}: ${r.url ?? ''} ${r.suites ?? ''} ${r.components ?? ''}${r.key ? ` key sha256 ${hashes[r.key] ?? '…'}` : ''}${r.key_file ? ` key file ${r.key_file}` : ''}`.trimEnd())
    for (const u of s.uploads ?? []) out.push(`${p} upload ${u.kind} ${u.pkgname ?? ''} ${u.version ?? ''} ${u.arch} [${u.families.join(', ')}] ${u.size} bytes sha256 ${u.sha256}`.replace(/ +/g, ' '))
    for (const h of hookPhases) {
      const hook = s[h]
      if (!hook) continue
      const flags = [hook.timeout_minutes ? `timeout ${hook.timeout_minutes} min` : 'default timeout', hook.pkg_manager ? 'package manager: yes' : 'package manager: no', `sha256 ${hashes[hook.body] ?? '…'}`]
      out.push(`${p} ${h} (${flags.join(', ')}):`)
      for (const l of hook.body.replace(/\n$/, '').split('\n')) out.push(`    ${l}`)
    }
    for (const [k, v] of Object.entries(s.params ?? {}).sort()) out.push(`${p} param PARAM_${k} = ${v}`)
    for (const x of s.secrets ?? []) out.push(`${p} secret PARAM_${x.name} version ${x.version}`)
    if (s.allow_reboot) out.push(`${p} hooks may ask for a reboot: yes`)
  })
  for (const e of [...entries].sort((a, b) => a.name.localeCompare(b.name))) out.push(`catalog ${e.name}: ${e.mode}`)
  return out.join('\n')
}

/** SHA-256 of every hook body and repository key of the apps, for the text above. */
function useHashes(apps: (App | undefined)[]) {
  const [hashes, setHashes] = useState<Record<string, string>>({})
  const texts = apps.flatMap((a) => (a?.sources ?? []).flatMap((s) => [...hookPhases.map((h) => s[h]?.body), ...(s.repos ?? []).map((r) => r.key)])).filter((x): x is string => !!x)
  const key = JSON.stringify(texts)
  useEffect(() => {
    let live = true
    void Promise.all(texts.map(async (x) => [x, (await bodySummary(x)).sha256] as const)).then((l) => live && setHashes(Object.fromEntries(l)))
    return () => {
      live = false
    }
  }, [key]) // eslint-disable-line react-hooks/exhaustive-deps
  return hashes
}

/** Whether an approval payload holds a software change the stepper filed. */
export const isAppPayload = (p: Record<string, unknown>) => !!p.app && typeof p.app === 'object' && Array.isArray((p.app as App).sources)

export function AppApprovalPayload({ p }: { p: Record<string, unknown> }) {
  const t = useT()
  const cat = useCatalog()
  const cats = useCatalogs()
  const after = p.app as App
  const before = cat.data?.items.find((a) => a.id === after.id)
  const hashes = useHashes([after, before])
  if (!cat.data && !cat.error) return <LoadingState rows={3} />
  const name = (id: number) => cats.data?.find((c) => c.id === id)?.name ?? `#${id}`
  const entries = Array.isArray(p.entries) ? (p.entries as Entry[]).map((e) => ({ name: name(e.catalog_id), mode: e.mode })) : []
  const hash = typeof p.sha256 === 'string' ? p.sha256 : typeof p.hash === 'string' ? p.hash : undefined
  return (
    <div className="flex flex-col gap-3">
      {rootRisk(after.sources ?? []) && <p className="rounded-lg border border-warn/40 bg-warn-soft p-3 text-body">{t('config.sw.apprRisk')}</p>}
      <DiffViewer before={appText(before, (before?.catalogs ?? []).map((c) => ({ name: c.name, mode: c.mode })), hashes)} after={appText(after, entries, hashes)} label={before ? t('config.sw.apprDiff') : t('config.sw.apprNew')} />
      {hash && (
        <p className="text-meta text-muted">
          {t('config.sw.apprHash')} <span className="font-mono break-all">{hash}</span>
        </p>
      )}
    </div>
  )
}
