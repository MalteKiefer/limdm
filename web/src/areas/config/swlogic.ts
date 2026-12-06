// Pure logic of the add software stepper (softwarewizard.tsx): cards, the
// step list per card, step validation, the draft the server takes, what may
// go to sessionStorage, and the chunk loop of the resumable upload.
import type { MessageKey } from '../../i18n'
import type { Schemas } from '../../api/client'
import type { Mode } from './api'
import { fromForm, hookPhases, toForm, type Form, type Hook, type HookPhase, type Source } from './software'

export type Card = 'flathub' | 'package' | 'vendor' | 'upload' | 'script'
export const cards: Card[] = ['flathub', 'package', 'vendor', 'upload', 'script']
export type StepId = 'what' | 'source' | 'name' | 'targets' | 'hooks' | 'review'
export type Entry = { catalog_id: number; mode: Mode }
export type InstallerDraft = Schemas['InstallerDraft']

/** api.Families: one canonical list. */
export const families = ['debian', 'fedora', 'suse', 'arch', 'alpine', 'void'] as const
/** Families a vendor source can serve (repositories exist for these). */
export const vendorFamilies = ['debian', 'fedora', 'suse'] as const
export const shebang = '#!/bin/sh\n'
export const maxHookBody = 32 << 10
export const maxHookTimeout = 60
export const maxPkgManagerTimeout = 15
export const builtins = ['LIMDM_PHASE', 'LIMDM_APP', 'LIMDM_FAMILY', 'LIMDM_DISTRO', 'LIMDM_DISTRO_VERSION', 'LIMDM_ARCH', 'LIMDM_INIT', 'LIMDM_HOSTNAME', 'LIMDM_DEVICE_ID', 'LIMDM_TENANT', 'LIMDM_ARTIFACT', 'LIMDM_REBOOT_FILE']

/**
 * The step list of a card: Flathub and distribution packages 4 steps, the
 * others 6. "Advanced: run scripts" (hooks) adds Extra instructions to the
 * short list.
 */
export function stepsFor(card: Card | undefined, hooks: boolean): StepId[] {
  if (card === 'flathub' || card === 'package') return hooks ? ['what', 'source', 'targets', 'hooks', 'review'] : ['what', 'source', 'targets', 'review']
  return ['what', 'source', 'name', 'targets', 'hooks', 'review']
}

/** The card an existing app is edited with. */
export function cardOf(f: Form): Card {
  if (f.hooks.install) return 'script'
  if (f.uploads.length) return 'upload'
  if (f.debUrl || f.rpmUrl) return 'vendor'
  if (f.debian || f.fedora || Object.keys(f.packages).length) return 'package'
  return 'flathub'
}

/** Mirror of api.RootRisk: kind upload or script, or any hook. */
export const rootRisk = (sources: Source[]) => sources.some((s) => s.kind === 'upload' || s.kind === 'script' || hookPhases.some((h) => !!s[h]))

/** Param names as the server wants them: upper case, spaces and dashes to underscores. */
export const normName = (s: string) => s.toUpperCase().replace(/[\s-]+/g, '_')

const nameRe = /^[A-Z][A-Z0-9_]{0,63}$/
const reserved = (n: string) => /^(LIMDM_|PARAM_)/i.test(n)
const lines = (s: string) => s.split('\n').length

/** A hook body counts when it holds a command: a non blank line that is not a comment (the shebang is one too). */
export const hookSet = (h?: Hook) => !!h && h.body.split('\n').some((l) => l.trim() !== '' && !l.trim().startsWith('#'))

export type Problem = { field: string; msg: MessageKey }

/** The first problem of a step the console can see on its own; the server checks again (preview). */
export function stepProblem(step: StepId, card: Card | undefined, f: Form, entries: Entry[]): Problem | undefined {
  switch (step) {
    case 'what':
      return card ? undefined : { field: 'card', msg: 'config.sw.err.card' }
    case 'source':
      if (card === 'flathub' && !f.flatpak.trim()) return { field: 'flatpak', msg: 'config.sw.err.flatpak' }
      if (card === 'flathub' && !f.name.trim()) return { field: 'name', msg: 'config.sw.err.name' }
      if (card === 'package' && !Object.values(f.packages).some((v) => v.trim()) && !f.debian.trim() && !f.fedora.trim()) return { field: 'packages', msg: 'config.sw.err.packages' }
      if (card === 'package' && !f.name.trim()) return { field: 'name', msg: 'config.sw.err.name' }
      if (card === 'vendor' && !f.debUrl.trim() && !f.rpmUrl.trim()) return { field: 'debUrl', msg: 'config.sw.err.repo' }
      if (card === 'vendor' && !f.debian.trim() && !f.fedora.trim()) return { field: 'debian', msg: 'config.vendorNeedsPkgs' }
      if (card === 'upload' && !f.uploads.length) return { field: 'uploads', msg: 'config.sw.err.uploads' }
      if (card === 'upload' && f.uploads.some((u) => !u.families.length)) return { field: 'uploads', msg: 'config.sw.err.uploadFamilies' }
      if (card === 'script' && !hookSet(f.hooks.install)) return { field: 'hook-install', msg: 'config.sw.err.install' }
      if (card === 'script' && f.hooks.check && !hookSet(f.hooks.check)) return { field: 'hook-check', msg: 'config.sw.err.hookEmpty' }
      return undefined
    case 'name':
      if (!f.name.trim()) return { field: 'name', msg: 'config.sw.err.name' }
      if (!/^[a-z0-9][a-z0-9-]{0,47}$/.test(f.id)) return { field: 'id', msg: 'config.appIdHelp' }
      return undefined
    case 'targets':
      return rootRisk(fromForm(f).sources) && entries.some((e) => e.mode === 'request') ? { field: 'entries', msg: 'config.sw.requestOff' } : undefined
    case 'hooks': {
      for (const h of hookPhases) {
        const hook = f.hooks[h]
        if (!hook) continue
        if (new TextEncoder().encode(hook.body).length > maxHookBody) return { field: `hook-${h}`, msg: 'config.sw.err.bodySize' }
        if (!hook.body.startsWith('#!')) return { field: `hook-${h}`, msg: 'config.sw.err.shebang' }
        // only the interpreter line: a check would exit 0 and mark the app installed (validateHook refuses it too)
        if (!hookSet(hook)) return { field: `hook-${h}`, msg: 'config.sw.err.hookEmpty' }
        const max = hook.pkg_manager ? maxPkgManagerTimeout : maxHookTimeout
        if (h !== 'check' && hook.timeout_minutes != null && (hook.timeout_minutes < 0 || hook.timeout_minutes > max)) return { field: `hook-${h}`, msg: 'config.sw.err.timeout' }
      }
      const names = [...f.params.map((p) => p.name), ...f.secrets.map((s) => s.name)]
      for (const n of names) {
        if (!nameRe.test(n)) return { field: 'params', msg: 'config.sw.err.paramName' }
        if (reserved(n)) return { field: 'params', msg: 'config.sw.err.paramReserved' }
      }
      if (new Set(names).size !== names.length) return { field: 'params', msg: 'config.sw.err.paramDup' }
      return undefined
    }
    default:
      return undefined
  }
}

/**
 * The step to open: the requested one (?step=), but never past the first
 * invalid step, the console's own or the server's (preview first_invalid_step).
 */
export function clampStep(steps: StepId[], requested: string | undefined, card: Card | undefined, f: Form, entries: Entry[], serverFirst?: string): number {
  const want = Math.max(0, steps.indexOf(requested as StepId))
  let first = steps.findIndex((s) => s !== 'review' && stepProblem(s, card, f, entries))
  const srv = serverFirst ? steps.indexOf(serverFirst as StepId) : -1
  if (srv >= 0 && (first < 0 || srv < first)) first = srv
  return first < 0 ? want : Math.min(want, first)
}

/** The body of the installer endpoints. Secret values only when set; they are write only. */
export function toDraft(f: Form, entries: Entry[], extra: { secretValues?: Record<string, string>; confirmSecretNames?: boolean; reason?: string; icon?: string } = {}): InstallerDraft {
  const values = Object.fromEntries(Object.entries(extra.secretValues ?? {}).filter(([, v]) => v !== ''))
  return {
    app: fromForm(f, extra.icon),
    ...(f.shared ? { shared: true } : {}),
    entries,
    ...(Object.keys(values).length ? { secret_values: values } : {}),
    ...(extra.confirmSecretNames ? { confirm_secret_names: true } : {}),
    ...(extra.reason?.trim() ? { reason: extra.reason.trim() } : {}),
  }
}

export type Stored = { card?: Card; hooks: boolean; entries: Entry[]; form: Form }

/**
 * What the stepper keeps in sessionStorage: no hook bodies, no params (their
 * values may hold sensitive text by mistake) and never secret values (C17).
 */
export function forStorage(s: Stored): Stored {
  return { ...s, form: { ...s.form, hooks: {}, params: [], extraSources: [] } }
}

/** Reads a stored draft back; anything unexpected gives a fresh form. */
export function fromStorage(raw: string | null): Stored | undefined {
  if (!raw) return undefined
  try {
    const s = JSON.parse(raw) as Stored
    if (!s || typeof s !== 'object' || !s.form) return undefined
    return { card: cards.includes(s.card as Card) ? s.card : undefined, hooks: !!s.hooks, entries: Array.isArray(s.entries) ? s.entries : [], form: { ...toForm(), ...s.form, hooks: {}, params: [] } }
  } catch {
    return undefined
  }
}

/** Line count and SHA-256 (hex) of a hook body, as the review shows it collapsed. */
export async function bodySummary(body: string): Promise<{ lines: number; sha256: string }> {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(body))
  return { lines: lines(body), sha256: [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('') }
}

/** An ID from a name: lower case, words joined by dashes, at most 48 characters. */
export const slug = (name: string) =>
  name
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48)
    .replace(/-+$/, '')

/** The hooks of the Extra instructions step; the install script of kind script is on the source step. */
export const extraPhases: HookPhase[] = ['check', 'pre', 'post', 'uninstall']

// ---- resumable upload ----

export type Session = { id: string; chunk: number; received: number; size: number }
/** One chunk: answers the server's received; conflict when it refused the offset (409, resume from received). */
export type PutChunk = (id: string, start: number, data: Blob, total: number) => Promise<{ received: number; conflict?: boolean }>

/**
 * Sends the file from the session's received offset in chunks. A refused
 * offset (409) resumes from what the server has; a failed request is tried
 * again three times with a growing pause. Stops when the server holds the
 * whole file.
 */
export async function sendChunks(file: Blob, s: Session, put: PutChunk, onProgress: (p: number) => void, signal?: AbortSignal, wait = (ms: number) => new Promise((r) => setTimeout(r, ms))): Promise<void> {
  let at = s.received
  let tries = 0
  let conflicts = 0
  while (at < file.size) {
    if (signal?.aborted) throw new DOMException('aborted', 'AbortError')
    const end = Math.min(file.size, at + s.chunk)
    try {
      const r = await put(s.id, at, file.slice(at, end), file.size)
      if (r.conflict) {
        if (++conflicts > 3) throw new Error('upload offset conflict')
      } else if (r.received <= at) throw new Error('upload made no progress')
      else conflicts = 0
      at = r.received
      tries = 0
      onProgress(at / file.size)
    } catch (e) {
      // only network errors (status 0) are retried; refusals end the upload
      if ((e as { status?: number }).status !== 0 || ++tries > 3) throw e
      await wait(1000 * 2 ** (tries - 1))
    }
  }
}

/** sessionStorage key of an open upload session: the same file picked again resumes it. */
export const resumeKey = (f: { name: string; size: number; lastModified: number }) => `limdm.upload.${f.name}.${f.size}.${f.lastModified}`

/** Upload refusal codes of the server (problem body field code) the console explains in its own words. */
export const refuseCodes = ['windows', 'macos', 'unknown', 'no_name', 'agent_conflict', 'gzip_not_apk', 'not_utf8'] as const

/** The message of a refused upload, or none: then the server's own text is shown. */
export function refuseKey(e: unknown): MessageKey | undefined {
  const code = (e as { problem?: { code?: unknown } } | null)?.problem?.code
  return refuseCodes.includes(code as (typeof refuseCodes)[number]) ? (`config.sw.refuse.${code as string}` as MessageKey) : undefined
}

/** Families a kind may serve; rpm and zstd packages need the admin to pick. */
export function kindFamilies(kind: string): string[] {
  switch (kind) {
    case 'deb':
      return ['debian']
    case 'rpm':
      return ['fedora', 'suse']
    case 'apk':
      return ['alpine']
    case 'pacman':
      return ['arch']
    case 'xbps':
      return ['void']
    default:
      return []
  }
}
