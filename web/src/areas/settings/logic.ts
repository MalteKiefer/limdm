// Pure helpers of the settings area: list fields, network lists, role
// group lines, backup schedules and colors. Tested in logic.test.ts.
import { contrast } from '../../lib/contrast'

/** Splits a text area into entries: one per line or separated by spaces or commas. */
export const lines = (text: string) => text.split(/[\s,]+/).filter(Boolean)
/** Splits a comma separated list (group names may hold spaces). */
export const commaList = (text: string) =>
  text
    .split(',')
    .map((x) => x.trim())
    .filter(Boolean)
export const unlines = (list: readonly string[] | null | undefined) => (list ?? []).join('\n')

const v4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
const v6 = /^[0-9a-f:]+(:\d+\.\d+\.\d+\.\d+)?$/i

/** Whether s is an IPv4 or IPv6 address or CIDR range (the server checks again). */
export function isNet(s: string) {
  const [addr, bits, extra] = s.split('/')
  if (extra !== undefined) return false
  const isV4 = v4.test(addr)
  const isV6 = !isV4 && addr.includes(':') && v6.test(addr) && (addr.match(/::/g)?.length ?? 0) <= 1
  if (!isV4 && !isV6) return false
  if (bits === undefined) return true
  if (!/^\d{1,3}$/.test(bits)) return false
  return Number(bits) <= (isV4 ? 32 : 128)
}

/** The first entry of a network list that is no address or range, or undefined. */
export const badNet = (text: string) => lines(text).find((x) => !isNet(x))

export type RoleGroup = { group: string; role: 'admin' | 'helpdesk' | 'auditor' | 'software'; tags?: string[] }

/** Reads "group; role; tag,tag" lines, as the server parses them. */
export function parseRoleGroups(text: string): { groups: RoleGroup[]; error?: string } {
  const groups: RoleGroup[] = []
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (!line) continue
    const f = line.split(';').map((x) => x.trim())
    if (f.length < 2 || f.length > 3 || !f[0] || !['admin', 'helpdesk', 'auditor', 'software'].includes(f[1])) return { groups, error: line }
    const tags = f[2] ? f[2].split(',').map((x) => x.trim()).filter(Boolean) : []
    groups.push({ group: f[0], role: f[1] as RoleGroup['role'], ...(tags.length ? { tags } : {}) })
  }
  return { groups }
}

export const roleGroupsText = (list: readonly RoleGroup[] | null | undefined) =>
  (list ?? []).map((g) => [g.group, g.role, ...(g.tags?.length ? [g.tags.join(',')] : [])].join('; ')).join('\n')

/** Whether text holds a PEM certificate block. */
export const isPEM = (text: string) => !text.trim() || /-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----/.test(text)

/** A syslog target udp://, tcp:// or tcp+tls://host:port, or empty. */
export const isSyslog = (s: string) => !s || /^(udp|tcp|tcp\+tls):\/\/([^/:\s[\]]+|\[[0-9a-fA-F:.]+\]):\d{1,5}$/.test(s.trim())

/** Contrast of a brand color against white and the dark surface; AA needs 4.5 for text and 3 for large marks. */
export function colorCheck(hex: string) {
  if (!/^#[0-9a-f]{6}$/i.test(hex)) return null
  const light = contrast(hex, '#ffffff')
  const dark = contrast(hex, '#16181d')
  return { light, dark, ok: light >= 3 && dark >= 3, text: light >= 4.5 }
}

/** A backup schedule as the API sends and takes it. */
export type Schedule = {
  name: string
  paused?: boolean
  kind: 'interval' | 'weekly' | 'monthly' | 'cron'
  every?: number
  offset?: number
  days?: number[]
  times?: string[]
  day?: number
  cron?: string
  targets: string[]
  keep: Keep
}
export type Keep = { last?: number; days?: number; daily?: number; weekly?: number; monthly?: number; yearly?: number }

export const keepEmpty = (k: Keep) => !Object.values(k).some((v) => (v ?? 0) > 0)

/** Times of a weekly or monthly schedule: HH:MM separated by spaces or commas. */
export const parseTimes = (s: string) => lines(s)
export const badTime = (s: string) => parseTimes(s).find((t) => !/^([01]\d|2[0-3]):[0-5]\d$/.test(t))

/** Weekday indexes (0 Sunday) in Monday first order. */
export const weekOrder = [1, 2, 3, 4, 5, 6, 0]

/** Keeps a schedule's fields that its kind uses, so a preview and a save send what applies. */
export function cleanSchedule(s: Schedule): Schedule {
  const base = { name: s.name, paused: s.paused, kind: s.kind, targets: s.targets, keep: s.keep }
  switch (s.kind) {
    case 'interval':
      return { ...base, every: s.every, offset: s.offset }
    case 'weekly':
      return { ...base, days: s.days, times: s.times }
    case 'monthly':
      return { ...base, day: s.day, times: s.times }
    case 'cron':
      return { ...base, cron: s.cron }
  }
}

/** Base64 of a file's bytes (logo uploads go as JSON). */
export async function fileBase64(f: Blob) {
  const b = new Uint8Array(await f.arrayBuffer())
  let s = ''
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000))
  return btoa(s)
}

// ageRecipients: age public keys, all X25519 (age1...) or all hybrid post
// quantum (age1pq1..., age-keygen -pq); age refuses to mix both kinds
export function ageRecipients(keys: string[]): boolean {
  const pq = keys.filter((x) => /^age1pq1[0-9a-z]+$/.test(x)).length
  const classic = keys.filter((x) => /^age1[0-9a-z]{58}$/.test(x)).length
  return pq + classic === keys.length && (pq === 0 || classic === 0)
}

export type HoldUnit = 'minutes' | 'hours' | 'days'
const holdUnit: Record<HoldUnit, number> = { minutes: 1, hours: 60, days: 1440 }
/** The agent release hold, at most 90 days in minutes (the server's limit). */
export const maxHold = 90 * 1440

/** Minutes in the largest unit that divides them evenly, for the form. */
export function holdParts(minutes: number): { value: string; unit: HoldUnit } {
  const unit: HoldUnit = minutes > 0 && minutes % 1440 === 0 ? 'days' : minutes > 0 && minutes % 60 === 0 ? 'hours' : 'minutes'
  return { value: String(minutes / holdUnit[unit]), unit }
}

/** The minutes of a value in a unit; NaN when the value is no whole number. */
export function holdMinutes(value: string, unit: HoldUnit): number {
  return /^\d+$/.test(value.trim()) ? Number(value) * holdUnit[unit] : NaN
}

/** The fields that name the server a stored target secret was entered for. */
type TargetIdentity = { kind: string; endpoint?: string; region?: string; host?: string; port?: number; user?: string; host_key?: string }

/**
 * Whether saving next drops the stored secret of prev: the server keeps a
 * secret only while the target points at the same server, so a changed
 * identity needs the secret again.
 */
export function secretDropped(prev: (TargetIdentity & { has_secret: boolean; has_key: boolean }) | null, next: TargetIdentity) {
  if (!prev || (!prev.has_secret && !prev.has_key)) return false
  const s = (v: unknown) => String(v ?? '').trim()
  return (['kind', 'endpoint', 'region', 'host', 'user', 'host_key'] as const).some((k) => s(prev[k]).replace(/\/+$/, '') !== s(next[k]).replace(/\/+$/, '')) || (prev.port || 0) !== (next.port || 0)
}

/** An absolute, clean directory path as the server wants it for local and SFTP targets. */
export function absDir(p: string) {
  const d = p.trim()
  return d === '/' || (d.startsWith('/') && d.slice(1).split('/').every((x) => x !== '' && x !== '.' && x !== '..'))
}

/** The largest offset in minutes the server takes for an interval of every hours. */
export const maxOffset = (every: number) => Math.min(every * 60, 24 * 60) - 1

/** The server ends a run after 6 hours (backupRunLimit); a running row older than that was cut off by a stop or crash. */
export const RUN_LIMIT_MS = 6 * 3_600_000

/** A backup run that is still in progress: running and younger than the run limit. */
export const runActive = (r: { status: string; started_at: string }, now = Date.now()) => r.status === 'running' && now - Date.parse(r.started_at) < RUN_LIMIT_MS

/** What a verification changes on a run: the console polls until this differs from the value at the request. */
export const verifyMark = (r: { verified_at?: string | null; verify_error?: string | null }) => `${r.verified_at ?? ''}|${r.verify_error ?? ''}`

// Backup target rules of the server (storage.go validate), so the form refuses what the server would.
/** S3 endpoint: an https URL without credentials, query or path (a single "/" is fine). */
export const s3Endpoint = (s: string) => /^https:\/\/[^/@\s?#]+\/?$/.test(s)
/** WebDAV endpoint: an https folder URL without credentials or query. */
export const davEndpoint = (s: string) => /^https:\/\/[^/@\s?#]+(\/[^\s?#]*)?$/.test(s)
export const s3Bucket = (s: string, pathStyle: boolean) => /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(s) && !s.includes('..') && (pathStyle || !s.includes('.'))
export const b2Region = (s: string) => /^[a-z]{2}-[a-z]+-[0-9]{3}$/.test(s)
export const b2Bucket = (s: string) => /^[A-Za-z0-9-]{6,50}$/.test(s)
/** S3 and B2 object prefix. */
export const objectPrefix = (s: string) => /^[A-Za-z0-9._/-]{0,200}$/.test(s) && !s.includes('..')

/** A verification requested in this page (checking: run id to its mark and time at the request) that has no result yet.
 * Past the run limit it counts as ended: a verify cut off by a restart or an early error writes no result. */
export type Checking = Record<number, { mark: string; at: number }>
export const verifyPending = (r: { id: number; verified_at?: string | null; verify_error?: string | null }, checking: Checking, now = Date.now()) => {
  const c = checking[r.id]
  return !!c && c.mark === verifyMark(r) && now - c.at < RUN_LIMIT_MS
}
