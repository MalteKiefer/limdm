// Every device action of the console as a dialog: commands with their
// parameters, protective actions confirmed by the host name, details,
// agent update, retire, delete, recovery keys, remote shell. One component
// renders the open dialog; useDeviceMenu builds the action menu.
import { useNavigate } from '@tanstack/react-router'
import { useTenantName } from '../../app/tenants'
import {
  Bot,
  Download,
  FileCode2,
  KeyRound,
  Lock,
  LockOpen,
  MapPinOff,
  MessageSquare,
  Pencil,
  Plus,
  Power,
  PowerOff,
  RefreshCw,
  Search,
  Terminal,
  Trash2,
  Unplug,
  type LucideIcon,
} from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { useCan } from '../../api/me'
import { Field } from '../../components/form'
import { errorText } from '../../components/states'
import { copyText, toast } from '../../components/toast'
import { Modal, type MenuEntry } from '../../components/ui'
import { useT, type MessageKey } from '../../i18n'
import { cx } from '../../lib/cx'
import { ApiError } from '../../api/client'
import {
  useAgentUpdate,
  useBlueprintList,
  useCommand,
  useDelete,
  usePatch,
  usePeople,
  useRecoveryView,
  useRetire,
  useShellStart,
  useDetail,
  type CommandResult,
  type DeviceDetail,
  type Params,
} from './api'
import { badParamLine, clipUtf8, formatAttrs, mayCommand, newerVersion, parseAttrs, parseTags, runningGuests, suggestUsername, userError, utf8Len, type DesktopUser } from './logic'
import { useDeviceWorkloads } from '../workloads/api'

export type Dialog =
  | { kind: 'confirm'; type: string; params?: Params; title: MessageKey; body: MessageKey; danger?: boolean }
  | { kind: 'later'; type: 'reboot' | 'shutdown' }
  | { kind: 'message' | 'lost' | 'wipe' | 'script' | 'user-create' | 'agent' | 'edit' | 'retire' | 'delete' | 'shell' }
  | { kind: 'user-password'; user: string }
  | { kind: 'recovery'; uuid: string; path: string }

export type Target = { id: string; hostname: string; retired?: boolean; wiped?: boolean; detail?: DeviceDetail; tenantId?: number }

/** Whether a command needs a second admin under four eyes. */
const fourEyes = (d: DeviceDetail | undefined, type: string) => !!d?.four_eyes_commands.includes(type)

/** Runs a command and tells how it went. */
export function useRun(target: Target) {
  const t = useT()
  const cmd = useCommand(target.id)
  return {
    pending: cmd.isPending,
    run: (type: string, params?: Params, after?: (r: CommandResult) => void) =>
      cmd.mutate(
        { type, params },
        {
          onSuccess: (r) => {
            toast(r.approval ? t('devices.toast.approval') : t('devices.toast.queued', { name: target.hostname }))
            after?.(r)
          },
          onError: (e) => toast(errorText(e), 'error'),
        },
      ),
  }
}

/** The action menu of a device (header of the page and the side sheet). */
export function useDeviceMenu(target: Target, open: (d: Dialog) => void): MenuEntry[] {
  const t = useT()
  const admin = useCan('admin')
  const commands = useCan('commands')
  const nav = useNavigate()
  const { run } = useRun(target)
  if (target.retired || !commands) return []
  const can = (type: string) => mayCommand(type, { admin, commands })
  const confirm = (type: string, title: MessageKey, body: MessageKey, icon: LucideIcon, danger = false): MenuEntry => ({
    label: t(title),
    icon,
    danger,
    onClick: () => open({ kind: 'confirm', type, title, body, danger }),
  })
  const shell = target.detail?.shell
  const retire: MenuEntry = { label: t('devices.cmd.retire'), icon: Unplug, danger: true, onClick: () => open({ kind: 'retire' }) }
  // the form starts from the detail: opened before it loads, saving would clear tags, users and attributes
  const edit = admin && !!target.detail && { label: t('devices.cmd.edit'), icon: Pencil, onClick: () => open({ kind: 'edit' }) }
  // a wiped device erased itself: the server refuses commands, only the record is left to handle
  if (target.wiped) return admin ? [{ group: t('devices.menu.details') }, retire, ...(edit ? [edit] : [])] : []
  const items: (MenuEntry | false)[] = [
    { group: t('devices.menu.updates') },
    { label: t('devices.cmd.sync'), icon: RefreshCw, onClick: () => run('sync') },
    { label: t('devices.cmd.update'), icon: Download, onClick: () => run('update') },
    // agents update on their own; the action shows while the device is behind
    admin && !!target.detail?.agent_update && { label: t('devices.cmd.agentUpdateTo', { version: target.detail.agent_update }), icon: Bot, onClick: () => open({ kind: 'agent' }) },
    { label: t('devices.cmd.message'), icon: MessageSquare, onClick: () => open({ kind: 'message' }) },
    { group: t('devices.menu.power') },
    confirm('reboot', 'devices.cmd.rebootNow', 'devices.confirm.reboot', Power),
    { label: t('devices.cmd.rebootLater'), icon: Power, onClick: () => open({ kind: 'later', type: 'reboot' }) },
    confirm('shutdown', 'devices.cmd.shutdownNow', 'devices.confirm.shutdown', PowerOff),
    { label: t('devices.cmd.shutdownLater'), icon: PowerOff, onClick: () => open({ kind: 'later', type: 'shutdown' }) },
    { group: t('devices.menu.security') },
    confirm('lock', 'devices.cmd.lock', 'devices.confirm.lock', Lock),
    { label: t('devices.cmd.unlock'), icon: LockOpen, onClick: () => run('unlock') },
    admin && { label: t('devices.cmd.lost'), icon: MapPinOff, danger: true, onClick: () => open({ kind: 'lost' }) },
    admin && { label: t('devices.cmd.found'), icon: Search, onClick: () => run('found') },
    admin && retire,
    admin && { label: t('devices.cmd.wipe'), icon: Trash2, danger: true, onClick: () => open({ kind: 'wipe' }) },
    { group: t('devices.menu.agent') },
    admin && { label: t('devices.cmd.script'), icon: FileCode2, onClick: () => open({ kind: 'script' }) },
    !!shell?.enabled && shell.allowed && { label: t('devices.cmd.shell'), icon: Terminal, onClick: () => open({ kind: 'shell' }) },
    can('diagnostics') && { label: t('devices.cmd.diagnostics'), icon: Download, onClick: () => run('diagnostics', undefined, () => void nav({ to: '/devices/$id', params: { id: target.id }, search: { tab: 'activity' } })) },
    admin && confirm('allow_uninstall', 'devices.cmd.allowUninstall', 'devices.confirm.allowUninstall', KeyRound),
    admin && { group: t('devices.menu.details') },
    edit,
  ]
  return items.filter((x): x is MenuEntry => !!x)
}

function Foot({ onClose, label, busy, danger, disabled, form }: { onClose: () => void; label: string; busy?: boolean; danger?: boolean; disabled?: boolean; form: string }) {
  const t = useT()
  return (
    <>
      <button type="button" className="btn" onClick={onClose}>
        {t('common.cancel')}
      </button>
      <button type="submit" form={form} className={danger ? 'btn btn-danger' : 'btn btn-primary'} disabled={busy || disabled}>
        {label}
      </button>
    </>
  )
}

function Text({ label, value, onChange, help, required, error, type = 'text', mono, area, max, autoFocus, name }: { label: ReactNode; value: string; onChange: (v: string) => void; help?: ReactNode; required?: boolean; error?: string; type?: string; mono?: boolean; area?: number; max?: number; autoFocus?: boolean; name?: string }) {
  // the server limits UTF-8 bytes: the field clips input to them, a multi line field counts them
  const counter = area && max ? `${utf8Len(value)} / ${max}` : undefined
  const change = (v: string) => onChange(max ? clipUtf8(v, max) : v)
  return (
    <Field label={label} help={counter ? (help ? <>{help} · {counter}</> : counter) : help} required={required} error={error}>
      {({ id, describedBy, invalid }) =>
        area ? (
          <textarea id={id} name={name} rows={area} className={cx('field resize-y', mono && 'font-mono text-meta')} aria-describedby={describedBy} aria-invalid={invalid || undefined} value={value} required={required} spellCheck={!mono} onChange={(e) => change(e.target.value)} autoFocus={autoFocus} />
        ) : (
          <input id={id} name={name} type={type} className={mono ? 'field font-mono' : 'field'} aria-describedby={describedBy} aria-invalid={invalid || undefined} value={value} required={required} autoComplete="off" spellCheck={false} onChange={(e) => change(e.target.value)} autoFocus={autoFocus} />
        )
      }
    </Field>
  )
}

/** "Type the host name {host} to confirm", the host name set as code, so it reads as what to type. */
// host names are unique per tenant only: in the view of all tenants the label also names the device's tenant
function ConfirmHostLabel({ host, tenantId }: { host: string; tenantId?: number }) {
  const t = useT()
  const tenantName = useTenantName()
  const [before, after = ''] = t('devices.f.confirmHost', { host: '\u0000' }).split('\u0000')
  return (
    <>
      {before}
      <code className="rounded bg-surface-2 px-1 py-0.5 font-mono text-meta">{host}</code>
      {after}
      {tenantName && tenantId != null && <span className="block font-normal text-muted">{`${t('tenant.label')}: ${tenantName(tenantId)}`}</span>}
    </>
  )
}

/** The reason of a four eyes request, shown only when the action needs one. */
function Reason({ show, value, onChange }: { show: boolean; value: string; onChange: (v: string) => void }) {
  const t = useT()
  if (!show) return null
  return <Text label={t('devices.f.reason')} help={t('devices.f.reasonHelp')} value={value} onChange={onChange} max={500} />
}

/** The problem detail of a refused request, for the field it names. */
const fieldError = (e: unknown) => (e instanceof ApiError ? e.problem.detail || e.message : e ? errorText(e) : undefined)

export function DeviceDialog({ dialog, target, onClose }: { dialog: Dialog | null; target: Target; onClose: () => void }) {
  if (!dialog) return null
  switch (dialog.kind) {
    case 'confirm':
      return <ConfirmDialog d={dialog} target={target} onClose={onClose} />
    case 'later':
      return <LaterDialog type={dialog.type} target={target} onClose={onClose} />
    case 'message':
      return <MessageDialog target={target} onClose={onClose} />
    case 'lost':
    case 'wipe':
      return <ProtectDialog type={dialog.kind} target={target} onClose={onClose} />
    case 'script':
      return <ScriptDialog target={target} onClose={onClose} />
    case 'user-create':
      return <UserDialog target={target} onClose={onClose} />
    case 'user-password':
      return <UserDialog target={target} user={dialog.user} onClose={onClose} />
    case 'agent':
      return <AgentDialog target={target} onClose={onClose} />
    case 'edit':
      return <EditDialog target={target} onClose={onClose} />
    case 'retire':
      return <RetireDialog target={target} onClose={onClose} />
    case 'delete':
      return <DeleteDialog target={target} onClose={onClose} />
    case 'recovery':
      return <RecoveryDialog uuid={dialog.uuid} path={dialog.path} target={target} onClose={onClose} />
    case 'shell':
      return <ShellDialog target={target} onClose={onClose} />
  }
}

function ConfirmDialog({ d, target, onClose }: { d: Extract<Dialog, { kind: 'confirm' }>; target: Target; onClose: () => void }) {
  const t = useT()
  const { run, pending } = useRun(target)
  return (
    <Modal
      open
      onClose={onClose}
      title={t(d.title)}
      description={target.hostname}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={d.danger ? 'btn btn-danger' : 'btn btn-primary'} disabled={pending} onClick={() => run(d.type, d.params, onClose)}>
            {t(d.title)}
          </button>
        </>
      }
    >
      <p>{t(d.body)}</p>
      {(d.type === 'reboot' || d.type === 'shutdown') && target.detail?.inventory.proxmox && <PveGuests id={target.id} />}
    </Modal>
  )
}

/** On a Proxmox VE node: the guests a reboot or shutdown stops (the agent never reboots a node by itself). */
function PveGuests({ id }: { id: string }) {
  const t = useT()
  const q = useDeviceWorkloads(id)
  return <p className="mt-2 font-medium text-warn">{q.data ? t('devices.pve.guests', { count: runningGuests(q.data.inventory?.items) }) : t('devices.pve.guestsUnknown')}</p>
}

function LaterDialog({ type, target, onClose }: { type: 'reboot' | 'shutdown'; target: Target; onClose: () => void }) {
  const t = useT()
  const { run, pending } = useRun(target)
  const [minutes, setMinutes] = useState('5')
  const n = Number(minutes)
  const bad = !Number.isInteger(n) || n < 1 || n > 1440
  return (
    <Modal open onClose={onClose} title={t(type === 'reboot' ? 'devices.cmd.rebootLater' : 'devices.cmd.shutdownLater')} description={target.hostname} footer={<Foot form="dlg-later" onClose={onClose} label={t('devices.f.schedule')} busy={pending} disabled={bad} />}>
      <form id="dlg-later" onSubmit={(e) => (e.preventDefault(), run(type, { minutes: n }, onClose))}>
        <Text label={t('devices.f.minutes')} help={t('devices.f.minutesHelp')} type="number" value={minutes} onChange={setMinutes} required error={bad ? t('devices.f.minutesRange') : undefined} autoFocus />
      </form>
      {target.detail?.inventory.proxmox && <PveGuests id={target.id} />}
    </Modal>
  )
}

function MessageDialog({ target, onClose }: { target: Target; onClose: () => void }) {
  const t = useT()
  const { run, pending } = useRun(target)
  const [title, setTitle] = useState('')
  const [text, setText] = useState('')
  return (
    <Modal open onClose={onClose} title={t('devices.cmd.message')} description={t('devices.f.messageHelp')} footer={<Foot form="dlg-msg" onClose={onClose} label={t('devices.f.send')} busy={pending} disabled={!text.trim()} />}>
      <form id="dlg-msg" className="flex flex-col gap-4" onSubmit={(e) => (e.preventDefault(), run('message', { title, text }, onClose))}>
        <Text label={t('devices.f.title')} help={t('devices.f.optional')} value={title} onChange={setTitle} max={100} />
        <Text label={t('devices.f.message')} value={text} onChange={setText} area={6} max={1000} required autoFocus />
      </form>
    </Modal>
  )
}

function ProtectDialog({ type, target, onClose }: { type: 'lost' | 'wipe'; target: Target; onClose: () => void }) {
  const t = useT()
  const { run, pending } = useRun(target)
  const [message, setMessage] = useState('')
  const [confirm, setConfirm] = useState('')
  const [reason, setReason] = useState('')
  const ok = confirm.trim().toLowerCase() === target.hostname.toLowerCase()
  const params: Params = { confirm }
  if (type === 'lost') params.message = message
  if (reason) params.reason = reason
  return (
    <Modal
      open
      onClose={onClose}
      title={t(type === 'lost' ? 'devices.cmd.lost' : 'devices.cmd.wipe')}
      footer={<Foot form="dlg-protect" onClose={onClose} label={t(type === 'lost' ? 'devices.f.lostGo' : 'devices.cmd.wipe')} danger busy={pending} disabled={!ok} />}
    >
      <form id="dlg-protect" className="flex flex-col gap-4" onSubmit={(e) => (e.preventDefault(), run(type, params, onClose))}>
        <p className="rounded-lg bg-bad-soft p-3 text-body text-bad">{t(type === 'lost' ? 'devices.f.lostHelp' : 'devices.f.wipeHelp')}</p>
        {type === 'wipe' && <WipeMethod id={target.id} />}
        {type === 'lost' && <Text label={t('devices.f.lostMessage')} help={t('devices.f.lostMessageHelp')} value={message} onChange={setMessage} area={3} max={500} />}
        <Text label={<ConfirmHostLabel host={target.hostname} tenantId={target.tenantId} />} value={confirm} onChange={setConfirm} required mono autoFocus />
        <Reason show={fourEyes(target.detail, type)} value={reason} onChange={setReason} />
      </form>
    </Modal>
  )
}

const wipeMethods = ['luks', 'nvme-sanitize-crypto', 'nvme-sanitize-block', 'nvme-format-crypto', 'nvme-format', 'ata-erase-enhanced', 'ata-erase', 'best-effort']

/** How the agent will erase the device (inventory.wipe); older agents do not say. */
function WipeMethod({ id }: { id: string }) {
  const t = useT()
  const { data } = useDetail(id)
  if (!data) return null
  const w = data.inventory.wipe
  if (!w) return <p className="rounded-lg bg-warn-soft p-3 text-body text-warn" data-testid="wipe-method">{t('devices.wipe.unknown')}</p>
  const best = !w.forensic
  return (
    <div className={cx('flex flex-col gap-1 rounded-lg p-3 text-body', best || w.hdd ? 'bg-warn-soft text-warn' : 'bg-ok-soft text-ok')} data-testid="wipe-method">
      <p>
        <strong>{t('devices.wipe.method')}:</strong> {wipeMethods.includes(w.method) ? t(`devices.wipe.m.${w.method}` as MessageKey) : w.method}
        {w.disk ? <span className="font-mono"> ({w.disk})</span> : null}
      </p>
      <p>{t(w.forensic ? 'devices.wipe.forensic' : 'devices.wipe.notForensic')}</p>
      {best && <p>{t('devices.wipe.bestEffort')}</p>}
      {w.hdd && <p>{t('devices.wipe.hdd')}</p>}
      {w.detail && <p className="text-meta">{w.detail}</p>}
    </div>
  )
}

/** The script fields; the bulk bar uses them too. */
export function ScriptFields({ v, set }: { v: { payload: string; params: string; timeout: string }; set: (v: { payload: string; params: string; timeout: string }) => void }) {
  const t = useT()
  const bad = badParamLine(v.params)
  return (
    <>
      <Text label={t('devices.f.script')} help={t('devices.f.scriptHelp')} value={v.payload} onChange={(payload) => set({ ...v, payload })} area={8} mono required autoFocus />
      <Text label={t('devices.f.params')} help={t('devices.f.paramsHelp')} value={v.params} onChange={(params) => set({ ...v, params })} area={3} mono error={bad ? t('devices.f.paramsBad', { line: bad }) : undefined} />
      <Text label={t('devices.f.timeout')} type="number" value={v.timeout} onChange={(timeout) => set({ ...v, timeout })} />
    </>
  )
}

export const scriptParams = (v: { payload: string; params: string; timeout: string }): Params => ({ payload: v.payload, params: v.params, ...(v.timeout ? { timeout_minutes: v.timeout } : {}) })
export const scriptValid = (v: { payload: string; params: string; timeout: string }) => !!v.payload.trim() && !badParamLine(v.params)

function ScriptDialog({ target, onClose }: { target: Target; onClose: () => void }) {
  const t = useT()
  const { run, pending } = useRun(target)
  const [v, set] = useState({ payload: '#!/bin/sh\n', params: '', timeout: '' })
  const [reason, setReason] = useState('')
  return (
    <Modal open wide onClose={onClose} title={t('devices.cmd.script')} description={target.hostname} footer={<Foot form="dlg-script" onClose={onClose} label={t('devices.f.run')} busy={pending} disabled={!scriptValid(v)} />}>
      <form id="dlg-script" className="flex flex-col gap-4" onSubmit={(e) => (e.preventDefault(), run('script', { ...scriptParams(v), ...(reason ? { reason } : {}) }, onClose))}>
        <ScriptFields v={v} set={set} />
        <Reason show={fourEyes(target.detail, 'script')} value={reason} onChange={setReason} />
        {fourEyes(target.detail, 'script') && <p className="text-meta text-muted">{t('devices.f.fourEyesNote')}</p>}
      </form>
    </Modal>
  )
}

function UserDialog({ target, user, onClose }: { target: Target; user?: string; onClose: () => void }) {
  const t = useT()
  const { run, pending } = useRun(target)
  const [username, setUsername] = useState(user ?? '')
  const [fullName, setFullName] = useState('')
  const [pw, setPw] = useState('')
  const [pw2, setPw2] = useState('')
  const [admin, setAdmin] = useState(false)
  const min = target.detail?.password_min ?? 12
  const badUser = !user && !!username && !/^[a-z_][a-z0-9_-]{0,31}$/.test(username) // new accounts only: existing names may have dots
  const mismatch = pw2 !== '' && pw !== pw2
  const short = pw !== '' && pw.length < min
  const ok = !!username && !badUser && pw.length >= min && pw === pw2
  const params: Params = user ? { username, password: pw, password2: pw2 } : { username, full_name: fullName, password: pw, password2: pw2, admin }
  return (
    <Modal open onClose={onClose} title={t(user ? 'devices.user.password' : 'devices.user.create')} description={user ?? target.hostname} footer={<Foot form="dlg-user" onClose={onClose} label={t(user ? 'devices.user.passwordGo' : 'devices.user.createGo')} busy={pending} disabled={!ok} />}>
      <form id="dlg-user" className="flex flex-col gap-4" onSubmit={(e) => (e.preventDefault(), run(user ? 'user_password' : 'user_create', params, onClose))}>
        {!user && (
          <>
            <Text label={t('devices.user.name')} value={username} onChange={setUsername} required mono autoFocus error={badUser ? t('devices.user.nameBad') : undefined} />
            <Text label={t('devices.user.fullName')} value={fullName} onChange={setFullName} max={100} />
          </>
        )}
        <Text label={t(user ? 'devices.user.newPassword' : 'devices.user.initialPassword')} help={t('devices.user.passwordHelp', { min })} type="password" value={pw} onChange={setPw} required error={short ? t('devices.user.passwordShort', { min }) : undefined} autoFocus={!!user} />
        <Text label={t('devices.user.repeat')} type="password" value={pw2} onChange={setPw2} required error={mismatch ? t('devices.user.mismatch') : undefined} />
        {!user && (
          <label className="flex items-center gap-2 text-body">
            <input type="checkbox" checked={admin} onChange={(e) => setAdmin(e.target.checked)} /> {t('devices.user.admin')}
          </label>
        )}
      </form>
    </Modal>
  )
}

function AgentDialog({ target, onClose }: { target: Target; onClose: () => void }) {
  const t = useT()
  const upd = useAgentUpdate(target.id)
  const [version, setVersion] = useState('')
  const d = target.detail
  return (
    <Modal open onClose={onClose} title={t('devices.cmd.agentUpdate')} description={t('devices.agent.help', { version: d?.agent_version ?? '' })} footer={<Foot form="dlg-agent" onClose={onClose} label={t('devices.agent.go')} busy={upd.isPending} />}>
      <form
        id="dlg-agent"
        onSubmit={(e) => {
          e.preventDefault()
          upd.mutate(version, { onSuccess: () => (toast(t('devices.agent.done')), onClose()), onError: (er) => toast(errorText(er), 'error') })
        }}
      >
        <Field label={t('devices.agent.version')}>
          {({ id }) => (
            <select id={id} className="field" value={version} onChange={(e) => setVersion(e.target.value)}>
              <option value="">{t('devices.agent.newest')}</option>
              {/* agents never downgrade: the server refuses the installed and older versions */}
              {(d?.agent_versions ?? [])
                .filter((v) => !d?.agent_version || newerVersion(v, d.agent_version))
                .map((v) => (
                  <option key={v} value={v}>
                    {v}
                  </option>
                ))}
            </select>
          )}
        </Field>
      </form>
    </Modal>
  )
}

function EditDialog({ target, onClose }: { target: Target; onClose: () => void }) {
  const t = useT()
  const d = target.detail
  const patch = usePatch()
  const bps = useBlueprintList(true)
  // set on the device or inherited (group, default): '0' sends null and keeps inheriting
  const pinned = d?.blueprint_source.Kind === 'device' ? d.blueprints.find((b) => b.assigned) : undefined
  const [init] = useState(() => ({ bp: String(pinned?.id ?? 0), primary: d?.primary_user ?? '', tags: (d?.tags ?? []).join(', '), users: d?.desktop_users ?? [], attrs: formatAttrs(d?.attributes) }))
  const [bp, setBp] = useState(init.bp)
  const [primary, setPrimary] = useState(init.primary)
  const [tags, setTags] = useState(init.tags)
  const [users, setUsers] = useState<DesktopUser[]>(init.users)
  const [attrs, setAttrs] = useState(init.attrs)
  const pa = parseAttrs(attrs)
  const people = usePeople(primary, primary.length >= 2)
  const usersBad = users.some((_, i) => userError(users, i))
  const pt = parseTags(tags)
  const [err, setErr] = useState<string>()
  const list = d?.blueprints.length ? d.blueprints : (bps.data ?? []).map((b) => ({ id: b.id, name: b.name }))
  // only what changed: the server overwrites every field it gets
  const submit = () => {
    const body: Parameters<typeof patch.mutate>[0]['body'] = {}
    if (bp !== init.bp) body.blueprint_id = Number(bp) > 0 ? Number(bp) : null
    if (primary.trim() !== init.primary) body.primary_user = primary.trim()
    if (pt.tags.join(',') !== parseTags(init.tags).tags.join(',')) body.tags = pt.tags
    if (JSON.stringify(users) !== JSON.stringify(init.users)) body.users = users
    if (JSON.stringify(pa.attrs) !== JSON.stringify(parseAttrs(init.attrs).attrs)) body.attributes = pa.attrs
    if (!Object.keys(body).length) return onClose()
    patch.mutate({ id: target.id, body }, { onSuccess: () => (toast(t('devices.edit.saved')), onClose()), onError: (e) => setErr(fieldError(e)) })
  }
  return (
    <Modal open wide onClose={onClose} title={t('devices.cmd.edit')} description={target.hostname} footer={<Foot form="dlg-edit" onClose={onClose} label={t('common.save')} busy={patch.isPending} disabled={usersBad || !!pt.error || !!pa.error} />}>
      <form id="dlg-edit" className="flex flex-col gap-4" onSubmit={(e) => (e.preventDefault(), submit())}>
        {err && (
          <p role="alert" className="text-body font-medium text-bad">
            {err}
          </p>
        )}
        <Field label={t('devices.edit.blueprint')}>
          {({ id }) => (
            <select id={id} className="field" value={bp} onChange={(e) => setBp(e.target.value)}>
              {list.map((b) => (
                <option key={b.id} value={b.name === 'default' ? 0 : b.id}>
                  {b.name}
                </option>
              ))}
              {/* default set on the device has its own entry, so it can be told apart from inheriting and unset */}
              {pinned?.name === 'default' && <option value={pinned.id}>{`${pinned.name} (${t('devices.bp.device')})`}</option>}
            </select>
          )}
        </Field>
        <Field label={t('devices.edit.primary')} help={t('devices.edit.primaryHelp')}>
          {({ id, describedBy }) => (
            <>
              <input id={id} className="field" list="dev-people" aria-describedby={describedBy} value={primary} onChange={(e) => setPrimary(e.target.value)} autoComplete="off" placeholder="jane.doe@example.com" />
              <datalist id="dev-people">
                {(people.data ?? []).map((p) => (
                  <option key={p} value={p} />
                ))}
              </datalist>
            </>
          )}
        </Field>
        <Text label={t('devices.edit.tags')} help={t('devices.edit.tagsHelp')} value={tags} onChange={setTags} error={pt.error ? t('devices.edit.tagBad', { tag: pt.error }) : undefined} />
        <DesktopUsers users={users} onChange={setUsers} accounts={(d?.inventory.accounts ?? []).filter((a) => !a.system && a.name !== 'root').map((a) => a.name)} />
        <Text label={t('devices.edit.attrs')} help={t('devices.edit.attrsHelp')} value={attrs} onChange={setAttrs} area={3} mono error={pa.error ? t('devices.edit.attrBad', { line: pa.error }) : undefined} />
      </form>
    </Modal>
  )
}

/**
 * The desktop users of a device as rows: the person is picked from the
 * directory, the user name from the device's accounts or proposed from the
 * mail address; both stay editable for accounts the agent still has to create.
 */
function DesktopUsers({ users, onChange, accounts }: { users: DesktopUser[]; onChange: (u: DesktopUser[]) => void; accounts: string[] }) {
  const t = useT()
  const [focus, setFocus] = useState(-1)
  const q = users[focus]?.email ?? ''
  const people = usePeople(q, q.length >= 2)
  const set = (i: number, u: Partial<DesktopUser>) => onChange(users.map((x, j) => (j === i ? { ...x, ...u } : x)))
  const errKey = { name: 'devices.edit.userNameBad', email: 'devices.edit.userEmailBad', dup: 'devices.edit.userDup' } as const
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="text-body font-medium">{t('devices.edit.users')}</legend>
      <p id="dev-users-help" className="text-meta text-muted">
        {t('devices.edit.usersHelp')}
      </p>
      <datalist id="dev-users-people">
        {(people.data ?? []).map((p) => (
          <option key={p} value={p} />
        ))}
      </datalist>
      <datalist id="dev-users-accounts">
        {accounts.map((a) => (
          <option key={a} value={a} />
        ))}
      </datalist>
      {users.map((u, i) => {
        const err = userError(users, i)
        const errId = `dev-user-${i}-err`
        return (
          <div key={i} className="grid grid-cols-[1fr_auto] items-start gap-2 rounded-lg border border-line p-2 sm:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)_auto_auto]">
            <input
              className="field max-sm:col-span-2"
              type="email"
              list="dev-users-people"
              aria-label={t('devices.edit.userPerson', { n: i + 1 })}
              aria-invalid={err === 'email' || undefined}
              aria-describedby={err ? errId : 'dev-users-help'}
              placeholder="jane.doe@example.com"
              autoComplete="off"
              value={u.email}
              onFocus={() => setFocus(i)}
              onChange={(e) => set(i, { email: e.target.value.trim().toLowerCase() })}
              onBlur={() => !u.username && u.email.includes('@') && set(i, { username: suggestUsername(u.email) })}
            />
            <input
              className="field font-mono"
              list="dev-users-accounts"
              aria-label={t('devices.edit.userName', { n: i + 1 })}
              aria-invalid={err === 'name' || err === 'dup' || undefined}
              aria-describedby={err ? errId : 'dev-users-help'}
              placeholder={t('devices.edit.username')}
              autoComplete="off"
              spellCheck={false}
              value={u.username}
              onChange={(e) => set(i, { username: e.target.value.trim() })}
            />
            <label className="flex h-[34px] items-center gap-1.5 text-body">
              <input type="checkbox" checked={u.admin} onChange={(e) => set(i, { admin: e.target.checked })} /> {t('devices.edit.admin')}
            </label>
            <button type="button" className="btn btn-ghost h-[34px] px-2" aria-label={t('devices.edit.userRemove', { n: i + 1 })} onClick={() => onChange(users.filter((_, j) => j !== i))}>
              <Trash2 size={15} aria-hidden />
            </button>
            {err && (
              <p id={errId} className="col-span-full text-meta font-medium text-bad">
                {t(errKey[err], { n: i + 1 })}
              </p>
            )}
          </div>
        )
      })}
      <button type="button" className="btn self-start" onClick={() => (onChange([...users, { username: '', email: '', admin: false }]), setFocus(users.length))}>
        <Plus size={14} aria-hidden /> {t('devices.edit.userAdd')}
      </button>
    </fieldset>
  )
}

/** Retire cannot be undone: the host name confirms it, under four eyes a second admin decides. */
function RetireDialog({ target, onClose }: { target: Target; onClose: () => void }) {
  const t = useT()
  const retire = useRetire(target.id)
  const [confirm, setConfirm] = useState('')
  const [reason, setReason] = useState('')
  const ok = confirm.trim().toLowerCase() === target.hostname.toLowerCase()
  return (
    <Modal open onClose={onClose} title={t('devices.cmd.retire')} description={target.hostname} footer={<Foot form="dlg-retire" onClose={onClose} label={t('devices.retire.go')} danger busy={retire.isPending} disabled={!ok} />}>
      <form
        id="dlg-retire"
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          retire.mutate({ confirm, ...(reason ? { reason } : {}) }, { onSuccess: (approval) => (toast(approval ? t('devices.toast.approval') : t('devices.retire.done')), onClose()), onError: (er) => toast(errorText(er), 'error') })
        }}
      >
        <p className="text-body">{t('devices.retire.help')}</p>
        <Text label={<ConfirmHostLabel host={target.hostname} tenantId={target.tenantId} />} value={confirm} onChange={setConfirm} required mono autoFocus />
        <Reason show={fourEyes(target.detail, 'wipe')} value={reason} onChange={setReason} />
      </form>
    </Modal>
  )
}

function DeleteDialog({ target, onClose }: { target: Target; onClose: () => void }) {
  const t = useT()
  const nav = useNavigate()
  const del = useDelete(target.id)
  const [confirm, setConfirm] = useState('')
  const ok = confirm.trim().toLowerCase() === target.hostname.toLowerCase()
  return (
    <Modal open onClose={onClose} title={t('devices.delete.title')} footer={<Foot form="dlg-del" onClose={onClose} label={t('devices.delete.title')} danger busy={del.isPending} disabled={!ok} />}>
      <form
        id="dlg-del"
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          del.mutate(confirm, { onSuccess: () => (toast(t('devices.delete.done')), void nav({ to: '/devices' })), onError: (er) => toast(errorText(er), 'error') })
        }}
      >
        <p className="text-body">{t('devices.delete.help')}</p>
        <Text label={<ConfirmHostLabel host={target.hostname} tenantId={target.tenantId} />} value={confirm} onChange={setConfirm} required mono autoFocus />
      </form>
    </Modal>
  )
}

function RecoveryDialog({ uuid, path, target, onClose }: { uuid: string; path: string; target: Target; onClose: () => void }) {
  const t = useT()
  const view = useRecoveryView(target.id)
  const [reason, setReason] = useState('')
  const res = view.data
  const four = !!target.detail?.four_eyes_recovery
  const ask = () => view.mutate({ uuid, reason }, { onError: (e) => toast(errorText(e), 'error') })
  let body: ReactNode
  if (res?.key) {
    body = (
      <div className="flex flex-col gap-3">
        <p className="rounded-lg bg-surface-2 p-3 text-center font-mono text-title tracking-wide break-all select-all" aria-label={t('devices.rec.key')}>
          {res.key}
        </p>
        <button type="button" className="btn w-fit" onClick={() => void copyText(res.key ?? '', t('devices.copied'), t('common.copyFailed'))}>
          {t('devices.copy')}
        </button>
        <p className="text-meta text-muted">{t('devices.rec.keyHelp')}</p>
        {res.rotate && <p className="text-meta text-warn">{t('devices.rec.rotate')}</p>}
      </div>
    )
  } else if (res?.state === 'pending') body = <p>{t('devices.rec.pending')}</p>
  else if (res?.state === 'requested') body = <p>{t('devices.rec.requested')}</p>
  else
    body = (
      <form id="dlg-rec" className="flex flex-col gap-4" onSubmit={(e) => (e.preventDefault(), ask())}>
        <p className="text-body text-muted">{t(four ? 'devices.rec.fourEyes' : 'devices.rec.audited')}</p>
        <Text label={t('devices.rec.reason')} value={reason} onChange={setReason} required={four} max={500} autoFocus />
      </form>
    )
  return (
    <Modal
      open
      onClose={onClose}
      title={t('devices.rec.title')}
      description={<span className="font-mono">{path}</span>}
      footer={
        res ? (
          <button type="button" className="btn btn-primary" onClick={onClose}>
            {t('common.close')}
          </button>
        ) : (
          <Foot form="dlg-rec" onClose={onClose} label={t(four ? 'devices.rec.request' : 'devices.rec.show')} busy={view.isPending} disabled={four && !reason.trim()} />
        )
      }
    >
      {body}
    </Modal>
  )
}

function ShellDialog({ target, onClose }: { target: Target; onClose: () => void }) {
  const t = useT()
  const nav = useNavigate()
  const start = useShellStart(target.id)
  const [user, setUser] = useState('')
  const s = target.detail?.shell
  const off = s ? !s.policy : false
  return (
    <Modal open onClose={onClose} title={t('devices.cmd.shell')} description={t('devices.shell.limits', { max: s?.max_minutes ?? 60, idle: s?.idle_minutes ?? 15 })} footer={<Foot form="dlg-shell" onClose={onClose} label={t('devices.shell.start')} busy={start.isPending} disabled={off} />}>
      <form
        id="dlg-shell"
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          if (off) return
          start.mutate(user, {
            onSuccess: (r) => {
              if (r.id) void nav({ to: '/devices/$id/shell/$sid', params: { id: target.id, sid: r.id } })
              else {
                toast(t('devices.shell.approval'))
                onClose()
              }
            },
            onError: (er) => toast(errorText(er), 'error'),
          })
        }}
      >
        {off && (
          <p role="alert" className="text-body font-medium text-bad">
            {t('devices.shell.policyOff')}
          </p>
        )}
        <Text label={t('devices.shell.user')} help={t(s?.allow_root ? 'devices.shell.userHelpRoot' : 'devices.shell.userHelp')} value={user} onChange={setUser} mono autoFocus />
        {s && s.consent !== 'never' && <p className="text-meta text-muted">{t(s.consent === 'always' ? 'devices.shell.consentAlways' : 'devices.shell.consentUser')}</p>}
        {s?.four_eyes && <p className="text-meta text-muted">{t('devices.shell.fourEyes')}</p>}
      </form>
    </Modal>
  )
}
