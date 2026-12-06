// Add device: create an enrollment token, then install the agent with the
// one line command or distribute enroll.conf; active tokens with revoke.
// With the WireGuard hub the console is not public: the token comes with an
// enrollment bundle to carry to the device instead.
import { Link } from '@tanstack/react-router'
import { ArrowLeft, BookOpen, Copy, Download, ExternalLink, KeyRound, Trash2 } from 'lucide-react'
import { useState } from 'react'
import type { operations } from '../../api/schema'
import { useCan, useMe } from '../../api/me'
import { BlueprintSelect } from '../../components/blueprintselect'
import { saveBlob } from '../../components/download'
import { Field } from '../../components/form'
import { EmptyState, ErrorState, LoadingState, errorText } from '../../components/states'
import { copyText, toast } from '../../components/toast'
import { Card, Modal, PageHeader } from '../../components/ui'
import { useT } from '../../i18n'
import { dateTime, fmt } from '../../i18n/format'
import { useEnrollment, useTokenCreate, useTokenRevoke } from './api'
import { bundleCommand, bundleName, enrollConf, installCommand, type InstallOpts } from './enrolltext'

type Created = operations['createEnrollmentToken']['responses'][201]['content']['application/json']

// The command wraps: one long line would widen the page, and the admin sees
// all of it. When copying fails the text gets selected for a manual copy.
function CopyBlock({ id, text, label }: { id: string; text: string; label: string }) {
  const t = useT()
  const copy = async () => {
    if (await copyText(text, t('devices.copied'), t('common.copyFailed'))) return
    const pre = document.getElementById(id)
    if (pre) window.getSelection()?.selectAllChildren(pre)
  }
  return (
    <div className="flex items-start gap-2">
      <pre id={id} aria-label={label} className="min-w-0 flex-1 rounded-md bg-surface-2 p-3 font-mono text-meta whitespace-pre-wrap break-all">
        {text}
      </pre>
      <button type="button" className="btn shrink-0" aria-label={t('devices.copyWhat', { what: label })} onClick={() => void copy()}>
        <Copy size={14} aria-hidden /> {t('devices.copy')}
      </button>
    </div>
  )
}

export function EnrollPage() {
  const t = useT()
  const admin = useCan('admin')
  const me = useMe()
  // an enrollment token belongs to one tenant: in the view of all tenants the server would pick the default tenant
  const allTenants = me.multi_tenant && !me.tenant
  const info = useEnrollment()
  const create = useTokenCreate()
  const revoke = useTokenRevoke()
  const [note, setNote] = useState('')
  const [bp, setBp] = useState('0')
  const [uses, setUses] = useState<string>()
  const [days, setDays] = useState<string>()
  const [token, setToken] = useState('')
  // with the WireGuard hub: the bundle with the bootstrap tunnel, its key only in this answer
  const [created, setCreated] = useState<Created>()
  const [err, setErr] = useState<string>()
  const [revoking, setRevoking] = useState<string | null>(null)
  // install.sh options: in the commands as environment, in enroll.conf as settings
  const [opts, setOpts] = useState<InstallOpts>({})
  if (info.error) return <ErrorState error={info.error} onRetry={() => void info.refetch()} />
  if (!info.data) return <LoadingState rows={6} />
  const i = info.data
  const lim = i.limits
  const shown = token || '<token>'
  const usesV = uses ?? String(lim.default_uses)
  const daysV = days ?? String(lim.default_days)
  const badUses = !(Number(usesV) >= 1 && Number(usesV) <= lim.max_uses)
  const badDays = !(Number(daysV) >= 1 && Number(daysV) <= lim.max_days)
  return (
    <div className="flex flex-col gap-[var(--gap)]">
      <Link to="/devices" className="inline-flex w-fit items-center gap-1 text-body text-muted hover:text-fg">
        <ArrowLeft size={14} aria-hidden /> {t('devices.title')}
      </Link>
      <PageHeader title={t('devices.enroll.title')} sub={t('devices.enroll.sub')} />
      {token && (
        <div role="status" className="flex flex-col gap-2 rounded-lg border border-ok/30 bg-ok-soft p-4">
          <strong>{t('devices.enroll.created')}</strong>
          <CopyBlock id="tok-created" text={token} label={t('devices.enroll.token')} />
          {created?.bundle && (
            <>
              <p className="text-body">{t('devices.enroll.bundleSecret')}</p>
              <button
                type="button"
                className="btn w-fit"
                onClick={() => saveBlob(new Blob([JSON.stringify(created.bundle, null, 2)], { type: 'application/json' }), bundleName(created.id))}
              >
                <Download size={14} aria-hidden /> {t('devices.enroll.bundle')}
              </button>
            </>
          )}
        </div>
      )}
      <div className="grid grid-cols-1 gap-[var(--gap)] xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="flex min-w-0 flex-col gap-[var(--gap)]">
          <Card title={t('devices.enroll.options')} sub={t('devices.enroll.optionsSub')} id="en-opts">
            <fieldset className="flex flex-col gap-2">
              <legend className="sr-only">{t('devices.enroll.options')}</legend>
              {(['scripts', 'shell', ...(created?.bundle ? ['keepBundle'] : [])] as (keyof InstallOpts)[]).map((k) => (
                <label key={k} className="flex items-center gap-2 text-body">
                  <input type="checkbox" checked={!!opts[k]} onChange={(e) => setOpts({ ...opts, [k]: e.target.checked })} />
                  {t(`devices.enroll.opt.${k}`)}
                </label>
              ))}
            </fieldset>
          </Card>
          <Card
            title={t('devices.enroll.single')}
            sub={t('devices.enroll.singleSub', { repo: i.release_repo })}
            id="en-single"
            action={
              created?.bundle ? (
                <a className="btn btn-ghost" href="https://docs.limdm.com/wireguard/enrollment/" target="_blank" rel="noopener noreferrer">
                  <BookOpen size={14} aria-hidden /> {t('settings.help.docs')}<span className="sr-only"> {t('settings.help.newTab')}</span> <ExternalLink size={12} aria-hidden />
                </a>
              ) : undefined
            }
          >
            {created?.bundle ? (
              <div className="flex flex-col gap-2">
                <p className="text-meta text-muted">{t('devices.enroll.bundleSub', { repo: i.release_repo })}</p>
                <CopyBlock id="tok-install" text={bundleCommand(i.public_url, created.id, opts)} label={t('devices.enroll.single')} />
              </div>
            ) : (
              <CopyBlock id="tok-install" text={installCommand(i.public_url, shown, opts)} label={t('devices.enroll.single')} />
            )}
          </Card>
          <Card title={t('devices.enroll.mass')} sub={t('devices.enroll.massSub')} id="en-mass">
            <div className="flex flex-col gap-3">
              <CopyBlock id="tok-conf" text={enrollConf(i.agent_url, i.fingerprint, shown, opts)} label="enroll.conf" />
              <CopyBlock id="tok-mass" text={installCommand(i.public_url)} label={t('devices.enroll.mass')} />
              <p className="text-meta text-muted">{t('devices.enroll.other')}</p>
            </div>
          </Card>
          <Card title={t('devices.enroll.active')} id="en-active">
            {i.items.length ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-body">
                  <caption className="sr-only">{t('devices.enroll.active')}</caption>
                  <thead className="text-meta text-muted">
                    <tr>
                      <th scope="col" className="py-1.5 pr-3 font-medium">{t('devices.enroll.note')}</th>
                      <th scope="col" className="py-1.5 pr-3 font-medium">{t('devices.edit.blueprint')}</th>
                      <th scope="col" className="py-1.5 pr-3 text-right font-medium">{t('devices.enroll.usesLeft')}</th>
                      <th scope="col" className="py-1.5 pr-3 font-medium">{t('devices.enroll.expires')}</th>
                      <th scope="col" className="py-1.5 pr-3 font-medium">{t('devices.enroll.by')}</th>
                      {admin && <th scope="col" />}
                    </tr>
                  </thead>
                  <tbody>
                    {i.items.map((k) => (
                      <tr key={k.id} className="border-t border-line">
                        <td className="py-1.5 pr-3">{k.note || '–'}</td>
                        <td className="py-1.5 pr-3">{k.blueprint}</td>
                        <td className="num py-1.5 pr-3 text-right">{fmt(k.uses_left)}</td>
                        <td className="py-1.5 pr-3 whitespace-nowrap">{dateTime(k.expires_at)}</td>
                        <td className="py-1.5 pr-3">{k.created_by}</td>
                        {admin && (
                          <td className="py-1.5 text-right">
                            <button type="button" className="btn btn-ghost !h-7 text-meta" onClick={() => setRevoking(k.id)}>
                              <Trash2 size={13} aria-hidden /> {t('devices.enroll.revoke')}
                            </button>
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState icon={KeyRound} title={t('devices.enroll.none')}>
                {t('devices.enroll.noneBody')}
              </EmptyState>
            )}
          </Card>
        </div>
        <div className="flex flex-col gap-[var(--gap)]">
          <Card title={t('devices.enroll.endpoint')} id="en-ep">
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-body">
              <dt className="text-muted">URL</dt>
              <dd className="font-mono break-all">{i.agent_url}</dd>
              <dt className="text-muted">{t('devices.enroll.transport')}</dt>
              <dd>{t('devices.enroll.mtls')}</dd>
            </dl>
            <p className="mt-3 mb-2 text-meta text-muted">{t('devices.enroll.fingerprint')}</p>
            <CopyBlock id="tok-fp" text={i.fingerprint} label={t('devices.enroll.fingerprintLabel')} />
          </Card>
          {admin && allTenants && (
            <Card title={t('devices.enroll.new')} id="en-new">
              <p className="text-meta text-muted">{t('tenant.pick')}</p>
            </Card>
          )}
          {admin && !allTenants && (
            <Card title={t('devices.enroll.new')} id="en-new">
              <form
                className="flex flex-col gap-4"
                onSubmit={(e) => {
                  e.preventDefault()
                  setErr(undefined)
                  create.mutate(
                    { note, blueprint_id: Number(bp), uses: Number(usesV), days: Number(daysV) },
                    { onSuccess: (r) => (setToken(r.token), setCreated(r), setNote('')), onError: (er) => setErr(errorText(er)) },
                  )
                }}
              >
                {err && (
                  <p role="alert" className="text-body font-medium text-bad">
                    {err}
                  </p>
                )}
                <Field label={t('devices.enroll.note')}>{({ id }) => <input id={id} className="field" value={note} maxLength={200} onChange={(e) => setNote(e.target.value)} placeholder={t('devices.enroll.notePlaceholder')} />}</Field>
                <Field label={t('devices.edit.blueprint')}>{({ id }) => <BlueprintSelect id={id} value={Number(bp)} onChange={(v) => setBp(String(v))} noneLabel={t('devices.enroll.defaultOnly')} />}</Field>
                <div className="grid grid-cols-2 gap-3">
                  <Field label={t('devices.enroll.uses')} error={badUses ? t('devices.enroll.range', { max: lim.max_uses }) : undefined}>
                    {({ id, describedBy, invalid }) => <input id={id} type="number" min={1} max={lim.max_uses} className="field" aria-describedby={describedBy} aria-invalid={invalid || undefined} value={usesV} onChange={(e) => setUses(e.target.value)} />}
                  </Field>
                  <Field label={t('devices.enroll.days')} error={badDays ? t('devices.enroll.range', { max: lim.max_days }) : undefined}>
                    {({ id, describedBy, invalid }) => <input id={id} type="number" min={1} max={lim.max_days} className="field" aria-describedby={describedBy} aria-invalid={invalid || undefined} value={daysV} onChange={(e) => setDays(e.target.value)} />}
                  </Field>
                </div>
                <button type="submit" className="btn btn-primary" disabled={create.isPending || badUses || badDays}>
                  {t('devices.enroll.create')}
                </button>
              </form>
            </Card>
          )}
        </div>
      </div>
      {revoking && (
        <Modal
          open
          onClose={() => setRevoking(null)}
          title={t('devices.enroll.revoke')}
          footer={
            <>
              <button type="button" className="btn" onClick={() => setRevoking(null)}>
                {t('common.cancel')}
              </button>
              <button
                type="button"
                className="btn btn-danger"
                disabled={revoke.isPending}
                onClick={() => revoke.mutate(revoking, { onSuccess: () => (toast(t('devices.enroll.revoked')), setRevoking(null)), onError: (e) => toast(errorText(e), 'error') })}
              >
                {t('devices.enroll.revoke')}
              </button>
            </>
          }
        >
          <p>{t('devices.enroll.revokeConfirm')}</p>
        </Modal>
      )}
    </div>
  )
}
