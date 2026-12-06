// The own profile: account, appearance and language (kept in this
// browser), and for local accounts password, authenticator app and
// recovery codes. Help: glossary, device states, roles, action impact.
import { useQuery } from '@tanstack/react-query'
import { ExternalLink } from 'lucide-react'
import { useState } from 'react'
import { z } from '../../lib/zod'
import { api, unwrap } from '../../api/client'
import { chooseLocale, useMe } from '../../api/me'
import { Field, FormSection } from '../../components/form'
import { ErrorState, LoadingState } from '../../components/states'
import { toast } from '../../components/toast'
import { Badge, Card, PageHeader, Segmented, StatusPill, type DeviceStatus } from '../../components/ui'
import { currentLocale, locales, useT, type MessageKey } from '../../i18n'
import { dateTime } from '../../i18n/format'
import { setPrefs, usePrefs, type DateFormat, type Density, type Locale, type Theme } from '../../lib/prefs'
import { useAction, useProfile } from './api'
import { Facts, OnceSecret, SettingsForm, TextField } from '../../components/settingsform'

const sample = new Date(2026, 11, 31, 14, 30)

/** Keeps the app's choice and sets the server's cookie, so /api/v1/me reports the same notation on other devices. */
function pickDateFormat(f: DateFormat | null) {
  setPrefs({ dateFormat: f })
  if (f) void fetch(`/datefmt/${f}`, { credentials: 'same-origin', redirect: 'manual' }).catch(() => undefined)
}

export function ProfilePage() {
  const t = useT()
  const me = useMe()
  const p = usePrefs()
  const q = useProfile()
  return (
    <div>
      <PageHeader title={t('settings.profile.title')} sub={me.login} />
      <div className="card px-[var(--pad-card)]">
        <FormSection title={t('settings.profile.account')}>
          <Facts
            rows={[
              [t('settings.users.login'), <span className="font-mono">{me.login}</span>],
              [t('settings.users.role'), t(`role.${me.role}` as MessageKey)],
              [t('settings.users.type'), q.data?.local ? t('settings.users.local') : 'OIDC'],
              ...(me.tenant ? [[t('settings.users.tenant'), me.tenant.name] as [string, string]] : []),
              ...(me.scope_tags.length || me.scope_groups.length ? [[t('settings.users.scope'), [...me.scope_tags, ...me.scope_groups].join(', ')] as [string, string]] : []),
            ]}
          />
          {q.data && !q.data.local && <p className="text-meta text-muted">{t('settings.profile.oidc')}</p>}
        </FormSection>
        <FormSection title={t('settings.profile.appearance')} description={t('settings.profile.appearanceHelp')}>
          <Field label={t('settings.profile.language')}>
            {({ id }) => (
              <select id={id} className="field w-fit" value={currentLocale()} onChange={(e) => chooseLocale(e.target.value as Locale)}>
                {locales.map((l) => (
                  <option key={l.id} value={l.id} lang={l.id}>
                    {l.name}
                  </option>
                ))}
              </select>
            )}
          </Field>
          <Segmented<Theme> label={t('settings.profile.theme')} value={p.theme} onChange={(v) => setPrefs({ theme: v })} options={[{ value: 'system', label: t('settings.profile.system') }, { value: 'light', label: t('settings.profile.light') }, { value: 'dark', label: t('settings.profile.dark') }]} />
          <Field label={t('settings.profile.dateFormat')}>
            {({ id }) => (
              <select id={id} className="field w-fit" value={p.dateFormat ?? ''} onChange={(e) => pickDateFormat((e.target.value || null) as DateFormat | null)}>
                <option value="">{t('settings.profile.dateLanguage')}</option>
                {(['iso', 'de', 'uk', 'us'] as const).map((f) => (
                  <option key={f} value={f}>
                    {dateTime(sample, f)}
                  </option>
                ))}
              </select>
            )}
          </Field>
          <Segmented<Density> label={t('settings.profile.density')} value={p.density} onChange={(v) => setPrefs({ density: v })} options={[{ value: 'comfortable', label: t('settings.profile.comfortable') }, { value: 'compact', label: t('settings.profile.compact') }]} />
        </FormSection>
        {q.isPending && <LoadingState rows={3} />}
        {q.isError && <ErrorState error={q.error} onRetry={() => void q.refetch()} />}
        {q.data?.local && (
          <>
            <ChangePassword min={q.data.password_min} />
            <Authenticator pending={q.data.totp_pending} />
            <Recovery left={q.data.recovery_left} />
          </>
        )}
      </div>
    </div>
  )
}

function ChangePassword({ min }: { min: number }) {
  const t = useT()
  const save = useAction(['settings', 'profile'], (body: { current: string; new: string; repeat: string }) => unwrap(api.POST('/api/v1/profile/password', { body })))
  return (
    <SettingsForm
      schema={z
        .object({ current: z.string().min(1, t('settings.err.required')), new: z.string().min(min, t('settings.profile.tooShort', { n: min })).max(256), repeat: z.string() })
        .refine((v) => v.new === v.repeat, { path: ['repeat'], message: t('settings.profile.mismatch') })}
      values={{ current: '', new: '', repeat: '' }}
      okText={t('settings.profile.changed')}
      onSave={async (v) => {
        await save.mutateAsync(v)
      }}
    >
      {(f) => (
        <FormSection title={t('settings.profile.password')} description={t('settings.profile.passwordHelp', { n: min })}>
          <TextField form={f} name="current" type="password" autoComplete="current-password" label={t('settings.profile.current')} required />
          <TextField form={f} name="new" type="password" autoComplete="new-password" label={t('settings.profile.new')} required />
          <TextField form={f} name="repeat" type="password" autoComplete="new-password" label={t('settings.profile.repeat')} required />
        </FormSection>
      )}
    </SettingsForm>
  )
}

function Authenticator({ pending }: { pending: boolean }) {
  const t = useT()
  const [secret, setSecret] = useState<{ secret: string; uri: string } | null>(null)
  const [qrV, setQrV] = useState(0)
  const key = ['settings', 'profile']
  const start = useAction(key, (v: { current: string; code: string }) => unwrap(api.POST('/api/v1/profile/totp/{step}', { params: { path: { step: 'start' } }, body: v })))
  const confirm = useAction(key, (code: string) => unwrap(api.POST('/api/v1/profile/totp/{step}', { params: { path: { step: 'confirm' } }, body: { code } })), t('settings.profile.totpDone'))
  const cancel = useAction(key, () => unwrap(api.POST('/api/v1/profile/totp/{step}', { params: { path: { step: 'cancel' } }, body: {} })))
  const active = pending || !!secret
  return (
    <FormSection title={t('settings.profile.totp')} description={t('settings.profile.totpHelp')}>
      {!active ? (
        <SettingsForm
          schema={z.object({ current: z.string().min(1, t('settings.err.required')), code: z.string().trim().min(1, t('settings.err.required')) })}
          values={{ current: '', code: '' }}
          okText={t('settings.profile.totpScan')}
          onSave={async (v) => {
            const r = await start.mutateAsync({ current: v.current, code: v.code.trim() })
            setSecret(r as { secret: string; uri: string })
            setQrV((n) => n + 1)
          }}
        >
          {(f) => (
            <>
              <TextField form={f} name="current" type="password" autoComplete="current-password" label={t('settings.profile.current')} help={t('settings.profile.totpStart')} required />
              <TextField form={f} name="code" autoComplete="one-time-code" label={t('settings.profile.factorCode')} help={t('settings.profile.factorHelp')} required />
            </>
          )}
        </SettingsForm>
      ) : (
        <>
          <img src={`/api/v1/profile/totp/qr.svg?v=${qrV}`} alt={t('settings.profile.qr')} className="size-48 rounded-md border border-line bg-white p-2" />
          {secret && <Facts rows={[[t('settings.profile.secret'), <code className="font-mono text-meta break-all">{secret.secret}</code>]]} />}
          <SettingsForm
            schema={z.object({ code: z.string().trim().regex(/^\d{6}$/, t('settings.profile.codeBad')) })}
            values={{ code: '' }}
            okText={t('settings.profile.totpDone')}
            onSave={async (v) => {
              await confirm.mutateAsync(v.code.trim())
              setSecret(null)
            }}
          >
            {(f) => <TextField form={f} name="code" label={t('settings.profile.code')} autoComplete="one-time-code" required />}
          </SettingsForm>
          <button
            type="button"
            className="btn self-start"
            onClick={() =>
              void cancel.mutateAsync(undefined).then(() => {
                setSecret(null)
                toast(t('settings.profile.totpCancelled'))
              })
            }
          >
            {t('common.cancel')}
          </button>
        </>
      )}
    </FormSection>
  )
}

function Recovery({ left }: { left: number }) {
  const t = useT()
  const [codes, setCodes] = useState('')
  const gen = useAction(['settings', 'profile'], (body: { current: string; code: string }) => unwrap(api.POST('/api/v1/profile/recovery-codes', { body })))
  return (
    <SettingsForm
      schema={z.object({ current: z.string().min(1, t('settings.err.required')), code: z.string().trim().min(1, t('settings.err.required')) })}
      values={{ current: '', code: '' }}
      okText={t('settings.profile.codesNew')}
      onSave={async (v) => {
        const r = await gen.mutateAsync({ current: v.current, code: v.code.trim() })
        setCodes(r.codes.join('\n'))
      }}
    >
      {(f) => (
        <FormSection title={t('settings.profile.recovery')} description={t('settings.profile.recoveryHelp')}>
          <p>
            <Badge tone={left > 2 ? 'ok' : 'warn'}>{t('settings.profile.left', { n: left })}</Badge>
          </p>
          <TextField form={f} name="current" type="password" autoComplete="current-password" label={t('settings.profile.current')} help={t('settings.profile.codesReplace')} required />
          <TextField form={f} name="code" autoComplete="one-time-code" label={t('settings.profile.factorCode')} help={t('settings.profile.factorHelp')} required />
          {codes && <OnceSecret title={t('settings.profile.recovery')} value={codes} onClose={() => setCodes('')} />}
        </FormSection>
      )}
    </SettingsForm>
  )
}

// ---- help ----

const states: DeviceStatus[] = ['compliant', 'in grace', 'non-compliant', 'stale', 'pending', 'retired']

export function HelpPage() {
  const t = useT()
  const lang = currentLocale()
  const q = useQuery({ queryKey: ['settings', 'glossary', lang], queryFn: () => unwrap(api.GET('/api/v1/glossary', { params: { query: { lang } } })), staleTime: 300_000 })
  const [filter, setFilter] = useState('')
  const terms = (q.data?.terms ?? []).filter((x) => !filter || `${x.term} ${x.text}`.toLowerCase().includes(filter.toLowerCase()))
  return (
    <div>
      <PageHeader
        title={t('settings.help.title')}
        sub={t('settings.help.sub')}
        actions={
          <a className="btn" href={`${q.data?.docs ?? 'https://docs.limdm.com/'}concepts/`} target="_blank" rel="noopener noreferrer">
            <ExternalLink size={14} aria-hidden /> {t('settings.help.docs')}
          </a>
        }
      />
      <div className="grid gap-[var(--gap)] lg:grid-cols-[minmax(0,1fr)_380px]">
        <Card title={t('settings.help.glossary')}>
          <label className="mb-3 block">
            <span className="sr-only">{t('settings.help.filter')}</span>
            <input className="field" type="search" placeholder={t('settings.help.filter')} value={filter} onChange={(e) => setFilter(e.target.value)} />
          </label>
          {q.isPending && <LoadingState rows={6} />}
          {q.isError && <ErrorState error={q.error} onRetry={() => void q.refetch()} />}
          <dl className="flex flex-col gap-3">
            {terms.map((x) => (
              <div key={x.id} id={x.id} className="scroll-mt-20">
                <dt className="font-semibold">{x.term}</dt>
                <dd className="text-body text-fg-2">
                  {x.text}{' '}
                  {x.doc && (
                    <a className="text-accent underline-offset-2 hover:underline" href={x.doc} target="_blank" rel="noopener noreferrer">
                      {t('settings.help.more')}
                    </a>
                  )}
                </dd>
              </div>
            ))}
          </dl>
        </Card>
        <div className="flex flex-col gap-[var(--gap)]">
          <Card title={t('settings.help.states')} id="status">
            <dl className="flex flex-col gap-2.5">
              {states.map((s) => (
                <div key={s}>
                  <dt>
                    <StatusPill status={s} />
                  </dt>
                  <dd className="mt-1 text-body text-fg-2">{q.data?.states[s]}</dd>
                </div>
              ))}
            </dl>
          </Card>
          <Card title={t('settings.help.roles')} id="roles">
            <dl className="flex flex-col gap-2.5">
              {(['admin', 'helpdesk', 'auditor', 'software'] as const).map((r) => (
                <div key={r}>
                  <dt className="font-semibold">{t(`role.${r}` as MessageKey)}</dt>
                  <dd className="text-body text-fg-2">{t(`settings.users.roleHelp.${r}` as MessageKey)}</dd>
                </div>
              ))}
            </dl>
          </Card>
          <Card title={t('settings.help.impact')}>
            <ol className="flex list-decimal flex-col gap-2 pl-5 text-body">
              {(['lock', 'lost', 'retire', 'wipe'] as const).map((k) => (
                <li key={k}>
                  <strong>{t(`settings.help.impact.${k}` as MessageKey)}</strong> <span className="text-fg-2">{t(`settings.help.impactText.${k}` as MessageKey)}</span>
                </li>
              ))}
            </ol>
          </Card>
        </div>
      </div>
    </div>
  )
}
