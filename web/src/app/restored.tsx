// Banner after a restore: backups to targets, log archive uploads and
// pruning, reports, notifications, webhooks and syslog forwarding stay paused
// until a global admin resumes them, so a drill host or a restored copy never
// writes to production targets unasked.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Play, TriangleAlert } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { api, unwrap } from '../api/client'
import { useMe } from '../api/me'
import { errorText } from '../components/states'
import { toast } from '../components/toast'
import { Modal } from '../components/ui'
import { useT } from '../i18n'
import { dateTime } from '../i18n/format'

export function OutboundPaused() {
  const t = useT()
  const me = useMe()
  // the state is global: global admins, also super admins in a tenant view
  const global = me.permissions.includes('admin') && (!me.tenant || me.super)
  const qc = useQueryClient()
  const [ask, setAsk] = useState(false)
  const resumed = useRef(false)
  const q = useQuery({
    queryKey: ['backup', 'state'],
    enabled: global,
    staleTime: 60_000,
    // while paused, a resume from the CLI or another server ends the banner
    refetchInterval: (query) => (query.state.data?.outbound_paused ? 30_000 : false),
    queryFn: () => unwrap(api.GET('/api/v1/backup/state')),
  })
  const resume = useMutation({
    mutationFn: () => unwrap(api.POST('/api/v1/backup/resume-outbound')),
    onSuccess: () => {
      setAsk(false)
      toast(t('restored.resumed'))
      resumed.current = true
    },
    // 409: someone else resumed already; the state query shows the truth
    onError: (e) => toast(errorText(e), 'error'),
    onSettled: () => void qc.invalidateQueries({ queryKey: ['backup', 'state'] }),
  })
  const s = q.data
  const paused = !!s?.outbound_paused
  useEffect(() => {
    // the banner and its button went away: keep the keyboard focus on the page
    if (resumed.current && !paused) {
      resumed.current = false
      document.getElementById('main')?.focus()
    }
  }, [paused])
  // fail visible: a state that cannot be read must not look like "not paused"
  if (global && q.isError && !s)
    return (
      <div role="alert" className="mb-4 flex items-start gap-3 rounded-lg border border-warn bg-warn-soft p-3 text-body">
        <TriangleAlert size={18} className="mt-0.5 shrink-0 text-warn" aria-hidden />
        <p className="min-w-0 flex-1">{t('restored.unknown', { error: errorText(q.error) })}</p>
      </div>
    )
  if (!s || !paused) return null
  return (
    <div role="alert" className="mb-4 flex flex-wrap items-start gap-3 rounded-lg border border-warn bg-warn-soft p-3 text-body">
      <TriangleAlert size={18} className="mt-0.5 shrink-0 text-warn" aria-hidden />
      <div className="min-w-0 flex-1">
        <p className="font-semibold">{t('restored.title')}</p>
        <p>{t('restored.body')}</p>
        {/* a restore, or the reason given to limdm-server backup pause (a PITR copy, a drill) */}
        {s.paused_at && <p className="text-meta text-muted">{s.paused_reason && s.paused_reason !== 'restore' ? `${s.paused_reason} · ` : ''}{dateTime(s.paused_at)}</p>}
      </div>
      <button type="button" className="btn btn-primary" onClick={() => setAsk(true)}>
        <Play size={14} aria-hidden /> {t('restored.resume')}
      </button>
      <Modal
        open={ask}
        onClose={() => setAsk(false)}
        title={t('restored.resume')}
        description={t('restored.confirm')}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setAsk(false)}>
              {t('common.cancel')}
            </button>
            <button type="button" className="btn btn-primary" disabled={resume.isPending} onClick={() => resume.mutate()}>
              {t('restored.resume')}
            </button>
          </>
        }
      />
    </div>
  )
}
