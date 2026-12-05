// Banner after a restore: backups to targets, log archive uploads and
// notifications stay paused until a global admin resumes them, so a drill
// host or a restored copy never writes to production targets unasked.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Play, TriangleAlert } from 'lucide-react'
import { useState } from 'react'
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
  const q = useQuery({ queryKey: ['backup', 'state'], enabled: global, staleTime: 60_000, queryFn: () => unwrap(api.GET('/api/v1/backup/state')) })
  const resume = useMutation({
    mutationFn: () => unwrap(api.POST('/api/v1/backup/resume-outbound')),
    onSuccess: () => {
      setAsk(false)
      toast(t('restored.resumed'))
      void qc.invalidateQueries({ queryKey: ['backup', 'state'] })
    },
    onError: (e) => toast(errorText(e), 'error'),
  })
  const s = q.data
  if (!s?.outbound_paused) return null
  return (
    <div role="alert" className="mb-4 flex flex-wrap items-start gap-3 rounded-lg border border-warn bg-warn-soft p-3 text-body">
      <TriangleAlert size={18} className="mt-0.5 shrink-0 text-warn" aria-hidden />
      <div className="min-w-0 flex-1">
        <p className="font-semibold">{t('restored.title')}</p>
        <p>{t('restored.body')}</p>
        {/* the reason is always "restore", which the title says */}
        {s.paused_at && <p className="text-meta text-muted">{dateTime(s.paused_at)}</p>}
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
