// A requested app as the request lists show it (software requests, device
// page): for a Flatpak outside the catalog what the server looked up on
// Flathub, with its icon. The name the device sent is untrusted: the title
// is Flathub's name, else the Flatpak ID; the sent name shows apart.
import { AppWindow } from 'lucide-react'
import type { ReactNode } from 'react'
import { useT } from '../i18n'
import { Badge } from './ui'

export type RequestMeta = {
  id: number
  flatpak: string
  remote: string
  status: string
  meta_state: string
  meta_name: string
  meta_summary: string
  meta_developer: string
  meta_icon: boolean
}

/** A request's name for titles and toasts: Flathub's, else the Flatpak ID outside the catalog (the device sent name is untrusted). */
export const requestTitle = (r: { flatpak: string; app?: string; app_name?: string; meta_state: string; meta_name: string }) =>
  (r.meta_state === 'found' && r.meta_name) || (r.flatpak && !r.app ? r.flatpak : r.app_name || r.app || r.flatpak)

export function RequestApp({ r, name, deviceId, badges }: { r: RequestMeta; name: string; deviceId: string; badges?: ReactNode }) {
  const t = useT()
  if (!r.flatpak) {
    return (
      <span className="flex flex-wrap items-center gap-2 font-medium">
        {name}
        {badges}
      </span>
    )
  }
  const found = r.meta_state === 'found'
  const shown = (found && r.meta_name) || r.flatpak
  const flag =
    r.meta_state === 'found' ? (
      <Badge tone="ok">{t('config.metaFound')}</Badge>
    ) : r.meta_state === 'not_found' ? (
      <Badge tone="bad">{t('config.metaNotFound')}</Badge>
    ) : r.meta_state === 'unchecked' ? (
      <Badge>{t('config.metaUnchecked', { remote: r.remote })}</Badge>
    ) : r.status !== 'pending' ? null : r.meta_state === 'error' ? ( // decided requests are never looked up
      <Badge tone="warn">{t('config.metaError')}</Badge>
    ) : (
      <Badge tone="info">{t('config.metaPending')}</Badge>
    )
  return (
    <span className="flex min-w-0 items-start gap-2">
      {r.meta_icon ? (
        <img src={`/devices/${encodeURIComponent(deviceId)}/requests/${r.id}/icon`} alt="" width={28} height={28} className="shrink-0 rounded" />
      ) : (
        <AppWindow size={22} className="mt-0.5 shrink-0 text-muted" aria-hidden />
      )}
      <span className="min-w-0">
        <span className="flex flex-wrap items-center gap-2 font-medium">
          {shown}
          {flag}
          {badges}
        </span>
        {found && r.meta_developer && <span className="block text-meta text-muted">{t('config.metaBy', { developer: r.meta_developer })}</span>}
        {found && r.meta_summary && <span className="block text-meta text-muted">{r.meta_summary}</span>}
        {shown !== r.flatpak && <span className="block font-mono text-meta text-muted">{r.flatpak}</span>}
        {name && name !== shown && name !== r.flatpak && <span className="block text-meta text-muted">{t('config.metaSentName', { name })}</span>}
      </span>
    </span>
  )
}
