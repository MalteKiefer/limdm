import { describe, expect, it } from 'vitest'
import { actionLabel, alwaysSecondAdmin, byRisk, isMuted, mute, nextAfter, risk, type InboxItem } from './risk'
import { t } from '../../i18n'
import { setPrefs } from '../../lib/prefs'

describe('inbox risk', () => {
  it('rates the action types', () => {
    expect(risk({ action: 'command', payload: { type: 'wipe' } })).toBe(3)
    expect(risk({ action: 'command', payload: { type: 'script' } })).toBe(2)
    expect(risk({ action: 'remote_shell', payload: {} })).toBe(3)
    expect(risk({ action: 'backup.config', payload: {} })).toBe(3)
    expect(risk({ action: 'token.add', payload: {} })).toBe(2)
    expect(risk({ action: 'library.save', payload: {} })).toBe(1)
  })

  it('rates software with scripts as root risk and names it', () => {
    setPrefs({ locale: 'en' })
    expect(risk({ action: 'software.install', payload: {} })).toBe(3)
    expect(actionLabel({ action: 'software.install', payload: {} }, t)).toBe('Install software with scripts')
  })

  it('notes the second admin only when software or upload approvals are listed', () => {
    expect(alwaysSecondAdmin([{ action: 'library.save' }])).toBe(false)
    expect(alwaysSecondAdmin([{ action: 'library.save' }, { action: 'software.install' }])).toBe(true)
    expect(alwaysSecondAdmin([{ action: 'artifact.upload' }])).toBe(true)
  })

  it('sorts by risk, then expiry, then age', () => {
    const items: InboxItem[] = [
      { id: 'low', risk: 1, at: '2026-01-03' },
      { id: 'late', risk: 2, at: '2026-01-01', expires: '2026-01-05' },
      { id: 'soon', risk: 2, at: '2026-01-01', expires: '2026-01-02' },
      { id: 'high', risk: 3, at: '2026-01-01' },
    ]
    expect(items.sort(byRisk).map((x) => x.id)).toEqual(['high', 'soon', 'late', 'low'])
  })

  it('moves the selection to the next item', () => {
    const l = [{ id: 'a' }, { id: 'b' }, { id: 'c' }]
    expect(nextAfter(l, 'b')).toBe('c')
    expect(nextAfter(l, 'c')).toBe('b')
    expect(nextAfter([{ id: 'a' }], 'a')).toBeUndefined()
  })

  it('mutes a warning for seven days', () => {
    mute('a@x|2', 'w-stale', true, 0)
    expect(isMuted('a@x|2', 'w-stale', 1)).toBe(true)
    expect(isMuted('a@x|2', 'w-stale', 8 * 86_400_000)).toBe(false)
    mute('a@x|2', 'w-stale', false, 1)
    expect(isMuted('a@x|2', 'w-stale', 1)).toBe(false)
  })

  it('keeps mutes per account and tenant view', () => {
    mute('a@x|2', 'w-nc', true, 0)
    expect(isMuted('a@x|2', 'w-nc', 1)).toBe(true)
    expect(isMuted('a@x|3', 'w-nc', 1)).toBe(false)
    expect(isMuted('b@x|2', 'w-nc', 1)).toBe(false)
  })
})
