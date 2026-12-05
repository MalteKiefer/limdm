import { describe, expect, it } from 'vitest'
import { absDir, ageRecipients, badNet, badTime, cleanSchedule, colorCheck, commaList, holdMinutes, holdParts, isNet, isPEM, isSyslog, keepEmpty, lines, parseRoleGroups, roleGroupsText, maxOffset, secretDropped } from './logic'

describe('settings logic', () => {
  it('converts the release hold', () => {
    expect(holdParts(10)).toEqual({ value: '10', unit: 'minutes' })
    expect(holdParts(120)).toEqual({ value: '2', unit: 'hours' })
    expect(holdParts(2880)).toEqual({ value: '2', unit: 'days' })
    expect(holdMinutes('3', 'days')).toBe(4320)
    expect(holdMinutes(' 2 ', 'hours')).toBe(120)
    expect(holdMinutes('1.5', 'hours')).toBeNaN()
    expect(holdMinutes('', 'minutes')).toBeNaN()
  })
  it('checks age recipients', () => {
    const x = 'age1' + 'q'.repeat(58)
    const pq = 'age1pq1' + 'q'.repeat(1900)
    expect(ageRecipients([x, x])).toBe(true)
    expect(ageRecipients([pq])).toBe(true)
    expect(ageRecipients([x, pq])).toBe(false)
    expect(ageRecipients(['age1short'])).toBe(false)
  })
  it('splits lists', () => {
    expect(lines(' 10.0.0.0/8\n2001:db8::/32,  1.2.3.4 ')).toEqual(['10.0.0.0/8', '2001:db8::/32', '1.2.3.4'])
    expect(commaList('IT Support, berlin ,,')).toEqual(['IT Support', 'berlin'])
  })
  it('checks networks', () => {
    for (const ok of ['10.0.0.0/8', '1.2.3.4', '2001:db8::/32', '::1', 'fe80::1/64']) expect(isNet(ok), ok).toBe(true)
    for (const bad of ['10.0.0.0/33', '300.1.1.1', 'example.com', '1.2.3.4/', '2001:db8::/129', '1::2::3', '1.2.3.4/8/9']) expect(isNet(bad), bad).toBe(false)
    expect(badNet('10.0.0.0/8 nope')).toBe('nope')
  })
  it('reads role groups like the server', () => {
    const r = parseRoleGroups('it-admins; admin\nsupport; helpdesk; berlin, munich\n')
    expect(r.error).toBeUndefined()
    expect(r.groups).toEqual([{ group: 'it-admins', role: 'admin' }, { group: 'support', role: 'helpdesk', tags: ['berlin', 'munich'] }])
    expect(roleGroupsText(r.groups)).toBe('it-admins; admin\nsupport; helpdesk; berlin,munich')
    expect(parseRoleGroups('x; owner').error).toBe('x; owner')
  })
  it('checks syslog, PEM and times', () => {
    expect(isSyslog('tcp+tls://siem.example.com:6514')).toBe(true)
    expect(isSyslog('https://siem')).toBe(false)
    expect(isSyslog('tcp+tls://[2001:db8::5]:6514')).toBe(true)
    expect(isSyslog('tcp://2001:db8::5:6514')).toBe(false)
    expect(isPEM('-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----')).toBe(true)
    expect(isPEM('garbage')).toBe(false)
    expect(badTime('02:00, 14:30')).toBeUndefined()
    expect(badTime('2:00 25:00')).toBe('2:00')
  })
  it('guards brand colors', () => {
    expect(colorCheck('#ffff00')?.ok).toBe(false)
    expect(colorCheck('#0f6e6e')?.text).toBe(true)
    expect(colorCheck('teal')).toBeNull()
  })
  it('sends only the fields of a schedule kind', () => {
    const s = cleanSchedule({ name: 'n', kind: 'monthly', day: 1, times: ['02:00'], days: [1], every: 4, targets: ['disk'], keep: { monthly: 12 } })
    expect(s).toEqual({ name: 'n', paused: undefined, kind: 'monthly', day: 1, times: ['02:00'], targets: ['disk'], keep: { monthly: 12 } })
    expect(keepEmpty({ daily: 0 })).toBe(true)
  })
  it('notices when a target edit drops the stored secret', () => {
    const prev = { kind: 's3', endpoint: 'https://s3.example.com', region: 'eu', has_secret: true, has_key: false }
    expect(secretDropped(prev, { kind: 's3', endpoint: 'https://s3.example.com/', region: 'eu' })).toBe(false)
    expect(secretDropped(prev, { kind: 's3', endpoint: 'https://other.example.com', region: 'eu' })).toBe(true)
    expect(secretDropped({ ...prev, has_secret: false }, { kind: 's3', endpoint: 'https://other.example.com' })).toBe(false)
    expect(secretDropped(null, { kind: 's3' })).toBe(false)
    const sftp = { kind: 'sftp', host: 'h', port: 22, user: 'u', host_key: 'SHA256:a', has_secret: false, has_key: true }
    expect(secretDropped(sftp, { kind: 'sftp', host: 'h', port: 22, user: 'u', host_key: 'SHA256:b' })).toBe(true)
    expect(secretDropped(sftp, { kind: 'sftp', host: 'h', port: 22, user: 'v', host_key: 'SHA256:a' })).toBe(true)
  })
  it('checks target directories and schedule offsets like the server', () => {
    expect(absDir('/srv/backup')).toBe(true)
    expect(absDir('/')).toBe(true)
    for (const bad of ['srv', '/srv/', '/srv/../etc', '/srv//x', '/./x']) expect(absDir(bad)).toBe(false)
    expect(maxOffset(6)).toBe(359)
    expect(maxOffset(48)).toBe(1439)
  })
})
