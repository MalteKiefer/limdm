import { describe, expect, it } from 'vitest'
import { bundleCommand, bundleName, enrollConf, installCommand } from './enrolltext'
import { accountActionable, accountActions, badParamLine, clipUtf8, utf8Len, connectionState, filterByName, filterRules, firewallHealth, formatAttrs, mayCommand, newerVersion, orderNotices, parseAlsoRemoves, parseAttrs, parseTags, pkgValue, runningGuests, statusTone, suggestUsername, updatesHealth, usedPct, userError } from './logic'

describe('Proxmox VE guests', () => {
  it('counts running and paused VMs and containers, not other workloads', () => {
    const items = [
      { kind: 'qm', state: 'running' },
      { kind: 'qm', state: 'stopped' },
      { kind: 'pct', state: 'running' },
      { kind: 'qm', state: 'paused' },
      { kind: 'docker', state: 'running' },
    ]
    expect(runningGuests(items)).toBe(3)
    expect(runningGuests()).toBe(0)
  })
})

describe('enrollment texts', () => {
  it('prints the install command and enroll.conf', () => {
    expect(installCommand('https://mdm.test', 'lmt_x')).toBe(
      ' if command -v curl >/dev/null; then curl -fsSL https://mdm.test/install.sh; else wget -qO- https://mdm.test/install.sh; fi | LIMDM_TOKEN=lmt_x sudo --preserve-env=LIMDM_TOKEN sh',
    )
    expect(installCommand('https://mdm.test')).toBe('if command -v curl >/dev/null; then curl -fsSL https://mdm.test/install.sh; else wget -qO- https://mdm.test/install.sh; fi | sudo sh')
    expect(enrollConf('https://a:8444', 'ab:cd', 'lmt_x').split('\n')).toEqual(['server = "https://a:8444"', 'fingerprint = "ab:cd"', 'token = "lmt_x"', 'allow_scripts = false', 'allow_remote_shell = false'])
  })

  it('passes the checked options to install.sh through sudo', () => {
    const o = { scripts: true, shell: true, keepBundle: true }
    expect(installCommand('https://mdm.test', 'lmt_x', o).endsWith(
      '| LIMDM_TOKEN=lmt_x LIMDM_ALLOW_SCRIPTS=true LIMDM_ALLOW_REMOTE_SHELL=true sudo --preserve-env=LIMDM_TOKEN,LIMDM_ALLOW_SCRIPTS,LIMDM_ALLOW_REMOTE_SHELL sh',
    )).toBe(true)
    expect(installCommand('https://mdm.test', 'lmt_x', { shell: true })).toContain('LIMDM_TOKEN=lmt_x LIMDM_ALLOW_REMOTE_SHELL=true sudo --preserve-env=LIMDM_TOKEN,LIMDM_ALLOW_REMOTE_SHELL sh')
    expect(bundleCommand('https://mdm.test', 'a1b2c3d4ff', o).endsWith(
      '| LIMDM_BUNDLE=limdm-enroll-a1b2c3d4.json LIMDM_ALLOW_SCRIPTS=true LIMDM_ALLOW_REMOTE_SHELL=true LIMDM_KEEP_BUNDLE=true sudo --preserve-env=LIMDM_BUNDLE,LIMDM_ALLOW_SCRIPTS,LIMDM_ALLOW_REMOTE_SHELL,LIMDM_KEEP_BUNDLE sh',
    )).toBe(true)
    expect(enrollConf('https://a:8444', 'ab:cd', 'lmt_x', o)).toContain('allow_scripts = true\nallow_remote_shell = true')
  })
})

describe('devices logic', () => {
  it('lets the helpdesk send only its commands', () => {
    expect(mayCommand('sync', { admin: false, commands: true })).toBe(true)
    expect(mayCommand('wipe', { admin: false, commands: true })).toBe(false)
    expect(mayCommand('script', { admin: false, commands: false })).toBe(false)
    expect(mayCommand('wipe', { admin: true, commands: true })).toBe(true)
  })

  it('checks desktop users like the server', () => {
    const u = (username: string, email = 'a@x.de') => ({ username, email, admin: false })
    expect(userError([u('jdoe')], 0)).toBeUndefined()
    expect(userError([u('root')], 0)).toBe('name')
    expect(userError([u('9x')], 0)).toBe('name')
    expect(userError([u('max', 'nomail')], 0)).toBe('email')
    expect(userError([u('a'), u('a', 'b@x.de')], 1)).toBe('dup')
    expect(suggestUsername('Jane.Doe-2@Example.com')).toBe('janedoe-2')
    expect(suggestUsername('42max@x.de')).toBe('max')
  })

  it('derives the health cards and the notice order', () => {
    expect(updatesHealth([])).toEqual({ tone: 'off', state: 'unknown' })
    expect(updatesHealth([{ id: 'updates.security', status: 'fail', detail: '3 pending' }, { id: 'updates.reboot', status: 'fail' }])).toEqual({ tone: 'bad', state: 'pending', detail: '3 pending' })
    expect(updatesHealth([{ id: 'updates.security', status: 'pass' }, { id: 'updates.reboot', status: 'fail' }]).state).toBe('reboot')
    expect(updatesHealth([{ id: 'updates.security', status: 'pass' }, { id: 'updates.auto', status: 'fail' }]).state).toBe('manual')
    expect(updatesHealth([{ id: 'updates.security', status: 'pass' }, { id: 'updates.auto', status: 'pass', detail: 'mode all' }])).toEqual({ tone: 'ok', state: 'current', detail: 'mode all' })
    expect(firewallHealth([{ id: 'firewall.active', status: 'fail' }], [{ type: 'com.limdm.firewall' }])).toEqual({ tone: 'bad', state: 'inactive', managed: true })
    expect(firewallHealth([], []).state).toBe('unknown')
    expect(connectionState(null, 'pending').state).toBe('never')
    expect(connectionState('2026-01-01T00:00:00Z', 'stale').tone).toBe('warn')
    expect(orderNotices([{ level: 'info' as const }, { level: 'compliance' as const }, { level: 'security' as const }]).map((n) => n.level)).toEqual(['security', 'compliance', 'info'])
  })

  it('parses template attributes', () => {
    expect(parseAttrs('site = ber\n\nnet=10.0.0.0/8')).toEqual({ attrs: { site: 'ber', net: '10.0.0.0/8' } })
    expect(parseAttrs('1x=y').error).toBe('1x=y')
    expect(parseAttrs('a=1\na=2').error).toBe('a=2')
    expect(parseAttrs('constructor=x\nvalueOf=1')).toEqual({ attrs: { constructor: 'x', valueOf: '1' } })
    expect(formatAttrs({ a: '1', b: 'x=y' })).toBe('a=1\nb=x=y')
  })

  it('limits text in UTF-8 bytes like the server', () => {
    expect(utf8Len('Привет')).toBe(12)
    expect(clipUtf8('Привет', 5)).toBe('Пр')
    expect(clipUtf8('abc', 5)).toBe('abc')
  })

  it('parses tags', () => {
    expect(parseTags('Prod, berlin,prod')).toEqual({ tags: ['prod', 'berlin'] })
    expect(parseTags('a b').error).toBe('a b')
  })

  it('checks script parameter lines', () => {
    expect(badParamLine('A=1\n\nB_2 = x')).toBeUndefined()
    expect(badParamLine('A=1\nnope')).toBe('nope')
  })

  it('keeps a package filter one term', () => {
    expect(pkgValue(' openssl < 3.0.13 ')).toBe('openssl<3.0.13')
  })

  it('filters, rates and computes', () => {
    expect(filterByName([{ name: 'openssl' }, { name: 'bash' }], 'SSL')).toEqual([{ name: 'openssl' }])
    expect(statusTone('ok')).toBe('ok')
    expect(statusTone('failed')).toBe('bad')
    expect(statusTone('2')).toBe('bad')
    expect(statusTone('pending')).toBe('warn')
    expect(usedPct(100, 25)).toBe(75)
    expect(usedPct(0, 0)).toBe(0)
    expect(accountActionable({ name: 'root' })).toBe(false)
    expect(accountActionable({ name: 'jdoe', source: 'local' })).toBe(true)
    expect(accountActionable({ name: 'max.mustermann', source: 'local' })).toBe(true)
    expect(accountActionable({ name: 'a:b', source: 'local' })).toBe(false)
  })

  it('offers only the account actions agent and server carry out', () => {
    expect(accountActions({ admin: false }, true)).toEqual(['admin', 'lock', 'unlock', 'password', 'delete'])
    expect(accountActions({ admin: false }, false)).toEqual(['lock', 'unlock', 'password'])
    expect(accountActions({ admin: true }, false)).toEqual([])
    expect(accountActions({ admin: false, sso: true }, true)).toEqual(['lock', 'unlock'])
    expect(accountActions({ admin: false, removed: true }, false)).toEqual(['lock'])
    expect(accountActions({ admin: false, removed: true }, true)).toEqual(['admin', 'lock', 'delete'])
  })

  it('filters firewall rules by text, place, comment and service', () => {
    const rules = [
      { match: 'ufw : ufw allow 8080/tcp', comment: 'web' },
      { match: 'firewalld public: --zone=public --add-service=ssh', service: 'ssh' },
    ]
    expect(filterRules(rules, '')).toHaveLength(2)
    expect(filterRules(rules, 'WEB')).toEqual([rules[0]])
    expect(filterRules(rules, 'public')).toEqual([rules[1]])
    expect(filterRules(rules, 'nope')).toEqual([])
  })
})

describe('agent versions', () => {
  it('compares dotted numbers and ignores suffixes', () => {
    expect(newerVersion('0.28.1', '0.27.0')).toBe(true)
    expect(newerVersion('0.10.0', '0.9.9')).toBe(true)
    expect(newerVersion('0.27.0', '0.27.0-dirty')).toBe(false)
    expect(newerVersion('0.26.2', '0.27.0')).toBe(false)
  })
})

describe('software removal', () => {
  it('reads the additional packages of a refused removal', () => {
    const out = 'not removed: removing evince would also remove 2 more packages: gnome-core, libgxps\nremoval requested: evince\nalso removes: gnome-core libgxps'
    expect(parseAlsoRemoves(out)).toEqual({ requested: 'evince', also: ['gnome-core', 'libgxps'] })
    expect(parseAlsoRemoves('evince is needed by LiMDM or the system and is not removed')).toBeUndefined()
    expect(parseAlsoRemoves('removal requested: evince\nalso removes: ')).toBeUndefined()
  })
})

describe('enrollment bundle texts', () => {
  const id = 'a1b2c3d4e5f6' + '0'.repeat(52)
  it('names the bundle after the token id', () => {
    expect(bundleName(id)).toBe('limdm-enroll-a1b2c3d4.json')
  })
  it('hands the bundle to root before the installer reads it', () => {
    const cmd = bundleCommand('https://mdm.example', id)
    expect(cmd.startsWith('sudo chown root:root limdm-enroll-a1b2c3d4.json && sudo chmod 600 limdm-enroll-a1b2c3d4.json && ')).toBe(true)
    expect(cmd).toContain('curl -fsSL https://mdm.example/install.sh')
    expect(cmd.endsWith('| LIMDM_BUNDLE=limdm-enroll-a1b2c3d4.json sudo --preserve-env=LIMDM_BUNDLE sh')).toBe(true)
    expect(cmd).not.toContain('LIMDM_TOKEN')
  })
})
