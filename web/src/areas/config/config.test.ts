import { describe, expect, it } from 'vitest'
import { validate, type JSONSchema } from '../../components/schemaform'
import { catalogEtagOf, etagOf } from './api'
import type { CatalogInput } from './api'
import { assignedSources, canEditApp, canEditCatalog, catalogBody, catalogDirty, catalogNeedsApproval, emptyTargets, hasUserTargets, pickable, readableCatalog, targetSummary, toCatalogInput } from './catalogs'
import { fromForm, toForm } from './software'
import { isTree, move, newIf, treeItems, treeProblems } from './tree'
import { configTabs } from './pages'

const fields = { tag: ['has', 'not_has'], desktop: ['present', 'absent', 'contains'] }

describe('blueprint map', () => {
  it('lists every item once, also inside branches and else', () => {
    const tree = [
      { kind: 'assign' as const, items: [1, 2] },
      { kind: 'if' as const, branches: [{ match: 'all' as const, rules: [{ field: 'tag', op: 'has', value: 'x' }], nodes: [{ kind: 'assign' as const, items: [2, 3] }] }], else: [{ kind: 'assign' as const, items: [4] }] },
    ]
    expect(treeItems(tree)).toEqual([1, 2, 3, 4])
  })
  it('accepts only maps the editor can render', () => {
    expect(isTree([{ kind: 'assign', items: [1] }, { kind: 'if', branches: [{ match: 'all', rules: [{ field: 'tag', op: 'has', value: 'x' }], nodes: null }] }])).toBe(true)
    for (const bad of [{}, [null], [{ kind: 'if', branches: [{ match: 'all' }] }], [{ kind: 'if', branches: [{ rules: [{ field: 'tag', op: 'eq', value: 1 }] }] }], [{ kind: 'assign', items: ['1'] }]]) expect(isTree(bad), JSON.stringify(bad)).toBe(false)
  })
  it('moves within bounds only', () => {
    expect(move([1, 2, 3], 0, 1)).toEqual([2, 1, 3])
    expect(move([1, 2, 3], 0, -1)).toEqual([1, 2, 3])
  })
  it('marks rules the server would refuse', () => {
    const n = newIf(fields)
    expect(treeProblems([n], fields)).toEqual({})
    n.branches![0].rules[0] = { field: 'tag', op: 'has', value: ' ' }
    expect(treeProblems([n], fields)).toEqual({ 'tree.0.b0.r0': 'noValue' })
    n.branches![0].rules[0] = { field: 'tag', op: 'present', value: '' }
    expect(treeProblems([n], fields)).toEqual({ 'tree.0.b0.r0': 'badRule' })
    expect(treeProblems([{ kind: 'if', branches: [], else: [] }], fields)).toEqual({ 'tree.0': 'noBranch' })
  })
})

describe('catalog app form', () => {
  const base = { id: 'code', name: 'Code', summary: '', category: '', enabled: true, shared: false, flatpak: 'com.visualstudio.code', remote: 'flathub', debian: 'code', fedora: '', prefer: 'package' as const, detect: 'code-insiders  code-oss', repoName: '', debUrl: 'https://packages.microsoft.com/repos/code', debSuite: 'stable', debComponents: 'main', debKey: 'KEY', rpmUrl: '', rpmKey: '', rpmSigned: false, extraRepos: [], extraSources: [], packages: {}, uploads: [], hooks: {}, params: [], secrets: [], allowReboot: false }
  it('maps sources: packages first, vendor repo named after the app', () => {
    const app = fromForm(base)
    expect(app.sources.map((s) => s.kind)).toEqual(['package', 'flatpak'])
    expect(app.sources[0].repos?.[0]).toMatchObject({ name: 'code', family: 'debian', suites: 'stable' })
    expect(app.sources[1].remote).toBeUndefined()
    expect(app.detect).toEqual(['code-insiders', 'code-oss'])
  })
  it('keeps what the form does not edit: openSUSE repos, key_file, more sources', () => {
    const suse = { name: 'acme-suse', family: 'suse', url: 'https://r/s', key: 'K2' }
    const sources = [
      { kind: 'package' as const, debian: 'tool', fedora: 'tool', repos: [
        { name: 'acme', family: 'fedora', url: 'https://r/f', key_file: '/etc/pki/rpm-gpg/acme' },
        suse,
      ] },
      { kind: 'flatpak' as const, flatpak: 'org.acme.Tool' },
      { kind: 'flatpak' as const, flatpak: 'org.acme.Tool2', remote: 'acme' },
    ]
    const app = { id: 'tool', name: 'Tool', sources, enabled: true, has_icon: false, updated_at: '', installs: 0, tenant_id: 1, shared: false, catalogs: [] }
    const out = fromForm({ ...toForm(app), category: 'Office' })
    expect(out.sources).toEqual([
      { kind: 'package', debian: 'tool', fedora: 'tool', repos: [{ name: 'acme', family: 'fedora', url: 'https://r/f', key_file: '/etc/pki/rpm-gpg/acme', signed_metadata: false }, suse] },
      { kind: 'flatpak', flatpak: 'org.acme.Tool' },
      sources[2],
    ])
  })
})

describe('software catalogs', () => {
  const vendor = (app: string) => app === 'code'
  const cat = (over: Partial<CatalogInput> = {}): CatalogInput => ({ ...toCatalogInput(undefined, 2), name: 'Design', ...over })
  it('maps a catalog to its input, redacted targets to empty ones', () => {
    const c = { id: 3, tenant_id: 1, name: 'Standard', description: '', shared: true, entries: [{ app: 'firefox', name: 'Firefox', mode: 'available' as const }], targets: { redacted: true }, updated_at: '' }
    expect(toCatalogInput(c)).toEqual({ tenant_id: 1, name: 'Standard', description: '', shared: true, entries: [{ app: 'firefox', mode: 'available' }], targets: emptyTargets() })
    expect(toCatalogInput(undefined, 2).tenant_id).toBe(2)
  })
  it('mirrors the four eyes rule of catalog.assign', () => {
    const plain = cat({ entries: [{ app: 'gimp', mode: 'available' }] })
    expect(catalogNeedsApproval(undefined, plain, vendor)).toBe(false)
    expect(catalogNeedsApproval(plain, cat({ entries: [{ app: 'gimp', mode: 'required' }] }), vendor)).toBe(true)
    expect(catalogNeedsApproval(plain, cat({ entries: [...plain.entries, { app: 'code', mode: 'available' }] }), vendor)).toBe(true)
    const req = cat({ entries: [{ app: 'gimp', mode: 'required' }] })
    expect(catalogNeedsApproval(req, cat({ entries: [{ app: 'gimp', mode: 'request' }] }), vendor)).toBe(false)
    expect(catalogNeedsApproval(req, { ...req, entries: [...req.entries, { app: 'vlc', mode: 'available' }] }, vendor)).toBe(false)
    expect(catalogNeedsApproval(req, { ...req, targets: { ...req.targets, tags: ['design'] } }, vendor)).toBe(true)
    expect(catalogNeedsApproval(plain, { ...plain, targets: { ...plain.targets, tags: ['design'] } }, vendor)).toBe(false)
    const tagged = { ...req, targets: { ...req.targets, tags: ['a', 'b'] } }
    expect(catalogNeedsApproval(tagged, { ...tagged, targets: { ...tagged.targets, tags: ['b', 'a'] } }, vendor)).toBe(false)
    expect(catalogNeedsApproval(req, { ...req, shared: true }, vendor)).toBe(true)
  })
  it('shows a catalog request with names instead of ids', () => {
    const n = { blueprint: (id: number) => `bp${id}`, device: (id: string) => `host-${id}`, group: (id: number) => `g${id}` }
    const c = cat({ entries: [{ app: 'vlc', mode: 'required' }, { app: 'gimp', mode: 'available' }], targets: { ...emptyTargets(), blueprints: [2], devices: ['d1'], groups: [7] } })
    const r = readableCatalog(c, n)
    expect(r.entries).toEqual(['gimp: available', 'vlc: required'])
    expect(r.targets).toMatchObject({ blueprints: ['bp2'], devices: ['host-d1'], groups: ['g7'] })
  })
  it('judges a shared catalog by the body it sends: no user targets, no change without one', () => {
    const shared = cat({ tenant_id: 1, shared: true, entries: [{ app: 'gimp', mode: 'available' }] })
    const draft = { ...shared, targets: { ...shared.targets, users: ['a@example.com'], devices: ['d1'] } }
    const body = catalogBody(draft)
    expect(hasUserTargets(body.targets)).toBe(false)
    expect(catalogDirty(shared, body)).toBe(false)
    expect(catalogDirty(shared, catalogBody({ ...draft, name: 'Other' }))).toBe(true)
    expect(catalogDirty(shared, catalogBody(shared))).toBe(false)
  })
  // H1: mirrors softwareTenant and the RoleAdmin check of the server for every write the console offers
  it('lets a global software manager write tenant 1 only and shared rows never', () => {
    const sw = { role: 'software', tenant: null }
    const adm = { role: 'admin', tenant: null }
    const swT2 = { role: 'software', tenant: { id: 2 } }
    const c = (tenant_id: number, shared = false, redacted = false) => ({ tenant_id, shared, targets: redacted ? { redacted: true } : {} })
    expect(canEditCatalog(sw, c(1))).toBe(true)
    expect(canEditCatalog(sw, c(1, true))).toBe(false)
    expect(canEditCatalog(sw, c(2))).toBe(false)
    expect(canEditCatalog(adm, c(1, true))).toBe(true)
    expect(canEditCatalog(adm, c(2))).toBe(true)
    expect(canEditCatalog(swT2, c(2))).toBe(true)
    expect(canEditCatalog(swT2, c(1, true))).toBe(false)
    expect(canEditCatalog(adm, c(1, true, true))).toBe(false)
    expect(canEditApp(sw, { tenant_id: 1 })).toBe(true)
    expect(canEditApp(sw, { tenant_id: 1, shared: true })).toBe(false)
    expect(canEditApp(sw, { tenant_id: 2 })).toBe(false)
    expect(canEditApp(adm, { tenant_id: 1, shared: true })).toBe(true)
    expect(canEditApp(adm, { tenant_id: 2 })).toBe(true)
    expect(canEditApp(swT2, { tenant_id: 2 })).toBe(true)
    expect(canEditApp(swT2, { tenant_id: 1, shared: true })).toBe(false)
  })
  it('offers only editable catalogs that reach the device', () => {
    const c = (id: number, tenant_id: number, shared = false) => ({ id, tenant_id, shared, targets: {} })
    const cats = [c(1, 1, true), c(2, 2), c(3, 3), c(4, 2)]
    const all = () => true
    expect(pickable(cats, all, 2).map((x) => x.id)).toEqual([1, 2, 4])
    expect(pickable(cats, all, 2, [4]).map((x) => x.id)).toEqual([4])
    expect(pickable(cats, (x) => x.id !== 4, 2, [4])).toEqual([])
  })
  it('shows the definitions a catalog.assign approver decides on', () => {
    const apps = [
      { id: 'gimp', name: 'GIMP', sources: [{ kind: 'flatpak' as const, flatpak: 'org.gimp.GIMP' }] },
      { id: 'code', name: 'Code', sources: [{ kind: 'package' as const, debian: 'code', repos: [{ name: 'vscode' }] }] },
      { id: 'vlc', name: 'VLC', sources: [{ kind: 'flatpak' as const, flatpak: 'org.videolan.VLC' }] },
    ] as Parameters<typeof assignedSources>[1]
    const c = cat({ entries: [{ app: 'gimp', mode: 'required' }, { app: 'code', mode: 'available' }, { app: 'vlc', mode: 'request' }] })
    expect(assignedSources(c, apps).map((x) => [x.app, x.sources.length])).toEqual([
      ['gimp', 1],
      ['code', 1],
    ])
  })
  it('summarises targets like the ring list', () => {
    const t = (k: string) => k
    const n = { blueprint: (id: number) => `bp${id}`, device: (id: string) => `host-${id}`, group: (id: number) => `g${id}` }
    expect(targetSummary(t, { redacted: true }, n)).toBe('config.cat.redacted')
    expect(targetSummary(t, {}, n)).toBe('config.cat.nobody')
    expect(targetSummary(t, { all_devices: true, blueprints: [1], tags: ['x'], devices: ['d1'], groups: [7], users: ['a@example.com'] }, n)).toBe('config.cat.allDevices, bp1, #x, host-d1, g7, a@example.com')
    expect(hasUserTargets({ groups: [7] })).toBe(true)
    expect(hasUserTargets({ tags: ['x'] })).toBe(false)
  })
})

describe('schema form values', () => {
  it('validates integer choices and limits as numbers', () => {
    const s: JSONSchema = { type: 'object', properties: { level: { type: 'integer', enum: [1, 2] }, pcrs: { type: 'array', items: { type: 'integer' } }, n: { type: 'integer', minimum: 30 } } }
    expect(validate(s, { level: 2, pcrs: [7], n: 30 })).toEqual({})
    expect(Object.keys(validate(s, { level: '2', pcrs: ['7'], n: 5 })).sort()).toEqual(['/level', '/n', '/pcrs/0'])
  })
})

describe('etag', () => {
  it('matches the server tag of updated_at to the microsecond', () => {
    expect(etagOf('2026-03-04T05:06:07.123456+01:00')).toBe('"hgbzwa7aps"')
    expect(etagOf('2026-03-04T05:06:07Z')).toBe('"hgc1jth58g"')
    expect(etagOf('2026-03-04T05:06:07.5Z')).toBe('"hgc1jtrv1c"')
    expect(etagOf(undefined)).toBeUndefined()
  })
  it('matches the catalog tag: decimal Unix microseconds (catalogETag)', () => {
    expect(catalogEtagOf('2026-03-04T05:06:07.123456+01:00')).toBe('"1772597167123456"')
    expect(catalogEtagOf(undefined)).toBeUndefined()
  })
})

describe('config tabs', () => {
  it('opens Software for software managers and hides what a role cannot read', () => {
    expect(configTabs(undefined, 'software', true)).toEqual({ tabs: ['blueprints', 'library', 'software', 'packages'], def: 'software', tab: 'software' })
    expect(configTabs('blueprints', 'software', true).tab).toBe('blueprints')
    expect(configTabs(undefined, 'admin', true).tab).toBe('blueprints')
    // helpdesk: no software pages, a deep link falls back
    expect(configTabs('software', 'helpdesk', false)).toEqual({ tabs: ['blueprints', 'library'], def: 'blueprints', tab: 'blueprints' })
    // the policy library: every session without a device scope
    expect(configTabs('policies', 'auditor', true, true)).toEqual({ tabs: ['blueprints', 'library', 'policies', 'software', 'packages'], def: 'blueprints', tab: 'policies' })
    expect(configTabs('policies', 'helpdesk', false, false).tab).toBe('blueprints')
  })
})
