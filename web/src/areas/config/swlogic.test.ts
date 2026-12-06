import { describe, expect, it, vi } from 'vitest'
import { ApiError } from '../../api/client'
import { appText } from './appdiff'
import { de, en } from './messages'
import { fromForm, toForm } from './software'
import { stepOfField } from './softwarewizard'
import { clampStep, forStorage, fromStorage, hookSet, kindFamilies, normName, rootRisk, sendChunks, shebang, slug, stepProblem, stepsFor, toDraft, type Session } from './swlogic'

const app = (sources: Parameters<typeof fromForm>[0]['extraSources']) => ({ id: 'x', name: 'X', sources, enabled: true, has_icon: false, updated_at: '', installs: 0, tenant_id: 1, shared: false, catalogs: [] })
const upload = { sha256: 'a'.repeat(64), kind: 'rpm' as const, arch: 'x86_64', size: 10, families: ['fedora'], pkgname: 'tool', version: '1.0' }

describe('form mapping per kind', () => {
  it('keeps old apps byte identical (no 0.49 fields appear)', () => {
    const old = app([
      { kind: 'flatpak', flatpak: 'org.acme.Tool' },
      { kind: 'package', debian: 'tool', fedora: 'tool' },
    ])
    expect(JSON.stringify(fromForm(toForm(old)).sources)).toBe(JSON.stringify(old.sources))
  })
  it('maps package names per family and drops empty ones', () => {
    const f = { ...toForm(), id: 'gimp', name: 'GIMP', packages: { debian: 'gimp', fedora: ' gimp  gimp-help ', arch: '' } }
    expect(fromForm(f).sources).toEqual([{ kind: 'package', packages: { debian: 'gimp', fedora: 'gimp gimp-help' } }])
    expect(toForm(app(fromForm(f).sources)).packages).toEqual({ debian: 'gimp', fedora: 'gimp gimp-help' })
  })
  it('round trips an upload with hooks, params, secrets and the reboot flag', () => {
    const src = { kind: 'upload' as const, uploads: [upload], pre: { body: `${shebang}echo pre` }, post: { body: `${shebang}echo "$PARAM_URL"`, timeout_minutes: 5, pkg_manager: true }, params: { URL: 'https://x' }, secrets: [{ name: 'TOKEN', version: 2 }], allow_reboot: true }
    const f = toForm(app([src]))
    expect(f.uploads).toEqual([upload])
    expect(f.params).toEqual([{ name: 'URL', value: 'https://x' }])
    expect(fromForm(f).sources).toEqual([src])
    expect(rootRisk([src])).toBe(true)
  })
  it('round trips a custom script', () => {
    const src = { kind: 'script' as const, install: { body: `${shebang}curl -fsSL "$PARAM_URL" | tar x` }, check: { body: `${shebang}test -x /opt/x` } }
    const out = fromForm(toForm(app([src]))).sources
    expect(out).toEqual([src])
  })
  it('puts hooks on Flathub apps (advanced) and marks them root risk', () => {
    const f = { ...toForm(), id: 'zoom', name: 'Zoom', flatpak: 'us.zoom.Zoom', hooks: { post: { body: `${shebang}true` } } }
    const s = fromForm(f).sources
    expect(s).toEqual([{ kind: 'flatpak', flatpak: 'us.zoom.Zoom', post: { body: `${shebang}true` } }])
    expect(rootRisk(s)).toBe(true)
    expect(rootRisk([{ kind: 'flatpak', flatpak: 'us.zoom.Zoom' }])).toBe(false)
  })
})

describe('steps', () => {
  it('has 4 steps for Flathub and distribution packages, 6 for the others', () => {
    expect(stepsFor('flathub', false)).toEqual(['what', 'source', 'targets', 'review'])
    expect(stepsFor('package', false)).toHaveLength(4)
    expect(stepsFor('package', true)).toEqual(['what', 'source', 'targets', 'hooks', 'review'])
    for (const c of ['vendor', 'upload', 'script'] as const) expect(stepsFor(c, false)).toEqual(['what', 'source', 'name', 'targets', 'hooks', 'review'])
  })
  it('clamps ?step= to the first invalid step, the server one included', () => {
    const steps = stepsFor('flathub', false)
    const f = { ...toForm(), flatpak: 'us.zoom.Zoom', name: 'Zoom', id: 'zoom' }
    expect(clampStep(steps, 'review', 'flathub', f, [])).toBe(3)
    expect(clampStep(steps, 'review', 'flathub', { ...f, flatpak: '' }, [])).toBe(1)
    expect(clampStep(steps, 'review', undefined, f, [])).toBe(0)
    expect(clampStep(steps, 'review', 'flathub', f, [], 'targets')).toBe(2)
    expect(clampStep(steps, 'nonsense', 'flathub', f, [])).toBe(0)
  })
  it('refuses On request for apps with scripts or uploads', () => {
    const f = { ...toForm(), id: 't', name: 'T', uploads: [upload] }
    expect(stepProblem('targets', 'upload', f, [{ catalog_id: 1, mode: 'request' }])?.msg).toBe('config.sw.requestOff')
    expect(stepProblem('targets', 'upload', f, [{ catalog_id: 1, mode: 'required' }])).toBeUndefined()
    expect(stepProblem('targets', 'flathub', { ...toForm(), flatpak: 'a.b' }, [{ catalog_id: 1, mode: 'request' }])).toBeUndefined()
  })
  it('checks hooks and variable names like the server', () => {
    const f = (p: Partial<ReturnType<typeof toForm>>) => ({ ...toForm(), ...p })
    expect(stepProblem('hooks', 'script', f({ hooks: { pre: { body: 'echo' } } }), [])?.msg).toBe('config.sw.err.shebang')
    expect(stepProblem('hooks', 'script', f({ hooks: { pre: { body: shebang + 'x'.repeat(33 << 10) } } }), [])?.msg).toBe('config.sw.err.bodySize')
    expect(stepProblem('hooks', 'script', f({ hooks: { pre: { body: shebang + 'true', pkg_manager: true, timeout_minutes: 30 } } }), [])?.msg).toBe('config.sw.err.timeout')
    expect(stepProblem('hooks', 'script', f({ params: [{ name: 'PARAM_X', value: '' }] }), [])?.msg).toBe('config.sw.err.paramReserved')
    expect(stepProblem('hooks', 'script', f({ params: [{ name: 'limdm_x', value: '' }] }), [])?.msg).toBe('config.sw.err.paramName')
    expect(stepProblem('hooks', 'script', f({ params: [{ name: 'TOKEN', value: '' }], secrets: [{ name: 'TOKEN', version: 1 }] }), [])?.msg).toBe('config.sw.err.paramDup')
    expect(stepProblem('hooks', 'script', f({ params: [{ name: 'VERSION', value: '1' }] }), [])).toBeUndefined()
    expect(stepProblem('source', 'script', f({ hooks: { install: { body: shebang } } }), [])?.msg).toBe('config.sw.err.install')
    expect(stepProblem('source', 'upload', f({ uploads: [{ ...upload, families: [] }] }), [])?.msg).toBe('config.sw.err.uploadFamilies')
  })
  // H2: a hook with only the interpreter line would exit 0 and mark the app installed
  it('refuses a hook that is only the interpreter line', () => {
    const f = (p: Partial<ReturnType<typeof toForm>>) => ({ ...toForm(), id: 't', name: 'T', ...p })
    for (const body of ['#!/bin/sh', shebang, '#!/bin/sh\n  \n'])
      for (const h of ['check', 'pre', 'install', 'post', 'uninstall'])
        expect(stepProblem('hooks', 'package', f({ hooks: { [h]: { body } } }), [])).toEqual({ field: `hook-${h}`, msg: 'config.sw.err.hookEmpty' })
    expect(stepProblem('source', 'script', f({ hooks: { install: { body: shebang + 'make install' }, check: { body: shebang } } }), [])).toEqual({ field: 'hook-check', msg: 'config.sw.err.hookEmpty' })
    expect(stepProblem('hooks', 'package', f({ hooks: { check: { body: shebang + 'test -x /usr/bin/t' } } }), [])).toBeUndefined()
  })
  // R3: a body of only comments and blank lines does nothing on the device either
  it('refuses a hook that holds only comments', () => {
    expect(hookSet({ body: '#!/bin/sh\n# todo' })).toBe(false)
    expect(hookSet({ body: '#!/bin/sh\n\n   # later\n\t\n' })).toBe(false)
    expect(hookSet({ body: '# only a note' })).toBe(false)
    expect(hookSet({ body: '#!/bin/sh\n# check\ntest -x /usr/bin/t' })).toBe(true)
    expect(hookSet({ body: '  exit 1' })).toBe(true)
    const f = { ...toForm(), id: 't', name: 'T', hooks: { check: { body: '#!/bin/sh\n# todo\n' } } }
    expect(stepProblem('hooks', 'package', f, [])).toEqual({ field: 'hook-check', msg: 'config.sw.err.hookEmpty' })
  })
  it('normalizes param names and ids', () => {
    expect(normName('app version')).toBe('APP_VERSION')
    expect(normName('proxy-url')).toBe('PROXY_URL')
    expect(slug('Google Chrome (Beta)')).toBe('google-chrome-beta')
  })
  it('maps server fields to their step', () => {
    expect(stepOfField('app.sources.0.pre.body', 'upload')).toBe('hooks')
    expect(stepOfField('app.sources.0.check.body', 'script')).toBe('source')
    expect(stepOfField('app.sources.0.uploads.1.arch', 'upload')).toBe('source')
    expect(stepOfField('app.name', 'flathub')).toBe('source')
    expect(stepOfField('app.id', 'upload')).toBe('name')
    expect(stepOfField('entries.0.mode', 'upload')).toBe('targets')
  })
  it('knows the families of a package kind', () => {
    expect(kindFamilies('rpm')).toEqual(['fedora', 'suse'])
    expect(kindFamilies('xbps')).toEqual(['void'])
    expect(kindFamilies('file')).toEqual([])
  })
})

describe('draft and browser storage', () => {
  const f = { ...toForm(), id: 'x', name: 'X', hooks: { install: { body: `${shebang}secret stuff` } }, params: [{ name: 'PW', value: 'hunter22' }], secrets: [{ name: 'TOKEN', version: 1 }] }
  it('keeps scripts, params and secret values out of sessionStorage', () => {
    const raw = JSON.stringify(forStorage({ card: 'script', hooks: true, entries: [], form: f }))
    expect(raw).not.toContain('secret stuff')
    expect(raw).not.toContain('hunter22')
    const back = fromStorage(raw)!
    expect(back.card).toBe('script')
    expect(back.form.hooks).toEqual({})
    expect(fromStorage('{bad')).toBeUndefined()
    expect(fromStorage(JSON.stringify({ card: 'evil', form: {} }))?.card).toBeUndefined()
  })
  it('sends secret values only when set and never empty ones', () => {
    expect(toDraft(f, []).secret_values).toBeUndefined()
    expect(toDraft(f, [], { secretValues: { TOKEN: '', OTHER: 's3cret' } }).secret_values).toEqual({ OTHER: 's3cret' })
    expect(toDraft(f, [{ catalog_id: 2, mode: 'required' }], { reason: '  ' })).not.toHaveProperty('reason')
  })
})

describe('resumable upload', () => {
  const file = new Blob([new Uint8Array(10)])
  const session: Session = { id: 's', chunk: 4, received: 0, size: 10 }
  it('sends chunks in order and resumes from the server offset on 409', async () => {
    const seen: number[] = []
    let first = true
    const put = vi.fn(async (_: string, start: number, data: Blob) => {
      seen.push(start)
      if (first) {
        first = false
        return { received: 6, conflict: true } // the server had 6 bytes from an earlier try
      }
      return { received: start + data.size }
    })
    const progress: number[] = []
    await sendChunks(file, session, put, (p) => progress.push(p))
    expect(seen).toEqual([0, 6])
    expect(progress.at(-1)).toBe(1)
  })
  it('retries a network error, gives up on a refusal', async () => {
    let calls = 0
    const flaky = async (_: string, start: number, data: Blob) => {
      if (calls++ === 0) throw new ApiError(0, { detail: 'network' }, null)
      return { received: start + data.size }
    }
    await sendChunks(file, session, flaky, () => {}, undefined, async () => {})
    expect(calls).toBe(4)
    const refused = async () => {
      throw new ApiError(413, { title: 'too large' }, null)
    }
    await expect(sendChunks(file, session, refused, () => {}, undefined, async () => {})).rejects.toMatchObject({ status: 413 })
  })
  it('stops when the server makes no progress', async () => {
    await expect(sendChunks(file, session, async () => ({ received: 0 }), () => {})).rejects.toThrow('no progress')
  })
})

describe('approval view', () => {
  it('shows hook bodies expanded with flags, params and secret versions, never values', () => {
    const text = appText({ id: 'x', name: 'X', sources: [{ kind: 'script', install: { body: '#!/bin/sh\necho hi\n', pkg_manager: true }, params: { URL: 'u' }, secrets: [{ name: 'TOKEN', version: 3 }], allow_reboot: true }] }, [{ name: 'Office', mode: 'required' }], { '#!/bin/sh\necho hi\n': 'abc' })
    expect(text).toContain('source 1 install (default timeout, package manager: yes, sha256 abc):\n    #!/bin/sh\n    echo hi')
    expect(text).toContain('param PARAM_URL = u')
    expect(text).toContain('secret PARAM_TOKEN version 3')
    expect(text).toContain('catalog Office: required')
  })
})

describe('wording', () => {
  it('uses the agreed German grammar and no dashes as punctuation', () => {
    expect(de['config.sw.donePendingBody']).toContain('einen zweiten Admin')
    for (const [k, v] of Object.entries({ ...de, ...en }))
      if (k.startsWith('config.sw.')) for (const s of typeof v === 'string' ? [v] : Object.values(v)) expect(s, k).not.toMatch(/ [-–—] /)
  })
})
