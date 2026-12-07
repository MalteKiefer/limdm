// Queries and mutations of the config area. Keys start with "config" (and
// "approvals" where a save may file a four eyes request, so the inbox
// refreshes).
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, ApiError, getCsrfToken, unwrap, type Schemas } from '../../api/client'
import type { JSONSchema } from '../../components/schemaform'
import { currentLocale } from '../../i18n'
import { resumeKey, sendChunks, type InstallerDraft, type PutChunk, type Session } from './swlogic'

export type BlueprintRow = Schemas['ConfigBlueprint']
export type LibraryRow = Schemas['ConfigLibraryItem']
export type Preview = Schemas['ConfigPreview']
export type Node = Schemas['Node']
export type Mode = Schemas['CatalogEntry']['mode']
/** A catalog an app is in (only catalogs the session sees). */
export type CatalogRef = Schemas['CatalogApp']['catalogs'][number]
export type CatalogApp = Schemas['CatalogApp']
export type CatalogAppInput = Schemas['CatalogAppInput']
export type Remote = Schemas['Remote']
export type AppRequest = Schemas['AppRequest']
/** Who a catalog reaches; `redacted` (response only) for a shared catalog seen by a tenant session. */
export type CatalogTargets = Schemas['CatalogTargets']
export type CatalogEntry = Schemas['CatalogEntry']
export type SoftwareCatalog = Schemas['Catalog']
export type CatalogInput = Omit<Schemas['CatalogInput'], 'description' | 'shared' | 'entries' | 'targets'> & {
  description: string
  shared: boolean
  entries: { app: string; mode: Mode }[]
  targets: Required<Omit<CatalogTargets, 'redacted'>>
}
export type Package = Schemas['Package']
export type PackageConfig = Schemas['PackageConfig']
export type TypeInfo = { type: string; title: string; description: string; doc: string; four_eyes: boolean }
export type Kind = 'blueprints' | 'library'

/** Answer of a save: saved, or filed for four eyes approval (202). */
export type SaveResult = { pending: boolean; id?: number | string; etag?: string }

/** The Unix microseconds of a server timestamp (Date keeps only milliseconds). */
function micros(updatedAt: string | undefined): bigint | undefined {
  const m = updatedAt && /^(.+?)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$/.exec(updatedAt)
  if (!m) return undefined
  const ms = Date.parse(m[1] + m[3])
  if (Number.isNaN(ms)) return undefined
  return BigInt(ms) * 1000n + BigInt(((m[2] ?? '') + '000000').slice(0, 6))
}

/** The entity tag the server derives from updated_at (base 36 of its Unix microseconds), for If-Match. */
export function etagOf(updatedAt: string | undefined): string | undefined {
  const us = micros(updatedAt)
  return us == null ? undefined : `"${us.toString(36)}"`
}

/** A software catalog's entity tag: updated_at in decimal Unix microseconds (GET /software/catalogs/{id}). */
export function catalogEtagOf(updatedAt: string | undefined): string | undefined {
  const us = micros(updatedAt)
  return us == null ? undefined : `"${us}"`
}
const ifMatch = (etag?: string) => (etag ? { headers: { 'If-Match': etag } } : {})

export const useBlueprints = () => useQuery({ queryKey: ['config', 'blueprints'], queryFn: () => unwrap(api.GET('/api/v1/config/blueprints')) })
/** The start of a new library item: example payload of a type or a device's source or remote. */
export const useTemplate = (enabled: boolean, query: { type?: string; device?: string; file?: string; remote?: string; inst?: string; mode?: string }) =>
  useQuery({ queryKey: ['config', 'template', query], enabled, staleTime: Infinity, queryFn: () => unwrap(api.GET('/api/v1/config/library/template', { params: { query: query as never } })) })
export const useLibrary = () => useQuery({ queryKey: ['config', 'library'], queryFn: () => unwrap(api.GET('/api/v1/config/library')) })

export function useTypes() {
  const lang = currentLocale()
  return useQuery({
    queryKey: ['config', 'types', lang],
    queryFn: () => unwrap(api.GET('/api/v1/schemas', { params: { query: { lang } } })).then((p) => p.items as TypeInfo[]),
    staleTime: 300_000,
  })
}

export function useSchema(type: string | undefined) {
  const lang = currentLocale()
  return useQuery({
    queryKey: ['config', 'schema', type, lang],
    enabled: !!type,
    queryFn: () => unwrap(api.GET('/api/v1/schemas/{type}', { params: { path: { type: type! }, query: { lang } } })) as Promise<JSONSchema>,
    staleTime: 300_000,
  })
}

export const useVersions = (kind: Kind, id: number | undefined) =>
  useQuery({
    queryKey: ['config', kind, id, 'versions'],
    enabled: !!id,
    queryFn: () => unwrap(api.GET('/api/v1/config/{kind}/{id}/versions', { params: { path: { kind, id: id! } } })),
  })

/** Invalidates the config area, the inbox (a save may file an approval) and the devices (catalogs and blueprints change what they get). */
export function useRefresh() {
  const qc = useQueryClient()
  return () => Promise.all([qc.invalidateQueries({ queryKey: ['config'] }), qc.invalidateQueries({ queryKey: ['approvals'] }), qc.invalidateQueries({ queryKey: ['devices'] })])
}

const saved = (r: { response: Response; data?: unknown }): SaveResult => ({ pending: r.response.status === 202, id: (r.data as { id?: number })?.id, etag: r.response.headers.get('ETag') ?? undefined })

async function check<T extends { response: Response; data?: unknown; error?: unknown }>(p: Promise<T>): Promise<SaveResult> {
  const r = await p
  await unwrap(Promise.resolve(r))
  return saved(r)
}

export type ItemInput = Schemas['LibraryItem']

export function useSaveItem() {
  const refresh = useRefresh()
  return useMutation({
    // etag: the version the editor loaded; a save over a newer one fails with 412
    mutationFn: ({ etag, ...it }: ItemInput & { etag?: string }) =>
      it.id ? check(api.PUT('/api/v1/library-items/{id}', { params: { path: { id: it.id } }, body: it, ...ifMatch(etag) })) : check(api.POST('/api/v1/library-items', { body: it })),
    onSuccess: refresh,
  })
}

export function useDeleteItem() {
  const refresh = useRefresh()
  return useMutation({ mutationFn: (id: number) => unwrap(api.DELETE('/api/v1/library-items/{id}', { params: { path: { id } } })), onSuccess: refresh })
}

export type BlueprintInput = Schemas['BlueprintInput']

export function useSaveBlueprint() {
  const refresh = useRefresh()
  return useMutation({
    mutationFn: ({ id, etag, ...b }: BlueprintInput & { id?: number; etag?: string }) =>
      id ? check(api.PUT('/api/v1/blueprints/{id}', { params: { path: { id } }, body: b, ...ifMatch(etag) })) : check(api.POST('/api/v1/blueprints', { body: b })),
    onSuccess: refresh,
  })
}

export function useDeleteBlueprint() {
  const refresh = useRefresh()
  return useMutation({ mutationFn: (id: number) => unwrap(api.DELETE('/api/v1/blueprints/{id}', { params: { path: { id } } })), onSuccess: refresh })
}

export function useRollback(kind: Kind) {
  const refresh = useRefresh()
  return useMutation({
    mutationFn: ({ id, version }: { id: number; version: number }) => check(api.POST('/api/v1/config/{kind}/{id}/rollback', { params: { path: { kind, id } }, body: { version } })),
    onSuccess: refresh,
  })
}

export const previewItem = (it: ItemInput) => unwrap(api.POST('/api/v1/config/library/preview', { body: it }))
export const previewBlueprint = (b: Schemas['BlueprintInput'] & { id?: number; tree: Node[] }) => unwrap(api.POST('/api/v1/config/blueprints/preview', { body: b }))

export function usePilot() {
  const refresh = useRefresh()
  return {
    start: useMutation({
      mutationFn: ({ id, tree, devices }: { id: number; tree: Node[]; devices: string[] }) => unwrap(api.POST('/api/v1/config/blueprints/{id}/pilot', { params: { path: { id } }, body: { tree, devices } })),
      onSuccess: refresh,
    }),
    end: useMutation({
      mutationFn: ({ id, op }: { id: number; op: 'promote' | 'abort' }) => unwrap(api.POST('/api/v1/config/blueprints/{id}/pilot/{op}', { params: { path: { id, op } } })),
      onSuccess: refresh,
    }),
  }
}

// ---- software ----

const getCatalog = () => unwrap(api.GET('/api/v1/software/catalog'))
export const useCatalog = () => useQuery({ queryKey: ['config', 'software', 'catalog'], queryFn: getCatalog })
export const useRequests = () => useQuery({ queryKey: ['config', 'software', 'requests'], queryFn: () => unwrap(api.GET('/api/v1/software/requests')).then((p) => p.items) })
/** The software catalogs the session sees: own and tenant 1 shared (shared key with components/catalogpick). */
export const useCatalogs = () => useQuery({ queryKey: ['config', 'software', 'catalogs'], queryFn: () => unwrap(api.GET('/api/v1/software/catalogs')).then((p) => p.items) })
/** Directory groups a catalog may target: all for global sessions, the tenant's for tenant sessions (server filters). */
export const useCatalogGroups = () => useQuery({ queryKey: ['config', 'software', 'groups'], queryFn: () => unwrap(api.GET('/api/v1/software/groups')).then((p) => p.items) })
export const useTags = () => useQuery({ queryKey: ['config', 'tags'], queryFn: () => unwrap(api.GET('/api/v1/tags')).then((p) => (p.items ?? []).map((x) => x.name ?? '').filter(Boolean)) })
/** Devices for the host name picker (ids stored, host names shown), every page; enabled only where host names are needed. */
export const useDevicePick = (enabled = true) =>
  useQuery({
    queryKey: ['devices', 'catalog-picker'],
    enabled,
    queryFn: async () => {
      const out: { id: string; hostname: string; tenant_id: number }[] = []
      let cursor: string | undefined
      do {
        const p = await unwrap(api.GET('/api/v1/devices', { params: { query: { limit: 500, sort: 'hostname', cursor } } }))
        out.push(...(p.items ?? []).map((d) => ({ id: d.id ?? '', hostname: d.hostname ?? '', tenant_id: d.tenant_id ?? 1 })))
        cursor = p.next_cursor
      } while (cursor)
      return out
    },
  })
export const useDirectoryUsers = (enabled: boolean) =>
  useQuery({ queryKey: ['config', 'directory-users'], enabled, queryFn: () => unwrap(api.GET('/api/v1/directory/users', { params: { query: { q: '' } } })).then((p) => p.items.map((u) => u.email).filter(Boolean)) })

/** Saves a catalog; etag is the version the editor loaded, a save or delete over a newer one fails with 412. */
export const saveCatalog = ({ id, etag, c }: { id?: number; etag?: string; c: CatalogInput }) =>
  check(id ? api.PUT('/api/v1/software/catalogs/{id}', { params: { path: { id } }, body: c, ...ifMatch(etag) }) : api.POST('/api/v1/software/catalogs', { body: c }))
export const deleteCatalog = ({ id, etag }: { id: number; etag?: string }) => unwrap(api.DELETE('/api/v1/software/catalogs/{id}', { params: { path: { id } }, ...ifMatch(etag) }))

export function useSaveCatalog() {
  const refresh = useRefresh()
  return useMutation({ mutationFn: saveCatalog, onSuccess: refresh })
}

export function useDeleteCatalog() {
  const refresh = useRefresh()
  return useMutation({ mutationFn: deleteCatalog, onSuccess: refresh })
}
export const useRemotes = () => useQuery({ queryKey: ['config', 'software', 'remotes'], queryFn: () => unwrap(api.GET('/api/v1/software/remotes')).then((p) => p.items) })
export const useStoreSettings = () => useQuery({ queryKey: ['config', 'software', 'settings'], queryFn: () => unwrap(api.GET('/api/v1/software/settings')) })

export function useSoftware() {
  const refresh = useRefresh()
  const m = <A, R>(fn: (a: A) => Promise<R>) => useMutation<R, Error, A>({ mutationFn: fn, onSuccess: refresh }) // eslint-disable-line react-hooks/rules-of-hooks
  return {
    saveApp: m(({ isNew, app }: { isNew: boolean; app: CatalogAppInput }) =>
      isNew ? check(api.POST('/api/v1/software/apps', { body: app })) : check(api.PUT('/api/v1/software/apps/{id}', { params: { path: { id: app.id! } }, body: app })),
    ),
    deleteApp: m((id: string) => unwrap(api.DELETE('/api/v1/software/apps/{id}', { params: { path: { id } } }))),
    importFleet: m(({ flatpaks, catalog }: { flatpaks: string[]; catalog?: number }) => unwrap(api.POST('/api/v1/software/import', { body: { flatpaks, catalog } }))),
    refreshMeta: m(() => unwrap(api.POST('/api/v1/software/refresh'))),
    decide: m(({ id, op, install, catalog }: { id: number; op: 'approve' | 'approve-all' | 'deny'; install?: boolean; catalog?: number }) => decideRequest(id, op, install, catalog)),
    saveRemote: m((r: Remote) => unwrap(api.PUT('/api/v1/software/remotes/{name}', { params: { path: { name: r.name } }, body: r }))),
    remoteOp: m(({ name, op }: { name: string; op: 'allow' | 'block' | 'filter' | 'unmanage' }) => unwrap(api.POST('/api/v1/software/remotes/{name}/{op}', { params: { path: { name, op } } }))),
    saveSettings: m((s: Schemas['SoftwareSettings']) => unwrap(api.PUT('/api/v1/software/settings', { body: s }))),
  }
}

/** Decides a software request; `catalog` is required for approve-all and for a Flatpak outside the catalogs. */
export const decideRequest = (id: number, op: 'approve' | 'approve-all' | 'deny', install?: boolean, catalog?: number) =>
  check(api.POST('/api/v1/software/requests/{id}/{op}', { params: { path: { id, op } }, body: install || catalog ? { ...(install ? { install } : {}), ...(catalog ? { catalog } : {}) } : undefined }))

export const searchFlathub = (q: string) => unwrap(api.GET('/api/v1/software/flathub/search', { params: { query: { q } } }))

// ---- packages ----

export const usePackages = (enabled = true) => useQuery({ queryKey: ['config', 'packages'], enabled, queryFn: () => unwrap(api.GET('/api/v1/packages')) })

export function usePackageActions() {
  const refresh = useRefresh()
  return {
    remove: useMutation({ mutationFn: (id: number) => unwrap(api.DELETE('/api/v1/packages/{id}', { params: { path: { id } } })), onSuccess: refresh }),
    settings: useMutation({ mutationFn: (c: PackageConfig) => unwrap(api.PUT('/api/v1/packages/settings', { body: c })), onSuccess: refresh }),
  }
}

/**
 * One request with upload progress. XMLHttpRequest, because fetch reports no
 * upload progress; same origin, session cookie and CSRF header as the client.
 * Resolves with status and JSON body for 2xx and the statuses in ok.
 */
function xhr(method: string, url: string, body: XMLHttpRequestBodyInit, opts: { headers?: Record<string, string>; onProgress?: (p: number) => void; signal?: AbortSignal; ok?: number[] } = {}): Promise<{ status: number; body: unknown }> {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest()
    x.open(method, url)
    x.withCredentials = true
    x.setRequestHeader('X-CSRF-Token', getCsrfToken())
    for (const [k, v] of Object.entries(opts.headers ?? {})) x.setRequestHeader(k, v)
    if (opts.onProgress) x.upload.onprogress = (e) => e.lengthComputable && opts.onProgress!(e.loaded / e.total)
    x.onerror = () => reject(new ApiError(0, { detail: 'network' }, null))
    x.onabort = () => reject(new DOMException('aborted', 'AbortError'))
    x.onload = () => {
      let data: unknown = {}
      try {
        data = JSON.parse(x.responseText)
      } catch {
        // no JSON body
      }
      if ((x.status >= 200 && x.status < 300) || opts.ok?.includes(x.status)) resolve({ status: x.status, body: data })
      else reject(new ApiError(x.status, (data as object) ?? {}, x.getResponseHeader('X-Request-ID')))
    }
    opts.signal?.addEventListener('abort', () => x.abort())
    x.send(body)
  })
}

/** Uploads a package in one request with progress (files up to 512 MiB). */
export function uploadPackage(form: FormData, onProgress: (p: number) => void, signal?: AbortSignal): Promise<{ status: string }> {
  return xhr('POST', '/api/v1/packages', form, { onProgress, signal }).then((r) => r.body as { status: string })
}

export type UploadResult = Schemas['UploadResult']

/**
 * Uploads a package in chunks with resume: the session id stays in
 * sessionStorage under the file's name, size and date, so picking the same
 * file again after a reload or a broken connection continues where the
 * server stopped (it answers a wrong offset with 409 and what it has).
 */
export async function uploadChunked(file: File, onProgress: (p: number) => void, signal?: AbortSignal, reason?: string): Promise<UploadResult> {
  const key = resumeKey(file)
  let s: Session | undefined
  const stored = store.get(key)
  if (stored) s = { id: stored, chunk: uploadChunk, received: 0, size: file.size }
  else {
    s = await unwrap(api.POST('/api/v1/packages/uploads', { body: { filename: file.name, size: file.size, ...(reason ? { reason } : {}) } }))
    store.set(key, s.id)
  }
  const put: PutChunk = async (id, start, data, total) => {
    const r = await xhr('PUT', `/api/v1/packages/uploads/${encodeURIComponent(id)}`, data, {
      headers: { 'Content-Type': 'application/octet-stream', 'Content-Range': `bytes ${start}-${start + data.size - 1}/${total}` },
      onProgress: (p) => onProgress((start + p * data.size) / total),
      signal,
      ok: [409],
    })
    const b = r.body as Partial<Session>
    return { received: typeof b.received === 'number' ? b.received : start, conflict: r.status === 409 }
  }
  try {
    await sendChunks(file, s, put, onProgress, signal)
  } catch (e) {
    // a session the server no longer knows (janitor, another user): start over once
    if (stored && e instanceof ApiError && (e.status === 404 || e.status === 403)) {
      store.del(key)
      return uploadChunked(file, onProgress, signal, reason)
    }
    throw e
  }
  const r = await unwrap(api.POST('/api/v1/packages/uploads/{id}/complete', { params: { path: { id: s.id } } }))
  store.del(key)
  return r
}

const uploadChunk = 16 << 20
/** sessionStorage, ignoring browsers that refuse it. */
const store = {
  get: (k: string) => {
    try {
      return sessionStorage.getItem(k)
    } catch {
      return null
    }
  },
  set: (k: string, v: string) => {
    try {
      sessionStorage.setItem(k, v)
    } catch {
      // private mode: no resume after a reload
    }
  },
  del: (k: string) => {
    try {
      sessionStorage.removeItem(k)
    } catch {
      // nothing stored
    }
  },
}

// ---- installers (add software stepper) ----

export type InstallerPreview = Schemas['InstallerPreview']
export type InstallerSaved = Schemas['InstallerSaved']
export type SecretStatus = Schemas['SecretStatus']

export const previewInstaller = (d: InstallerDraft) => unwrap(api.POST('/api/v1/software/installers/preview', { body: d }))

export function useSaveInstaller() {
  const refresh = useRefresh()
  return useMutation({
    mutationFn: async ({ id, draft }: { id?: string; draft: InstallerDraft }): Promise<InstallerSaved> =>
      unwrap(id ? api.PUT('/api/v1/software/installers/{id}', { params: { path: { id } }, body: draft }) : api.POST('/api/v1/software/installers', { body: draft })),
    onSuccess: refresh,
  })
}

/** Secret params of an app: names, versions, who set them; never values. */
export const useAppSecrets = (id: string | undefined) =>
  useQuery({ queryKey: ['config', 'software', 'secrets', id], enabled: !!id, queryFn: () => unwrap(api.GET('/api/v1/software/apps/{id}/secrets', { params: { path: { id: id! } } })) })

export type SingleAdminRisk = Schemas['SingleAdminRisk']
/** A tenant's accepted single admin risk (section 13); readers without access get nothing. */
export const useSingleAdminRisk = (tenant: number | undefined) =>
  useQuery({ queryKey: ['config', 'software', 'single-admin-risk', tenant], enabled: tenant != null, retry: false, queryFn: () => unwrap(api.GET('/api/v1/tenants/{id}/single-admin-risk', { params: { path: { id: tenant! } } })) })

export function useSaveSingleAdminRisk(tenant: number) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (b: SingleAdminRisk) => unwrap(api.PUT('/api/v1/tenants/{id}/single-admin-risk', { params: { path: { id: tenant } }, body: b })),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['config', 'software', 'single-admin-risk'] }),
  })
}

// ---- policy library ----

const getPolicyLibrary = () => unwrap(api.GET('/api/v1/policy-library'))
export type PolicyCatalog = Awaited<ReturnType<typeof getPolicyLibrary>>
export type PolicyEntry = NonNullable<PolicyCatalog['policies']>[number]
export type PackEntry = NonNullable<PolicyCatalog['packs']>[number]
export type PolicyStatus = NonNullable<PolicyEntry['status']>
export type PolicyKind = 'items' | 'blueprints'
export type PolicyImport = { policies?: string[]; packs?: string[]; shared?: boolean }

/** The library catalog with the status of each entry in the session's tenant; off for device scoped sessions (403). */
export const usePolicyLibrary = (enabled = true) => useQuery({ queryKey: ['config', 'policy-library'], enabled, queryFn: getPolicyLibrary })

/** The stored row against the latest library version of its entry. */
export const usePolicyDiff = (kind: PolicyKind, id: number, enabled: boolean) =>
  useQuery({
    queryKey: ['config', 'policy-library', kind, id, 'diff'],
    enabled,
    queryFn: () =>
      unwrap(kind === 'items' ? api.GET('/api/v1/policy-library/items/{id}/diff', { params: { path: { id } } }) : api.GET('/api/v1/policy-library/blueprints/{id}/diff', { params: { path: { id } } })),
  })

export const importPolicies = (body: PolicyImport) => unwrap(api.POST('/api/v1/policy-library/import', { body }))
export const updateFromLibrary = ({ kind, id, confirm }: { kind: PolicyKind; id: number; confirm: boolean }) => {
  const opts = { params: { path: { id } }, body: { confirm_forked: confirm } }
  return unwrap(kind === 'items' ? api.POST('/api/v1/policy-library/items/{id}/update', opts) : api.POST('/api/v1/policy-library/blueprints/{id}/update', opts))
}
/** Uploads an offline bundle (multipart: bundle, sums, sig). */
export const uploadPolicyBundle = (form: FormData) => xhr('POST', '/api/v1/policy-library/bundle', form).then((r) => r.body)

export function usePolicyActions() {
  const refresh = useRefresh()
  return {
    import: useMutation({ mutationFn: importPolicies, onSuccess: refresh }),
    update: useMutation({ mutationFn: updateFromLibrary, onSuccess: refresh }),
    upload: useMutation({ mutationFn: uploadPolicyBundle, onSuccess: refresh }),
  }
}
