# Security policy

## Reporting a vulnerability

Report vulnerabilities privately, by e-mail to
[security@limdm.com](mailto:security@limdm.com) or through
[GitHub private vulnerability reporting](https://github.com/MalteKiefer/limdm/security/advisories/new).
Do not open a public issue, pull request or discussion for it.

Include the affected version (server, agent or both), a description of the issue, its
impact and steps to reproduce it. You will get an answer within five working days.

## Supported versions

| Version | Security fixes |
|---|---|
| 0.49.x | yes |
| older than 0.49 | no |

Only the latest release line receives security fixes.

## Release integrity

Every release asset (archives, `.deb`, `.rpm`, checksums, the agent install script) and the
server container image `ghcr.io/maltekiefer/limdm-server` carry a GitHub build provenance
attestation signed with Sigstore. Archives and packages come with an SPDX SBOM.

```sh
gh attestation verify limdm-agent_<version>_amd64.deb --repo MalteKiefer/limdm
gh attestation verify oci://ghcr.io/maltekiefer/limdm-server:<version> --repo MalteKiefer/limdm
```

Agent self updates are additionally signed with an Ed25519 release key: the release
workflow signs the `SHA256SUMS` file, and the public half is compiled into the agent. The
private key is a CI secret of the protected `release` environment (required reviewers, tag
ruleset), not an offline key: whoever can approve a release run can sign. The release
workflow fails when the key or the public key is missing. Agents refuse unsigned or wrongly
signed releases and downgrades; an agent built without a public key (for example a local
`make build`) refuses every self update.

## Security model

See [Security](https://docs.limdm.com/security/) for the trust model: mTLS with a pinned device CA,
signed commands, certificate rotation and revocation, OIDC with optional MFA for
administrators, four eyes approval, the keyed hash chained audit log, key rotation and HSM
support, and data minimisation. The end of the audit chain (`audit_head`), the incremental
checkpoint and the stored verification result carry an HMAC under the audit chain key, so
deleting the newest entries breaks verification. Residual risk: deleting the `audit_head` row
makes the next start sign the current end again; the only trace is its `audit.head` entry. Key handling and the compromise procedure are in
[Keys](https://docs.limdm.com/installation/keys/).

## Backups

- Content: one archive holds the whole installation: the database of every tenant (sealed
  recovery keys, users, audit log), the device and network CA, the command, audit, log
  archive and WireGuard hub private keys, and locally stored packages. Whoever can decrypt an
  archive and holds `LIMDM_SESSION_KEY` holds everything. Keep the age private key and the
  session key (and every retired session key, as long as archives made with it exist) with
  different custodians, offline and apart from the server.
- Encryption and authenticity: archives are encrypted with age (X25519 or hybrid ML-KEM-768)
  to the configured recipients and the manifest is signed with the command key. A restore
  and a restore test refuse a signer other than `-command-key`; `verify` of a local file
  needs `-command-key` and exits non zero for an unpinned signer. A restore refuses an archive
  whose signed name differs from its file name (an older archive copied over a newer name).
  With `-from` and in a restore test the archive's SHA-256 must also match the recorded one.
  Keep at least one target with Object Lock against deletion and rollback.
- Who changes it: only global admins configure, run and verify backups and see their
  history; global auditors see the last finished run on Home. Adding a recipient or a target,
  or changing where a target writes or its credentials, waits for a second global admin with
  four eyes on, is audited with recipient fingerprints and target endpoints (removals too),
  and sends a critical notification to every enabled global channel, whatever events it
  chose. `LIMDM_BACKUP_RECIPIENTS` in `server.env` pins the recipients so the console and the
  API cannot change them.
- After a restore: backups to targets, log archive uploads and pruning, reports,
  notifications, webhooks and syslog forwarding stay paused until a global admin resumes them
  (audited), so a drill or restored copy does not write to production targets; manual runs,
  tests and package changes on an S3 store answer 409. Notices of the pause are discarded:
  review the audit log after the resume. A point in time copy needs `limdm-server backup
  pause` before its first start. Every instance must run this release or newer: older
  binaries refuse a restored database. `-force` allows only a database or CA directory that
  is not empty; a wrong session key needs `-ignore-session-key`.
- Staging: a backup reads the CA in memory and encrypts its table dumps before they touch
  `TMPDIR`. Only the restore test stages decrypted files (CA private keys, table data), always
  in `/var/lib/limdm-server/tmp` next to the CA directory (0700, swept at start and every
  hour), whatever `TMPDIR` says.
- Tenants: there is no per tenant backup, restore, export or deletion. Data of a removed
  tenant stays in the archives until they expire by retention or Object Lock.
- [Backup](https://docs.limdm.com/operations/backup/), [Restore](https://docs.limdm.com/operations/backup/restore/),
  [Disaster recovery](https://docs.limdm.com/operations/backup/disaster-recovery/).

## Software catalogs

Apps reach devices through catalogs ([Catalogs](https://docs.limdm.com/console/software/catalogs/)).

- Signed with the command key, and checked by server and agent: what an app installs (ID,
  name, sources with their vendor repositories, detect names), its mode in the entry and the
  app's sequence number (`limdm-catalog-app-v1`). Not signed: which catalog an entry belongs
  to, the tenant of catalogs and apps, the targets, which entry wins on a device, and the
  usernames of the per user sections. Whoever can write to the database can therefore send
  any existing signed entry, required ones included, to any device or listed user, as with
  the blueprint scope of earlier releases. They can also write back an older state of an app
  (old sequence number and old entry signatures): agents refuse it only for apps they
  accepted at a higher number already, a device that never had the app takes it. They cannot
  create a required entry that was never signed or change what an app installs.
- The server never signs a row a database writer changed: a catalog save and a catalog
  deletion first check every stored entry of the apps they sign again and refuse with 409,
  naming the app and its catalogs, when one does not verify. An app save removes such entries
  (logged and audited as `catalog.save`) instead of signing them again; the admin adds the
  app to those catalogs again. An app is also signed on its own, so an app in no catalog
  that was changed in the database is refused the same way. The 409 names only catalogs of
  the caller's tenant.
- Per user sections are bound on the agent to the signed device user list: a section for an
  account not on that list is dropped and reported. Group targets follow the directory
  identity a user entry is bound to (active identities only), never the email address.
- Four eyes (`catalog.assign`) covers required apps, apps with a vendor repository and
  target changes of catalogs that hold them. An approval is bound to the definition of the
  apps it adds or raises to required and of apps with a vendor repository: a change of such an
  app after the request makes the approval fail, and while the request waits, saving such an
  app needs approval too. The inbox shows the sources of these apps. The reach of an approved catalog also depends
  on data outside four eyes: device tags, device user lists (also editable by admins with a
  device scope), blueprint assignment, pilots and blueprint groups, and directory membership
  from Google Workspace or SCIM. Whoever edits a device's user list decides which user and
  group catalogs of the tenant apply on it; tag and group targets hand the reach to whoever
  controls tags and the directory. Use blueprint or explicit user targets for required
  catalogs where four eyes matters.
- Per user installs run as the user (`flatpak --user`), so they gain no privileges, and they
  are best effort: the user owns the user installation and its remote configuration and can
  create a remote of the same name first or change its filter. Required per user apps and
  per user restrictions can therefore be undone by the user. Native stores are limited per
  user only while the stores are read only or only managed remotes count.
- The Flatpak filter file of a remote (`/etc/flatpak/limdm-<remote>.filter`) lists the apps
  of the device and of every per user section on it, and every local account can read it.
- The agent passes its proxy to `flatpak --user` only when no proxy URL carries credentials;
  a user could read them from the process. A per user install never installs the `flatpak`
  package as root.
- Outbound to Flathub: the server calls the API at `flathub.org` for the app
  search, app metadata and the lookup of requested apps, and `dl.flathub.org` for icons, through
  `HTTPS_PROXY` when set. Flathub gets search terms, the Flatpak IDs of catalog apps and of
  requested apps, and the server's address; there is no switch to turn these calls off, only
  the firewall. Redirects are followed only to these hosts over HTTPS, icons must be valid PNG,
  answers are size limited. Without access to Flathub the search, adding from Flathub, icons
  and the request lookup fail; apps with their own sources keep working.
- Tenants: targets of a shared catalog are hidden from tenant admins, and shared catalogs
  cannot target devices, users or groups. App IDs are unique across the installation, so a
  refused ID (409) shows that the ID exists elsewhere. The upgrade to 0.46 never makes an app
  of several tenants visible to every tenant: an app scoped to several tenants without a
  shared blueprint stays an unshared app of the Default tenant until a global admin decides.
  Taking over Flatpaks into a tenant catalog creates apps of that tenant; taking them over
  from the fleet is for global admins only, since it reads every tenant's devices. A tenant admin's
  group target outside the tenant answers 403 also for unknown group IDs.
- Directory groups for tenant admins: the group list and the group targets of a tenant admin
  cover the groups with an active member bound to a user entry of a device of the tenant.
  Tenant admins edit those user lists themselves, and the binding takes any address of the
  installation wide directory, as long as tenant email domains are not enforced. Adding an
  address to a device's user list therefore shows that person's group memberships to the
  tenant admin (the group list before and after) and lets the admin target those groups.
  Grant tenant admin roles only where that is acceptable, or keep directory groups out of tenant
  catalogs.

### Custom installs and hooks (0.49)

Apps of kind upload or script and apps with any hook are root risk apps: they run code as root
beyond the distribution's and Flathub's packages
([Hooks and variables](https://docs.limdm.com/console/software/hooks/)).

Release gate of 0.49:
- Root risk apps always need a second admin, also with four eyes off. In a tenant with a single
  admin a global admin approves, unless the single admin risk is accepted (below).
- The approval binds the app, its catalog entries and the SHA-256 of the signed app; the hash is
  checked again at apply, and any change, also adding the app to a catalog, reopens it. The
  agent drops root risk apps from an unsigned catalog or one without a sequence number, and
  runs them only with `allow_scripts`. On request is refused for them; hooks on per user
  catalogs are refused.
- Hooks run in a transient systemd unit (stopped within 10 seconds), or on OpenRC and runit in
  a cgroup v2 group of their own below the agent's, killed (`cgroup.kill`) after every exit, so no child
  outlives them; a process that survives the kill fails the run. Without cgroup v2 the process
  group is killed instead, which a child that starts its own session escapes (a known limit).
  A self update without systemd waits while hooks run. Hooks get an allowlisted environment, a
  fresh 0700 work directory and no package manager token unless the signed `pkg_manager` flag
  says so (then under the agent's package lock, at most 15 minutes in every phase, the install
  script included); the install script of a custom script app needs the flag too.
- An uploaded package must have the package name its app declares (refused before the install
  otherwise); an upload is removed by the name the agent read from the package files, and an
  upload without a name and without an uninstall script is never reported as removed.
- Uploads are checked by magic bytes, and rpm, apk and gzip deb metadata is parsed on the
  server with bounded readers. The agent checks every package with the native tools before the
  install and refuses an architecture or C library mismatch and any package that obsoletes,
  conflicts with, replaces or provides limdm-agent; afterwards it checks that limdm-agent is
  still installed and restores its package manager guard.

Script risk, which remains:
- A hook is root code an admin wrote. `allow_scripts` keeps it off devices that did not opt
  in; it does not protect a device against the admins of its tenant. The controls are the
  second admin, the signature over the exact text, and the audit entry `catalog.hook_run` of
  every run (device, app, phase, body SHA-256 from the signed app, exit code; no output, no
  param or secret values), written in the device's tenant and only for an app of that tenant
  or a shared app; a device cannot write entries for another tenant's apps.
- Lint warnings (`eval`, unquoted variables, `systemctl` on OpenRC or runit) are hints, not a
  control. `LIMDM_HOSTNAME` is device controlled; hooks must quote every variable.
- Hooks must be safe to run again: a run can stop half way and is repeated, up to 3 tries per
  app and phase.
- The `pkg_manager` flag is advisory against the hook's own code. A hook runs as root and can
  skip the package manager guard like any root process (see [Store lock](#store-lock)); the
  flag keeps honest hooks from colliding with the agent's package runs, it does not confine a
  hostile one. The control is the second admin who reads the hook.

Params:
- Plain params reach hooks only as `PARAM_<NAME>` (names starting with `LIMDM_` or `PARAM_` are
  refused), so they cannot set `LD_PRELOAD`, `GCONV_PATH` or proxy variables. They are visible
  to admins, approvers and in results and are not confidential. The server removes param
  values of 8 or more characters before it stores what a device reports: hook output in
  script results, hook failures, and the install errors of apps (in requests and in the
  device inventory). A secret looking name only warns.
- Enrollment tokens carry an HMAC of their hash under the session key, so a database writer
  cannot add a token and enroll a device of their own to receive secret params. Residual risk:
  device tenant, tags, blueprint and catalog targets stay unsigned. Whoever can write to the
  database and also holds an enrolled device or a plaintext token can still target that device
  and fetch the secret params of its tenant, and can revive an expired or used up token whose
  plaintext they hold. Devices enrolled before this binding cannot be told apart.
- Secret params are sealed with the session key, write only in the console, never in events,
  logs, audit details (`catalog.hook_run` holds the hook body's SHA-256, never values), script
  results, previews, approvals or the signed catalog. The signed
  app carries only their name and version; the agent fetches the values over its mTLS
  connection for one hook run (only for an app in its catalog and with `allow_scripts` on,
  audited without values), refuses a version that differs from the signed one, keeps them in
  memory and removes them from the output. Limits: whoever controls the server or holds the
  session key can read them, a hook can leak a value on purpose, and the output filter
  catches exact matches only.

Unsigned packages:
- `.apk` and openSUSE `.rpm` uploads are usually not signed with a key the device trusts. The
  agent installs them with `apk add --allow-untrusted` or `zypper --allow-unsigned-rpm` for
  that one local file only, after checking the SHA-256 and size the signed catalog names. The
  SHA-256 pin plus the second admin's approval replace the package signature. Repositories
  stay signed: unsigned repositories are still refused.

Hook reboots:
- A hook asks for a reboot only by writing `LIMDM_REBOOT_FILE`, honored only for a source with
  the signed `allow_reboot` flag and after the whole sequence succeeded, with the device's
  notice and deferral (default 15 minutes, 3 deferrals of 60 minutes), at most once per device
  in 24 hours.

Software manager role (`software`):
- Manages catalogs, apps, uploads, hooks, params and secret params of its tenant; a global
  software manager (no tenant) manages software in the default tenant only and cannot switch
  the tenant view (only global admins do; a session switched before a demotion acts globally
  again). It lists and opens only requests of the default tenant. Known property: like every
  global account it reads the fleet of all tenants (device list and device detail). Shared
  catalogs, shared apps and shared uploads reach every tenant and are global admin only: a software manager neither
  creates, edits nor deletes them, saves no app into a shared catalog and opens no shared
  upload. It never runs device commands, remote shells or scripts, never reads the audit
  log, never manages users, settings, tenants or Flatpak remotes, and approves only
  `catalog.*`, `software.*` and `artifact.upload` requests of another person in its tenant,
  never its own and never one about a shared catalog, app or upload (as filed or as stored).
  A root risk change by a software manager needs an admin or another software manager. An
  approved catalog change applies with the requester's role at approval time: a requester
  demoted meanwhile no longer shares a catalog.
- Removals by a software manager: lowering or removing a Required entry of a root risk app
  that uninstalls (an uninstall script or package names) needs approval, also with four eyes
  off; deleting a catalog or an app with such an entry is refused ("An admin removes this").
  A change that strips root risk from a stored root risk app (for example drops its hooks)
  needs approval too, so the app cannot first lose its approval and then be removed.
- An app with a vendor repository saved by a software manager always needs approval, also with
  four eyes off: a repository runs its packages' scripts as root on every device. Admins keep
  the four eyes setting for such apps, as before 0.49.

Single admin risk (deliberate deviation):
- A global admin can accept the single admin risk for one tenant (off by default, not with an
  API token, a reason is required, audited as `tenant.single_admin_risk` with old and new state). A root risk change
  by an admin of that tenant then applies without a second admin, with FourEyes on or off;
  every such apply is audited as `catalog.single_admin_apply` with the SHA-256 of the signed
  app (evidence export: see the known limits below). It never covers a software manager's
  change. The console shows a banner on the tenant's software pages.
- This deviates from separation of duties (ISO 27001 A.5.3, BSI OPS.1.1.6) for that tenant;
  the audit log holds who accepted it and when (compliance report listing: see the known
  limits below).

Server and agent details:
- An app names uploads of its own tenant, or shared uploads of the default tenant that are not
  of kind file; a device downloads an app's upload only while a signed app of its catalog names it.
  Formats the server cannot parse (pacman, xbps) are checked on the device only.
- Permission checks compare roles explicitly, never by rank.
- On the device a hook's environment file (params and secret values) lives on tmpfs under
  `/run/limdm/hooks/<run>` (0600) only until the hook's shell has read it; its output stays in
  the same run directory (tmpfs under `/run/limdm/hooks` and never to persistent disk) until
  it is reported. Run directories a crash or
  restart left behind are removed at the agent's start while no hook unit runs. Secret values
  are masked in the output, also the end of one that the output limit cut at its start.
- The uninstall hook runs only from the copy of the app the agent stored when its install
  succeeded, never from a later catalog. The server serves secret params only for an app in
  the device's catalog, so the uninstall script of an app with secret params is always
  skipped when the app is unassigned from the device or deleted (and when its secret params
  were deleted or rotated): the agent removes the package and reports "removed <app>, its
  uninstall script was skipped: the secret params of this app are not available". Cleanup
  that needs a secret is done by hand (see the known limits below).
- Before an uploaded package installs, the agent refuses one that is, conflicts with (apk
  `depend = !name` included) or replaces the agent or a package the system needs: the C
  library, the package manager, init, the base layout, the kernels and the boot loader.
- dnf lists the agent as protected while its removal is not released. Limits of the agent's
  self protection: a package script runs as root and can still harm the device; the check
  after the install detects, it does not prevent.

Known limits of 0.49:
- Without cgroup v2 (OpenRC or runit on cgroup v1) the agent falls back to killing the hook's
  process group. A child that starts its own session (`setsid`) escapes that kill.
- The evidence export does not include `catalog.hook_run` and `catalog.single_admin_apply`
  yet, and the compliance report does not list the tenants that accepted the single admin
  risk yet. Both are in the audit log; export them from there.
- rpm uploads built for `x86_64_v2` or `x86_64_v3` are not supported; build for `x86_64`.
- An app with secret params that leaves a device's catalog is removed without its uninstall
  script, since the device gets no secret params for it any more. Serving secret params for
  the uninstall phase is planned.

Console:
- The console never keeps hook bodies, params or secret values in browser storage; only the
  rest of an unsaved stepper draft stays in the tab's sessionStorage. Secret values are sent
  only with the save, never with the preview, and the console has no way to read them back.
  The approval view shows every hook body expanded and diffed against the stored app.

## Policy library

The server fetches reviewed library items (policies) and blueprint templates (packs) from
`LIMDM_POLICY_REPO` as signed bundles, or takes an uploaded one. Its trust rules:

- Bundles are signed with a separate Ed25519 policy key (`PolicyPubKey`, overridden by
  `LIMDM_POLICY_PUBLIC_KEY`), not with the release key, so the release key lives in no second
  repository. The signature covers `"limdm policies v1\n"` plus the SHA256SUMS file, which lists
  the bundle by file name and SHA-256; the bundle's version must match its signed file name.
  Without a configured key every fetch and upload is refused, never accepted unsigned.
- Only a bundle with a higher version than every stored one is accepted (downgrade and replay
  protection). Bundles are limited to 8 MiB and every payload passes the library item
  validation of this server; entries for a newer server (`min_server`) are listed but cannot
  be imported.
- The server keeps the signed bytes and verifies them again at every read, so whoever can only
  write to the database cannot offer other policies for import.
- Nothing is applied automatically. A bundle is data until an admin imports an entry, and an
  import or update is a normal save: validation, signature with the command key, version
  history, audit entry and four eyes approval for root effective types, in the admin's
  tenant. A name taken by another item or blueprint stops the import with nothing written.
  Locally changed rows (forked) are overwritten only on explicit confirmation.
- Residual risk: whoever holds the policy key and can publish a release in the policy
  repository can offer any policy that passes validation; an admin who imports it without
  reading the payload applies it like a hand written item. Four eyes covers root effective
  types only. Treat the key like the release key (protected environment, required reviewers)
  and review the diff before an update.

## Store lock

The store lock (`stores_read_only`) keeps users without root from installing software outside
the catalog ([Store policy](https://docs.limdm.com/console/software/policy/#store-lock)). Its limits:

- The polkit rule denies the store, PackageKit, Flatpak, rpm-ostree and fwupd actions to
  every user except root. Firmware then comes only through IT. polkit 0.105 reads the `.pkla`
  file instead, which cannot exempt root; the agent runs package managers without polkit.
  polkit always allows root: `sudo rpm-ostree install` and `sudo snap install` pass it.
- Root is not bound by polkit, so `sudo dnf` or `sudo apt` would pass. Package manager
  guards (apt `DPkg::Pre-Invoke`, pacman hook and dnf5 actions file calling
  `/usr/libexec/limdm/pkg-guard`, a dnf 4 plugin making the same check itself) refuse
  transactions whose `LIMDM_PKG_RUN` token does not match `/run/limdm/pkg-run` (mode 0600,
  root only, one token while agent runs last). Transient units get the token from a 0600
  file, not from the command line; the guard accepts it only from processes of root. The
  dnf5 guard needs `libdnf5-plugin-actions` 5.2 with `raise_error`, otherwise dnf5 is
  detection only. zypper and xbps have no abortable hook and are detection only; on Void,
  detection needs socklog. The guards stop mistakes and casual use, not root: root can remove
  or change them, skip them with one flag (`dnf --noplugins`, `apt -o DPkg::Pre-Invoke::=`,
  `pacman --hookdir`), read the token while an agent run lasts, call `rpm` or `dpkg`
  directly or copy binaries in.
- The distribution's automatic update units (`apt-daily-upgrade.service`, `dnf-automatic`,
  `dnf5-automatic`) pass the guards by their control group, so devices without an OS update
  rule keep their security updates. Root could start a transaction in such a unit; root can
  remove the guards as well.
- Detection reads the package history after the fact. A transaction counts as the agent's
  only inside an agent run window, without a user in the record and without a sudo call of
  the tool in the window; every other one is reported with the user the history or the sudo
  log names and counts as a tamper attempt on the server. A root login without sudo during an
  agent run is not told apart from the agent. What no history records (`rpm -i`, history or
  log switched off) shows as a package new or changed in the inventory, without a user; on
  ostree, packages layered with rpm-ostree are compared. A removed or changed guard is
  restored and reported the same way. Root can edit the history and the agent's state before
  the agent reads them. Packages are not rolled back.
- Not covered at all: `sudo snap install`, system Flatpak installs from an added remote,
  apk on Alpine, and installs in user space (toolbox and distrobox containers, AppImage, user
  Flatpak outside the catalog filter, pip and binaries in the home directory). Mounting
  `/home` with `noexec` or application allowlisting are the controls for those.
- While IT allowed the uninstall in the console the guards are off, so the agent's removal
  passes; detection keeps running.
- The support shell from the console is bound by the lock like any root shell: a package
  install there is refused or reported. IT installs through the catalog or IT scripts.
- The compliance check `store.sudo` lists local accounts with a route to root that LiMDM
  does not manage. Keep it passing: the lock holds only against users without root.

## WireGuard hub

Optional (`LIMDM_WG_ENDPOINT`), on host installs (deb, rpm, tarball) with the drop in
/usr/share/limdm/limdm-server-wireguard.conf (`CAP_NET_ADMIN`, `AF_NETLINK`); the distroless
container has neither `ip`, `nft` nor the capability. Setup: [WireGuard server](https://docs.limdm.com/wireguard/server/).

- What it protects: with the hub on, the agent API takes requests only through the tunnel
  interface (default `limdmhub0`); the only public LiMDM port of the agents is the UDP port of
  the hub. A peer address counts only for a connection that arrived at the hub address,
  read from the socket: `X-Forwarded-For` and PROXY headers never name a peer or the host. A
  device address works only with that device's client certificate (mTLS stays inside the
  tunnel), a bootstrap slot reaches only the enrollment routes and only with its own token,
  an admin peer only the console. The console stays public unless `LIMDM_WG_CONSOLE_ONLY=true`;
  it knows no host exemption (a request from the hub address, e.g. a proxy upstream there,
  is outside the tunnel). Admin peers, recognised by the socket alone, skip the console's
  allowed and blocked networks whatever their role only with the opt in; without it the lists
  apply to them too (an allow list names the pool to let them in). The opt in needs the console listener
  reached directly through the tunnel: on the hub address or all addresses, no reverse proxy
  (`LIMDM_TRUSTED_PROXIES` is refused with it). The agent listener still lets the host reach
  it through the hub address (a server that manages itself; mTLS applies, TLS ends there), but
  never the enrollment routes, and logs the first such request: never point a proxy at the hub
  address. With the hub the agent listener reads no PROXY header, and PROXY sources or trusted
  proxies overlapping the pool are refused (start and Settings). The pool must lie in one RFC 1918 range and overlap
  no network of another host interface (refused at start).
- nftables: the hub keeps its own table `inet limdm_wg` and touches no other. Input from the
  hub interface reaches only the agent port of the hub address (admin peers also the console
  ports); nothing is forwarded to or from it; the host opens no connection into the tunnel
  (output only established); no other interface may send pool addresses or reach the agent
  port. Every sync (once a minute and at each change) reloads the table atomically and checks
  interface, address, key and peers in the kernel; every 10 seconds a missing table is loaded
  again. Revocations never fail open: a revoked peer stops counting at once and leaves the
  interface even when the link or filter step fails. The interface is never left open
  without a filter: when the table is gone and cannot be loaded, every peer is taken off the
  interface (the link stays) until a load succeeds. firewalld and ufw keep their own rules:
  open only the UDP port publicly and on the hub interface only the agent port (plus the
  console ports with `LIMDM_WG_CONSOLE_ONLY`), never a trusted zone or allow all for the
  interface, so the host firewall stays a second layer
  ([firewalld and ufw](https://docs.limdm.com/wireguard/troubleshooting/#firewalld-and-ufw)).
- Agent side: the tunnel `limdm0` is set up by the agent through the kernel module and marked
  unmanaged for NetworkManager (conf.d drop in), so NetworkManager and the desktop leave it
  alone by default; when another NetworkManager configuration or a runtime `nmcli` override
  manages `limdm0` anyway, the agent reports a device event. On every device with a tunnel
  `limdm0` sets the firewall mark `0x1092` and the rule `to <hub address> lookup main`
  (preference 43) keeps the hub address on `limdm0` ahead of other VPNs' tables; only the hub
  /32 is routed into `limdm0`, other traffic of the device keeps its routes. When the
  endpoint's route is a catch all route of a full tunnel VPN (OpenVPN `redirect-gateway` or
  `def1`, FortiClient, openfortivpn, openconnect and AnyConnect full tunnel, route based
  NetworkManager VPNs including NetworkManager WireGuard) and the endpoint is public, the rule
  `fwmark 0x1092 lookup 4242` (preference 42) sends the encrypted UDP through table 4242, one
  route to the endpoint via the physical uplink. Preferences 42 and 43, table 4242 and the
  mark are reserved on such devices. A VPN route that targets the endpoint specifically is
  respected, and when the bypass gets no handshake within 3 minutes the agent falls back to
  normal routing (device event). `"wg_bypass": false` in /etc/limdm/agent.json turns the
  bypass off on a device (rule 43 and the drop in stay). Policy based IPsec (strongSwan,
  libreswan xfrm policies) is not bypassed; a passthrough policy for UDP to the endpoint
  helps only without a virtual IP. Trade off: with the bypass the local network sees the hub
  endpoint and the timing of the tunnel, the content stays encrypted. A VPN kill switch that
  drops UDP outside its tunnel (Mullvad, for example) drops the bypassed packets: the agent
  falls back through the VPN, with an outage of a few minutes after each network change and
  every 24 hours, unless the kill switch has an exception for UDP to the address and port of
  `LIMDM_WG_ENDPOINT`. A kill switch made of routes may not stop the bypass. A removed rule,
  mark or drop in is restored at the next check and reported as a device event; the table
  4242 route is restored without an event. These are device events, not tamper audit
  entries: root on the device can suppress them. The rules carry `protocol kernel`, which
  systemd-networkd does not remove as foreign. The agent leaves
  `net.ipv4.conf.all.src_valid_mark=1` set after the tunnel is removed
  ([other VPNs](https://docs.limdm.com/wireguard/troubleshooting/#other-vpns)).
- Break glass: on the host (over SSH), `limdm-server wg-admin add LOGIN` prints console access
  shown once, for an enabled account in an enabled tenant.
- Keys: devices and admin peers make or get their private key once (devices keep theirs, the
  server stores only public keys). The hub's private key is wg-hub.key in the CA directory:
  back it up with the CA (with backups configured, a change triggers a backup), give every
  instance the same file. It
  cannot be rotated by push: a lost or changed hub key means every device enrolls again.
- Rollout: turning the hub on cuts off every device without a tunnel at once, and so does
  turning it off or moving its pool or port (the server refuses to start then unless
  `LIMDM_WG_FORCE=true`, which is refused where nothing needs it). Switch the offline lock off
  for the change, enable the hub, then run the bundle installer on the enrolled devices: the
  agent takes a bundle without a console release only when its CA fingerprint is the pinned
  /etc/limdm/ca.crt and the device has no tunnel yet; retire the old records afterwards. A
  used enrollment slot answers only the enrollment it made (same WireGuard and certificate
  public key) for 10 minutes. Slots of revoked tokens count toward the tenant quota during
  their quarantine; with several tenants and no `LIMDM_WG_TENANT_QUOTA` each holds at most
  1000 addresses. Under outbound deny the agent opens UDP to the bundle endpoint and TCP to the
  hub agent port only for the enrollment (/etc/limdm/enroll-egress.json), closed by its next
  firewall sync, at the latest after one hour. Agent 0.45 changes the routing of every device with a
  tunnel: raise the release hold and try it on one device per distribution and VPN client
  first ([Upgrades](https://docs.limdm.com/operations/upgrades/#agent-045)). In a cluster an instance with the hub refuses to start next to
  a live one without it, and one without the hub stops its agent API (503), with
  `console_only` also its console (403), once the hub is on; instances refuse settings that differ from the running ones.
