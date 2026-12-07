# Changelog

All notable changes, newest first. Versions follow [Semantic Versioning](https://semver.org).
Dates are release tag dates. **Breaking** marks changes that need action from operators or
change behavior they rely on.

## Unreleased

Add the policy library: signed bundles of reviewed policies and blueprint packs from `MalteKiefer/limdm-policies`, imported through the normal save path and updated on request.

### Added
- API contract (`internal/api/policies.go`): policy bundle format (`version`, `generated`, `policies`, `packs`), policies with per language `name` and `description` (`en` required), `refs`, `tags`, `min_server` and `payload`, packs with `policies` and a blueprint `tree` over policy IDs. IDs match `^[a-z0-9][a-z0-9._-]{0,63}$`. Lint (every payload through the library item validation, unique IDs, packs over known policies only, valid trees, texts) and verification of a release (`"limdm policies v1\n"` plus SHA256SUMS, Ed25519), bundles up to 8 MiB and payloads up to 256 KiB.
- Database: `policy_bundles` (version, SHA-256, sums, signature, the signed bundle bytes, source `github` or `upload`), `upstream_id`, `upstream_version` and `upstream_hash` on `library_items` and `blueprints`, unique per tenant.
- Server: the policy library bundle is fetched every hour from the latest release of `LIMDM_POLICY_REPO` (default `MalteKiefer/limdm-policies`, leader only in a cluster) and can be uploaded (`POST /api/v1/policy-library/bundle`, global administrators). Settings section `policy_library` (`policy_fetch`, default on) switches the fetch off. Audited as `policy.bundle`.
- Server: `GET /api/v1/policy-library` lists the latest bundle with the status of each policy and pack in the caller's tenant (`available`, `pending`, `imported`, `update`, `forked`, `needs_newer_server`).
- Server: `POST /api/v1/policy-library/import` imports policies and packs into the caller's tenant through the normal save path (validation, signature, versions, audit, four eyes). Root effective items become approval requests; a pack's blueprint is stored once all its items exist, reusing items imported before. Global administrators import shared entries in the all tenants view. Audited as `policy.import`.
- Server: `GET /api/v1/policy-library/{items,blueprints}/{id}/diff` and `POST .../update` show and take the latest library version of an imported item or pack blueprint; a row changed locally (forked) is overwritten only with `confirm_forked`. Audited as `policy.update`.
- CLI: `limdm-server policies lint [-previous BUNDLE] DIR`, `policies bundle DIR VERSION OUTDIR`, `policies sign -key FILE|-key-env VAR|-pkcs11 LABEL SHA256SUMS` and `policies verify [-key HEX] BUNDLE SHA256SUMS SIG` for the policy repository and operators.
- OpenAPI: policy library operations and the `policy_library` settings section.
- Console: configuration tab "Policy library" with the bundle (version, source, fetch time, repository, warnings when the key is missing or fetching is off), filters by type, framework (CIS, BSI, ISO 27001), status and text, and the policies and packs with localized names, references and status. Hidden for device scoped accounts.
- Console: policy detail with description, references, the payload and its effect on devices, and import (shared for all tenants in the all tenants view); the result per entry links the created item or blueprint, the approval in the inbox, or says to import a pack again after the approval. Pack detail with the included policies, their status and the blueprint map, imported as a blueprint.
- Console: library items and blueprints imported from the library show the imported version, an available update and local changes, the diff against the library version and "Apply update", which asks before it overwrites local changes.
- Console: global administrators upload an offline bundle (bundle, SHA256SUMS, signature) in the policy library tab; the agents settings switch the hourly fetch (`policy_fetch`).
- E2E: the test server gets a test policy key; a spec uploads signed bundles, imports a policy and applies its update.

### Security
- Server: policy bundles are signed with a policy key of their own (`PolicyPubKey`, `LIMDM_POLICY_PUBLIC_KEY`), not the release key. Without a key every fetch and upload is refused. Only a higher bundle version than the stored ones is accepted, so an older signed bundle cannot be replayed. The signed bundle bytes are kept and verified again at every read, so a row written to the database alone offers nothing for import.
- Server: a bundle changes nothing by itself. Every import and update is an admin save with the usual validation, command key signature, version history, audit entry and four eyes rules; library routes refuse device scoped callers.

## 0.49.1 (2026-12-07)

Fixes from a source review of 0.49.0: secret params, the audit chain, device lock, SSO confirmations, store lock attribution, user Flatpak remotes, root shells, installer edits and scoped reads.

### Upgrade notes
- **Breaking:** enrollment tokens are bound to the session key. Tokens created before this release are refused: create new enrollment tokens after the upgrade (they last at most 30 days anyway). Tokens stop working once a session key rotation ends and the old key is dropped.
- The first incremental audit verification after the upgrade rescans the whole chain once, because existing checkpoints carry no MAC. The audit page shows "not verified" until the next full verification. The first start records `audit.head`.

### Security
- Server: an enrollment token row carries an HMAC of its hash under the session key (`enroll_tokens.mac`). Whoever can only write to the database can no longer add a token, enroll a device of their own and target it with a catalog to fetch secret params.
- Server: the end of the audit chain is signed. `audit_head` keeps the newest entry's id and hash with an HMAC under the audit chain key and moves with every entry, so deleting the newest entries with database rights breaks verification. The incremental checkpoint and the stored full verification result are signed too; an unsigned checkpoint is ignored and a changed result no longer hides a break.
- Server: a remote shell opened with root rights ends within a minute once the account loses the admin role or AllowRoot is turned off.
- Server: `GET /api/v1/library-items`, `/library-items/{id}`, `/blueprints` and `/blueprints/{id}` answer 403 for device scoped accounts and tokens, like the `/api/v1/config` reads since 0.42.0. For those accounts the global search no longer lists library items and blueprints.
- Server: an installer edit takes the app out of the catalogs its entries leave out, as the approval shows, instead of keeping them with the new definition. The request binds those removals (`removed`) and lists entries in catalogs the requester cannot edit as kept. An approval whose app sits in a catalog the request does not list is refused.
- Agent: device lock ends a text console session in which the person starts a compositor without a display (headless or virtual backend, no DRM device) instead of counting it as graphical.
- Agent: on sessions without logind's Desktop property, a session counts as locked by its desktop only while gnome-shell or kwin_wayland drives the display in that session; the user's own `XDG_CURRENT_DESKTOP` and LockedHint no longer stop the agent's locker.
- Agent: an SSO confirmation counts only for the email it was made for. After a remap of an account, also one made while the login item is off or while a confirmation runs, the previous holder's local password no longer works. Confirmations stored before this release keep counting.
- Agent: the store lock audit takes the user of a package transaction only from journal lines of sudo itself (`_UID=0`, `_COMM=sudo`), not from lines a user writes with `logger -t sudo`.
- Agent: with the stores read only or only managed remotes allowed, a remote in a user's installation that has a managed remote's name but another repository or no signature check is deleted (event `deleted_forged_flatpak_remote`), and its apps are removed.

## 0.49.0 (2026-12-06)

Add software stepper, custom installs (uploaded packages and scripts), install hooks, params and secret params, reboots from hooks, the software manager role and the per tenant single admin risk opt out.

### Added
- API contract (`internal/api/software.go`): source kinds `upload` and `script`, package names per family (debian, fedora, suse, arch, alpine, void), hooks (check, pre, install, post, uninstall), params as `PARAM_<NAME>`, secret param references, the `allow_reboot` flag, installer draft, preview, chunked upload and single admin risk shapes, the role `software`. Upload kind `xbps`. Inventory facts `image_based`, `init` and `libc`.
- Database: upload metadata (families, arch, parsed metadata, shared), chunked upload sessions, hook failures per device, app and phase, sealed secret params, the single admin risk columns of tenants; migration 17 allows the role `software` for console accounts, local accounts and API tokens.
- OpenAPI: installer, preview, chunked upload, secret status and single admin risk operations; role enums with `software`.
- Server: validation of every 0.49 source field (kinds, package names per family, uploads with arch and families, hook bodies with an interpreter line and at least one command after it, timeouts, the 60 minute budget per app, a 15 minute cap in every phase for hooks with the package manager flag, params and secrets with reserved `LIMDM_` and `PARAM_` names, unique across both). The musl architecture is spelled `<arch>-musl` everywhere and compared against the device's C library.
- Server: `POST /api/v1/software/installers`, `PUT /api/v1/software/installers/{id}` and `POST /api/v1/software/installers/preview` save an app with its catalog entries in one go, or file one approval (`software.install`) that binds app, entries and the SHA-256 of the signed app. The draft takes the app as the console sends it (icon, shared, tenant for global admins only; a tenant session never sets another tenant), and a global admin's draft for a shared catalog creates a shared app. Audit details of installer and catalog saves start with the app's SHA-256, entries and secret versions, so truncation never drops the hash.
- Server: the installer preview runs in a transaction that always rolls back and names the first invalid step, the family matrix with reasons, target counts, targets without allow scripts, agents too old and lint hints. Targets count only the devices that get the app; the families count the fleet's devices (also for a draft without entries), and one old agent no longer marks its whole family as not offered.
- Server: chunked uploads (`/api/v1/packages/uploads`): sessions with a declared size reserved against the quota, at most three open per tenant, chunks of 16 MiB in order with resume, a spool directory (0700, files 0600, `LIMDM_SPOOL_DIR`) with a free space check, sessions older than a day dropped. A chunk is read outside the transaction, a body longer than its range is refused and a parallel write of the same range answers 409. Complete hashes exactly the declared size, decides the kind from its content and reads rpm, apk and gzip deb metadata (pure Go, bounded also in decompressed size, fuzz tested). Refusals carry a `code` (`windows`, `macos`, `unknown`, `no_name`, `agent_conflict`, `gzip_not_apk`, `not_utf8`). Uploads by a software manager are approved by another software manager or an admin.
- Server: secret params sealed with the session key, written only by an installer save, resealed on session key rotation (pending installer approvals too, and cleared from an approval on reject, expiry and apply); `GET /api/v1/software/apps/{id}/secrets` shows names, versions and who set them; agents fetch values with `POST /api/v1/catalog/secrets` (mTLS) for an app of their catalog while they report allow scripts, each fetch audited without values.
- Server: the software manager role: access levels `software` and `software_read`, token scope `software` (tokens scoped to `admin` or `audit` keep their software access), approvals of catalog, software and upload requests of others in its tenant only. A software manager without a tenant acts only in the default tenant; shared catalogs and shared apps are global admin only. Apps with a vendor repository saved by a software manager always need approval, also with four eyes off (admins keep the four eyes setting). Lowering or removing a Required entry of a root risk app that uninstalls needs approval, deleting such a catalog or app answers 403 ("An admin removes this"), and stripping root risk from a stored root risk app needs approval too.
- Server: `GET` and `PUT /api/v1/tenants/{id}/single-admin-risk`; only global admins switch it, with a reason, never with an API token. Single admin applies audit the SHA-256 of every root risk app; API tokens do not count as a second admin.
- Server: hook failures per device, app and phase from the agent's app states. Every hook run is audited as `catalog.hook_run` (device, app, phase, body SHA-256, exit code; no output) in the device's tenant, only for apps of that tenant or shared apps. Plain param values of 8 or more characters are removed from hook output, hook failures and install errors (requests and the device inventory).
- Agent: custom installs and hooks. Apps that run code as root come only from a catalog signed with the pinned command key and a sequence number, never from a user's section, and run only with `allow_scripts`. Order check, pre, install, post; success counts only after post, failures count per app and phase (3 tries). Each hook runs from a fresh 0700 directory under `/var/lib/limdm/work` with an allowlisted environment (built in `LIMDM_` variables, params and secret params as `PARAM_<NAME>`, the agent's proxy); with systemd in a transient unit, on OpenRC and runit its process group is killed after every exit. Only the install script and hooks with `pkg_manager` get a package run token of their own, under the package lock. Secret params are fetched per run over mTLS, checked against the signed version and removed from the output. The uninstall hook runs from the copy stored at the install; a Required app that leaves the catalog is removed. A hook reboot needs `allow_reboot` and is planned with notice and deferral, at most once a day. The inventory reports `image_based`, `init` and `libc`; image based devices install Flatpak sources only. Package names per family (`packages`) replace the legacy fallback when set.
- Agent, uploaded packages: Void Linux `.xbps` uploads install through a temporary local repository under their own pkgver and architecture. Before every install of an uploaded deb, rpm, apk, pacman or xbps package the agent reads the package's metadata with the native tools (`dpkg-deb`, `rpm -qp`, `bsdtar` for `.PKGINFO`, the apk control segment, `xbps-rindex`) and refuses a wrong architecture or C library (glibc or musl), a source rpm, an invalid name, and any package that is, conflicts with, breaks, replaces, obsoletes or provides `limdm-agent` (or replaces a package the system needs). A deb install refreshes stale package lists first.
- Agent: on dnf systems the agent lists itself in `/etc/dnf/protected.d/limdm.conf` while its removal is not released, so dnf refuses any transaction that would remove it.
- Console: "Add software" stepper on `/config/software/new` with one search box ("Search Flathub", "for example Zoom") and five cards ("Or choose where it comes from"); 4 steps for Flathub and distribution packages, 6 for vendor source, upload and custom script. The step bar shows only "What" until a card is chosen, choosing a card keeps the URL in step, Next says why a step is not done, finished steps are clickable, a `?step=` link at load lands on the first invalid step, and leaving with unsaved input asks first, also through router navigation. Apps with scripts or uploads open in the stepper; other apps get "Advanced: run scripts". Users without write access see it read only, without its buttons; shared catalogs and shared apps are editable only for admins, catalogs of other tenants not for a global software manager.
- Console: an app already in the library shows first in the Flathub search ("{name} is already in your library." with "Change who gets it", which opens the stepper on the targets step). An ID that exists already shows at the ID field of the source step, with "Open the existing app". An ID taken by an app of another tenant shows at the ID field too, the conflict banner and its link clear when the ID changes, and the review column reads "Devices in fleet".
- Console: chunked upload with progress for several files at once; a broken upload resumes when the same file is picked again, with a resume hint only after a network error or an aborted upload. Refusals are translated from their code. The server's kind, families, arch and package metadata show as a matrix to confirm; the source step shows the fleet's families, rows only for families with devices and the others under "Show all families", with a package name example ("for example Debian: firefox-esr").
- Console: extra instructions (check, pre, post, uninstall) with `#!/bin/sh` prefilled, load from file, time limit and the package manager flag; a script with only the interpreter line is an error at its field; variables shown as `"$PARAM_NAME"`; secret variables write only (masked input, never shown after save, status with version, who and when); the reboot option; lint hints from the preview; one plain words help line for Flatpak ID, exit code and interpreter; German step names "Zusätzliche Anweisungen" and "Quelle".
- Console: the review step sums up targets, the family matrix, devices without script permission or with an old agent, and the scripts collapsed with line count and SHA-256. Its sentence names the devices that get the app ("after approval" when one is needed, "No device is reached yet." when none) and is announced to screen readers; preview errors show with a Change link, and Save waits until the preview of the current draft answers without errors. "Submit for approval" ends on a page that names the approval: "It appears under Apps once approved."
- Console: approvals of software changes show the app as plain text against the last approved version, every script expanded with its SHA-256, params, secret versions and catalog entries; software installs with scripts rank as high risk in the inbox with their own action label, and the banner says that software with scripts or uploaded files always needs a second admin.
- Console: the role software manager in users, API tokens, group mappings and help; software managers see and edit the software pages of their tenant, open on the Software tab and see only the tabs they can read.
- Console: tenant setting "Accept single admin risk" (global admins, reason required) and a banner on the software pages while it is on.
- Console: file pickers show a focus ring, choosing an app and removing uploads, hooks and variables have accessible names, field errors show at the field, "device" everywhere in the stepper, root banner "Paste only scripts you have read and understood.", a "New catalog" link when there is no catalog. E2e tests for the Flathub path into the shared Standard catalog of a fresh install and for previewing an existing script app.
- Docs: admin guide for the Add software stepper (4 or 6 steps, console and agent texts quoted exactly), custom installs per distribution with the accepted upload kinds and the PKGBUILD path, hooks (version aware check scripts), variables and secret variables, hook reboots, init systems, SELinux and troubleshooting; the software manager role (no shared catalogs) and the single admin risk opt out. SECURITY.md covers the 0.49 controls and their known limits.

### Changed
- **Breaking** for API clients: apps with uploads, scripts or any hook need a second person in every mode, also with four eyes off; adding them to a catalog or changing their mode or the catalog's reach too. They cannot be offered on request or go to catalogs with user or group targets.
- Agents before 0.49 no longer get apps that use a 0.49 source field (their signature would not verify there).
- Recurring script params refuse names starting with `LIMDM_` or `PARAM_`.
- Uploads of a single request go through the spool directory instead of the system temp directory and are checked like chunked uploads (kind, agent named packages, families, arch, metadata).
- The Flathub search returns apps already in the library (marked `in_catalog`, first) instead of hiding them.
- Permission checks no longer compare role ranks: a role covers another only explicitly, so the software manager and the helpdesk never act for each other.
- Deleting an upload refuses while a catalog app names it.
- Agent: packages the system needs now also include musl, busybox, apk-tools, alpine-base, zypper, libzypp, shim, systemd-sysv, init, base-files, libc-bin, filesystem, base, the openSUSE kernels (`kernel-default*`, `kernel-longterm*`), `linux-image-*` and grub2; the agent neither removes them nor installs an upload that is, conflicts with or replaces one.
- Agent: an apk upload's `depend = !name` (a conflict) counts as a removal of name, so `!limdm-agent` is refused; xbps relation patterns such as `glibc-[0-9]*` name glibc; uploads declared `x86_64-musl` fit Alpine devices; on 32 bit x86 the package architecture is i686 and on 32 bit ARM the kernel's (armv7l, armv6l).
- Agent: the store lock guards also accept a run's own token while it lasts (`/run/limdm/pkg-run.d`). An unknown upload kind never counts as fitting or installed.
- Agent, uploaded packages: after the install the agent checks that its own package and binary are unchanged (tamper event otherwise), restores the package manager guards and restores SELinux labels of the package's files where pacman, apk or xbps leave them unset. A package manager lock held past its wait (apt `DPkg::Lock::Timeout`, pacman, zypper, apk, xbps) is retried on the next check in and no longer counts as a failed attempt.
- Agent, hooks: only hooks with `pkg_manager` take the package lock and get a package run token, the install script of a custom script app too. Hook output is written to the run directory on tmpfs (`/run/limdm/hooks/<run>`); stale run and work directories are removed at start while no hook unit runs; redaction also masks a secret cut at the start of the kept tail. On OpenRC and runit each hook runs in a cgroup v2 group of its own that is killed after exit (process group as fallback); survivors fail the run. Transient hook units stop within 10 seconds (`TimeoutStopSec`).
- Agent, hooks: a run that cannot start (secret fetch, download, a hook unit of the app still running after a restart, a held package lock) is retried on the next check in without counting as a failed try; a package the device refuses counts as final at once, also for blueprint uploads. The uninstall of an app whose secret params the server no longer serves (the app left the device's catalog, or its secrets were deleted or rotated) skips its uninstall script, removes the packages and reports one event ("its uninstall script was skipped: the secret params of this app are not available"); an app no longer assigned whose uninstall script failed three times is forgotten with a final event.
- Agent, uploads of an app: the package must have its declared name; the names the package files had decide the removal and the installed state (all packages still installed). An upload without a name and without an uninstall script is not reported as removed. On Void the uploads fit by the xbps architecture with its C library (`x86_64-musl`); `libc` comes from the loader of `/bin/sh`.
- Agent: a self update on OpenRC and runit waits while hooks run. Hook reboots say which app they finish ("to finish installing"), are recorded only once scheduled, keep a declared `reboot_max_defers` of 0, and ignored reboot requests leave an event. Flatpak bundle uploads install with `--reinstall` under the Flatpak lock, uploaded files get their SELinux label, and package uploads on image based systems are skipped with a clear error.
- Console: the software page opens on Apps; the Packages tab is called Files; the "From Flathub" dialog is gone (the stepper searches Flathub); remotes and store settings show only to global admins and auditors. Approval texts for software changes are reworded, the mode notes per option are gone (the info box says it once), and deleting a catalog names the uninstall of Required apps with an uninstall hook.

### Security
- Root risk apps (an upload, a custom script or any hook) always need a second admin, also with four eyes off; a tenant with one admin needs a global admin. The approval binds the app, its catalog entries and the SHA-256 of the signed app.
- A global admin can accept the single admin risk for one tenant: off by default, reason required, audited as `tenant.single_admin_risk`, every apply audited as `catalog.single_admin_apply`, shown as a banner. It never covers a software manager. SECURITY.md lists it as a deliberate deviation from ISO 27001 A.5.3.
- Unsigned `.apk` and openSUSE `.rpm` uploads are installed for that one file only, after the SHA-256 pin from the signed catalog and a second admin's approval.
- Hooks get variables only as `PARAM_<NAME>`, an allowlisted environment, no package manager token by default and no surviving child processes. Secret params are sealed, write only and fetched per run over mTLS.
- Software managers stay in their tenant: a global software manager acts in the default tenant only, and shared catalogs and shared apps, which reach every tenant, are global admin only.
- Only global admins switch the tenant view: a global software manager, helpdesk or auditor account gets 403 from `POST /api/v1/tenants/switch`, and a session that names a tenant without being a global admin (switched before a demotion) acts globally again, so the default tenant limit of a global software manager also holds for switched sessions.
- A software manager no longer decides a request about a shared catalog, shared app or shared upload (as filed or as stored now); an admin does. A global software manager lists and opens only requests of the default tenant.
- An approved shared catalog change applies again (it was refused at approval because the requester's role was missing); it applies with the requester's current role, so a requester demoted meanwhile is refused.
- The installer preview answers a tenant, sharing or ID refusal without device counts and without the secret status of the app named.
- The installer preview checks the tenant and sharing of a draft before its fields, so a draft with an invalid field no longer counts devices or shows secret status of another tenant; a global software manager's preview reads the default tenant only. Its error texts follow the console language.
- A global software manager deciding a request of another tenant gets 404 (not found) instead of a refusal that confirms the request exists.
- Hook bodies with only comments and blank lines after the interpreter line are refused like empty ones (server and console): an empty check exits 0 and would mark the app installed.

## 0.48.0 (2026-12-06)

The add device page sets the installer options with checkboxes.

### Added
- Console, add device: checkboxes for the installer options (allow scripts, allow remote shell, keep the enrollment bundle). The checked options go into the install command as `LIMDM_ALLOW_SCRIPTS`, `LIMDM_ALLOW_REMOTE_SHELL` and `LIMDM_KEEP_BUNDLE` through `sudo --preserve-env`, and into the shown enroll.conf.

## 0.47.0 (2026-12-06)

Backup and restore become dependable for disaster recovery: archives of older releases restore, outbound jobs pause after every restore, backup settings need four eyes approval. The store lock now also covers firmware and package managers, and installs outside LiMDM are reported.

### Upgrade notes
- Every server instance must run this release before it starts against a restored database. A restore marks the database so that 0.46 and older refuse to start on it; a restore made with 0.46 or older does not pause the outbound jobs. `backup pause` sets the mark too, and the resume of the outbound jobs removes it. An instance still on a 0.46 package is upgraded with `LIMDM_SKIP_UPGRADE_BACKUP=1` while the mark is set: its backup before the upgrade runs the old binary. While 0.46 and this release run side by side, a 0.46 instance may run one extra key rotation backup.
- After every restore, outbound jobs stay paused until a global admin resumes them: `backup create` exits 1 and the package upgrade makes no backup meanwhile (audited as `backup.skip_upgrade`). A point in time copy is not paused by itself: run `limdm-server backup pause` before its first start.
- Restore scripts: `-force` no longer covers a wrong session key (`-ignore-session-key`), a running instance needs `-ignore-instances`, a renamed archive `-accept-name`, syslog copies for `-replay` need `-replay-unverified`. Run the commands as `sudo -u limdm limdm-server backup -env /etc/limdm-server/server.env ...`. `verify` exits 1 when the signer is not pinned. `restore-test` and `restore -from` run only on a host with the server's keys; `restore-test` also needs every session key of the archive (or `-ignore-session-key`). `-ca` and `LIMDM_CA_DIR` must be absolute paths.
- API clients: backup runs, schedule runs and verify answer 202 with `{id, status}`; recipient and target saves can answer 202 with `approval_id`; `PUT /api/v1/backup` needs `recipients`, `time_zone` and `keep` together (422 otherwise). While outbound jobs are paused, manual runs and tests answer 409.
- Backup targets: SFTP targets on loopback or link local addresses (an rclone `serve sftp` on the server itself) are refused. A stored S3 or B2 target with an invalid bucket name keeps running, but every save of the backup settings is refused until it is fixed.
- Monitoring: the backup timestamps are always present now (0 while nothing succeeded). Alerts built on `absent()` no longer fire on a fresh server, and a `> 26h` rule fires at once until the first success; alert per schedule with a limit that fits its interval ([Upgrades](https://docs.limdm.com/operations/upgrades/#restore-flags)).

### Security
- New backup recipients and new or changed backup targets need four eyes approval when four eyes is on (approval action `backup.config`). They are audited with recipient fingerprints and target destinations (removals too), and every enabled global channel gets a critical notice, whatever events it chose; so does the loss of the last active schedule, off-site target or locked target. `LIMDM_BACKUP_RECIPIENTS` in server.env optionally pins the recipients; the console and API cannot change them then.
- After a restore, backups to targets, log archive uploads and pruning, reports, notifications, webhooks and syslog forwarding stay paused until a global admin resumes them (console banner, `POST /api/v1/backup/resume-outbound` or `limdm-server backup resume`, audited as `backup.resume_outbound`). Manual runs, report **Run now**, the **Test** buttons of channels and targets and package changes on an S3 store answer 409 meanwhile. Notices raised during the pause are discarded; the resume sends one critical notice with the backup configuration changes since the pause. `limdm-server backup pause` pauses a point in time copy or a drill host before its first start. `GET /api/v1/backup/state` shows the pause. A restored server writes its log objects under its own name part (`logs/r<id>/t<tenant>/...`) and never overwrites the objects of the installation it was restored from; existing names stay unchanged.
- Backups no longer write CA keys or table data unencrypted to the temporary directory. The restore test, the only command that stages decrypted files, uses `/var/lib/limdm-server/tmp` next to the CA directory whatever `TMPDIR` says. A symlinked key file in the CA directory fails the backup instead of being left out.
- A server whose CA directory has no device CA no longer creates new keys against the database of an existing installation (recorded key fingerprints or enrolled devices). It refuses to start and points to restoring the CA directory.

### Changed
- **Breaking** `limdm-server backup restore`: `-force` only allows a database or CA directory that is not empty. A `LIMDM_SESSION_KEY` that lacks a session key of the archive (also the old key of an archive made during a reseal) needs the new `-ignore-session-key` (before, `-force` accepted it with a warning). Restore scripts that relied on `-force` for both need the second flag ([Restore](https://docs.limdm.com/operations/backup/restore/)).
- **Breaking** `backup verify` exits with an error when the signer is not pinned (pass `-command-key`, or use `-from` on the server that made it), and audits `backup.verify_unpinned`.
- **Breaking** `backup restore` and `verify` refuse an archive whose signed name differs from its file name (`-accept-name` for an archive you renamed yourself). With `-from` and in `restore-test`, the archive's SHA-256 must match the recorded one.
- **Breaking** `backup restore -replay` applies only entries that continue the backup's audit chain (JSON Lines export). Syslog copies and unverified entries need `-replay-unverified`.
- **Breaking** (API): `POST /api/v1/backup/run`, the schedule run and verify answer 202 with `{id, status}`; verify no longer answers 204. Saving recipients or targets can answer 202 with `approval_id`. `PUT /api/v1/backup` needs `recipients`, `time_zone` and `keep` in every body (422 naming the missing field). `POST /api/v1/backup/resume-outbound` answers 409 when nothing is paused, a backup run 503 when the pause state cannot be read.
- **Breaking** Backup targets: SFTP targets are dialled like the other targets and may no longer point to loopback or link local addresses. S3 bucket names are validated (3 to 63 lowercase letters, digits, dots, hyphens), a bucket with dots needs path style, B2 bucket names have 6 to 50 letters, digits or hyphens. A local target inside the CA, release or package directory is refused when it is saved and when it runs, also through a symbolic link. A read only target directory names the systemd ReadWritePaths drop in.
- **Breaking**: with the store lock on, the new level 1 check `store.sudo` fails on every device where a local user outside LiMDM's admin management is in `wheel` or `sudo` (Fedora and Ubuntu put the first user there), so those devices turn non compliant after the upgrade. Remove the rights, manage the admins through LiMDM, or add an exception for `store.sudo` until the accounts are cleaned up.
- Console, Backup: a run in progress shows as running in the history, **Back up now** and **Run now** of a schedule stay disabled meanwhile, **Back up now** also without recipients, and the history refreshes until the run ends. A row still running after the 6 hour run limit counts as cut off (failed) and no longer blocks the buttons. Status and reason are shown in the console language. **Verify** shows its progress per archive until the result is in the history; **Run now** of a schedule confirms the start.
- Console, Backup: the target form refuses what the server refuses (absolute local paths, S3 endpoint without path (a trailing slash is fine), WebDAV URL without query, region and access key for S3, S3 and B2 bucket names, B2 region, prefix, lock days 1 to 3650), keeps the kind of an existing target, and asks for the secret again when the endpoint, host, port, account or host key changed. The schedule form checks the interval offset against the interval.
- Console: Settings sections and palette entries a user cannot open are hidden; a deep link to such a section says that the account cannot open it, instead of opening another one. The Home backup card shows the last finished run to global admins and auditors outside tenant views.
- German server texts say "Sicherung" like the console.
- `limdm-server keys finish session` names the retained backup archives that still need an old session key, says to keep every old key offline until the last of them expires, and to run `limdm-server backup create -reason "key rotation"`.
- Packaging: the service and the backup before an upgrade stage temporary files in `/var/lib/limdm-server/tmp` (`TMPDIR`) instead of `/tmp`. The server removes leftovers older than 24 hours at start and every hour, also in `/var/lib/limdm-server/tmp`. The backup before an upgrade is skipped when `/var/lib/limdm-server` does not exist.
- The server logs a warning and writes the audit entry `wg.endpoint_change` (old and new endpoint) when `LIMDM_WG_ENDPOINT` changes while devices have a tunnel. On a restored host the WireGuard start error asks for the `LIMDM_WG_*` values of the backup's host instead of `LIMDM_WG_FORCE`.
- `limdm-server backup resume`, `keys rotate` and `keys finish` refuse a database whose restore did not finish. The start refusal names `backup restore -force` with the same flags.
- `restore-test` opens every sealed value of the restored database, not only the OIDC secret.
- `backup verify` and `restore-test` say when the session key was not checked because the server environment is missing (`-env`).
- Storage requests that are not idempotent (S3 multipart start and completion, WebDAV MOVE) are repeated only after 423, 429 or 503, or when the result can be checked. 423 Locked is retried.
- Destination lines in audit entries and alerts name `path_style` and the WebDAV user.
- The store lock's help text in the console names the guards and the fwupd denial. With the lock on, the `firmware.updates` check tells that IT installs firmware (an IT script runs `fwupdmgr update` as root).
- Store lock limits: the dnf5 guard needs `libdnf5-plugin-actions` with `raise_error` (dnf5 5.2); without it dnf5 is detection only. zypper and xbps are detection only (zypper's commit hooks cannot abort a transaction, xbps has none); on Void, detection needs socklog (`/var/log/socklog/xbps`). Neither guarded nor detected: `sudo snap install`, system Flatpak installs from an added remote, apk on Alpine, and installs in user space (toolbox and distrobox containers, AppImage, user Flatpak outside the catalog filter, binaries in the home directory). The guards are skipped with one flag (`dnf --noplugins`, `dnf5 --no-plugins`, `apt -o DPkg::Pre-Invoke::=`, `pacman --hookdir`); detection still sees those transactions. The support shell from the console is bound by the lock like any root shell: IT installs through the catalog or IT scripts there. On Mint, the actions of mintinstall and mintupdate are not verified on a device yet.
- Package history scans run only while the store lock is on, and dnf history queries run without dnf's plugins.

### Added
- Console: after a restore, global admins see a banner on every page: backups to targets, log archive uploads and pruning, reports, notifications, webhooks and syslog forwarding are paused until **Resume outbound jobs** (audited). The banner reads `GET /api/v1/backup/state`, refreshes every 30 seconds while paused and at once when someone resumes, resumes with `POST /api/v1/backup/resume-outbound`, keeps the keyboard focus on the page, and says so when the state cannot be read instead of hiding.
- Console, Backup: recipients pinned with `LIMDM_BACKUP_RECIPIENTS` are shown read only. Recipient and target changes that wait for four eyes say so instead of reporting a save; the inbox names the request kind `backup.config`, rates it as high risk and lists the changes instead of the raw configuration. The channel event labels say that global channels always get **Backup recipients or targets changed** and that **Backup failed** includes an overdue schedule.
- Console, Backup: the active command key for `restore -command-key` is shown, and **Restore** in the history shows name, SHA-256 and signing key of an archive with the restore command to copy (`sudo -u limdm limdm-server backup -env /etc/limdm-server/server.env restore ...`) and a link to the restore guide. A note says that backups and restores cover every tenant.
- Help glossary: backup archive, age recipient, restore test, outbound pause.
- Server texts for the backup settings, schedules and targets in German, French, Spanish, Italian and Russian; the catalog test also covers the texts of `validate` methods.
- `limdm-server backup restore` refuses while a server instance sent a heartbeat in the last minute (`-ignore-instances`), takes the startup and backup locks before it creates the schema and holds them until the replay is done, and refuses a CA directory that is a mount point or a bind mount (a btrfs subvolume is accepted). `restore_state` marks a restore incomplete until the CA directory is in place, and the server refuses to start meanwhile.
- One `tenant.restored` audit entry per tenant after a restore. CLI audit entries name the sudo user and the account.
- New commands `limdm-server backup resume` and `limdm-server backup pause` (audited as `backup.pause_outbound`). A backup before an upgrade skipped on a paused host is audited as `backup.skip_upgrade`.
- Metrics per schedule and per target, the last verify result, the last restore test, prune failures and the outbound pause. Success timestamps are always present (0 when none). A **Backup overdue** notice comes when a schedule's due run has not succeeded for 24 hours.
- Store lock: package transactions outside LiMDM are detected in the package history (dnf 4 and dnf5, apt and dpkg, zypper, pacman, xbps) and reported as the event `package transaction outside LiMDM by <user>: <action> <packages>`. The server counts it as a tamper attempt: audit entry `agent.tamper`, tamper notice on the device page, `device.tamper` notification and webhook. Packages are not rolled back. A transaction counts as the agent's own only inside one of its run windows and only without a user in the record and without a sudo call of the tool in that window, so a sudo install during an agent run is reported too.
- Store lock: what no history records (`rpm -i`, `dpkg --log=/dev/null`, `dnf --setopt=history_record=False`, `pacman --logfile /dev/null`, PackageKit's dnf 4 history on Fedora 41 and later) shows in the package inventory: a package new or changed since the last scan that no transaction names is reported as `install (no history)` or `change (no history)`. On image based systems (Silverblue, Kinoite) packages layered with `sudo rpm-ostree install` are reported the same way.
- Store lock: package manager guards stop installs outside the agent while the lock is on, also with `sudo`: an apt `DPkg::Pre-Invoke` hook, a pacman hook and a dnf5 actions file call `/usr/libexec/limdm/pkg-guard`, a dnf 4 plugin makes the same check itself. They refuse with "Software is installed through LiMDM on this device (store lock). Ask IT." The agent's own runs pass with a token per run. A removed or changed guard is restored and reported (`store lock guard <file> removed or changed, restored`), also as a tamper attempt. New guard content from an agent update and a new Python directory after a distribution upgrade are written without a report.
- Store lock: the agent's own package runs, uploaded rpm, xbps and script artifacts, IT scripts and its self update carry the token (`LIMDM_PKG_RUN`, `/run/limdm/pkg-run`) and are recorded, so the guards let them pass and detection does not report them. Transient units read the token from a root only file, not from the command line. The distribution's automatic updates (unattended-upgrades through `apt-daily-upgrade.service`, `dnf-automatic`, `dnf5-automatic`) pass the guards and are not reported, so devices without an OS update rule keep their security updates. The guards are removed when the lock goes off, while IT allowed the uninstall in the console (the removal of the agent passes at once) and when LiMDM releases the device; the package's removal script removes them too if the release fails.
- Compliance: check `store.sudo` (No sudo for users while the store lock is on, level 1). With the lock on it fails for every local account other than root with a route to root (sudo, wheel or admin group, sudoers entry, doas, root equivalent groups) that LiMDM does not manage as an admin: central login admins, declared local users in an admin group and principals of declared sudo rules count as managed. `na` while the lock is off. Catalog version `2026.12.6`.
- Console help: glossary entry **Store lock**.

### Fixed
- Archives from 0.41 or older could not be restored: migration 15 failed after the commit and the staged CA files were deleted. The restore now empties every table, runs the newer migrations inside the restore transaction and keeps the staged CA files once the database is committed.
- `backup verify` and `backup restore` of a local file no longer open the server, which created a new CA and schema on a fresh host so the following restore needed `-force`. The backup command never creates keys; `create -if-configured` does nothing on a fresh install and while outbound jobs are paused after a restore.
- A forced restore over a used database kept rows of tables the archive does not have.
- The replay file is read before the restore starts; `device.delete` entries are applied once. A verified entry is applied as its hashed JSON Lines entry says, and two different entries with one id are refused.
- Restored CA and package files are flushed to disk before the commit. Key files, certificates, `keys.json`, `audit-keys`, `audit.keyed` and `wg-hub.key` are written durably (synced temporary file, rename or link, directory sync; a file system without hard links gets an exclusive create). A local backup upload also syncs the directories it creates, so a power loss leaves the old or the complete new file, never an empty one.
- `restore-test` removes a scratch database left by a killed run, and checks the WireGuard hub key.
- A backup while another one is running is answered with 409 and is no longer recorded or notified as failed. The backup before an upgrade waits for a running one instead of aborting the upgrade.
- Backup runs appear as `running` from their start with the real start time, and `finished_at` is recorded. Runs cut off by a stop are marked failed.
- Verification of a stored archive runs in the background. A mismatch is an error, not a success. An unknown id answers 404.
- Session key rotation, its finish and new log data keys now trigger a backup. The keys hash comes from the archive's snapshot. Archives record every session key id and the command key.
- Restore and verify check every session key id the archive records: an archive made during a reseal also needs the old key, and the warning names the missing ids.
- Scheduled, key rotation, upgrade and command line backups end after 6 hours like a run from the console. While outbound jobs are paused, the schedule check no longer logs an error every 5 minutes and still runs the weekly verify.
- A local backup target that is the temporary directory or lies in a `limdm-*` directory there is refused: the server empties those entries at start.
- Changing a target's host, user or host key without entering the secret again is refused instead of saving a target without credentials. Removing and testing a target accept its name in any case, like saving.
- Archives whose verification found a checksum mismatch or a missing archive no longer count for retention (an archive that could not be read is kept), and targets that failed in a run are not pruned. The history charts mark backup failures again (`backup.fail`, `backup.verify_fail`).
- Backup targets: a transfer that moves no data for 10 minutes ends with an error instead of holding the backup lock. SFTP connections send keepalives and close when the server stops answering. S3, B2 and WebDAV requests that fail with a transient error (network errors, 429, 5xx such as the routine B2 503) are tried up to four times with backoff, honouring Retry-After, when repeating them is safe; SFTP and local targets are not retried.
- S3 and WebDAV: a missing object counts as deleted, so a log archive prune that was cut off half way finishes on the next pass.
- SFTP uploads keep up to 64 write requests in flight, and downloads (verify, `restore -from`, log restore) read with requests in flight, which is much faster on links with latency.
- A PUT, multipart completion or MOVE whose answer was lost counts as done when the object exists with the expected size (a single S3 PUT also with its MD5). The run no longer fails while leaving an archive outside prune, and an Object Lock bucket gets no second locked version.
- Staged `.put-*` files (local and SFTP) and unfinished S3 multipart uploads of backup archives older than a day are cleaned up on the next upload.
- WebDAV and S3 uploads send `Expect: 100-continue`. The response wait is now 10 minutes, so Nextcloud can finish post processing of large files.
- The server refuses to start while the last restore is marked incomplete.
- Archives of 0.41 to 0.45 restore again: foreign keys are checked at the end of the load, not per row (`catalog_apps.tenant_id`).
- A CA directory with a trailing slash (`-ca` or `LIMDM_CA_DIR`) no longer breaks a restore after its commit. The path is cleaned, and a relative one is refused also when the server environment is incomplete. A rerun after a failed swap of the staged CA files keeps them instead of deleting the only copy.
- Scheduled reports that come due while outbound jobs are paused wait for the resume, also when the pause is set while the server runs. The console's **Verify** stops waiting after the run limit when a verification ends without a result. The banner shows the reason of a pause by hand. The restore output names the review of the WireGuard admin peers before the ports open.
- A restore marks the archive's own backup run as ok and verified, with the archive's SHA-256, size and keys hash, so the weekly verify does not report it as missing and no key rotation backup follows the resume. Other running runs are marked failed; the schedule check fails running rows of runs that are gone. No backup stays running after a restore or a crash.
- A failed rerun of a restore keeps the CA files of an earlier committed restore.
- The keys hash format change after the upgrade no longer starts an extra key rotation backup.
- Archive verification runs once per archive across all instances.
- A broken `LIMDM_BACKUP_RECIPIENTS` stops the start instead of failing every backup run.
- While outbound jobs are paused, the overdue notice is no longer marked as sent.
- Agent releases that are recorded but missing from the local release directory, and are older than the five newest, are fetched again by tag (up to three per run), for example after a restore onto a new host. They are checked against the recorded signed checksums, not against the SHA256SUMS the release carries now.
- Store lock: users without root could switch on fwupd remotes (LVFS testing) and install, downgrade or change firmware through GNOME Software or `fwupdmgr`. While the lock is on, the polkit rule (and the `.pkla` file for polkit 0.105) now denies every `org.freedesktop.fwupd` action to users other than root: remotes, configuration, install, downgrade, approved firmware and BIOS settings. Firmware then comes only through IT; pending firmware updates show in the compliance check `firmware.updates`.
- Store lock: the polkit rule also denies rpm-ostree (GNOME Software on Silverblue and Kinoite), aptdaemon, software-properties (PPAs and sources), synaptic and all pamac actions, so pamac's settings can no longer switch AUR builds back on.

### Docs
- Backup: tenants section (backups and restores cover every tenant, no per tenant export, restore or deletion, data of removed tenants stays until the archives expire), changes to recipients and targets (four eyes, audit, alert, `LIMDM_BACKUP_RECIPIENTS`), the command key fingerprint as a setup step, the drop in for local targets outside the state directory, internal CAs, rclone only on another host.
- Restore: checks and overrides (`-force`, `-ignore-session-key`, `-ignore-instances`, `-accept-name`, `-replay-unverified`), stop every instance, every command as `sudo -u limdm ... -env /etc/limdm-server/server.env`, every instance on this release, outbound jobs after a restore (the full scope, discarded notices, resume only once the source is gone), point in time recovery with `backup pause`, restore with old session keys, a CA directory on a mount point (restore as `limdm` into `ca.local`), an incomplete restore (`-force` with the same flags), `ca.pre-restore-TIME`, WireGuard admin peers reviewed before the ports open and no `LIMDM_WG_FORCE` after a restore, replay from a global audit export, restore test only on an installed server with its staging next to the CA directory.
- New page Disaster recovery: what to keep outside the archive and the ordered runbook for a new host, including fetching the archive per target kind, and the console sign in through a hosts file entry before the DNS change.
- Session key rotation: keep every retired session key until the last archive made with it expires, and back up after the rotation. HA recovery drill: do not resume outbound jobs on a drill host, remove the syslog target, `backup pause` after PITR. Local backup targets on a share use `ReadWritePaths=-` with `Wants=` and `nofail` instead of `RequiresMountsFor=`, so the MDM keeps running without the share. Hardening, tenants, WireGuard hub, log archive (layout with `r<id>`, pause), monitoring (new backup metrics, alerts per schedule, **Backup overdue**, syslog pause), notifications (`backup.failed` and `backup.config`, global only), four eyes (`backup.config`), environment (`LIMDM_BACKUP_RECIPIENTS`, `TMPDIR`), settings, API endpoints (backup state, resume, 202, 409 and 422 answers, `backup.config` approvals, CLI only operations), command line and upgrades (a checklist for this release) updated. The site's API reference is synced with this release.
- SECURITY.md: a Backups section (what an archive holds, custodians, who sees backups, signer pinning, four eyes and pinned recipients, outbound pause, staging, tenants); the hub key sentence holds only with backups configured. README: backup and restore feature and the tenant limit.
- 0.46.0 upgrade notes: a rollback by restore loses everything since the upgrade in every tenant, not only catalog changes; export escrowed recovery keys first.
- CHANGELOG: a stray merge marker in the 0.46.0 section is removed.

## 0.46.1 (2026-12-05)

### Fixed
- Desktop app: the open page shows changes of the agent without a page switch or restart. The Software page loads the catalog again every 15 seconds, so installs and removals by IT or the agent and answers to requests appear by themselves; before, it loaded the catalog only when the page was opened or after an action in it. The pages rebuild only when their data changed, keep their scroll position, and wait while text is typed. A hidden window (and, with GTK 4.12 or later, a minimized one) asks the agent nothing and catches up when it is shown again. A search term in the Software page no longer holds back the update: the page waits only while typing and keeps the focus in the search.

## 0.46.0 (2026-12-05)

Several software catalogs per tenant, assigned to devices, blueprints, tags, users and directory groups, with required apps installed per user; Flatpak metadata and icons refresh from Flathub, and requested apps are looked up there.

### Added
- Software catalog: **Refresh metadata and icons** fetches summary, category and icon of every catalog app with a Flatpak on Flathub again (`POST /api/v1/software/refresh`, admins of the catalog, audited as `catalog.refresh`, one run at a time, four parallel calls to Flathub). The server keeps the values it last fetched (`meta_summary`, `meta_category`, `meta_icon_hash`) and overwrites a field only while it is empty or still that value: texts and icons an admin changed stay, the signed name is never changed. Flathub errors are counted, not fatal; the console shows apps checked, updated, failed and requests looked up. Apps added from Flathub and the daily icon completion record the fetched values too; seeded apps whose summary and category nobody changed count as fetched (migration 14).
- Software requests: when a user requests a Flatpak outside the catalog, the server looks it up on Flathub after the check in committed and stores name, summary, developer and icon (validated PNG, at most 256 KiB) with the request. A lookup that failed is retried every 6 hours, the refresh above looks up the open requests again. Requests for other remotes are marked not checked. The request lists on the software page and on the device page show Flathub's name, developer, summary and icon, flag "not found on Flathub" and "not checked", and show the name the device sent only when it differs. The icon is served by the server (`/devices/{id}/requests/{request}/icon`, with the device's tenant and scope checks). Approving such a request takes Flathub's name, summary and icon into the catalog instead of the name the device sent. A lookup result for the same Flatpak from the last day is reused, and a device keeps at most 20 open requests for Flatpaks outside the catalog. The inbox shows Flathub's name, or the Flatpak ID with the mark when Flathub does not know the app.
- API: `GET /api/v1/software/requests` and the `catalog_requests` of `GET /api/v1/devices/{id}/detail` carry `meta_state` (empty while pending, `found`, `not_found`, `error`, `unchecked`), `meta_name`, `meta_summary`, `meta_developer` and `meta_icon`; the device detail also `flatpak` and `remote`.
- Software catalogs: a tenant keeps several catalogs. A catalog holds apps, each with its mode (available, on request, required), and reaches devices through its targets: all devices, devices, blueprints (with their parents and pilots), tags, device users and directory groups. A device gets the apps of every catalog that matches it; an app in several catalogs gets the strongest mode (required, then on request, then available: on request in one catalog and available in another gives on request). **Software, Catalogs** is the new first view of the software page; the editor sets name, description, the apps with their mode and the targets ([Catalogs](https://docs.limdm.com/console/software/catalogs/)). API: `GET`, `POST /api/v1/software/catalogs`, `GET`, `PUT`, `DELETE /api/v1/software/catalogs/{id}` (audited as `catalog.assign` and `catalog.drop`) and `GET /api/v1/software/groups`. A name has 1 to 100 characters and is unique per tenant, a description up to 1000; a catalog holds up to 500 apps and 200 targets (format and limit errors answer 422 with `field`). `GET /api/v1/software/catalogs/{id}` sends `ETag`; `PUT` and `DELETE` take it as `If-Match` and answer 412 `catalog changed, reload` when the catalog changed meanwhile (without `If-Match` the change is not checked). The console sends it, so a stale editor never overwrites a newer save. A save checks only the devices and blueprints it adds: targets deleted meanwhile do not block it.
- Tenants: catalogs and apps belong to a tenant. Tenant admins create and edit their own and add apps of their tenant and shared apps to them. Global admins may share catalogs and apps of the Default tenant: a shared app can go into every tenant's catalogs, a shared catalog reaches devices of every tenant. A shared catalog holds shared apps only and targets all devices, shared blueprints and tags only (no devices, users or groups); tenant admins see its apps, not its targets ("managed globally"). Remotes, store settings, the import of fleet Flatpaks and the metadata refresh stay with global admins. App IDs stay unique across the installation: an ID another tenant uses is refused (409 `An app with this ID exists already.`). Audit entries of catalog and app changes, also deletions and Flathub adds by global admins, land in the tenant of the catalog or app; request decisions in the tenant of the device.
- Per user catalogs: user targets (email addresses of entries in the device user list) and directory group targets (groups of the directory identity a device user entry is bound to, active identities only, so an address handed to another person never brings that person's groups) give apps to one local account on a device. Only accounts on the device user list count; the primary user does not make such a catalog device wide. The agent installs these apps with `flatpak --user` as that user, from the app's first Flatpak source, and puts the runtime into the system installation, so each runtime exists once. Every app of a catalog with user or group targets needs a Flatpak source (400); a package is never installed per user. A user section lists only apps the user gets in a stronger mode than the device. Installs start at login (the tray sends `session-start` to the agent) or, without the tray, in the next agent cycle while the user has a session. The desktop app shows such apps to that user only, marked **Only for you**; requests for them, their approval and install state are per user, and only that user gets the notification.
- Directory group targets for tenant admins: they see and may target the directory groups with an active member bound to a device user of their tenant (`GET /api/v1/software/groups`, 403 for other groups); global admins see all groups. Groups stored in a catalog stay when a tenant admin saves it.
- Device page, **Catalog**: the catalog each app comes from (`catalog_via`), the per user apps with mode and state (`catalog_users`), and a note when the agent is older than 0.46.0 and gets no per user apps (`catalog_users_unsupported`).
- Four eyes: the new request kind `catalog.assign`. A catalog save waits for a second admin when it adds an app as required or raises one to required, adds an app with a vendor repository (any mode), or changes the targets while the catalog then holds a required app or one with a vendor repository. Removing apps, lowering modes, name, description and deleting a catalog need no approval. The same rule applies to **Approve for everyone**, to approving a request into a catalog and to adding from Flathub, which then answer 202. Turning on **Shared** for a catalog that holds a required app or one with a vendor repository counts as a target change. An approval is refused when the catalog changed after the request (`catalog changed since the request`), or when an app the request adds or raises to required, or an app with a vendor repository, changed after the request. While a pending `catalog.assign` names an app, saving that app needs approval too. The inbox shows a catalog request as a diff of apps and targets, with names instead of IDs, and the sources of required apps and apps with a vendor repository. A request decision files a `catalog.assign` only for an app with a vendor repository (a decision adds on request or available and changes no targets); the user's request stays pending until it is decided again after the approval.

### Changed
- Software catalog: the daily icon completion uses only Flatpak sources on Flathub; apps from other remotes no longer get icons or texts from Flathub.
- **Breaking** API: `mode` and `scope` moved from the app to its catalog entries. `POST /api/v1/software/apps` and `PUT /api/v1/software/apps/{id}` refuse a body with `mode` or a non empty `scope` (400 `mode and scope moved to catalogs`) and take `tenant_id` (on create, global accounts) and `shared` (Default tenant, global accounts). Items of `GET /api/v1/software/catalog` carry `tenant_id`, `shared` and `catalogs` (`id`, `name`, `mode` of the catalogs the caller sees) instead of `mode` and `scope`. The tenant of an app cannot change (400); unsharing an app that a shared catalog or a catalog of another tenant holds is refused (409); removing the last Flatpak source of an app in a catalog with user or group targets is refused (400).
- **Breaking** API: `POST /api/v1/software/flathub` needs `catalog` (`{"id", "mode", "catalog"}`). `POST /api/v1/software/requests/{id}/approve-all` needs `{"catalog"}`, and so does approving a request for a Flatpak outside the catalog (400 `choose a catalog`); the console proposes the catalog the request came from when the caller may edit it, else the admin picks one, and it offers only catalogs that reach the device. `POST /api/v1/software/import` takes an optional `catalog` (default `Standard`). Items of `GET /api/v1/software/requests` and the `catalog_requests` of the device detail carry `catalog_id`, `catalog`, `per_user`, `tenant_id` (the device's) and `reaching_catalogs` (IDs of the catalogs the caller may edit that reach the device). Items of `GET /api/v1/software/catalog` no longer carry `mode` and `scope`; the mode is per catalog in `catalogs[].mode`. Items of `GET /api/v1/config/blueprints` carry `tenant_id` and `shared`. An app created from a request belongs to the tenant of the chosen catalog.
- Four eyes: saving an app (`catalog.save`) waits for approval when the app brings a vendor repository or any catalog holds it as required, which covers enabling a paused required app. **Approve for everyone** sets the app to available in the chosen catalog and never changes whether the app is enabled: for a paused app it is refused (409).
- Software routes: catalogs, apps, Flathub search and add, requests, icons and the catalog read accept accounts bound to a tenant (accounts with device scopes are refused). Request lists, decisions, counts and icons cover only the devices of the caller's tenant; a request of another tenant's device answers 404. The Flathub search of the console and of the desktop app leaves out only the Flatpaks of the caller's (or device's) tenant and shared apps, so an app of another tenant neither shows nor hides anything.
- Signatures: each catalog entry is signed with the unchanged `limdm-catalog-app-v1` message, built from the app, the entry's mode and the app's sequence number. A change of an app or of any of its entries signs all entries of that app again; changing targets signs nothing. Agents before this release verify the same bytes. An entry change on a shared app makes every device that has the app download the catalog once more, in every tenant. When the strongest entry of an app fails the check, the app is left out on that device (logged as `catalog app signature invalid`); the server does not fall back to a weaker entry.
- Check in: the catalog carries `users`, one section per local account, only for agents 0.46.0 and newer (release candidates such as 0.46.0-rc1 count, builds that report 0.45.0 do not), and its hash covers what the agent got, so an agent upgrade brings the sections at the next check in. Apps carry `catalog` (the name of the winning catalog, display only, not signed); requests and install states carry `user`. The agent takes a section only for an account on the signed device user list.
- Agent: one Flatpak filter file per remote lists the device's apps and the per user apps of every user of the device (`/etc/flatpak/limdm-<remote>.filter`, readable by every local account); the users' remotes use the same file. With read only stores or only managed remotes each user keeps the device's apps, the apps of the own section and what the agent installed for that user (`user_installed` in the agent state), also after the section went away: a per user app stays when the catalog no longer reaches the user. Blocking or unmanaging its remote removes it like a device app while the stores are read only or only managed remotes count. The user removes an available per user app in the desktop app, which runs `flatpak --user uninstall` as that user. A per user install does not count as installed for the device: an app the device gets as well is installed system wide for the other users.
- Agent: `flatpak --user` runs get the agent's proxy only when no proxy URL carries credentials, otherwise no proxy at all, and an install that fails for it reports the error. A full home or quota is reported as `no space in the user's home`. Failed per user installs are retried after one hour like device installs. When the app's remote lacks the runtime (vendor remotes), the runtime comes from another system remote. The state of the per user apps is read as the user only while the user has a session, so a home that is not mounted is neither mounted nor reported empty; otherwise the last state stays. A home root cannot enter (NFS with root_squash) still gets `flatpak --user update`, the remote filter and the store rules, run as the user.
- Software catalog metadata: icons that apps with a Flatpak source on Flathub had before this release count as fetched from Flathub (migration 15), so **Refresh metadata and icons** replaces them. An icon uploaded after the upgrade stays.

### Fixed
Found in the review of the catalogs before the release; none of it was in a released version.

- Migration 15: apps scoped to a blueprint of the Default tenant that is not shared but has shared or tenant blueprints below it reach the devices of other tenants on those blueprints again (they were dropped). Such a blueprint keeps its unshared catalog for the Default tenant's devices; the shared blueprints below it go into the app's shared catalog, the tenant blueprints below it into that tenant's catalog.
- Migration 15: an app scoped to several tenants without a shared blueprint (for example to blueprints of tenant 2 and tenant 4, or to an unshared blueprint of the Default tenant and one of tenant 2) no longer becomes a shared app every tenant sees with its sources and vendor repository. It stays an unshared app of the Default tenant with only its catalog for the Default tenant's blueprints, and the server logs it. Only the blueprints the admin scoped the app to count: a deleted blueprint ID counts for no tenant (a tenant's app with a stale ID stays that tenant's app), and tenant blueprints below an unshared blueprint of the Default tenant reach their devices as before (the app becomes shared, as with a shared blueprint below).
- Signatures: a catalog save or deletion no longer signs entries a database writer changed. It checks every stored entry of the apps it signs again and refuses with 409; the error names the app and its catalogs. Saving an app in full removes its entries that no longer verify (logged, audited as `catalog.save`) instead of signing them; add the app to those catalogs again. An app is also signed on its own (`catalog_apps.app_signature`), so an app in no catalog that a database writer changed is refused as well until it is saved in full. The 409 names only the caller's catalogs and counts the others.
- Four eyes: a `catalog.assign` approval is bound to the definitions of the apps it adds or raises to required and of apps with a vendor repository; an app could be changed to install another package without approval while the request was pending. While the request waits, saving one of those apps needs approval too; the other apps of the catalog do not.
- Apps created on 0.46 keep a scope in the old column that matches no blueprint, so a 0.45 server after a rollback delivers them nowhere instead of to every device. Each create writes it; the column default stays empty, so apps a rolled back 0.45 creates still reach devices.
- Tenants: a tenant admin's group target outside the tenant answers 403 also for a group ID that does not exist, so IDs of other tenants' groups cannot be probed. Taking over Flatpaks into a tenant catalog creates apps of that tenant (shared only when the catalog is shared) instead of shared apps of the Default tenant. Taking over Flatpaks from the fleet is for global admins only (403 for tenant admins): it looks at the devices and apps of every tenant.
- Requests: a decision into a catalog that does not reach the device answers 403 with its own message before any change or four eyes request. When Flathub does not know a requested app, the new app is named after its Flatpak ID instead of the name the device sent. A per user decision no longer sets the device's request state, so an approval with install for one user does not install the app system wide. The request list loads each device once and the catalog rules once per tenant for `per_user` and the reaching catalogs, instead of resolving catalogs per request. Reaching catalogs count user and group targets of active directory users only, as delivery does.
- Check in: larger answers are gzip compressed when the agent accepts it. Known limit: the agent reads at most 16 MiB of the decompressed answer, so a catalog above that still fails; gzip saves bandwidth only.
- Icons: the device icon endpoint checks with one query, without resolving catalogs, that the app is an enabled app the device's tenant may see, and is rate limited per device across all icons (300 per ten minutes). The icon fallback runs only when Flathub does not know the app, with a 20 second limit, after the request lookup.
- Flathub: redirects are followed only to Flathub's hosts over HTTPS. A 429 or 502 to 504 pauses every call to Flathub as long as Flathub asks (`Retry-After`, one minute without it, at most an hour). Refresh and request lookup run once across all instances (database advisory lock), survive a panic of a worker and stop with the server. Lookups start with the requests looked up longest ago, with an index on `catalog_requests(flatpak, meta_at)`. Flatpak IDs over 255 characters are refused. A lookup that waited in vain for the lock no longer stops later lookups on that instance.
- Agent, per user apps: a network error (no Wi-Fi, 802.1X or VPN yet at the first login) is retried after two minutes without a failure notification, instead of after an hour with one. Per user flatpak runs as a transient service outside the agent's mount namespace, so apps with extra data (Spotify, Zoom) install. Read only queries as a user have a short timeout and kill grace, and the check in uses the last known per user state, so a stopped or hung `flatpak --user` no longer delays check ins (and with them lock and wipe) by minutes. Accounts found only through NSS (SSSD, LDAP) are resolved with `getent passwd`; an unknown account reports an error. A failed install says when the proxy was left out because it carries credentials. The per user path never installs the `flatpak` package as root. System side remote and runtime writes are serialized. Runtimes of per user apps are pinned, a missing runtime is installed again, and a login no longer updates runtimes (`--or-update` dropped). `FLATPAK_USER_DIR` is set to `~/.local/share/flatpak`. The remote filter is applied again only when it changed, and a filter file no longer needed allows every app instead of being deleted. The command line marks per user apps as only for you, in six languages. A failed runtime repair waits like a failed install instead of running every cycle. A device level Flatpak install holds the system lock, so the cycle does not change the remote under it. Where root cannot read a user's repository config, the filter is set again every hour, so one the user removed comes back; a read of that config that hangs (NFS) is given up after 20 seconds.
- Console: deep links into the inbox show the request texts instead of raw keys. The **Add app** select of the catalog editor adds an app only with its button, not on arrow keys. The request decision offers only catalogs that reach the device. The catalog editor tracks unsaved changes and computes the approval hint from what it sends. Adding from Flathub preselects no catalog; taking over Flatpaks has a catalog picker. A request's title is the Flatpak ID unless Flathub knows the app. Approving on the device page shows a busy state, and catalog changes refresh devices and the software views. Device names in the catalog editor are loaded only when the catalog has device targets. After a 412 the catalog list loads again, so **Discard** adopts the newer version.
- Wording: German uses "geteilt" for shared catalogs and apps (it said "freigegeben", the four eyes word). Russian names directory groups "группа справочника", the directory "справочник", the home folder "домашняя папка", and blueprints "блупринты". German calls the required mode "Pflicht" in the server texts too. The "scope" error of a request decision names catalogs. The console help explains catalogs and the request kind `catalog.assign`.
- API reference: the 202 answers of app saves, Flathub adds, request decisions and catalog saves are described as sent (`status`, `id` or `approval`).

### Upgrade notes
- Migration 15 moves mode and scope into catalogs, and every device gets the same apps with the same modes and signatures as before. Apps without a scope go into the shared catalog `Standard` of the Default tenant (all devices). Apps with a scope go into catalogs named `Blueprint: <blueprint names>`, one per owner of the blueprints in the scope: shared blueprints of the Default tenant, its other blueprints, and each further tenant (a name taken already gets ` (2)`, a long list is shortened to `Blueprint: a, b and 7 more`; a deleted blueprint is named by its ID and targets nothing). A blueprint of the Default tenant that is not shared but has shared or tenant blueprints below it keeps its unshared catalog, and its apps also go into a shared catalog for the shared blueprints below it (the tenant blueprints below it go into the tenant's catalog); such an app becomes a shared app of the Default tenant. An app held only by catalogs of one tenant belongs to that tenant, one held only by catalogs of the Default tenant that are not shared stays unshared, one in a shared catalog becomes a shared app of the Default tenant. **Breaking:** an app scoped to blueprints of several tenants without a shared blueprint (deleted blueprints and blueprints below an unshared one do not count) stays an unshared app of the Default tenant and no longer reaches the devices of the other tenants; the first start logs each one (`migration 15: app of several tenants kept private to the default tenant, add it to the tenants' catalogs again`). Check the log after the upgrade and have a global admin share such an app and add it to the tenants' catalogs, or create a copy per tenant; required VPN or endpoint clients first. Pending `catalog.save` approvals with a mode or scope expire at once (audited): submit them again.
- Keep the backup made before the upgrade (the deb and rpm packages make it when backups are configured, with Docker run `limdm-server backup create -reason upgrade` first) until 0.46 is final: restoring it on 0.45 is the rollback. It takes every tenant back to the backup: everything since the upgrade is lost, not only catalog, app and request changes, but also escrowed recovery keys, enrolled devices, WireGuard peers, accounts and tokens (`restore` lists the audit entries and replays revocations). Export the recovery keys escrowed since the upgrade before rolling back. Upgrading again later runs migration 15 again on the restored data. Do not rotate the command key before 0.46 is final.
- An in place rollback (0.45 on the 0.46 database) starts but is not recommended: 0.45 ignores catalogs and delivers each app with the mode and scope from before the upgrade, so removed or lowered entries come back; apps created on 0.46 reach no device (delete them on 0.45, or set their scope before saving: with an empty scope they reach every device of every tenant); apps changed on 0.46 drop until saved again on 0.45; after a command key rotation on 0.46 every app drops; pending `catalog.assign` requests fail with 500, decide them first. Upgrading again after an in place rollback does not run migration 15 again: add apps created on 0.45 to catalogs, carry mode and scope changes made on 0.45 over by hand, and save apps saved on 0.45 again on 0.46 (their entries that no longer verify are removed, add the app to those catalogs again). The docs (Operations, Upgrades) list the steps and a query for the affected apps.
- Upgrade every server instance before anyone edits software. Servers of this release no longer maintain `catalog_apps.signature`, which 0.45 reads. A server of this release leaves out apps an older instance changed until they are saved again, and logs `catalog app changed by an older server, save it again`; a catalog holding such an app refuses saves and deletion with 409 and names the app. While 0.45 and 0.46 instances run side by side, agents download their whole catalog again each time they reach an instance of the other version: keep the window short.
- Agents before 0.46.0 get no per user apps; the device page says so. An agent downgraded below 0.46.0 and upgraded again forgets which apps it installed per user; such a per user copy then counts as a device install. An agent installed by hand below 0.46.0 on a device with read only stores or only managed remotes removes the per user apps at its next cycle.
- The server calls Flathub (`flathub.org`, `dl.flathub.org`, through `HTTPS_PROXY` when set) for the search, metadata, icons and the lookup of requested apps, with search terms and Flatpak IDs; there is no switch to turn it off. Behind an egress allowlist allow both hosts, else these functions fail. Per user installs get no proxy that carries credentials: give them one without.
- Per user apps live in the user's home and need space there. Homes on NFS are not recommended. Without the tray (minimal window managers, remote sessions) a per user install starts within one check in interval after login.
- Assignments are not signed; tags, device user lists, blueprint assignment and directory membership decide the reach of an approved catalog ([SECURITY.md](SECURITY.md#software-catalogs)).

## 0.45.0 (2026-12-04)

The agent's WireGuard tunnel coexists with desktops and other VPNs: NetworkManager leaves `limdm0` alone and the tunnel UDP is routed past a full tunnel VPN, with an automatic fallback through the VPN and a per device switch.

### Added
- Agent: `limdm0` is hidden from NetworkManager. The agent marks the interface unmanaged with a NetworkManager conf.d drop in, so GNOME does not show the management tunnel and NetworkManager leaves it alone by default. When NetworkManager manages `limdm0` anyway (a later conf.d file that sets `unmanaged-devices=` without `+=`, a runtime `nmcli` override), the agent reports a device event ([NetworkManager](https://docs.limdm.com/wireguard/troubleshooting/#networkmanager)).
- Agent: WireGuard packets bypass a catch all tunnel route of a full tunnel VPN (OpenVPN `redirect-gateway` and `def1`, FortiClient, openfortivpn, openconnect and AnyConnect full tunnel, route based NetworkManager VPNs including NetworkManager WireGuard). `limdm0` sets the firewall mark `0x1092`, and the rule `fwmark 0x1092 lookup 4242` (preference 42) sends the encrypted UDP to the hub endpoint through table 4242, which holds one route: the endpoint through the physical uplink. The rule `to <hub address> lookup main` (preference 43) keeps the hub address in the main table, where only the hub /32 is routed into `limdm0`, ahead of the tables of Tailscale, NetBird, wg-quick and NetworkManager WireGuard. An unmarked `ip route get` to the endpoint decides whether to bypass: only when that route goes through a tunnel interface, is a catch all route (IPv4 /1 or shorter, IPv6 /4 or shorter, matched with `ip route get fibmatch`) and the endpoint is a public address. The uplink is the default route of the main table through a gateway on a physical interface (lowest metric), else a host route through such a gateway. A VPN route that targets the endpoint specifically is respected. Trade off: the local network sees the hub endpoint and the timing of the tunnel; the content stays encrypted ([other VPNs](https://docs.limdm.com/wireguard/troubleshooting/#other-vpns)).
- Agent: fallback without the bypass. When the tunnel gets no handshake within 3 minutes after the bypass was set, the agent builds it again without the bypass (the endpoint through the other VPN), reports a device event and keeps that while it works. While it waits for the first handshake, the agent checks the tunnel every 60 seconds, independent of the poll interval. Behind a VPN that drops the bypassed UDP the tunnel is down for about 3 to 6 minutes each time the bypass is tried again: after an uplink route or endpoint change, after an agent restart and every 24 hours. `limdm-agent enroll --bundle` tries a slot once more without the bypass when it gets no handshake with it, and keeps the bypass off for the following slots and for the device tunnel of the same run.
- Agent: `"wg_bypass": false` in /etc/limdm/agent.json turns the bypass off on one device (default true). The agent then sets no rule 42 and no table 4242 route and removes those it set; the WireGuard UDP follows normal routing as with 0.44. Rule 43 and the NetworkManager drop in stay. The agent reads the setting at its start.
- Agent: VPN kill switches. A kill switch that drops UDP outside its tunnel (Mullvad's nftables rules, for example) drops the bypassed packets: the agent falls back through the VPN as above, with the outage repeating after each network change and every 24 hours. An exception for UDP to the address and port of `LIMDM_WG_ENDPOINT` avoids it, and so does `wg_bypass: false`. A kill switch made of routes (ProtonVPN on Linux, not verified with the app) does not stop the bypass.
- Agent: no bypass, the endpoint keeps normal routing as with 0.44: for policy based IPsec (strongSwan, libreswan; see [IPsec](https://docs.limdm.com/wireguard/troubleshooting/#other-vpns)), for an endpoint with a private or 100.64.0.0/10 address, on kernels without `ip route get fibmatch` (before 4.13), for uplinks without a gateway (many LTE modems in raw IP mode), PPP and PPPoE uplinks and multipath default routes, and without nftables when the uplink has a strict reverse path filter (`rp_filter` 1, device event).
- Agent: on every device with a tunnel, also without another VPN, the agent sets the mark, rule 43, the conntrack rules that save and restore the mark in the table `inet limdm_tunnel` and `net.ipv4.conf.all.src_valid_mark=1` (needed with a strict reverse path filter; it stays set after the tunnel is removed). Rule 42 and the table 4242 route exist only while the agent bypasses. `limdm-agent enroll --bundle` loads `inet limdm_tunnel` before it tries the slots and removes it after a failed enrollment only when it created it. Interfaces are classified through sysfs: tun and tap devices count as tunnels, an interface backed by hardware as uplink, a dummy interface never. A table 4242 route whose interface is down is removed, so the endpoint uses normal routing until an uplink is back.
- Agent: preferences 42 and 43, table 4242 and the mark `0x1092` are reserved on devices with a tunnel. Rules and route carry `protocol kernel`, which systemd-networkd does not remove as foreign (not verified for every networkd version). The agent owns rule 42 exactly, preference 43 rules only for hub addresses it knows, and empties table 4242 only while the device has a tunnel; other rules at these preferences and other routes in table 4242 of a device without a tunnel stay. A missing table 4242 after a boot counts as empty.
- Agent: a removed rule 42 or 43, mark or NetworkManager drop in is restored at the next check and reported as a device event; a removed table 4242 route is restored without an event (the kernel drops it with the uplink's address). New device events: routing past other VPNs not set up, fallback through the other VPN, bypass skipped because of the reverse path filter, firewall mark not set, NetworkManager drop in not written, NetworkManager still manages `limdm0`, state restored. They are device events, not tamper audit entries: root on the device can suppress them.
- Documentation: the WireGuard transport has its own section ([WireGuard](https://docs.limdm.com/wireguard/)) with server setup, enrollment, console access and troubleshooting. The console links it from Settings, WireGuard, from Add device with a bundle and from the management tunnel card of a device; the glossary explains management tunnel, hub, enrollment bundle, bootstrap slot and admin peer.

### Changed
- Settings: the WireGuard page is called WireGuard in the navigation instead of Console access, so it is no longer confused with the network lists of the same name.

### Fixed
- Settings, Agents: the text shown without a release says the server looks for releases every hour (it said daily).

### Upgrade notes
- Only installations with the WireGuard hub on are affected: 0.45.0 changes the routing of every device with a management tunnel within the 6 hour rollout window. Roll it out in stages: before the release is fetched, raise **Settings, Agents, Hold for new releases** (`agent_release_hold`, `agent_release_hold_minutes`) to a few days; install 0.45.0 by hand with `install-agent.sh` on one device per distribution and VPN client; check `ip rule` (preference 43, and 42 while bypassing), `ip route show table 4242` and the device events; then lower the hold ([Upgrades](https://docs.limdm.com/operations/upgrades/#agent-045)).
- Devices with a VPN kill switch need an exception for UDP to the address and port of `LIMDM_WG_ENDPOINT`, or `"wg_bypass": false` in their agent.json, otherwise the tunnel is down for minutes after each network change.
- systemd-networkd hosts (Ubuntu server with netplan, Debian with networkd): the rules carry `protocol kernel` and should survive `systemctl restart systemd-networkd`. When a "restored" device event follows such a restart, set `ManageForeignRoutingPolicyRules=no` and `ManageForeignRoutes=no` ([systemd-networkd](https://docs.limdm.com/wireguard/troubleshooting/#systemd-networkd)).
- The server offers no agent downgrade; the watchdog rolls back a failed update. An agent rolled back to 0.44 leaves rule 42 and 43, table 4242 and the NetworkManager drop in behind. Remove them as root: `ip rule del pref 42 fwmark 0x1092 lookup 4242`, `ip -6 rule del pref 42 fwmark 0x1092 lookup 4242`, `ip rule del pref 43 to <hub address> lookup main`, `ip route flush table 4242`, `ip -6 route flush table 4242`, `rm /etc/NetworkManager/conf.d/90-limdm-tunnel.conf` and `nmcli general reload conf`. A later 0.45 agent takes its rules over again.
- `limdm-agent enroll --bundle` restarts a running agent itself (about 10 seconds); otherwise the watchdog starts it within 5 minutes. `systemctl restart limdm-agent` is refused (tamper protection).
- `install-agent.sh` needs `limdm_<version>_SHA256SUMS` and `limdm_<version>_SHA256SUMS.sig` of the release next to the package, also with `--bundle`.
- NetBird on the server adds `iifname "wt0" accept` rules to the hub table `inet limdm_wg`. They accept traffic arriving on NetBird's interface `wt0`, also ahead of the hub's drops for that interface, never traffic of `limdmhub0`, whose rules stay. The hub reloads its table at each sync, which removes them until NetBird adds them again ([NetBird](https://docs.limdm.com/wireguard/troubleshooting/#netbird)).

## 0.44.0 (2026-12-04)

WireGuard transport, off by default: with the hub on, agents reach the server only through a WireGuard tunnel and new devices join with an enrollment bundle. The console stays public unless `LIMDM_WG_CONSOLE_ONLY` is set. Reviewed in four independent rounds; not yet run on a real device, so test it on one device before switching a fleet.

### Added
- WireGuard hub: with `LIMDM_WG_ENDPOINT` (the public host:port written into configs) the server runs the WireGuard interface `limdmhub0` and gives every device, enrolling installer and admin one /32 of `LIMDM_WG_POOL` (default 10.88.0.0/16, the server takes the first address). The pool must lie inside one private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16; the agent takes only private tunnel addresses) and must not overlap an address or route of another interface of the host (refused at start: the filter would cut the host off that network); choose a pool that no device LAN uses either, the agent reports a hub address inside a network of the device as an event. `LIMDM_WG_LISTEN_PORT` (default 51820), `LIMDM_WG_INTERFACE` (never `limdm0`, the agent's own tunnel, so a server that is also a managed device keeps both) and `LIMDM_WG_MTU` (default 1420) set the UDP port, the interface name and its MTU. With the hub on, agents reach the agent API only through the tunnel (the former `LIMDM_WG_REQUIRED` is implied; `false` is refused). The agent listener then binds the hub address by default; `LIMDM_AGENT_LISTEN` may still name all addresses (logged, the filter keeps the port closed outside the tunnel), another specific address is refused. A device address works only with that device's client certificate. Off by default: without `LIMDM_WG_ENDPOINT` nothing changes. Only host installs (deb, rpm, tarball) can run the hub: the distroless container image has neither `ip`, `nft` nor the capability.
- Tunnel identity from the socket: a request counts as a peer only when its connection arrived at the hub address, and the peer is the connection's own far end. `X-Forwarded-For` and PROXY headers never name a peer or the host; `LIMDM_TRUSTED_PROXIES` or `LIMDM_AGENT_PROXY_PROTOCOL` ranges that overlap the pool are refused at start, PROXY protocol sources that overlap it also when saved in Settings, Operations. With the hub on the agent listener reads no PROXY header at all (the agent port is closed on every other interface, no load balancer reaches it). The host itself (a request from the hub address) reaches the agent API only with a device certificate, never the enrollment routes, and its first request is logged, so a local proxy pointed at the hub address shows and brings nobody in through enrollment.
- The console stays public by default. `LIMDM_WG_CONSOLE_ONLY=true` limits it to admin peers; /healthz, /readyz, /install.sh, /scim/ and /network/crl.pem stay open, /metrics only without the opt in (scrape it through the tunnel then). The console knows no host exemption: a request from the hub address (the host, or a reverse proxy on it whose upstream is the hub address) counts as outside the tunnel. Admin peers are recognised by the socket's far end alone. With `LIMDM_WG_CONSOLE_ONLY=true` they pass the console's allowed and blocked networks (the tunnel is then the only way in and authenticated by its key), whatever their role; without it the lists apply to them like to anybody (add the pool to the allowed networks to let them in when an allow list is set). With the opt in the console listener must be reached directly through the tunnel: `LIMDM_LISTEN` on the hub address or all addresses, no reverse proxy (`LIMDM_TRUSTED_PROXIES` set is refused at start), its own certificate. Break glass is `limdm-server wg-admin add LOGIN` on the host (over SSH): it prints console access for that account, used from the admin's machine. Admins using the console through the tunnel keep its public name (certificate, OIDC redirect, WebAuthn): resolve that name to the hub address on their machines (split horizon DNS or /etc/hosts) instead of opening the hub address in the browser.
- nftables filter: the hub installs its own table `inet limdm_wg`. Peers reach only the agent port of the hub address, admin peers also the console ports (listener and public URL port), nothing else of the host; nothing is forwarded to or from the hub interface (this covers ports published by Docker); the host only answers into the tunnel and opens no connection to a device; no other interface may send pool addresses or reach the agent port. Other tables (Docker, firewalld, ufw) are never touched, so open there only what the hub needs: the UDP port publicly, and on the hub interface the agent port (plus the console ports with `LIMDM_WG_CONSOLE_ONLY`), never a trusted zone or an allow all for the interface, so the host's firewall stays a second layer: firewalld `firewall-cmd --permanent --add-port=51820/udp`, `firewall-cmd --permanent --new-zone=limdm`, `firewall-cmd --permanent --zone=limdm --add-interface=limdmhub0`, `firewall-cmd --permanent --zone=limdm --add-port=8444/tcp`; ufw `ufw allow 51820/udp`, `ufw allow in on limdmhub0 to 10.88.0.1 port 8444 proto tcp`. Every 10 seconds the hub checks that its table is still loaded and reloads it at once when a flushed ruleset removed it. Without the `nft` command the hub refuses to start.
- Enrollment bundle: with the hub, a new enrollment token comes with a bundle holding the token, the CA fingerprint and one bootstrap slot (its own WireGuard peer and key) per use, so installers running at the same time never share a key. A slot enrolls only with its own token. An installer picks a random slot and tries the next one when the server refuses the slot (403 with the header `X-Limdm-Slot: refused`: used, ending, revoked or of another token) or on a network error; a bad token answers 401 through a slot, other 403 answers (TPM) end the attempts. The same WireGuard key, certificate public key (a CSR signed again for the same key counts) and token within 10 minutes get the same answer again (device, certificate, tunnel) without a second token use, so an answer lost on the way strands nothing, also with a one use token or the last use: a used slot stays 10 minutes and still reaches `GET /api/v1/ca`, `POST /api/v1/enroll/check` (204 with its own token) and `POST /api/v1/enroll`, which answers there only that repeat and refuses anything else with the slot header; the last use ends the other slots, never the used one before its 10 minutes. All slots end with the token (also inside the revocation of the token). Add device offers the bundle as limdm-enroll-<id>.json and a one line command that hands the file to root and runs the console installer with `LIMDM_BUNDLE=FILE`. `install.sh` takes only a bundle that is root's, not writable by group or others and not a symbolic link, reads it once and checks its CA fingerprint and tunnel server against the ones pinned in the script, hands a bundle on a device that is enrolled already to `limdm-agent enroll --bundle` after the agent update (the agent decides, see the rollout below), refuses an approved agent release older than 0.44.0 before it writes anything (enroll.conf, bundle copy), writes `bundle =` into enroll.conf, accepts `bundle =` in an existing enroll.conf, skips the token check (the agent port is not reachable before the tunnel) and deletes the bundle file after enrolling unless `LIMDM_KEEP_BUNDLE=true`. With the hub on, a plain token enrollment is refused with a text that points to the bundle (400, `wg_public_key`).
- Pool limits: a tenant holds at most 1000 bootstrap slots, revoked ones counting during their 10 minute quarantine (409). `LIMDM_WG_TENANT_QUOTA` caps the addresses one tenant may hold, live ones and quarantined ones (default 0: only the pool size with one tenant); an enrollment through a slot of the tenant's own token takes no share of its own, the slot held it already. Slots of revoked or expired tokens count during their quarantine, so creating and revoking tokens cannot hold addresses outside the share; only slots an enrollment went through do not count (their device does). With more than one tenant and `LIMDM_WG_TENANT_QUOTA` 0 each tenant may hold 1000 addresses (logged at start); set it to size the shares. An account creates at most 30 tokens within 5 minutes while the hub runs and holds at most 5 console access peers (409), 10 created within 5 minutes (429). A full pool answers 503 with a clear text instead of 500. Each peer records its tenant at creation, so quotas and the audit of later revocations do not depend on rows that may be gone.
- Agent: the management tunnel `limdm0` through the kernel module, without NetworkManager, so servers and minimal installs work too. The device makes its own key (it never leaves the device), the agent restores the tunnel at start and removes it on release, retire and wipe. `limdm-agent enroll --bundle` and `install-agent.sh --bundle` enroll through a bootstrap slot; the bundle file is deleted after a successful enrollment unless `--keep-bundle`. agent.json gains `wg_public_key`; tunnel setup by the service and by `enroll --bundle` is serialized with the lock file /etc/limdm/wg.lock. Tunnel traffic never goes through a proxy. A tunnel that does not come up is reported as device event. Per slot the agent tries every address of the endpoint and waits 6 seconds for a handshake on each. Under outbound deny, `limdm-agent enroll --bundle` opens UDP to the bundle's endpoint addresses and TCP to the hub address and agent port in the firewall that drops (nft table `inet limdm`, firewalld policy `limdm-egress` or ufw) for the enrollment, recorded in /etc/limdm/enroll-egress.json; the next successful firewall sync, which then carries the tunnel, closes them, at the latest after one hour.
- Poll and check in answers carry the device's current tunnel (`wg`), so a changed endpoint reaches the fleet; the agent stores and applies it. Address and hub address of a peer never change. The hub key cannot be pushed this way: a device reaches the hub only with the key it has.
- `limdm-server wg-admin add|list|revoke`: break glass console access on the command line, a wg-quick configuration with a key shown once; `add` needs an enabled account in an enabled tenant (403 otherwise), `revoke` refuses a device's tunnel (retire or delete the device instead, so the agent releases itself).
- Settings, Console access: the hub state (with `console_only` and, for accounts that see the whole fleet, the peers by kind and the devices without a tunnel, which cannot reach the server while the hub runs; a record replaced by a newer enrollment of the same machine ID does not count, retire those after the rollout), your console access peers (a global admin sees and revokes all) and "Create access" for every console account, which shows a wg-quick configuration once as text and file limdm.conf (wg-quick names the interface after the file). The private key is made on the server and stored nowhere; the configuration explains the split horizon name. API: `GET /api/v1/wireguard` (every role, `devices_without_tunnel`), `GET`, `POST /api/v1/wireguard/admin-peers`, `DELETE /api/v1/wireguard/admin-peers/{id}`; the device detail has `tunnel` (address and last handshake, null without the hub), shown in the device's network tab. Handshakes come from the instance that answers, read at its last sync; with several instances a handshake on another one shows as unknown.

### Changed
- Server unit: unchanged for servers without the hub, which keep running without any capability and without `AF_NETLINK`. Servers with the hub install the drop in shipped as /usr/share/limdm/limdm-server-wireguard.conf to /etc/systemd/system/limdm-server.service.d/wireguard.conf (`CAP_NET_ADMIN`, `AF_NETLINK`); a start without it names the drop in. Hosts need the wireguard and nf_tables modules loaded at boot, e.g. with /etc/modules-load.d/wireguard.conf, because the unit may not load modules. The deb and rpm packages suggest nftables and iproute2.
- The hub checks the kernel at every sync (once a minute and at each change), never a cache: the interface exists, is a WireGuard device, is up with the hub address and MTU, carries the hub key, listen port and exactly the live peers (repaired when not); the nftables table is reloaded atomically each time, and a missing table is noticed within 10 seconds (nftables.service restart, a flushed ruleset). Revocations never fail open: a revoked peer stops counting for the source checks right after the database read and is taken off the interface even when the link or filter step fails. One instance revokes ended peers at a time (the others resync with the result), taking the audit lock before peer rows like enrollments and the console's revoke, so they cannot deadlock. An interface of another kind under the name is refused before anything is loaded. A failed start removes its peers and table; shutdown removes the table also when the interface is gone. Without a loadable filter (the table gone and its load failing) every peer is taken off the interface, the link stays, until a load succeeds. A start with the hub off removes every WireGuard interface carrying the hub key and the table: always when the hub ran at the last start, and on every other host too when it finds such an interface (the recorded state keeps the interface name of the last hub after the hub is turned off); when that cleanup fails (no `CAP_NET_ADMIN`) the start is refused, so keep the drop in until each host started once with the hub off. A hub started under a new `LIMDM_WG_INTERFACE` removes the interface of the old name first (it would hold the UDP port). A peer silent for 5 minutes is taken off and put back (at most every 10 minutes), so a device whose clock went back can handshake again.
- Peer lifetimes: a retired device keeps its peer, which reaches nothing but the 410 retire answer, until that answer was delivered (then two minutes) or until its certificate can no longer be renewed (180 days after it expires), also when the record is deleted; a device deleted without retirement loses it at once, as does a device whose certificate expired beyond the renewal grace. A retired WireGuard device comes back only with a new bundle (enroll again). A wiped device keeps its peer one hour for its final reports. Console access ends with the account (disabled, deleted, without role, moved to another tenant, its tenant disabled, deleted or inactive in the directory) and with its sessions (sign out everywhere, credential reset or change, account edit). Revoked addresses wait 10 minutes before they are handed out again; the retention job deletes revoked peers after 30 days (their audit entries stay).
- An enrollment that sends a WireGuard key already used by a live peer is refused (409) instead of replacing that peer, so nobody can take over another device's tunnel with its public key.
- Audit: WireGuard peer entries name the first 8 characters of a public key instead of the whole key and are filed under the peer's tenant, also when a super admin acts in another tenant's view. `limdm-server backup restore -replay` applies `wg.peer.revoke` again.
- Disaster recovery: the hub's private key is wg-hub.key in the CA directory; back it up with the CA directory (a new hub key triggers a backup like a key rotation), since every device trusts its public key and it cannot be pushed: losing it means every device enrolls again. Every instance must use the same key; an instance with another one refuses to start (after a deliberate change remove the record: `DELETE FROM settings WHERE key = 'wg_hub_key'`).
- Hub settings are recorded once a start succeeded (`wg_state` in settings, with the interface name), and each instance records in `server_instances.wg_on` whether it runs the hub. An instance with an endpoint, listen port, pool, console rule or interface other than the running instances refuses to start (stop all to change them); an instance with the hub refuses to start while a live instance runs without it (also one of an older version); an instance without the hub that finds the hub on while it runs logs an error and answers the agent API with 503 (and, when the installation runs with `console_only`, the console with 403 except the open paths) until it is restarted with the hub settings. Turning the hub off or changing its listen port or pool while devices have a tunnel, or live peers outside the pool, is refused, since the agents reach the server only through the tunnel; `LIMDM_WG_FORCE=true` for one start does it anyway (peers outside the new pool are revoked, those devices enroll again). `LIMDM_WG_FORCE=true` on a start that needs it for nothing is refused, so it cannot stay in the environment file unnoticed.
- **Breaking** rollout: turning the hub on cuts off every device without a tunnel at once. Switch the offline lock off (or extend it) for the change, enable the hub, then run the bundle installer (`install.sh` with `LIMDM_BUNDLE`, or `limdm-agent enroll --bundle`) on the enrolled devices: no release in the console is needed, the agent takes a bundle without one when its CA fingerprint is the one in /etc/limdm/ca.crt (the same server) and the device has no tunnel yet; anything else still needs the release. Each device enrolls again under a new record; retire the old records afterwards (Settings, Console access counts the devices still without a tunnel and leaves replaced records out). In a cluster enable the hub only once every instance runs this version (an older instance would still serve the public agent API). Behind a UDP load balancer keep each device on one instance (source IP stickiness): every instance runs its own interface. An agent older than 0.44.0 cannot use the tunnel; agents never downgrade, so do not install an older agent by hand on a device with a tunnel. `install.sh` with `LIMDM_BUNDLE` on a device that has its tunnel already installs nothing and exits 0 with a note; after an enrollment it accepts a pending device.pem.new (the agent takes it up at its start) and enables and starts the service also when the enrollment failed, then reports the failure. A server downgrade to 0.43 strands every device with a tunnel (0.43 has no hub) and leaves the nftables table behind, which keeps the agent port closed outside the tunnel: run `nft delete table inet limdm_wg` after the downgrade and enroll the devices again with a token.

## 0.43.0 (2026-12-04)

### Added
- Settings, Agents: a hold for new agent releases. The server keeps looking for releases every hour, but fetches, shows and offers a new one only once the hold after its publication has passed, which leaves time to spot a broken release. It can be switched off and set from 1 minute to 90 days in minutes, hours or days (default on, 10 minutes as before; `agent_release_hold`, `agent_release_hold_minutes` in the new settings section `agents`).

## 0.42.0 (2026-12-04)

A review of tenant separation, device scopes, roles, user actions and compliance across server, agent and console. Every finding was confirmed by an independent check.

### Security
- **Breaking**: Installation wide configuration is kept in the view of all tenants. Accounts and tokens of the default tenant (and super admins viewing it) can no longer change, roll back, pilot, rename or delete the "default" blueprint, shared blueprints, their parents, shared items or items those blueprints name, because every tenant's devices receive them ("only the all tenants view changes what other tenants receive").
- **Breaking**: A shared blueprint that other tenants still use (devices, enrollment tokens, child blueprints, pilots) can no longer be unshared or deleted (409); "default" always stays shared. Deleting a library item checks its use in every tenant. A parent blueprint must belong to the same tenant or be shared by the default tenant.
- A pilot copy is created in the original blueprint's tenant with its shared flag and only reaches devices allowed to use it. Firewall rule merges, upload deletes, version histories and group assignments stay within the tenant; tenants see versions of a shared item or blueprint only from while it was shared.
- **Breaking**: The console's CSRF token is bound to the tenant view. A tab still showing another view gets 403 and reloads; switching the tenant reloads every other open tab.
- A database error while loading an account's tenant ends the request instead of falling back to the global view. Group derived helpdesk and auditor accounts act in the default tenant at every check, not only at sign in.
- Approval requests are filed in the tenant the requester works in, and an approval is refused when its content names another tenant. Before approving, the requester is checked again (token still valid, role still sufficient, device still in scope). Tokens limited to scopes cannot approve account or token requests, and settings payloads in the approval list are reduced for callers without the admin scope. Approvals filed before 0.41.0 for global requests are moved out of tenant 1.
- A token whose creator was limited to a device scope after minting it works only if its tags stay within the creator's scope.
- **Breaking**: A device whose wipe was reported still checks in and reports, but gets no new declarations, catalog, agent update, certificate renewal, network certificate or artifacts (403 "device wiped").
- Network certificates name the device's tenant (OU tenant-<id> and URI SAN urn:limdm:tenant:<id>), so a RADIUS server can require its own tenant. A CA per tenant is not part of this release.
- The automatic release block ignores devices an admin sent the update to on purpose and, with tenants, needs failures from at least two tenants.
- Log alert rules can no longer be changed through an id in the request body; tests of an alert count within the rule's tenant, and device scoped accounts do not see alert counts.
- **Breaking**: A risk exception belongs to one tenant: adding one in the view of all tenants asks to pick a tenant. Exceptions, the evidence bundle and exceptions.csv (new tenant_id column) show device scoped accounts only exceptions for their devices.
- Device scoped accounts can no longer read blueprints, the library or the compliance policy catalog (403), and see the CVE feed state, catalog apps and audit status only for their devices and tenant. Helpdesk accounts see only their own remote shell commands.
- Saved views, report schedule channels and notification channel names are separated per tenant (channel names are unique per tenant). Role change notices go to the account's tenant.
- Audit entries land in the tenant of the object or account they are about, also when a global admin acts: library, blueprints, pilots, uploads, approvals, exceptions, enrollment tokens, channels, alerts, accounts, tokens, tenant edits and switches, sign ins of tenant accounts and failed token sign ins. Syslog forwarding adds the tenant as SD parameter tenant.
- Agent: desktop sessions are matched by the logind rule (session-<id>.scope directly below the user slice, same uid), so a process in a user service cannot pass as a session. People are recognised by uid, class and state; names are checked only where they reach a command line. Account commands without admin rights use the same polkit check as the remote shell. Local users other than root and the shadow group get account check details blanked. App request names are stripped of control characters on agent, server and CLI. A new enrollment starts from the default declarations.
- Wrong escrow passphrases are counted per user over all volumes and kept across agent restarts (5 within 15 minutes); one user's guesses never lock out another user.

### Console
- Super admins see the tenant of devices (list, header, search, destructive dialogs), approvals, tokens and exceptions; the current tenant stays visible with a collapsed sidebar and on small screens. Forms that need a tenant ask to pick one in the view of all tenants; others name where the object lands.
- Inbox warning mutes are kept per account and tenant (earlier mutes are dropped once).
- Global CVE risk acceptances are shown to tenants as such and cannot be reopened there.

## 0.41.1 (2026-12-04)

### Security
- Open event streams check the permissions of their session or API token before every poll (every 3 seconds) and end as soon as the role, tenant, device scope or token changes, is revoked or expires; the browser reconnects with the new permissions. Before, a stream checked a session only every 30 seconds and a token not at all.
- **Breaking**: A scheduled report file goes only to someone who still sees everything it was made from. Each run records the tenant and, for accounts with a device scope, the devices it covered; the export is capped at that device list. A scoped owner downloads a run only while it still sees every one of those devices. Runs from before this release, whose scope is unknown, are available only to global accounts without a device scope.

## 0.41.0 (2026-12-03)

A review of sign in, accounts, permissions, four eyes approval and two factor authentication in the console and the API. Every finding was confirmed by an independent check.

### Security
- **Breaking**: API tokens end with their creator: a token works only while the account that made it is enabled and still has at least the token's role, and a token minted by a token only while that one is valid. Disabling, demoting or removing a person now stops their tokens at once.
- **Breaking**: Four eyes could be bypassed with handed over identities. The approver of a token or local admin request received the secret, but the identity counted as the requester's; a requester who added or reset a local helpdesk account and had it promoted held a second admin identity. Whoever receives credentials or a token secret is now recorded (handed_to), and nobody decides a request made through an identity they hold.
- **Breaking**: Changing the second factor needs the second factor: starting a new authenticator app and creating new recovery codes ask for a current authenticator or recovery code besides the password. New recovery codes end the account's other sessions, and a pending new authenticator expires after 10 minutes.
- **Breaking**: Wrong second factors after a right password are counted per account across all sources: 10 within a day lock the local account for 15 minutes everywhere. Guessing passwords still locks only the source.
- TOTP seeds of local accounts are stored sealed with LIMDM_SESSION_KEY (AES-256-GCM, bound to the account) instead of in plain text. Existing seeds are sealed at the next sign in and at a session key rotation. The server CLI (local-admin add and reset) needs LIMDM_SESSION_KEY, for example with -env.
- Global approval requests (settings, global accounts and tokens, the catalog) no longer belong to tenant 1 or to the tenant a super admin views, so tenant accounts can no longer read them; the approval audit entry of a settings change names the section and what it weakens instead of the whole settings document. Global changes made while viewing a tenant are audited as global.
- An approved settings or account change made against an older state is refused instead of undoing the changes saved in between (a disabled account enabled again, a newer MFA requirement reverted). Switching off require_mfa or changing mfa_acr now needs approval under four eyes.
- The last global administrators are counted without tenant and group derived admins, changes of administrators are serialized across instances, and an admin's own API token can no longer demote or disable its creator.
- Tokens limited to scopes can no longer create, change or reset console accounts; the webhook and tenant signing keys need the admin scope itself; /metrics needs the read scope from scoped tokens; HEAD requests need the same scope as GET and are audited like it.
- Auditors see webhook and CVE feed URLs without their secrets, as the audit log shows them.
- Idle sessions end after 30 minutes again: the live event stream and the console's background refreshes no longer count as activity. Open event streams and remote shells end when their session is signed out, revoked or loses its role, tenant or scope.
- A deactivated or deleted directory user (SCIM, Google) is signed out at once and keeps no role from the sign in group claim. SCIM PUT without active no longer reactivates a user, attributes named with the core User URN work in PATCH, and SCIM emails must be plain addresses.
- A failed directory lookup no longer lets a group derived account see the whole fleet. Group derived helpdesk and auditor accounts belong to the default tenant when tenants are on.
- Email addresses are compared in ASCII case only (Unicode folding mapped U+212A to k), and providers other than Google are checked by the email domain, not the hd claim.
- Multi factor sign in through OIDC needs two different factors in amr (RFC 8176); mca, or two possession methods, no longer count.
- The OIDC flow and sign in form cookies carry the __Host- prefix, sign in starts and callbacks are rate limited, and refused OIDC sign ins are audited within the failure budget.
- Role mappings sent without tags no longer keep the tags of the mapping that held their position before.

## 0.40.0 (2026-12-03)

Backups and restores follow the relevant standards more closely: WebDAV uploads are atomic (RFC 4918), retention only counts archives the server recorded, archives hold keys and data of one moment, and age recipients may be post quantum.

### Fixed
- Retention could delete a good archive because of an object that merely carried a valid archive name, such as an upload cut off by a network failure: the newer, broken object took the slot of the rule. Pruning now counts only archives the server recorded as stored on that target, with the recorded size; other objects are neither counted nor deleted.
- WebDAV uploads went straight to the archive name, so a broken upload left a partial archive behind. They now go to a staged name and are moved into place with MOVE and Overwrite: F (RFC 4918 9.9); a failed upload removes the staged file.
- WebDAV listings read properties from every propstat of a response: the empty elements of a 404 propstat (properties the server does not have) could replace the real values. Only the 200 propstat counts now (RFC 4918 14.22), and getlastmodified is read in every HTTP-date format (RFC 9110 5.6.7).
- A WebDAV target whose folder did not exist yet failed with 409 Conflict on the first upload; the folder is now created (MKCOL).
- A backup took the CA directory and the database at different moments, without the lock key rotations hold. A rotation finished during a backup could leave an archive whose keys.json names a key file the archive lacks, which cannot be restored. The CA directory is now copied and the database snapshot taken together under that lock; the lock is released before the export.
- SFTP uploads are synced to disk (fsync@openssh.com, where the server offers it) before they get the archive name, and a failed upload removes its staged file. Local targets also sync the directory after the rename, so the new name survives a power loss.
- restore -force wrote the archive's CA files over the existing directory, so key files of other generations stayed among the restored ones. The CA directory is now swapped with one rename; a directory that is not empty is moved aside to ca.pre-restore-TIME first. A restore run as root hands the files to the owner of the state directory (the service user).
- S3 request signing trims header values and joins runs of spaces as the SigV4 specification requires.

### Added
- Backup recipients may be hybrid post quantum age keys (ML-KEM-768 with X25519, age1pq1..., created with age-keygen -pq), recommended for archives kept for years (BSI TR-02102-1). age cannot mix them with classic X25519 keys; the server and the console refuse a mixed list. Restores read both kinds of identity files.

## 0.39.0 (2026-12-02)

Remote shells now ask the person at the device before IT opens a terminal in their account.

### Security
- **Breaking**: A remote shell in a person's own account (uid 1000 and up) starts only after that person agrees in a dialog on their local desktop session. No answer within 60 seconds, a locked screen or a decline ends the session, and the console terminal and the transcript show why. Without a local desktop session of that person (headless servers, a user who is not signed in) such a session is refused; use the support account or, where allowed, root. The support account and root need no consent by default, so headless servers keep working.
- The consent answer counts only from the person's local session on the device: the agent refuses it from SSH and other remote sessions of the same user, and only the users asked may answer. The dialog's default answer is Decline, so a key pressed while typing elsewhere grants nothing.
- The device notification "Remote support session started" now appears when the shell actually starts, after the consent.

### Added
- New Agent setting remote_shell_consent (com.limdm.agent): user accounts (default), always (also the support account and root while somebody is signed in) or never. Blueprints that set it need agents 0.39.0 or later; older agents refuse the Agent declaration with this field.
- New server setting under Settings, Remote shell: "Blueprints may switch off the user's consent" (consent_optional, off by default). Only with it on does remote_shell_consent never take effect, so consent stays mandatory company wide unless an administrator opts out, for example for servers. Agents before 0.39.0 refuse shell sessions while it is on.
- The remote shell dialog in the console says when the device will ask for consent, and the device API reports the effective mode as shell.consent.

## 0.38.0 (2026-12-02)

This release fixes the findings of the first live audit on a Fedora 45 Workstation device (SELinux enforcing, firewalld, dnf5, GNOME on GDM): bulk actions for retired devices in the console, installation and enrollment on stock Fedora, the root causes of the compliance results on Fedora, dnf5 software handling and the local attack surface. Every finding was confirmed by an independent review. The failing compliance checks on a fresh Fedora install were confirmed to be the real device state, not missing permissions, paths, packages or SELinux denials of the agent. Sign in (PAM and SSO) was not part of this audit.

### Security
- The server refuses to queue any command for a retired device on every path, closing a race in which a bulk action could leave pending commands for a device retired at the same moment.
- **Breaking**: Retiring a device requires typing its host name (API: JSON body with confirm), and with four eyes on it becomes an approval request another admin decides.
- **Breaking**: The bulk endpoint only sends commands whose payload is the same for every device (sync, update, reboot, shutdown, lock, unlock, message, script, app install and removal, diagnostics); account, firewall, package and uninstall release commands go to one device at a time.
- The tamper check now reports packaged agent binaries whose file capabilities differ from the package (rpm -V flag P), so a setcap backdoor on limdm or limdm-desktop is no longer missed.
- The agent no longer treats any process named limdm-desktop as the running desktop helper; only the packaged /usr/bin/limdm-desktop counts, so a renamed program cannot keep the helper from starting.
- A local session user can no longer flood the agent journal through the desktop socket: the "does not know the disk passphrase" event is accepted once per user and volume per hour.
- `/install.sh` rejects a CA answer that contains more than one certificate.

### Added
- Devices can be retired or deleted in bulk from the device list, confirmed by typing the number of devices; the side sheet of a retired device offers Delete.
- Bulk requests accept an Idempotency-Key, bulk sync skips devices still in the sync cooldown, and the bulk bar is disabled while a request runs, so a double click no longer queues commands twice.
- Bulk restart accepts a delay in minutes, so signed in users are warned before the reboot.
- Assigning a blueprint to many devices is now a single bulk request instead of one request and one list reload per device.
- **Breaking**: New check files.banner reports login banners that reveal the OS or kernel (the Fedora default /etc/issue), are empty, or have unsafe owner or mode; declare com.limdm.banner to comply. CIS 5.1.5 (sshd Banner) moved there from ssh.baseline and reports Banner none as a failure instead of passing silently.
- **Breaking**: New check accounts.integrity reports CIS 7.2.x account database problems (non shadowed passwords, duplicate IDs or names, a non empty shadow group, home directories missing or open to others).
- New report only check accounts.polkit flags local polkit rules or .pkla files that grant run0 or pkexec root without a password, and members of the empower group.
- New report only L1 check crypto.legacy fails when the system crypto policy is LEGACY (CIS RHEL 1.6.1).
- The agent detects image based systems (Fedora Silverblue, Kinoite, bootc). The installers refuse them with a clear message, and patch runs and self updates report them as unsupported instead of failing with dnf errors.

### Changed
- **Breaking**: Bulk actions on a selection that includes retired devices now act on the active devices and report how many retired ones were skipped, instead of refusing the whole selection. The bulk bar hides command actions when only retired devices are selected and names the number it will skip. Tags apply to retired devices too. The bulk response reports skipped devices by reason (skipped_wiped, skipped_retired, skipped_active, skipped_cooldown, skipped_catalog), with skipped as their total.
- **Breaking**: Changing the blueprint, desktop users or primary user of a retired device through PATCH /api/v1/devices/{id} is refused with 409; tags and attributes stay editable.
- **Breaking**: Agent installs and self updates on Fedora and RHEL no longer install weak dependencies (Recommends), as already on apt and zypper. The agent installs the tools it needs itself. The agent rpm no longer pulls the dnf4 Python stack onto dnf5 Fedora 41 and newer: it recommends dnf5-plugins there and dnf-plugins-core only on dnf4 hosts.
- **Breaking**: accounts.aging fails accounts whose last password change date is unset (Fedora installer accounts, aging disabled) or in the future, and the hint includes chage --lastday.
- **Breaking**: accounts.pwquality honours pam_pwquality module arguments and checks minclass, dictcheck, maxrepeat and enforce_for_root as well as minlen.
- **Breaking**: accounts.hash fails pam_unix sha256, blowfish and other non SHA512/yescrypt options, and lists accounts still stored with a weak hash.
- **Breaking**: logging.auditd fails while a task,never audit rule is loaded, and its remediation comments that rule out of Fedora's and RHEL's stock /etc/audit/rules.d/audit.rules, because the rule kept every LiMDM audit rule from recording anything.
- **Breaking**: os.supported uses SUPPORT_END from os-release for every distribution without distro-info data, so Fedora, openSUSE and CentOS Stream releases past their end of life fail, with a warning 30 days before.
- **Breaking**: crypto.policy also requires NO-HMAC-SHA1 (DEFAULT:NO-SHA1 alone kept HMAC-SHA1), accepts the BSI policy, and its hint names the missing subpolicies.
- **Breaking**: On Fedora the boot loader declaration reports a problem when it asks for a superuser other than root or for password protected booting, which Fedora's GRUB setup does not support, and boot.password says that only editing is protected.
- **Breaking**: On Fedora and RHEL the repository inventory and packages.signatures cover every repository dnf loads, including /usr/share/dnf5/repos.d, /etc/distro.repos.d, the libdnf5 configuration drop ins and repos.override.d. Signature checks switched off there fail, and the vendor pkg_gpgcheck default counts as verified.
- **Breaking**: Fedora devices are listed as not covered in the vulnerability view, because Fedora advisories carry no CVE references.
- **Breaking**: When an update rule installs OS or Flatpak updates, local users can no longer install those updates themselves through PackageKit or Flatpak, and GNOME Software no longer downloads or offers updates, even with stores_read_only off.
- **Breaking**: On Fedora 41 and later, declared package holds use dnf versionlock instead of excludepkgs, so held packages stay visible to dnf and their pending security updates are reported.

### Fixed
- A bulk action that fails on some devices completes the others and lists the failed devices, instead of reporting a total failure after an unknown part was done.
- Installing or removing a paused catalog app is refused, and bulk app commands skip devices whose catalog does not contain the app instead of reporting them as sent.
- The bulk response counts each device once even when the request repeats an id, and the German console no longer calls wiped devices deleted in the bulk notice.
- Fedora and RHEL devices no longer raise a false tamper alert for the systemd package's global drop in 10-timeout-abort.conf. Vendor drop ins that set only stop timeout behavior are accepted; drop ins in /etc and /run always count.
- Files and directories the agent creates under /etc get their SELinux policy label (for example systemd_conf_t for /etc/systemd/coredump.conf.d) instead of inheriting etc_t; existing ones are relabeled when the agent next rewrites them.
- `/install.sh` and `install-agent.sh` install a missing openssl command from the distribution, as on stock Fedora Workstation, Alpine or minimal Debian, instead of aborting with a wrong 'not supported' message. `/install.sh` does this only after the server accepted the token.
- The installers choose the package format from /etc/os-release like the agent does, so a Fedora host with Fedora's own apt package installed no longer takes the deb path.
- An unreachable osquery repository no longer aborts the agent installation on dnf and apt systems. osquery is installed separately and the agent retries it later.
- On dnf systems that already have osquery's own repository or a Fleet repository, the installers and the agent no longer add a second LiMDM osquery repository. The installer writes the same repository file as the agent.
- Installation and enrollment print one consistent next step: none after upgrading an enrolled device, and enrollment hints that use `--token-file -` instead of a token on the command line.
- GDM banner and hidden user list no longer create a minimal /etc/dconf/profile/gdm that shadows the vendor profile. On Fedora the greeter keeps reading the local, site and distro databases (authselect smartcard and fingerprint settings), and a previously written minimal copy is removed.
- accounts.umask no longer reports a non existent 0002 or 0007 umask from USERGROUPS_ENAB, and it shows the umask that running user sessions actually use.
- accounts.nullok and accounts.faillock name the authselect feature to enable on authselect systems. sssd-shadowutils no longer keeps a stock Fedora device in FAIL while no account has an empty password.
- accounts.su states that root is locked, and what that means, instead of claiming anyone with the root password can use su.
- mac.enabled and mac.enforcing catch selinux=0 or enforcing=0 in Boot Loader Specification entries (for example set with grubby --update-kernel=DEFAULT), in /etc/default/grub and in grubenv kernelopts, and name the file that carries the argument.
- With firewall enforce on, firewall.active reports firewalld zone openings the agent leaves in place (such as FedoraWorkstation 1025-65535) as a failed remediation, with the firewall-cmd commands to close them.
- firmware.updates no longer fails on Fedora for a disabled fwupd-refresh.timer while the firmware metadata is current.
- kernel.coredumps reads systemd-coredump's Storage across all systemd configuration directories, so a later vendor or runtime drop in that turns storage back on is caught.
- Declared package source disables work for Fedora repository files in /usr/share/dnf5/repos.d through a repos.override.d file, and a disable for a missing file is reported.
- A dnf update run that collides with PackageKit, dnf5daemon or another dnf transaction is retried an hour later inside the window instead of the next day.
- only_managed_remotes no longer disables an unmanaged Flatpak remote that still has installed apps or runtimes, so they keep getting updates. The agent reports such remotes instead.
- updates.security_age no longer restarts its clock when a single refresh returns an empty update list.
- The package inventory on rpm hosts with osquery includes source package names for advisory matching.
- `limdm-agent check` evaluates updates.security and updates.security_age instead of reporting NA.
- The software store lock also blocks GNOME Software installs through dnf5daemon and the Fedora third party repository switch on Fedora 45.

## 0.37.0 (2026-12-01)

This release fixes the findings of the first live audit of the Void Linux support (0.36.0) on a Void Linux GNOME device: the desktop helper without a user service manager, the root causes of the compliance results on Void, the runit lifecycle, xbps software handling and the local attack surface. Every finding was confirmed by an independent review. The failing compliance checks on a fresh Void install were confirmed to be the real device state (Void defaults), not missing permissions, paths or packages of the agent. Sign in (PAM and SSO) was not part of this audit.

### Security
- Void Linux: the agent and the watchdog now continue a stopped runsv and restart a watchdog run that is stopped or hung. A hung watchdog script ends after 10 minutes.
- On runit the watchdog kills a hung or frozen agent by its pid and checks that it restarted, so a control/k hook can no longer turn the kill into a no op.
- On runit the watchdog moves an agent that was put into another cgroup (frozen or limited by cpu.max, memory.max or pids.max) back to init's cgroup and reports it.
- On Void the integrity check reports an INSTALL or REMOVE script in the xbps package database that differs from the packaged one, so an edited removal gate no longer allows a silent uninstall.
- On Void the integrity check reports packaged scripts, binaries and service directories with a changed owner, group or other write access, or setuid or setgid bits, which xbps-pkgdb does not check.
- On runit, files added to the agent's or watchdog's service directory are reported, and hooks runsv would run (control, finish, check) are removed.
- On Void a changed or dropped remove-script or install-script of limdm-agent in the xbps package database is reported as tamper.
- On runit a frozen or throttled agent is detected from its cgroup, not only from its heartbeat file, so touching the heartbeat no longer hides it.

### Added
- Void Linux: the watchdog and the firewall service now keep their own root only logs, and the diagnostics bundle includes them.
- Void Linux: the agent now runs in its own cgroup with the same memory and task limits as the systemd unit (memory.high 2G, pids.max 4096).
- The desktop helper writes its errors to limdm-desktop.log in the user's runtime directory when it has no journal (Void Linux). The diagnostics bundle includes the tail of that file.
- When no tray host exists (GNOME without the AppIndicator extension on openSUSE or Void Linux), the hint that LiMDM shows no tray icon repeats every 30 days instead of only once.
- os.supported now fails on Void Linux when the running kernel series package (linuxX.Y) is no longer in the repositories.
- Void: old kernels no longer fill /boot and /usr/lib/modules over time.
- Void: the repository inventory now shows each repository's signing key, and packages.signatures names trusted xbps keys that no configured repository uses.
- The watchdog's update rollback check counts only a root xbps-install process, so a user process named like it can no longer postpone the rollback.

### Fixed
- Void Linux: the post update reboot now takes place at its planned time instead of being rescheduled every minute, because the agent no longer reads elogind's empty schedule as a cancel.
- Void Linux: a pending post update reboot no longer leaves /etc/nologin in place, which used to block SSH and console logins until someone rebooted by hand.
- Void Linux: runit now waits 10 seconds before restarting a crashed agent instead of restarting it every second.
- Void Linux and Alpine: when an agent self update does not complete, the console now shows the last lines of the package manager's output.
- Void Linux: watchdog errors now appear in the desktop log view and the diagnostics bundle instead of runsvdir's process title, which any user could read.
- Desktop helper on hosts without a user service manager (Void Linux): the agent leaves the first 2 minutes after login to XDG autostart. A helper on an old binary re-execs itself in its session after an upgrade instead of being killed and replaced by an agent child. Programs started in a session no longer inherit the agent's nice 10, idle IO class or umask 077. The helper exits when its session bus goes away after logout.
- Device lock on elogind GNOME sessions with an empty Desktop property (Void Linux GDM): a session the desktop locked now counts as locked. The agent no longer logs 'cannot lock' every minute, and sessions the desktop locks are counted in the lock result.
- The desktop helper ends its pending notifications and dialogs when it stops or restarts, so they are no longer left orphaned without a handler.
- On hosts without systemd the agent starts the desktop helper directly with an info log line. It no longer logs a systemd-run warning on every start, and session environment values are kept out of the log.
- The agent's direct desktop helper start under runit runs with normal priority and umask, without needless systemd-run attempts or warning lines.
- user_create and user_password now verify in /etc/shadow that chpasswd stored the password. On Void, where the chpasswd PAM service sets nothing, chpasswd now hashes the password itself with SHA512. A password that was not stored now makes the command fail instead of reporting success.
- accounts.umask and accounts.tmout now read /etc/bash/bashrc and /etc/bash/bashrc.d (Void, Gentoo). The TMOUT remediation also covers interactive non-login shells there.
- cron.perms now reports n/a when no cron daemon is installed, instead of PASS for leftover cron directories.
- Void Linux: the journald log source now ships the socklog logs (everything and secure, following svlogd rotation), and /var/log/sudo.log is no longer skipped as a journal copy when no journal exists.
- Declared time servers now reach chrony on Void Linux (and other stock chrony.conf files without /etc/chrony.d): the agent adds an include for /etc/chrony.d once and restarts chronyd.
- mac.enabled gives Void Linux specific AppArmor instructions and, on runit, fails when /etc/default/apparmor does not load profiles at boot (APPARMOR unset or disable).
- logging.sudo no longer passes on hosts without logrotate while LiMDM's /var/log/sudo.log grows unrotated.
- Void Linux: rsyslogd, metalog, isc-ntpd and ntpd-rs count as syslog and time services, and the remediations start an installed daemon instead of a second, competing one.
- runit services count as active only when they stay up (a crash looping daemon no longer passes), and time.sync fails when chronyc gets no answer from chronyd.
- Void: when no xbps repository can be read or synced (DNS, proxy or mirror outage), the pending update check and the update run now fail instead of reporting 0 pending updates and a successful run. Repositories that fail while others work show up as a pending warning.
- Void: an update run that could not sync any repository is no longer recorded as successful, and disabling every repository no longer leads to a false pass for updates.security.
- Void: installing dbus, elogind or another listed package for the first time after boot no longer marks the device as needing a reboot.
- Void: reboot detection now ignores first installs and also detects microcode updates (intel-ucode, linux-firmware-amd).
- Void: the autoremove step now removes the files of replaced kernels with vkpurge, keeping the running kernel, every packaged kernel and one fallback.
- Void and Alpine: package transactions no longer write to a pipe into the agent, so an agent restart no longer kills an update or install halfway through.
- Void: when another xbps holds the package database lock, the agent waits up to 15 minutes and then reports which process holds it, instead of running into unexplained timeouts.
- Void: catalog installs and agent self updates update xbps first, so they keep working after a new xbps release. Syncs no longer import new repository keys automatically.
- Flatpak: a declared remote that cannot be added (missing key, no network) is no longer retried and reported every cycle, and a remote added without a key is removed again instead of being reported as added.
- Slow or failing mirrors no longer delay the check in for minutes: an expired pending update list is refreshed in the background, Flatpak remotes are queried in parallel, and the cache age now includes time spent in suspend.
- Void: catalog apps now use the right Void package names (obs, wireshark-qt, telegram-desktop, handbrake), and vendor repository apps such as NetBird no longer try an xbps install that cannot work.
- Void: the hourly pending update check no longer downloads every repository index in full: it syncs the on disk index only when it changed.
- The agent exits at most 30 seconds after SIGTERM, also while a command hangs: runit and OpenRC never escalate a stop, so a hung command kept the old agent running through an update.
- The first check in after an agent start or a resume no longer waits for the pending update list (several minutes with slow mirrors): the list is collected in the background, and updates.security and updates.security_age report NA until it is there.
- Packaged runit files (finish, the watchdog's log service) are no longer reported and removed as foreign files by the integrity check; a test keeps the two lists in sync.

### Changed
- **Breaking**: Void Linux: delayed restarts and shutdowns no longer use runit's shutdown script. Terminals get no wall broadcast and /etc/nologin is no longer written. The agent keeps the time and announces a post update reboot again if a suspend made it miss the time.
- **Breaking**: Releasing, retiring or uninstalling the agent now removes LiMDM's nftables table inet limdm and its limdm-firewall boot service on Alpine and Void Linux.
- **Breaking**: Disk key escrow, company account confirmation and PAM sign in requests are refused for processes started by D-Bus activation. This closes a path where an SSH session of the same user could reach the seat session through the session bus on elogind hosts.
- **Breaking**: accounts.pwquality now also checks the passwd service stack. On Void and Arch, /etc/pam.d/passwd has its own pam_unix line, so the check reports FAIL there until remediation adds pam_pwquality to that file.
- **Breaking**: accounts.su now also checks /etc/pam.d/su-l (used by su -) and names every su PAM file without pam_wheel use_uid.
- **Breaking**: accounts.faillock now checks every password service (login, gdm-password, sshd, sudo, su, su-l, polkit-1) for pam_faillock preauth, authfail and account lines, and names each service that lacks them. An account line alone no longer passes.
- **Breaking**: accounts.umask now reports pam_umask umask= arguments weaker than 027 (for example su and su-l on Void). It also reports usergroups, or USERGROUPS_ENAB yes, that turns 027 into 007 for user private groups.
- **Breaking**: accounts.aging (now titled 'Password aging is configured') also checks INACTIVE in /etc/default/useradd and the aging of existing accounts with a password. Devices whose accounts have no expiry now report FAIL.
- **Breaking**: New report only check accounts.hash (CIS 5.4.1.4, 5.3.3.4.3). It requires ENCRYPT_METHOD SHA512 or YESCRYPT in login.defs and no weak hash on pam_unix password lines. It fails on Void, which sets no ENCRYPT_METHOD.
- **Breaking**: On hosts without logrotate (Void Linux), logging.sudo no longer writes Defaults logfile; sudo logs through syslog, and an existing LiMDM sudo drop-in with an unrotated /var/log/sudo.log now fails until the remediation rewrites it.
- **Breaking**: Void: default and vendor repositories in /usr/share/xbps.d can now be disabled (LiMDM masks them with a file in /etc/xbps.d, which is removed again on restore). Disabling an xbps.d file now leaves its non repository settings active.
- **Breaking**: On runit, `sv down` or `sv exit` of limdm-agent without a release from the console is now reported as a tamper event, and an agent that starts after a stop or hang of more than 3 minutes in the same boot reports the gap.
- **Breaking**: On runit (Void) only root and members of wheel or socklog can read the agent log through the desktop socket; members of adm or systemd-journal no longer can.

## 0.36.0 (2026-12-01)

Void Linux (glibc and musl) is now a supported platform for the agent: xbps package management, runit init with watchdog and heartbeat, logs through svlogd and socklog, elogind sessions, xbps packages in every release, install scripts and self update. Developed and tested on a real Void Linux GNOME device.

### Added
- Void Linux (glibc and musl, xbps, runit, elogind) is a supported agent platform. Releases ship four xbps packages (limdm-agent_<version>_linux_amd64.xbps, amd64-musl, arm64 and arm64-musl), built with xbps-create in a pinned Void container, listed in the signed SHA256SUMS and covered by the provenance attestation.
- The xbps package installs runit services in /etc/sv/limdm-agent (with svlogd logging) and /etc/sv/limdm-watchdog. Its INSTALL script enrolls from /etc/limdm/enroll.conf and links both services into /var/service; its REMOVE script refuses the removal of an enrolled agent without a release from the console, stops and unlinks the services and runs limdm-agent release, as on the other distributions.
- install.sh and install-agent.sh install the agent on Void Linux, picking the musl package on musl systems. xbps installs only from repositories, so the package goes through a temporary local repository; its checksum is verified against the signed release sums first.
- Agent self updates and the watchdog rollback work on Void Linux: the agent downloads the xbps package for its libc and installs exactly that version from a temporary local repository.
- CI builds, installs, updates and removes the xbps package in Void glibc and musl containers on every change.
- Agent: Void Linux (glibc and musl) is detected as its own family and reports its version as rolling.
- Agent: package inventory, installs, removals with a removal simulation, full upgrades and autoremove use xbps on Void and wait for a held package database lock.
- Agent: pending updates on Void come from xbps-install -Mun without touching the on disk indexes; every update counts as a security update.
- Agent: package holds on Void use xbps-pkgdb, and holds set by LiMDM are released after the agent package is removed.
- Agent: reboot required on Void detects a newer installed kernel and C library or init system upgrades since boot.
- Agent: xbps repositories from /etc/xbps.d and /usr/share/xbps.d are reported and judged by the package signature check; repositories in /etc/xbps.d can be switched off.
- Agent: on Void the osquery check is not applicable, the firewall uses the LiMDM nftables table, password quality and SSO login edit /etc/pam.d/system-auth, and persistent logging accepts and sets up socklog.
- Agent: a delayed reboot or shutdown on Void runs detached so the scheduled restart really happens.
- Agent: xbps, base-system, runit-void, socklog-void and Void kernel packages are protected from removal.
- Console: texts on package holds and the osquery check mention Void.
- Add runit service control on Void Linux: status, enable, disable, restart and reload through sv and /var/service links.
- Run the agent and its watchdog as runit services (packaging/runit), with the agent log kept by svlogd in /var/log/limdm-agent.
- Restore a downed, unlinked or stopped agent on runit, and restart an agent whose heartbeat file goes stale over two watchdog runs.
- Check the runit service files against the packaged copies and verify the agent package with xbps-pkgdb.
- Recognise elogind sessions by the audit session ID, so SSH processes on Void count as remote and seat processes as local.
- Schedule reboots and shutdowns on runit in a detached process, replacing a pending schedule, so delayed power actions run.
- Show the agent log in the desktop app and the diagnostics bundle from the svlogd file on runit, and skip the journald log source there.
- Load the LiMDM firewall table at boot on runit through a limdm-firewall service.
- Name the runit commands in the enroll hint and the limdm log hint on Void.
- Void Linux agent packages: releases ship limdm-agent_<version>_linux_amd64.xbps, amd64-musl, arm64 and arm64-musl, built with scripts/build-xbps.sh in a Void container pinned by digest, listed in the signed SHA256SUMS and covered by the provenance attestation.
- The xbps package installs the runit services /etc/sv/limdm-agent (with svlogd logging) and /etc/sv/limdm-watchdog with supervise state in /run/runit, and no systemd units.
- xbps INSTALL post creates /etc/limdm and /var/lib/limdm with mode 0700, enrolls from /etc/limdm/enroll.conf, links both services into /var/service and restarts the agent on upgrade.
- xbps REMOVE pre refuses the removal of an enrolled agent without a release from the console, then stops and unlinks the runit services and runs limdm-agent release, PAM, access and update cleanup as on the other distributions. Updates pass.
- The package removal now reloads sshd through runit (sv reload sshd) on Void.
- install.sh and install-agent.sh support Void Linux: they pick the musl package on musl systems, update xbps first and install the verified package from a temporary local repository.
- Agent self updates on Void download the xbps package for the host's libc and install exactly that version from a temporary local repository, so the watchdog rollback and update reporting work as on other distributions.
- The release package name pattern accepts xbps packages and the musl suffix, so the server imports and serves Void packages.
- CI builds, installs, updates and removes the xbps package in Void glibc and musl containers and checks that an enrolled agent cannot be removed.
- README and CHANGELOG list Void Linux, xbps and runit.

### Fixed
- The desktop app, tray and dialogs no longer show empty icon slots with current Adwaita (46 and later), which dropped emblem-documents, emblem-synchronizing and emblem-ok; a test keeps those names out.

### Changed
- Releases contain four xbps packages (x86_64, x86_64-musl, aarch64, aarch64-musl), built in pinned voidlinux containers and listed in the signed SHA256SUMS.
- CI builds, installs, updates and removes the xbps package on glibc and musl Void containers.

## 0.35.0 (2026-12-01)

This release fixes the findings of a fifth live audit of the agent (0.34.0), on openSUSE Tumbleweed GNOME: installation and the osquery repository, zypper patching, hardening with vendor configs in /usr/etc and SELinux, network, console and end user experience, observability and local attack surface. Every finding was confirmed by an independent review. Sign in (PAM and SSO) was not part of this audit.

### Security
- New report only compliance check boot.snapshots flags devices booted from a btrfs snapshot that is not the default subvolume.
- boot.snapshots also fails when the boot menu offers snapper snapshots taken before the agent was installed, which would boot the device unmanaged.
- packages.signatures now reads zypp.conf and its drop-ins on openSUSE, so turning off gpgcheck globally makes the check fail instead of reporting PASS.
- packages.signatures honours pkg_gpgcheck and repo_gpgcheck from zypp.conf, dnf.conf and the repo files.
- Notifications, X11 screen lock queries, per user Flatpak commands and polkit probes now run in a scope in the user's slice with a minimal environment, outside the agent's cgroup. A session bus address from the user's environment is used only when it is a unix socket, so autolaunch: and unixexec: no longer start user chosen programs.
- For users mapped to a confined SELinux user, programs the agent starts in their session (desktop helper fallback, dialogs, lockers, notifications) now run in that user's SELinux context instead of the agent's system_u context.

### Added
- limdm-server stops cleanly during package upgrades: TimeoutStopSec=400 covers the longest LIMDM_DRAIN_SECONDS, requests get 60 s instead of 15 s to finish, and a reached deadline is logged as a warning instead of a failed stop.
- After a transient systemd-run error the agent tries again for two minutes before it starts the desktop helper directly, so the helper normally runs supervised by the user's service manager and in the user's SELinux context.
- Devices on openSUSE Tumbleweed, Slowroll and MicroOS now appear in the console's list of devices without CVE data instead of looking free of vulnerabilities.
- The diagnostics bundle now shows the agent's memory from its cgroup (also on openSUSE without memory accounting), zypper log errors and the snapper snapshot list.
- New report only L2 check crypto.policy reports a system crypto policy that still allows SHA1 on Fedora, RHEL and openSUSE.
- DNS declarations now also apply on openSUSE Leap 15 and SLES 15 systems managed by wicked: the agent sets the netconfig static servers and search list, and restores the previous values when the declaration is removed.
- Log shipping now reads the event time from auditd lines (msg=audit(epoch)) and from lines in ctime form such as snapper.log, instead of stamping them with the read time.
- The integrity check now reports packaged agent files whose mode, owner or group changed (rpm). It also reports /etc/limdm, /var/lib/limdm and /run/limdm when they are not root owned directories or have wider permissions than expected.

### Fixed
- The osquery repository on openSUSE and SLES verifies only package signatures (repo_gpgcheck=0, pkg_gpgcheck=1), because osquery publishes no signed repomd.xml. install.sh and install-agent.sh now install the agent even when osquery cannot be installed.
- The agent rpm no longer pulls the dnf stack onto openSUSE (Fedora only recommends are conditional on dnf), and the install scripts detect SUSE by os-release even when a dnf binary is present.
- The agent rewrites the limdm-osquery zypper repository so it refreshes again, which unblocks zypper dup and PackageKit on Tumbleweed.
- The Add device page names all supported package managers, says osquery is installed only where a repository exists, and calls tokens enrollment tokens instead of one time tokens.
- openSUSE: the agent no longer asks zypper for the AppIndicator extension, which openSUSE does not package, and installs missing tools one by one after a failed batch, so notify-send gets installed and the hourly failing install with its repository refresh stops.
- The Add device page no longer scrolls sideways: the install command wraps and the side column stays visible at every width.
- Desktop notifications (remote shell start, device lock, restart warning, messages from IT) fall back to a D-Bus call through gdbus when notify-send is missing, so users are informed on systems without libnotify tools.
- When the desktop has no tray host (for example GNOME without the AppIndicator extension on openSUSE), the LiMDM helper tells the user once and offers to open the LiMDM app.
- 'limdm checks' and the desktop app show the check status and known detail texts in the user's language, and zypper errors appear as plain messages instead of raw XML.
- The German console now addresses admins formally (Sie) throughout, and the translation check rejects informal forms.
- Copy buttons for tokens, temporary credentials and recovery keys show an error when the browser denies clipboard access, and the token text is selected for a manual copy.
- The recovery key reminder is retried hourly instead of every agent cycle when no notification can be delivered.
- On openSUSE Tumbleweed and Slowroll, the pending update list now comes from a dry run of the distribution upgrade instead of the invalid `zypper list-updates --dup`, so updates.security and updates.security_age report real results again.
- The pending update inventory on Tumbleweed and Slowroll lists the packages the next dup would upgrade, install (new kernels) or change vendor for.
- The software catalog now detects and installs Firefox, Thunderbird, FreeCAD, Nextcloud and the Wireshark GUI under their openSUSE package names.
- After a snapper rollback of /etc/limdm, the agent restores its newer device certificate from /var/lib/limdm, so the device keeps its identity instead of getting 403 until it is re-enrolled.
- On transactional SUSE systems (MicroOS, Aeon, Kalpa, SL Micro), update runs now report 'unsupported' and package installs give a clear error instead of zypper failures.
- The repository inventory shows the effective signature state of rpm repositories, so openSUSE repos no longer appear unsigned while their check is global.
- modules.filesystems is fixed on openSUSE, where vendor install lines used to win over the LiMDM file.
- sudo declarations no longer fail on openSUSE because of the read only vendor /usr/etc/sudoers. LiMDM's own 60-limdm drop-in gets mode 0440 again, and the restore of the previous sudo files works on these hosts.
- New recovery keys use Argon2id on volumes that already use Argon2, and disk.kdf ignores PBKDF2 slots of systemd TPM2, FIDO2 and PKCS#11 tokens.
- Shell profile checks (umask, TMOUT) also read the /usr/etc vendor profiles when /etc has none.
- SSH server and client remediations (ssh.baseline, ssh.crypto, ssh.strict, ssh.client_crypto) now work on openSUSE Tumbleweed, Leap 16 and SLE 16, where the main files live in /usr/etc/ssh. ssh.crypto now reports an error instead of staying FAIL silently, and ssh.perms also checks the vendor sshd configuration.
- A declared SSH Port or ListenAddress no longer locks SSH out. The agent labels the port ssh_port_t under SELinux, opens it in firewalld or ufw, checks after the reload that sshd listens on it, and puts the previous configuration back if it does not.
- The SSH client crypto check now evaluates only the system wide client configuration, never root's own ~/.ssh/config, including on openSUSE where ssh_config lives in /usr/etc/ssh.
- NTP declarations now work with chrony on openSUSE and other systems that read /etc/chrony.d, not only with Debian's /etc/chrony/sources.d or systemd-timesyncd.
- Volume inventory no longer lists Snapper's .snapshots subvolume and checks encryption only once per device, which removes about 30 redundant process launches per cycle on openSUSE btrfs installs.
- The agent caches sshd -T results while the SSH server configuration is unchanged and skips the per user Match probes when no Match block exists. This removes about 29 sshd runs per check cycle.
- The desktop helper and dialogs start in the user's service manager also where systemd-run --machine fails from the agent (seen on openSUSE Tumbleweed): the agent retries through the user's own session bus before it falls back to starting them directly.

### Changed
- **Breaking**: Agent self updates and the install scripts on openSUSE and SLES no longer install new Recommends such as firewalld (zypper --no-recommends), as on Debian and Ubuntu.
- **Breaking**: the install command on the Add device page no longer exports LIMDM_TOKEN into the admin's shell. It assigns the token for sudo only and starts with a space, so bash keeps the line, token included, out of the shell history.
- **Breaking**: Security update runs on openSUSE Leap and SLES now install patches that suggest a reboot (kernel, glibc) and mark the run as failed if security patches are still pending afterwards.
- **Breaking**: OS update runs on every distribution (not only Debian and Ubuntu) are now deferred while a laptop runs on battery and retried later in the window.
- **Breaking**: A zypper update whose package script failed (exit 107) is now reported as installed with warnings, with the failed scripts named, and the automatic reboot waits for a clean run.
- **Breaking**: Kernel module blacklists now live in /etc/modprobe.d/00-limdm-hardening.conf and 00-limdm-custom.conf. The old 60 and 70 files are removed, so they take effect on openSUSE, and the remediation reports an error when a module stays loadable.
- **Breaking**: accounts.aging and accounts.umask read the openSUSE vendor /usr/etc/login.defs and the login.defs.d drop-ins, so accounts.aging on Tumbleweed now reports FAIL instead of NA.
- **Breaking**: mac.enabled and mac.enforcing check the SELinux mode for the next boot (/etc/selinux/config, kernel command line) and permissive domains, so a change that only applies after reboot no longer passes.
- **Breaking**: New report only checks accounts.su (su restricted by pam_wheel) and accounts.shared_root (openSUSE root password as a shared admin secret). A later Defaults !targetpw is now evaluated, so ALL rules count as admin rights.
- **Breaking**: On openSUSE, declared CA certificates now also reach Firefox and other NSS programs: the agent installs p11-kit-nss-trust in place of mozilla-nss-certs while certificates are declared.
- **Breaking**: The firewall.active check now also fails for active firewalld policies that let unsolicited traffic from the network reach the host (target ACCEPT, wide port ranges, whole protocols, or open rich rules).
- **Breaking**: The account inventory now also marks users as admin when sudoers names them directly, when sudoers grants an admin group they belong to through their primary group, or, for local users, when they are in a root equivalent group (docker and similar) or have doas rules. Before, only members of sudo, wheel and admin counted, so accounts like a sudoers NOPASSWD user on openSUSE now appear as admin and stay in the minimized inventory.
- **Breaking**: The tamper check accepts the package removal's release.conf drop in only while an uninstall release from the console is valid. Without a release it reports the drop in and deletes it, so the stop protection of the agent and watchdog can no longer be lifted silently.

## 0.34.0 (2026-12-01)

This release fixes the findings of a fourth live audit of the agent (0.33.0) on Ubuntu 26.10 GNOME: regressions of 0.33.0, the agent to server protocol, data integrity between device and console, robustness, privacy, operations and end user experience, and a deep security review of root operations. Every finding was confirmed by an independent review. Sign in (PAM and SSO) was not part of this audit.

### Security
- The watchdog now detects an agent moved into a child cgroup or out of its unit (where it could be frozen or limited unseen), kills it for a clean restart and reports the tampering.
- A local user running sudo in a loop can no longer crowd root sshd, su and audit lines out of the reserved log bucket: user sudo and su lines now have their own per user bucket, capped at a quarter of the daily log volume.
- Device event times are now corrected by the agent's known clock skew and kept by the server between the previous check in and now. A wrong or tampered device clock can no longer reorder the timeline, dodge retention or backdate a tamper release claim.
- A journal entry larger than the 8 MiB read window no longer stops journald log shipping for good: the agent ships a placeholder line with the sender's uid and command and moves on.
- User programs the agent starts in a desktop session (messages, lock screen fallbacks, the desktop helper fallback) now run in a scope in the user's slice, not in the agent's service cgroup. They no longer get the agent's environment, and the desktop app runs Python isolated, without user site packages.
- Removing an AppImage no longer follows symlinked directories in its path, so a swapped directory cannot redirect the removal outside the user's home.

### Added
- The watchdog now also restores cpu.idle, cpu.weight and memory.swap.max written directly into the agent's cgroup and reports the change.
- The time servers declaration gains an NTS option, so declared chrony servers can stay authenticated instead of replacing Ubuntu's NTS pools with plain NTP.
- New report only compliance check storage.free flags nearly full or read only /, /var, /boot and /boot/efi file systems.
- A panic in a desktop request, a log pass, a cycle or a command no longer crashes the root agent: it is logged with its stack, raised as an event, and the command is answered as failed.
- The agent keeps backups of agent.json and ca.crt and starts from them, with an event, when the files are damaged, instead of restarting in a loop.
- Excepted compliance checks are still evaluated (never remediated), and their detail shows the current real outcome as audit evidence.
- The AppImage inventory finds homes through the account database (including /var/home) and, without logged_in_users, reports files in homes without their private directory path.
- CIS evidence outside Ubuntu 24.04 now labels the benchmark as the closest edition, mapped by title, instead of claiming the Ubuntu 24.04 benchmark.
- The opt in DNS over HTTPS fallback now runs only when the system resolver cannot resolve the server name, not when the server refuses or times out.
- `limdm privacy` and a new Privacy page in the desktop app show what the device reports to IT (signed in users, IP addresses, log shipping and user session journals, custom checks) and what IT may do on it (remote scripts, remote support shell, containers and VMs, lock and wipe); `limdm info` now also says whether a remote support shell is allowed.
- The recovery key reminder now waits longer each time it is closed (10 minutes, 1 hour, then daily) and offers an 'I do not know it' answer that informs IT and stops the reminders for that disk.
- At startup the agent deletes script files that a remote script left in /var/lib/limdm when the agent was stopped during the run.

### Fixed
- A failed ssh.socket restart after a Port or ListenAddress change now restores the previous SSH configuration so sshd stays reachable, and the change is retried on the next cycle.
- The osquery repository is restored before each osquery upgrade, so a release upgrade that switched it off no longer leaves osquery on its old version; backup and disabled source files no longer count as an osquery source.
- Agent notifications and X screensaver queries no longer open runuser PAM sessions, so the shipped admin trail is no longer filled with the agent's own session lines.
- A retired device that is deleted while offline now still receives 410 Gone, so its agent releases management instead of later locking its owner out with the offline lock.
- An unreadable escrowed recovery key no longer makes every check in of a lost device fail with 500; the key is skipped and audited, and the lost mode command is delivered with the remaining keys.
- Check ins are now idempotent: a check in resent after a lost answer no longer duplicates script results, device events, tamper alerts, webhooks or audit entries, and a device can no longer attach output to an already finished script command.
- A check in that the server refuses as malformed or too large no longer blocks the device forever: the agent sets the offending queues aside locally, keeps sending command outcomes, and splits large result backlogs over several check ins.
- A busy agent download slot during a rollout no longer pauses the device's poll and check in; only the next update download waits, so lock, lost mode and wipe stay fast.
- A device whose user list signature is invalid, or whose database clock jumped back, no longer checks in every 10 seconds and runs into rate limiting.
- The VPN inventory no longer reports OpenVPN as active on Debian and Ubuntu just because the openvpn package's umbrella unit is running.
- The VPN inventory now lists active NetworkManager VPN and WireGuard connections, including LiMDM's own OpenVPN profiles, together with their tunnel interface.
- The snap inventory now shows the full tracking channel (for example latest/stable/ubuntu-26.10) instead of a shortened "latest/stable/…".
- The agent now asks the Snap Store for pending snap refreshes at most every 6 hours instead of at every check in.
- The account inventory now reports expired accounts as "expired" and expired passwords as "password_expired" instead of "usable".
- The last login and its source host in the console are now at most an hour old, and a login from a new source host shows up at the next check in.
- The Level 1 check accounts.sudo_auth is renamed to "sudo reauthentication is not disabled, expires within 15 minutes", because it never claimed that NOPASSWD rules are absent (that is accounts.sudo_nopasswd at Level 2).
- Update run and pending reboot times recorded while the clock was ahead are reset with an event, so patching and updates.security no longer stall until real time catches up.
- Packages left unpacked or half configured by an interrupted dpkg run now appear in the inventory and CVE matching. The agent repairs them in its own unit, so an agent restart cannot cut the repair off.
- A full disk no longer turns a healthy agent update into a rollback, and a rollback that failed is reported as failed instead of as restored.
- Agent restarts no longer run apt-get update again when the package lists were refreshed within the last hour.
- A failed install of missing agent tools (notifications, dialogs, auditctl) is retried after an hour instead of a day.
- While privacy.network_info is off, shipped logs mask Wi-Fi SSIDs, BSSIDs and IP addresses, except in security lines.
- While privacy.logged_in_users is off, the inventory reports last logins by month only, omits full names and home paths of personal accounts, and lists AppImages in homes as ~/file name without owner.
- The diagnostics bundle no longer includes journal lines from user sessions, unless the logging item ships user journals.
- The account inventory lists local accounts, admins and directory accounts with a home on the device only, so an enumerating LDAP or AD directory no longer puts every employee into each status.
- Disk recovery key creation from the desktop now tells a wrong passphrase apart from other cryptsetup failures, reports those failures to IT as events and removes a key slot it added when the key could not be verified or stored, so retries no longer leave orphan key slots.
- After a package upgrade the agent stops desktop helpers that still run the old binary and starts the new version within two minutes, so tray, reminder and sign in fixes reach running sessions without a logout.
- The tray icon only sends icon, tooltip and menu updates when something changed, which ends the gnome-shell AppIndicator stack traces logged every 15 seconds.
- `limdm recovery-key` over SSH now refuses before asking for the disk passphrase, and `limdm info` in a remote session says to run it at the device itself.
- LiMDM windows and dialogs now group with the LiMDM launcher on Wayland, and its notifications are filed under LiMDM in the desktop's notification settings.
- CLI polish: `limdm log -n` errors are shown once and translated, `limdm-agent help` works without root, `limdm info` no longer shows the internal declaration token, and enrollment only suggests enabling the service when it is not enabled yet.
- German texts in the CLI, tray and app now use 'Synchronisation' consistently instead of mixing it with 'Check in'.
- The terminal of a remote support shell now belongs to the shell account (mode 0620, group tty), so screen, pinentry, write and other tools that reopen the terminal work.

### Changed
- **Breaking**: Removing the agent from a retired device now needs the server's signed retirement proof, which servers send with their 410 answer from this release on (older retired devices pick it up within 24 h). An enrollment record kept outside /etc/limdm and /var/lib/limdm also stops deleting both directories, or the command key in state.json, from passing for a never enrolled device or allowing an unsigned uninstall release.
- **Breaking**: The post update reboot can no longer be pushed out by replacing it with a far future or different shutdown, and a cancel noticed late (suspend, stopped agent) is still rescheduled until the device has restarted.
- **Breaking**: An uninstall release now counts only within two hours of its creation in the console (previously 24 hours), so a saved copy cannot be reused later. A release delivered later must be issued again.
- **Breaking**: Automatic blocking of an agent release now only counts failure reports from devices enrolled at least 7 days before the release appeared, so newly enrolled devices cannot block releases fleet wide.
- **Breaking**: Commands interrupted by an agent restart (wipe, user password, package and other synchronous commands) are now reported as failed with an unknown state instead of succeeded; only reboot, shutdown and an already started wipe are reported as done.
- **Breaking**: Switching off a CVE feed now deletes its imported data. The vulnerabilities page warns about devices that have no current CVE data (feed off, never imported or older than 7 days) instead of showing them as clean.
- **Breaking**: For devices that reach the server through a proxy, the console now marks the public address as the proxy's ("(proxy)") and no longer geolocates it.
- **Breaking**: A check in that reports a machine ID or serial different from the enrolled one is now recorded as a tamper event (audit, device flag, notification), so cloned identities and swapped boards no longer go unnoticed.
- **Breaking**: Reboot, shutdown, script and shell commands are refused with a clear result when the agent cannot save its state (full or read only /var), so they can no longer repeat after a restart.
- **Breaking**: The offline lock no longer fires in the first 10 minutes after boot, before time sync, when the hardware clock lost its time. After that grace a clock that is still behind locks as before.
- **Breaking**: Custom compliance queries can no longer read the osquery tables file, hash, processes, last, logged_in_users and user_ssh_keys, network tables work only while privacy.network_info is on, a failed compare no longer reports the observed value, and with four eyes on, a custom check item with a query needs a second admin.
- **Breaking**: Without a com.limdm.privacy item, agents no longer report IP addresses, routes, DNS, signed in users, login sources and account full names. Assign a privacy item with network_info and logged_in_users set to true to keep the previous inventory.
- **Breaking**: A message sent to a device where nobody is signed in to a graphical session no longer fails. The command succeeds as queued and the message is shown at the next login within 7 days. Users can read the last 10 messages again with `limdm messages`.
- **Breaking**: `limdm-desktop` no longer accepts `--message` and `--message-title`; messages from IT use `--message-stdin` only, so their text never appears in the process list.
- **Breaking**: The remote shell refuses accounts that a polkit rule lets run pkexec, manage systemd units or install packages without a password, unless root shells are allowed. Members of the shadow and empower groups now count as root equivalent, also in the admin membership compliance check and for helpdesk user commands.
- **Breaking**: The desktop app shows the agent's journal lines only to root and members of adm, systemd-journal or wheel, the groups journald lets read them. Other local users see that the logs are withheld.

## 0.33.0 (2026-12-01)

This release fixes the findings of a third live audit of the agent (0.32.0), this time on Ubuntu 26.10 GNOME: installation and enrollment, software and snaps, hardening with sudo-rs, network with netplan, remote management, observability and local attack surface. Every finding was confirmed by an independent review. Sign in (PAM and SSO) was not part of this audit.

### Security
- A local user can no longer stall the agent's check in with a FIFO or a device link in place of ~/.pam_environment or ~/.config/environment.d files: the agent reads them non blocking, below the home only and as regular files only.
- Reads of a user's Flatpak repository config and keyring no longer block on a FIFO or follow a device link.
- Tamper reports that claim a console release are marked in the console when the server never delivered an uninstall release to the device, and a forged release file on the device is removed and reported.
- Moving /etc/limdm/device.pem away no longer counts as a never enrolled device: removal, release, re-enrollment and the watchdog still require the console release, and the missing key is reported.
- Security only update runs now also upgrade osquery from its own repository, so the inventory tool that runs as root gets its fixes.
- install-agent.sh verifies and installs a private root owned copy of the package, so a package directory writable by others can no longer swap the file between the checksum check and the install.
- The remote shell root guard and accounts.admins now see sudo rights granted in /etc/sudoers-rs.
- sudo, su, pkexec and passwd lines that users trigger always ship as security lines. A single user flooding the journal can use at most half of the daily log quota, so file, container and root lines keep shipping.

### Added
- The tamper check now also covers the Debian removal script and verifies the agent's packaged binaries with dpkg or rpm, so an edited prerm or a wrapper binary is reported.
- The watchdog now detects resource limits written directly into the agent's cgroup (cpu.max, pids.max, memory.max, memory.high), restores the unit's values and reports it as tampering.
- Read only software stores now cover snapd's polkit actions, so stores_read_only holds on Ubuntu as well.
- os.supported warns in its detail 30 days before a Debian or Ubuntu release reaches its end of life.
- kernel.selfprotect now also checks and enforces Ubuntu's AppArmor restriction of unprivileged user namespaces.
- The snap inventory reports pending refreshes from the store, so outdated snaps such as Firefox are visible per device.
- The diagnostics bundle includes the unattended-upgrades log, the apt terminal log and the snap change history.
- The inventory and device header show the Ubuntu Pro state: attached or not, and the enabled services (esm-infra, esm-apps, livepatch).

### Fixed
- A check in cycle that runs longer than 30 minutes is now reported to the console with the step it waits in, also when the watchdog had to restart the agent.
- A post update restart cancelled at the device with shutdown -c is now scheduled again for the planned time and reported to the console.
- The desktop helper autostart file in /etc/xdg/autostart is now a config file, so local edits such as Hidden=true survive agent updates.
- On Ubuntu and Debian, update runs that stop for battery power, a metered connection or a package manager lock are deferred and retried 15 minutes later in the window, with no problem raised. The full updates (apt-get) path now also waits for AC power.
- CVE findings on Debian and Ubuntu now cover only the packages of the running kernel ABI, so leftover old kernel packages no longer create findings that updates never clear.
- The software catalog no longer reports an app as installed because of an Ubuntu transitional snap package; it checks the snap itself.
- Catalog apps installed as snaps (for example Firefox on Ubuntu) now show as installed and can be removed from the catalog. On Ubuntu without Flatpak, catalog installs try the distribution package first.
- logging.sudo now passes with sudo-rs (Ubuntu 25.10 and later). The remediation writes only settings sudo-rs accepts, which ends the failing visudo retry on every cycle.
- mac.enforcing names the AppArmor profiles in complain mode and fails when no profile is loaded.
- Snap inventory stores the publisher correctly (no stray asterisk) with its verified or starred status, plus revision, tracking channel and any refresh the store offers, and the console shows them.
- The disk inventory keeps the NVMe system disk and its SMART health when a USB stick, SD card or second disk is attached on devices with osquery.
- Account last login and source host are filled from the journal (logind sessions and sshd logins) on systems without lastlog or wtmp, such as Ubuntu 26.04 and later.
- Lenovo devices report the same model name (for example ThinkPad E14 Gen 4) with and without osquery, not the machine type.
- OpenVPN profiles on Ubuntu (netplan backend) are now imported once: duplicates are no longer created every cycle, removed profiles are deleted from netplan, and inline keys used by netplan connections stay in place.
- Outbound deny now allows NTS key exchange (4460/tcp), so chrony keeps syncing time with Ubuntu's default NTS pools.
- A declared SSH Port or ListenAddress now applies on systems with socket activated SSH (Ubuntu 22.10 and newer) without a reboot.
- A declared proxy now also applies to snapd, so snap refresh works behind a mandatory proxy; removing the declaration unsets it.
- Package transactions (flatpak, pacman, apk, zypper) now run with the declared proxy.
- New declarations are now applied within a minute even if a quick check in for commands happens in between.
- The certificate inventory and 'limdm certificates' show a CA as missing until the trust store rebuild has succeeded.
- IT messages no longer put their text in the process list: the desktop notification only announces the message, the dialog shows it, and texts starting with a dash no longer break notifications.
- An idle desktop tray no longer makes the agent start loginctl processes every 15 seconds: session checks for status requests are cached longer and batched.
- A failed script without a shebang line now explains in its error output that it ran with dash or another non bash /bin/sh, so mixed results across distributions are easy to trace.
- limdm info and the desktop app no longer show the OS version twice (for example 'Ubuntu 26.10 26.10').
- Checking who is asking the agent now costs two loginctl calls per request instead of one per session of the user.

### Changed
- **Breaking**: The uninstall release is now the signed console command itself; a hand made or touched /var/lib/limdm/uninstall-allowed no longer allows removal, release or re-enrollment, and a release issued before this update must be sent again.
- **Breaking**: limdm-agent release with LIMDM_PACKAGE_RELEASE set now also needs the console release on an enrolled device; without it the release is refused and reported, so IT locks and lost mode stay.
- **Breaking**: install.sh falls back to GNU wget when curl is missing, so enrollment works on a stock Ubuntu Desktop; the console's install command now picks curl or wget itself.
- **Breaking**: the deb and rpm packages only recommend osquery, so a plain apt, dnf or zypper install works without the osquery repository; the agent sets up the repository and installs osquery in its first cycle.
- **Breaking**: Debian agent self updates and console deb artifacts install without Recommends, and the self update refreshes the package lists first, so a new dependency no longer fails on stale lists.
- **Breaking**: Retiring a device or removing the agent package now turns Ubuntu's unattended-upgrades back on and removes LiMDM's snap refresh hold or timer, so the device keeps getting updates after it leaves management.
- **Breaking**: With snap_refresh set to hold, OS update runs now refresh snaps such as Firefox in their window and ring, and LiMDM sets the hold or timer again if it was changed on the device.
- **Breaking**: On Debian and Ubuntu, an OS update run that leaves security updates pending (because of local unattended-upgrades settings or kept back packages) is now recorded as failed and lists those packages, so updates.security no longer passes on it.
- **Breaking**: Read only software stores now also block snap installs from Ubuntu App Center and snap install for non-root users, as well as PackageKit downgrade, reinstall, signing key trust and offline updates.
- **Breaking**: The console's Update now command also refreshes snaps, and its result includes the snap output.
- **Breaking**: os.supported now fails on Debian and Ubuntu releases past their end of security support, using the distro-info-data tables on the device. Ubuntu ESM dates count only when Ubuntu Pro is attached.
- **Breaking**: packages.signatures now fails for apt sources with allow-insecure, allow-weak or allow-downgrade-to-insecure (one line and deb822 format).
- **Breaking**: packages.signatures now fails when apt.conf turns off signature checks globally (AllowUnauthenticated, AllowInsecureRepositories, AllowWeakRepositories, AllowDowngradeToInsecureRepositories).
- **Breaking**: The sudo compliance checks also read /etc/sudoers-rs, which sudo-rs uses in place of /etc/sudoers, and follow the include lines. accounts.sudo_auth fails when /etc/sudoers-rs does not include /etc/sudoers.d.
- **Breaking**: kernel.coredumps now fails while core_pattern pipes crashes to apport or another helper. On Ubuntu the remediation turns off apport and whoopsie (CIS 1.5.5).
- **Breaking**: boot.secureboot now fails when shim validation is disabled (mokutil --disable-validation). The detail also names firmware setup mode.
- **Breaking**: firmware.updates now fails while fwupd has no current LVFS metadata (never downloaded or older than 14 days), and the remediation downloads it.
- **Breaking**: mac.enabled now fails when AppArmor has no profile loaded in enforce or complain mode, or when apparmor.service is disabled.
- **Breaking**: Log shipping now includes root journal lines that remote scripts and the support shell write (useradd, sudo, runuser, systemctl and so on). Only lines the agent binary writes itself are still filtered, so admin actions show up in the central log.
- **Breaking**: With journald shipping on, a /var/log pattern no longer ships the rsyslog copies of the journal (auth.log, kern.log, syslog, ufw.log, messages, secure and similar), so lines stop arriving two or three times and forged sshd lines in auth.log are gone. Name a file explicitly to ship it anyway.
- **Breaking**: Journal shipping no longer includes the desktop and application lines of user sessions (uid 1000 and up) unless the new logging option user_journals is on. The security lines of users (sudo, su, sshd) still ship.
- **Breaking**: On Ubuntu, managed WiFi, EAP and WireGuard profiles that NetworkManager moved to netplan after a local change are reset to the declaration, so PSK changes and profile removal apply again. Local edits to managed profiles no longer survive.
- **Breaking**: firewall.active now fails on ufw when a rule allows inbound traffic from anywhere on every port, a whole protocol or a port range wider than 1024 ports.
- **Breaking**: Declared NTP servers now replace Ubuntu's default NTS pools and win over DHCP time sources instead of only being added next to them.
- **Breaking**: Tray, desktop app and limdm info now warn when the device has not synced for three check in intervals, and Sync Now (and limdm sync, which now exits non zero) reports that the agent is still busy instead of success when a cycle has been running for minutes.

## 0.32.0 (2026-12-01)

This release fixes the findings of a second live audit of the agent (0.31.x) on a Manjaro GNOME device: regressions of 0.31.0, connectivity, software, hardening, network security, remote management and user experience, observability and local attack surface. Every finding was confirmed by an independent review. Sign in (PAM and SSO) was not part of this audit.

### Security
- Package scripts accept the retired marker only when `limdm-agent retired-release` confirms it against the saved state; a marker without a retired state is reported to IT. Escrowing a disk key from the desktop is refused while the same user also has an SSH session.
- The remote support account is closed again at agent start when a session was cut off by an agent restart, and its files in temporary directories and its at jobs are removed after each session.
- The agent now sends a systemd watchdog heartbeat, so systemd restarts a frozen or hung agent within three minutes. The watchdog timer refuses systemctl stop like the agent does.
- desktop.screenlock now fails when a user overrides the dconf profile with DCONF_PROFILE, which would bypass the locked screen lock and media settings.
- The watchdog now detects and undoes a freeze written directly to the agent's cgroup.freeze, which systemd does not report.
- Socket operations that change the device are refused for jobs started with systemd-run --user, even after the SSH session that scheduled them has ended.
- With the store lock on, users can no longer install Flatpak bundles. While an update rule installs Flatpak updates, they also cannot run system Flatpak updates outside the rule's window and ring.
- Root CAs added with trust anchor --store or placed in /usr/share/ca-certificates/extra now show as unmanaged anchors in the certificate inventory.
- Messages from IT are no longer visible to other local users in the process list while the dialog is open.

### Added
- The watchdog reports a tamper event when the pacman removal hook is missing or overridden in /etc/pacman.d/hooks or a HookDir.
- A watchdog run that hangs now ends after five minutes, so the next run of the timer still starts.
- The agent now also guards limdm-watchdog.service: it removes a mask and reports drop ins or a failed watchdog run.
- On Arch based systems the agent removes and reports a pacman hook that overrides or disables the LiMDM removal hook.
- After a resume from suspend or a change of network, the agent drops its old connections and checks in and polls within seconds instead of waiting out the remaining interval or backoff.
- Package transactions now run in their own systemd unit, so agent restarts no longer interrupt them. A pacman lock left by an interrupted transaction is reported, not removed.
- New L2 check firmware.updates reports pending firmware updates and, with remediation, enables the fwupd metadata refresh timer, which Arch and Manjaro leave disabled.
- New L2 checks kernel.lockdown (report only) and kernel.selfprotect (sysctl remediation for ldisc autoload, BPF JIT hardening, unprivileged BPF, protected links, FIFOs and regular files, SysRq).
- os.supported now fails on Manjaro when the running kernel series has reached end of life and left the repositories.
- A declared login banner (com.limdm.banner) now also appears on SSH logins without a separate com.limdm.ssh option.
- New L2 check ssh.client_crypto hardens the system wide SSH client (strong algorithms, hashed known_hosts); hmac-sha1-etm now also counts as a weak MAC for the SSH server.
- The search icon cache in /var/cache/limdm/search is now bounded (7 days, 300 icons) and refreshes old icons; search icons load in parallel.
- Repeated drift (a control remediated again, a firewall rule added again) is now reported as an hourly count instead of being hidden for 6 hours, and the compliance history records a 'remediated' entry when the agent fixed a check.
- The diagnostics bundle now includes agent and watchdog unit state, the clock and NTP state, the size of the agent state and log spool, and the declarations and checks that failed in the last cycle.
- The inventory reports battery health (capacity against design, charge cycles) and NVMe disk health (wear, spare, media errors, critical warnings), and the console shows them.
- The account inventory reports the local password state, its last change and the last login (the source host only with privacy.logged_in_users), and the console flags admin accounts with a usable password and accounts without one.

### Fixed
- A device IT retired can now remove limdm-agent through the package manager or `limdm-agent release` without a console release, which it can no longer receive.
- Remote support shells now start with umask 022 and normal CPU priority instead of the agent service's 0077 and nice 10.
- A retired device no longer enforces the old idle screen lock or starts the desktop helper.
- Saving the agent state now writes and syncs the state once instead of twice, and the backup keeps the previous version through a hard link.
- A runtime mask (systemctl mask --runtime) of the agent or watchdog is now really removed. Before, it was reported as unmasked while the agent stayed down until reboot.
- The agent health checks its HTTP/2 connection to the server with PINGs, so after a roam or a lost path it reconnects within about 40 seconds instead of hanging silently for minutes.
- When the server rejects the device certificate (401), the agent renews it at once (at most hourly), and the renewal window follows the server's clock, so a device whose clock runs far behind no longer locks itself out.
- Agent update packages now download in the background and resume after an interruption, so lock, lost mode and wipe commands no longer wait up to 30 minutes for a slow download.
- With a declared proxy that cannot be reached (outside the office), the agent goes direct for five minutes after the first failure and gives up on the proxy after 5 seconds instead of 15 seconds per request.
- Flatpak remotes left without a signing key by a failed add, including those left by older agents, are removed and added again on the next cycle. The error now suggests using the remote's .flatpakrepo file.
- The packages.signatures check on Arch and Manjaro now inherits the global SigLevel for repositories without their own, and treats TrustAll as unverified. This fixes false FAIL and false PASS results.
- On Arch and Manjaro, catalog state no longer starts one pacman process per uninstalled app every cycle. Results are cached until the package database changes.
- Less CPU per cycle: desktop version lookups are cached until the binary changes, and the firewalld inventory starts one firewall-cmd process less.
- The hourly pending update check on Arch and Manjaro keeps its private copy of the package databases between runs, instead of downloading changed databases every hour.
- firewall.active now fails when firewalld or ufw is running but disabled at boot, and remediation enables the unit again without restarting it.
- firewall.active no longer passes an IPv4 only nftables drop chain or ufw with IPV6=no on hosts with a global IPv6 address.
- ssh.perms no longer changes the mode of package files outside /etc/ssh that sshd_config.d symlinks point to (systemd userdb drop-in)
- Postponing an update restart from the restart dialog works again; the dialog now runs in the user's own service manager instead of a seatless runuser session.
- On GNOME the agent installs the AppIndicator shell extension so the LiMDM tray icon can appear; users enable it in Extensions if it is not enabled yet.
- Agent errors, the update mode and the desktop login mode are shown in the user's language in limdm and the desktop app; a test now requires a translation for every agent error.
- Sync Now no longer fails when another user requested a check in within the last 30 seconds.
- The limdm command accepts --version, shows help after any command, rejects unknown options, and its search points to matching apps of the company catalog.
- Agent errors and warnings are stored in the journal with priority err and warning instead of info, so journalctl -p, the diagnostics bundle and log shipping filters see them.
- sudo commands are no longer shipped twice when journald collection is on and a pattern such as /var/log/*.log matches the LiMDM sudo log.

### Changed
- **Breaking**: Retiring a device or removing the agent package now also removes the network profiles with their secrets, the proxy, DNS and NTP settings, the managed files and the printers LiMDM deployed.
- **Breaking**: `limdm-agent enroll` on a device that is already enrolled now needs the console release or `--force-reenroll`, and is always reported to IT.
- **Breaking**: the agent now reports edited unit files and watchdog scripts, extra drop ins on the agent and watchdog units, and a release.conf with other content as tamper events. The agent's own proxy drop in is no longer reported.
- **Breaking**: The server limits each device to 40 check ins and 120 polls per ten minutes and answers 429 with Retry-After beyond that, so one runaway agent cannot take the check in slots; devices over the limit are logged.
- **Breaking**: The time.sync check fails when the time daemon runs but has not synchronised, or when the device clock is more than two minutes off the server's; the agent keeps the last known server offset across restarts.
- **Breaking**: On Arch and Manjaro, installs and system updates that would install or upgrade a held package (IgnorePkg) now fail with a clear error. Before, pacman --noconfirm silently overrode the hold.
- **Breaking**: On Arch and Manjaro, catalog and agent installs no longer start a database sync or a full system upgrade outside the update rules. If the package databases are newer than the installed packages, the install waits for the next update run.
- **Breaking**: With the store lock or only managed remotes on, apps a user installs into their own Flatpak installation from a remote the catalog does not allow (own remotes, .flatpakref, bundles, non catalog Flathub apps under the Flathub restriction) are removed on the next cycle and logged as events.
- **Breaking**: Arch and Manjaro devices now report a pending reboot after kernel, microcode, firmware, glibc or systemd updates, which can trigger the configured post update reboot.
- **Breaking**: accounts.nullok now checks every PAM service file in /etc/pam.d and /usr/lib/pam.d, so a nullok in sudo or polkit-1 (Manjaro defaults) fails the check and the detail names the file.
- **Breaking**: firmware.hsi now reads the machine readable fwupd report and fails when fwupd flags runtime issues (HSI:n!), naming the failing attributes such as kernel lockdown or Secure Boot.
- **Breaking**: net.rpfilter and net.ipv6ra now evaluate the effective per interface kernel values, so stock systemd and NetworkManager hosts pass; the detail notes where all/default differ from the literal CIS audit.
- **Breaking**: New CIS checks accounts.aging, accounts.umask, accounts.faillock (report only), accounts.tmout (L2, remediated through profile.d) and cron.perms and files.system_perms (owner and mode remediated) can turn devices non compliant until they are fixed or excluded.
- **Breaking**: The banner declaration now also sets the GDM login screen banner, and the new L1 check desktop.loginbanner fails on GDM devices without one.
- **Breaking**: boot.password now ignores commented password lines and checks that the GRUB configuration is owned by root with mode at most 0600, fixing owner and mode as remediation.
- **Breaking**: ssh.baseline also checks LogLevel and UsePAM and, with a declared login banner, points sshd at /etc/issue.net; the new report only check ssh.access (CIS 5.1.4) fails until an SSH access list is declared with com.limdm.ssh.
- **Breaking**: firewall.active fails when a firewalld zone on a physical interface opens wide port ranges, whole protocols or accepts everything through a rich rule, not only on target ACCEPT.
- **Breaking**: declared DNS servers on systemd-resolved hosts now get the routing domain ~., so queries no longer also go to DHCP or VPN DNS servers.
- **Breaking**: ssh.strict (L2) also disables agent forwarding, unix socket forwarding and GSSAPI authentication (except socket forwarding on Proxmox VE nodes)
- **Breaking**: Apps started by the desktop (tray, desktop app, terminal) may change things again (app install, restart postponement, ending a support session) while the user sits at the unlocked seat session, even when the same user also has an SSH session; company account confirmation and recovery key escrow keep the strict rule.
- **Breaking**: A script or update command that was running when the agent restarted is now reported as failed (interrupted) instead of successful, and one still queued at the restart runs after it.
- **Breaking**: Log shipping applies lines_per_second per source (journal unit, user, file, container) with a 30 second burst, so a user flooding logger can no longer suppress sshd, sudo or auth lines; trusted security lines have their own budget, and an hourly event names the sources whose lines were dropped.
- **Breaking**: The VPN inventory reports Mullvad, Tailscale, NordVPN and similar clients as active only while their tunnel interface is up, not merely while their daemon runs.

## 0.31.1 (2026-12-01)

### Fixed
- Since 0.31.0 every full cycle woke the next one at once, so agents converged and checked in every few seconds (about one CPU core, constant firewall and package manager queries, frequent state writes, load on the server). Maintenance now starts a new full cycle only after an update run actually took place.

## 0.31.0 (2026-12-01)

This release fixes the findings of a live audit of the agent on a Manjaro GNOME device (enrollment and check in, software, hardening and compliance, network, remote management, inventory and logs, packaging and lifecycle). Every finding was confirmed by an independent review before it was fixed. Sign in (PAM and SSO) was not part of this audit.

### Security
- Arch and Manjaro: the pending update check no longer writes as root into a predictable /tmp directory that a local user could take over.
- The firewall inventory now shows firewalld rules that exist only at runtime, for example ports opened without --permanent, and the remove list can delete them.
- Inline OpenVPN keys and certificates of removed or changed LiMDM profiles are deleted from root's certificate directory.
- Releasing or uninstalling the agent now removes the CA certificates, dconf settings and locks LiMDM pushed and ends an active device lock, so no trust anchor or restriction outlives management.
- The watchdog detects a frozen (systemctl freeze) or stopped (SIGSTOP) agent, resumes it and reports a tamper event, and reports drop ins or unit files that override the agent unit.

### Added
- The agent keeps a backup of its state file and restores the pinned command key, replay protection and executed commands from it when the state file is damaged.
- Arch and Manjaro: the inventory lists pacman repositories with their server and signature level, and a declared repository disable that cannot apply is logged.
- Arch and Manjaro: the console package hold and downgrade actions now work. A downgrade uses the newest older version in the pacman package cache and then holds the package.
- Flatpak: apps in user installations are now updated by Flatpak update runs and listed as pending updates.
- New L2 check firmware.hsi reports the fwupd Host Security ID and fails at HSI:0.
- New L2 advisory check disk.kdf flags LUKS1 headers and PBKDF2 key slots and explains the conversion to Argon2id.
- The sudo log that logging.sudo enables is now rotated through /etc/logrotate.d/limdm-sudo.
- Devices without osquery (for example Arch and Manjaro) now report BIOS vendor and version, CPU core and thread counts, and swap size.
- Shipped journal lines carry the trusted _UID, _EXE and _SYSTEMD_USER_UNIT fields, and local users can no longer hide lines from shipping by tagging them limdm-agent.
- Diagnostics bundles now include errors from the previous boot, failed units, disk space, the package manager log and the log shipping state.
- The agent and watchdog systemd units are sandboxed further (native syscalls only, no realtime or personality changes, resource ceilings for the agent, read only system and no network for the watchdog).
- The signature checking install-agent.sh now installs the Arch, Manjaro and Alpine agent packages too.

### Fixed
- Update windows now install in the background, so lock, lost mode and wipe commands reach a device within one poll even during a long package upgrade.
- limdm sync now requests a quick check in; a full compliance cycle still runs at most once per check in interval, so local users can no longer keep the agent converging every 30 seconds.
- A failing enrollment from enroll.conf now retries with a growing wait of up to one hour instead of restarting every 10 seconds.
- Fast polling for an open app request now ends after one hour instead of 24 hours, which cuts poll load for unanswered requests.
- The agent no longer rewrites the Flathub remote and logs a journal line on every cycle; the filter is applied only when it changes.
- Arch and Manjaro: the agent no longer uses checkupdates to build the pending update list, so updates.security and updates.security_age work without fakeroot, and Flatpak updates stay listed when the OS list fails.
- Flatpak: a remote whose remote-add fails is removed again and reported every cycle. A broken remote no longer hides the pending updates of other remotes and shows as a pending warning.
- Arch and Manjaro: catalog installs run a full upgrade when pamac or a user refreshed the package databases after the last upgrade, so no partial upgrade occurs.
- Vulnerabilities: Manjaro kernels are matched against the Arch security tracker's linux and linux-lts of the same kernel series.
- Arch and Manjaro: update runs wait while pamac or another pacman holds the database lock, remove a stale lock left by a crash, and retry within the maintenance window after a lock failure.
- On Arch and Manjaro, a pacman hook keeps the default GRUB entries unrestricted after a grub upgrade, so users are no longer asked for the boot loader password.
- kernel.coredumps now also verifies the hard core limit and systemd-coredump storage, and restores them when they are removed.
- Managed firewall rules that were removed locally (permanent or runtime) are restored on the next cycle and reported as an event.
- A failed trust store rebuild after a CA certificate change is retried every cycle until it succeeds.
- The device certificate inventory now reports whether each managed CA is really in the trust store and lists locally added root CAs, which the console marks as local and not managed.
- An EAP-TLS certificate is now revoked only after the agent confirms that it stored its replacement, so a failed renewal no longer locks the device out of 802.1X. Repeated renewal errors are logged once.
- The person at the device can now end a remote support session with `limdm support end` (and use app install, escrow and reboot deferral) while the support shell runs as their own account. Sessions that runuser opened no longer count as remote.
- Script and update commands now run in the background one at a time. Check-ins, compliance reports and lock, lost or wipe commands no longer wait up to 240 minutes behind a long script or OS upgrade.
- The local agent socket now limits open connections per user and in total, reads requests with a short deadline and caches session lookups, so a local process can no longer make the agent fork loginctl repeatedly or hold many file descriptors.
- `limdm log` over SSH now exits with an error that explains the agent log is only shown at the device and points to journalctl, instead of printing nothing. Root gets the log lines.
- Remote shell sessions no longer end on the idle timeout while a command keeps printing output, for example a long upgrade or journalctl -f. Idle now means neither input nor output.
- Shipped sudo log lines keep their working directory (PWD=) instead of showing it as ***.
- The disk inventory shows USB drives as usb instead of hdd, and small partitions such as the EFI partition no longer show as 0 GB.
- Rolling distributions such as Manjaro now report an OS version (from lsb-release) instead of an empty one.
- Arch package inventory now includes each package's architecture (x86_64 or any).
- Lines from log files now carry the event time written in the line instead of the time the agent read them.
- Journald log shipping recovers from a cursor journalctl rejects by restarting at the newest entry and logs a warning, instead of stopping silently.
- The agent queries per user Flatpak installations without runuser, so inventory cycles no longer write PAM session open and close lines to the journal.
- Agent updates are rolled back only when the new agent does not stay running, not when its first check in takes longer than 15 minutes (OS upgrade window, server outage, laptop offline or suspended), so healthy releases are no longer rolled back or blocked fleet wide.
- The watchdog judges an agent update by a local liveness marker written by the new agent instead of by server contact, so offline or sleeping devices keep a working update.
- The Arch agent update path never runs pacman -Syu outside the configured update window and policy.
- An agent rollback restores the CLI and desktop helper together with the agent binary, and the reported detail notes that the package database still lists the new version.

### Changed
- **Breaking**: Retiring a device in the console now releases it: the agent undoes LiMDM's sources, holds, sudo and polkit rules and desktop login as at package removal, lifts an offline lock, stops checking in and stays idle until the device is enrolled again. A device lock or lost mode IT set stays in place.
- **Breaking**: A device enrolled with a TPM attested key can no longer renew its certificate without valid TPM evidence, even when require TPM is off, and the agent never swaps a TPM key for a file key.
- **Breaking**: limdm-agent enroll accepts --token-file (or - for standard input) and LIMDM_ENROLL_TOKEN, so the token stays out of ps and the sudo log; enroll.conf must be owned by root and not writable by others, and it is tightened to mode 0600 before use.
- **Breaking**: With read only software stores, Manjaro's pamac can no longer install or remove packages for non root users, and pamac's AUR support is switched off until the lock is lifted.
- **Breaking**: New compliance check packages.signatures (CIS 1.2.1.x): devices with unsigned package sources (apt trusted=yes, gpgcheck=0, pacman SigLevel Never or Optional, Flatpak gpg-verify=false) now fail it. Mark it advisory in the policy if needed.
- **Breaking**: net.redirects now fails when any existing interface accepts or sends ICMP redirects, and remediation sets every interface, including the ones that existed before hardening was applied.
- **Breaking**: New report only checks net.rpfilter (CIS 3.3.7) and net.ipv6ra (CIS 3.3.11) show reverse path filtering and kernel router advertisement handling.
- **Breaking**: New checks accounts.sudo_auth and accounts.sudo_nopasswd report disabled sudo re-authentication, long timestamp timeouts and undeclared NOPASSWD rules, and sudoers.d files that sudo ignores no longer count toward logging.sudo.
- **Breaking**: logging.auditd writes the CIS 6.2.3 rule set with backlog 8192 and immutable mode (-e 2), and verifies that every rule key is loaded. Rule changes therefore take effect after a reboot.
- **Breaking**: accounts.pwquality ignores commented PAM lines, and the new report only check accounts.nullok flags pam_unix nullok (CIS 5.3.3.4.1).
- **Breaking**: The screen lock declaration also turns off and locks GNOME automount, automount-open and autorun, and hides notifications on the lock screen.
- **Breaking**: New report only check fs.tmp shows missing nodev, nosuid and noexec on /tmp and /dev/shm (CIS 1.1.2.x).
- **Breaking**: ssh.baseline also checks MaxStartups and MaxSessions, and the new check ssh.perms protects sshd_config and the private host keys (CIS 5.1.1, 5.1.2, 5.1.17, 5.1.18).
- **Breaking**: The firewall.active check now fails when a firewalld zone with target ACCEPT covers the default zone or a physical interface, or when ufw allows incoming traffic by default. The agent reports this and leaves the running firewall unchanged.
- **Breaking**: A CA certificates item must hold exactly one certificate per entry. Bundles are rejected, and the agent installs only the validated certificate.
- **Breaking**: DNS declarations now work on systems where NetworkManager writes resolv.conf (Arch, Manjaro and similar), through NetworkManager's global DNS, which overrides the DNS servers of every connection. A resolved drop in is only used when resolv.conf really points at systemd-resolved.
- **Breaking**: Proxy declarations now also set and lock the GNOME system proxy, so GNOME apps and browsers that follow it use the declared proxy.
- **Breaking**: The limdm-support account now has no login shell and stays expired between sessions. Its home directory, crontab and leftover processes are cleared after every support session, so an SSH key or job planted during a session no longer keeps access afterwards.
- **Breaking**: Remote and recurring scripts now run with umask 022 and normal CPU priority, as they would when run by hand as root, instead of inheriting the agent's 0077 umask and nice 10. Files they create are readable by other users again.
- **Breaking**: Log shipping now masks secrets passed as separate command line arguments (--password X, mysql -pX, curl -u user:pass) and the user name fields of failed logins, the same way the diagnostics bundle does.
- **Breaking**: The sudo logging remediation sets loglinelen=0 so each sudo.log event stays on one line. Devices with the older LiMDM sudoers file report logging.sudo as failing until the remediation rewrites it.
- **Breaking**: The logging.journald check now reads journald drop-ins in /run, /usr/local/lib and /usr/lib as well, so a Storage=volatile set there makes the check fail.
- **Breaking**: On Arch and Manjaro the agent self update no longer falls back to an unattended full system upgrade (pacman -Syu); a package that needs newer dependencies waits for the regular patch run in its update window.
- **Breaking**: On Arch, Manjaro and other pacman systems, removing the agent from an enrolled device now needs the console release (Allow uninstall), enforced by an ALPM hook that also applies with --noscriptlet.
- **Breaking**: Running 'limdm-agent release' by hand on an enrolled device now needs the console release and is always reported as a tamper event.
- **Breaking**: Enrollment from /etc/limdm/enroll.conf refuses a file not owned by root and tightens a readable file to 0600 and /etc/limdm to 0700, so the token is never readable by local users.

## 0.30.0 (2026-12-01)

This release fixes the findings of an audit of sign in on the client (PAM and the SSO device login, local and managed accounts, passwords, sudo, polkit and locks): every finding was confirmed by two independent reviews before it was fixed.

### Security
- Every user on a device shared one SSO confirmation per account, so any local process could start or join a running flow and have the password it sent set as the local password when someone else confirmed. An SSO flow now belongs to the request that started it, a screen locker's flow is its own and its code is shown only to that locker, and a sign in waits only for the result of its own flow. While one confirmation runs, another is refused with "a confirmation is already running".
- An account locked by IT (`user_lock`) or expired still got the SSO device login, and a successful flow replaced its locked password, so the lock was gone for good. Locked and expired accounts get no device login and no local password now, at the root PAM hook and through the agent.
- When the hook decided that SSO was required but the flow failed, was cancelled, could not reach the identity provider or the new password was refused, the old local password still let the user in through `pam_unix`. The hook now locks the local password before it hands over.
- SSO password locks did not stop SSH key logins, since sshd with `UsePAM yes` ignores a locked password and the hook never runs for public keys. The agent writes `/etc/ssh/sshd_config.d/00-limdm-sso.conf` with `DenyUsers` for every managed user whose password the SSO, device or offline rules lock (see Changed).
- A managed account that the display manager logged in automatically started its session without SSO, MFA or password, also while its password was locked, and `auth.sso` still passed. With `com.limdm.login` enabled the agent turns automatic login off in GDM, SDDM and LightDM, and `auth.sso` fails while it is on (see Changed).
- The offline lock only wrote `/etc/nologin` and locked sessions, so the password of every local account that is not SSO managed still unlocked screen lockers and sudo. While the device is overdue the agent now locks the passwords of all people accounts and releases them when contact returns, unless a device lock or lost mode is active.
- Setting the clock back lifted the offline lock and every SSO deadline. The agent remembers the latest time it has seen, and a clock more than 15 minutes behind it or behind the last contact counts as overdue; a confirmation dated in the future counts as due.
- An account that the device user list removed could be fully reactivated with **Unlock account**, also by the helpdesk, after which its last local password worked and no SSO rule applied to it. The agent now remembers such accounts: unlock and password reset are refused for everyone, the console shows them as removed and no longer offers either action, and they come back only by adding them to the device user list again.
- Revoking admin rights, with `admin` off in the device user list or with `user_admin`, removed only one admin group and reported success. It now removes the account from every admin group and every root equivalent group (`docker`, `lxd`, `incus-admin`, `libvirt`, `disk`) and reports remaining routes to root, such as the primary group or a sudoers or doas rule, as an error.
- `accounts.admins` counted only members of `sudo`, `wheel` and `admin`, so other sudoers groups, doas rules and root equivalent groups passed as approved. It now lists every account with a route to root that is not marked admin.
- The privilege check behind the helpdesk guard missed sudoers rules for `%#gid`, `%:group` and `ALL`, files pulled in with `@include` or `#include`, and numeric doas identities, so a helpdesk password reset could reach a root capable account. All of these count now (see Changed).
- The polkit guard let rules grant actions that are as good as root without admin authentication, among them `org.libvirt.unix.manage`, `org.freedesktop.accounts.user-administration`, the udisks2 raw device actions and `org.freedesktop.packagekit.package-install-untrusted`. Such grants are refused now; rules with result `no` or `auth_admin` stay allowed.
- Account locks ended running sessions only through `loginctl`, so without logind the sessions of a locked or deleted account kept running while `user_lock` reported them ended. The agent falls back to `pkill` and reports when ending the sessions failed.
- A declaration that unlocked a local account ignored an IT lock and an active device or offline lock, so the password worked again at screen lockers. The unlock now waits until those locks end.
- A declared lock of a local account was skipped whenever a shell or group change failed. The lock is applied first now.
- Accounts with UID 60000 were skipped by the device lock and lost mode. The limit is inclusive everywhere now, as in validation and the default `UID_MAX`.
- The `AuthorizedKeysFile` line LiMDM writes for declared keys replaced a value set through `com.limdm.ssh` or by the admin, and turned user managed keys and `authorized_keys2` back on. The line now keeps the effective value and only adds the LiMDM key path.
- The email check of the SSO login used Unicode case folding, so an address with `ſ` (U+017F) or `K` (U+212A) matched another one. Addresses are compared with ASCII case folding only, also for the allowed domains, which includes the console login domain check.
- Changing the email of an existing device user kept the SSO confirmation and the local password of the previous holder. A changed email now counts as a new user: the confirmation is forgotten and the password is locked in the same cycle.
- When an address that left was given to a new person, the device user entries of the old holder became active again for them. Each entry is now bound to its directory person, and an entry bound to someone who left stays off (see Changed).
- A login item whose signature did not verify or whose sealed client secret did not open was dropped from the check in, so devices turned SSO off and unlocked every SSO password lock. The server now withholds the whole declaration set and logs an error, and devices keep their current declarations until the item is fixed.
- A client secret saved under a case variant of its key (such as `CLIENT_SECRET`) worked on devices but was stored unsealed. Such keys are refused with 422.
- Unsharing a default tenant login item kept delivering it, client secret included, to tenant blueprints that used it. Unsharing an item that blueprints of other tenants still name is refused with 409.
- The verification URI and code from the identity provider were used unchecked: the tray opened any scheme with `xdg-open` and the CLI printed control characters. The agent accepts only https URIs and codes without control characters, and the tray opens only https.
- Error texts of the identity provider (up to 1 MiB) were printed into the PAM conversation and written to the sign in events line by line, so a body could forge event lines. They are cut to one printable line now.
- Fingerprint, smartcard and U2F logins skipped the SSO requirement, since only the password hash was locked. A new PAM account check (`limdm-agent pam-account`) refuses managed users whose SSO confirmation is due at login screens and screen lockers that run the account phase, whatever authenticator they used (see Changed).
- The device lock relied on locked hashes of local accounts, so directory accounts and fingerprint unlocks still opened screen lockers. The account check refuses every account except root while the device lock or the offline lock is on.
- SSO in a polkit dialog set the local password of the admin picked in the dialog to the text the requester typed and recorded an SSO confirmation for that admin. For polkit the hook now only runs the device login for that admin.
- Removing the agent package left LiMDM's sudo rules, polkit rules and the SSH key drop in with its key files, so their holders kept root on a device that left management. `limdm-agent release` and the package removal remove them now; local accounts and group memberships stay (see Changed).

### Fixed

**Sign in and SSO**
- The root PAM hook found no `chpasswd`, `usermod` or `pwscore`, since `pam_exec` gives it no `PATH` during authentication on most distributions. The hook sets a fixed `PATH` now.
- After every agent start `login.json` lost the declared proxy for one cycle, so the hook went to the identity provider without it.
- SSO password locks were applied even when the PAM hook was missing from the auth stack, which locked managed users out. A hook line that is still missing after the install is an error now, and SSO locks apply only while the hook is active (see Changed).
- On Fedora authselect kept using an outdated `custom/limdm` copy after the base profile changed, which reverted `system-auth`, `password-auth` and `nsswitch.conf`. The agent records the base in `/var/lib/limdm/authselect.base` and recreates the copy when it differs.
- The device login ran for screen lockers that never show the code (swaylock, i3lock), which hung for five minutes, and the text console gave up after `LOGIN_TIMEOUT` while the hook still waited (see Changed).
- Removing the PAM hook restored a backup taken when the hook was installed, which dropped every later change to the stack, such as the `pam_pwquality` line. Only the LiMDM hook line is removed now, and old backups are deleted.
- Removing the agent package left SSO password locks on managed users. `limdm-agent release` now releases them, except IT locks and device or offline locks, and removes `login.json` (see Changed).
- Microsoft Entra ID tokens without `email_verified` were refused, so device sign in failed for Entra tenants. For a tenant specific issuer the agent accepts `preferred_username`, or `email` with `xms_edov`; other providers still need `email_verified`.
- Devices with a check in interval of about 30 minutes or more counted as offline at every cycle, because the last contact reached the disk only at the end of the cycle, so overdue users were unlocked in session mode. The offline grace now starts after three missed check ins (at least 30 minutes) and every contact is stored at once.
- With the login item switched off, the signed user list was ignored: removed or disabled people stayed unlocked and logged in, admin flags were not revoked, and switching off unlocked everyone in the old list. Removals and admin revocations still apply now, and only people still listed get their local password back.
- Uninstalling the agent selected an old saved authselect profile again with `--force`, also after SSO had been switched off and the profile changed since. Switching SSO off deletes the saved profile, and the removal reverts only while `custom/limdm` is still selected.

**Accounts, sudo and polkit**
- Polkit rules were written only as JavaScript, which polkit 0.105 (Ubuntu 22.04, Mint 21) ignores, while the item counted as applied. Where `/etc/polkit-1/localauthority` exists the agent also writes an equivalent `.pkla` file.
- Admin rights granted through `wheel` had no effect on openSUSE and plain Arch, where sudoers does not enable `%wheel`. The agent writes `/etc/sudoers.d/50-limdm-admin`, checked with `visudo`, where no sudoers file grants the group.
- A sudo rule named `defaults` or a polkit rule named `store-readonly` collided with LiMDM's own files and was silently dropped or overwritten. Both names are refused in validation.
- A managed account was created with `useradd -m` even when `/home/<name>` existed, so the new account could get a home owned by another UID. The account is not created then and an error asks to move or remove the directory (see Changed).

**Server**
- A client secret that started with `sealed:v1:` was stored without checking that it opens, so a secret sealed by another server withheld the login item at every check in. Saves, imports and restores refuse it with 422 now.
- Changes to the device user list, such as removing a user or revoking admin, reached the device only at its next regular check in. Saving the list now wakes the device.
- When signing a device user list failed, the save still answered 200 with an empty signature, and devices kept the previous list. The save now fails and rolls back.
- Deactivations written by a long Google sync could miss the wake up of devices that checked in meanwhile. The wake up no longer compares timestamps but looks for listed users that are inactive and not yet disabled on the device.

**Console, tray and CLI**
- The tray hid **Confirm Company Account…** for managed users who had never confirmed, while their password was already locked, and in login mode nagged daily right after every SSO login. The entry and the notification now follow the actual SSO rules, and `limdm sso status` says the same.
- The tray and `limdm sso confirm` reported a confirmation as done when the flow was lost, for example after an agent restart, or the account was no longer managed. Success now needs a confirmation newer than the request.
- The SSO column showed "never confirmed" for users in login mode without a local password who sign in with SSO every day. Every successful device login is recorded now.
- A second caller during the start of a device flow got an empty URI and code, so the CLI printed "Open and enter the code" and waited ten minutes. Callers wait until the flow has its code, and the CLI stops on an empty URI.
- On desktops without a tray host the company account could not be confirmed from the GUI. The daily notification has a **Confirm Company Account…** action now (with libnotify 0.7.9 or newer).
- The Accounts menu offered actions for names with dots or capitals that the server always refused, and the password dialog never enabled its button for them. Commands on existing accounts accept such names now; `user_create` keeps the strict pattern.
- The Accounts menu offered actions the agent or server always refused: admin, password and delete on SSO managed accounts, account actions to the helpdesk on admin accounts, and everything on wiped devices. These are hidden now, and an unlock of a managed account says when the SSO rules keep its password locked.

### Changed
- **Breaking**: swaylock and i3lock no longer run the SSO device login. Users whose password is SSO locked cannot unlock them with SSO; confirm the company account first or use another locker.
- **Breaking**: at the text console the hook waits only `LOGIN_TIMEOUT` from `/etc/login.defs` (60 seconds by default) for the device login.
- **Breaking**: a managed account whose `/home/<name>` already exists is not created; the agent reports an error until the directory is moved or removed.
- **Breaking**: SSO password locks apply only while the PAM hook is active in the auth stack; without it they are released. Offline and device locks still apply.
- **Breaking**: `admin` off for a device user, and `user_admin` with admin off, remove every admin group and every root equivalent group (`docker`, `lxd`, `incus-admin`, `libvirt`, `disk`), and every remaining sudoers or doas rule is reported as an error on every cycle; `accounts.admins` fails for such accounts.
- **Breaking**: accounts that the device user list removed cannot be unlocked or get a new password from the helpdesk or an admin; add them back to the device user list, or delete them.
- **Breaking**: removing the agent package releases SSO password locks and removes `login.json`, and on Arch, Alpine and SUSE removes only LiMDM's line from the PAM stack instead of restoring the old file.
- **Breaking**: managed users whose password the SSO, device or offline rules lock cannot log in over SSH, keys included. In login mode without `local_password` this applies to every managed user.
- **Breaking**: with `com.limdm.login` enabled, automatic login is turned off in GDM, SDDM and LightDM, also when a screen lock item allows it.
- **Breaking**: device user entries are bound to their directory person. To give an address that left to a new person, remove the entry, save, add it again and save. The database gains `devices.users_bind`, filled from the existing lists at the first start.
- **Breaking**: sudoers rules for `ALL` users count as admin rights unless `targetpw`, `rootpw` or `runaspw` is set, so the helpdesk guard refuses more accounts.
- **Breaking**: with `com.limdm.login` enabled, the PAM account stack gets `limdm-agent pam-account`. Managed users whose SSO confirmation is due are refused at login screens and lockers whatever the authenticator, and while a device or offline lock is on every account except root is refused there. Lockers without an account phase (i3lock, swaylock) are not covered.
- **Breaking**: with the login item switched off, the signed device user list still locks, expires and logs out removed people and revokes admin rights it no longer grants.
- **Breaking**: removing the agent package removes LiMDM's sudo rules (`70-limdm-*`), polkit rules (`60-limdm-*`), `00-limdm-keys.conf`, `00-limdm-sso.conf` and `/etc/ssh/limdm_authorized_keys`.
- The offline grace for SSO starts after three missed check ins, at least 30 minutes.
- A sign in at a screen locker is refused while another confirmation runs for the account, and a confirmation from the tray or CLI is refused while a locker's flow runs. Locker flows end after 5 minutes.
- A clock more than 15 minutes behind the last contact or the latest time seen starts the offline lock and makes SSO due.
- A device whose login item does not verify keeps all of its current declarations until the item is fixed, and the server logs an error at every check in.
- Unsharing a default tenant item that blueprints of other tenants still use is refused with 409. Login items with a sealed client secret that does not open, or with a case variant of `client_secret`, are refused with 422.
- Commands on existing accounts (lock, unlock, password, admin, delete) accept dotted and upper case names on the server and the agent; `user_create` stays strict.
- Allowed domains match with ASCII case folding only, in the SSO login and in the console login domain check.
- The inventory account carries `removed` for accounts the device user list removed.
- ID token claims that do not decode report "invalid ID token", and a verification URI that is not https reports "identity provider sent an invalid verification URI or code".

## 0.29.1 (2026-11-30)

### Changed
- The console sidebar shows the server version under the user name (in the tooltip of the avatar when the sidebar is collapsed).

## 0.29.0 (2026-11-30)

This release fixes the findings of an audit of the software side of 0.28.1 (patches, software deployment and queries, uninstalls, system packages, repositories and sources, agent self update): every finding was confirmed by two independent reviews before it was fixed.

### Security
- On installations upgraded from before 0.27.0 the signing marker in the CA directory was never written, so deleting the `data-signed-v1` settings row made the next start sign every catalog app, remote and user list, rows planted in the database included. The marker is now written whenever the settings row exists, existing data is signed only on a new database without devices, and the first signing commits as a whole, so a failed start leaves no rows partly signed.
- **Approve for everyone** on a software request could unpause an app or open a request only app with a vendor repository without four eyes. While four eyes is on, this is refused with 409 for apps that need approval (required apps and apps with a vendor repository).
- Every settings save wrote the CVE feed URLs, credentials included, into the audit log. The audit entry now holds redacted URLs.
- CVE feed errors carried the feed URL with its query tokens and were shown to tenant and helpdesk readers. Errors now give only the HTTP status or the network error (for Alpine with branch and repository), and redacted URLs also drop query and fragment.
- `GET /api/v1/packages` sent the global S3 package store configuration to tenant accounts. They now see only the store kind and the limits.
- The repository key of the source edit template was a placeholder that passed validation. The template leaves the key empty when there is no key file, and a repository key must be a complete armored block (see Changed).
- A space in a repository URL made apt read a second, plain http source. URLs with whitespace or control characters are refused, and so are commas, since dnf reads `baseurl` as a list.
- On Fedora and SUSE the rpm keys of removed LiMDM repositories stayed in the rpm database, trusted for every repository. When the agent deletes a managed key file, it removes the matching `gpg-pubkey` entries unless another key file on the device carries the same key.
- The software store lock used only a JavaScript polkit rule, which polkit 0.105 on Ubuntu 22.04 ignores, so users could still install from the store. Where `/etc/polkit-1/localauthority` exists the agent also writes a `.pkla` file for the same actions.
- The **App installed** and **App installation failed** desktop notifications passed the app name and the error text to the notification daemon unescaped. Both are escaped now.
- `install.sh` run again on an enrolled device wrote the enrollment token to `/etc/limdm/enroll.conf` and left it there. A device with `/etc/limdm/device.pem` neither checks the token nor writes the file now.
- The Flathub cache was limited only by its number of entries, so icons could hold about 512 MiB of server memory. It is also limited to 32 MiB now.
- Oversized Flathub icons were cut off instead of refused, and empty or truncated PNG icons were accepted. Icons are decoded in full, oversized ones are refused, and saving a catalog app with an empty icon is refused.

### Added
- Removing a package no longer silently takes dependent packages along: the agent simulates the removal on every distribution, refuses when more packages would go and names them, and protected system and agent packages are never removed. The console (Software and Activity tabs), the desktop app and `limdm software remove --with-dependents` show that list and remove all of them only after an explicit confirmation, and the agent checks again that nothing beyond the confirmed packages goes.
- `LIMDM_SESSION_RATE` sets the console API requests a session may send per minute (default 600, as before). The 429 answer no longer names a fixed number.
- `limdm-agent release`, which the agent package removal runs after the services stop. It restores the original package sources, removes LiMDM's sources and keys, releases package holds, removes the store lock and lifts the Flatpak filters (system wide and per user). apt and zypper holds are released by a short lived `limdm-release-holds` unit once the removal transaction has ended.
- The device filter `updates:security` finds devices with pending security updates by the same rule as the Home security count.
- Updates, Security shows devices whose pending update query failed as a fifth count when there are any (`pending_error_devices` in the fleet update API).

### Fixed

**Patches and updates**
- Update sources that had never run took over the run time of a source that ran earlier in the same maintenance pass, so on a new device only the first source ever ran. A source without a run of its own is now due.
- `os_all` picked a full upgrade from a stale pending list and so also installed third party updates that a rule kept to notify or to another window. A full upgrade now runs only with an unrestricted `third_party` install rule in the same window (see Changed).
- A failed pending list was cached and failed the day's update run without a retry. Every update run fetches a fresh list.
- Declared package holds were ignored on SUSE. They are set as zypper locks now (see Changed).
- On Fedora any dnf error with exit code 1 was read as "reboot required". The agent now needs exit 1 together with "Reboot is required" in the output, and a missing needs restarting plugin reads as unknown.
- On Debian the need for a reboot came only from `/run/reboot-required`, which Debian's own kernel packages do not write. The agent also compares the `/vmlinuz` link with the running kernel (see Changed).
- A command killed at its timeout left dpkg interrupted or the pacman lock file behind, so later runs failed. Commands now get SIGTERM and two minutes before SIGKILL, a stale pacman lock is removed, `dpkg --configure -a` runs before apt when dpkg was interrupted, and full upgrades on Arch may take two hours.
- `updates.security` measured its tolerance from the declaration's weekdays and counted failed runs as update runs. It now follows the weekdays and rings of the OS install rules and counts only successful runs (see Changed).
- Packages declared with an architecture (`name:arch`, `name.arch`) were never seen as installed, so they were installed every cycle and never removed.
- On SUSE one broken repository blocked every update: zypper exit codes 106 and 107 counted as failures and a failed refresh stopped the run. Both now continue (the output notes the failed refresh), zypper waits up to 5 minutes for the zypp lock, and the pending query runs under the agent's package lock.
- On Debian and Ubuntu the distribution's unattended-upgrades installed updates outside LiMDM's windows, rings and notify mode (see Changed).
- On Fedora a repository with signed metadata broke the pending update query until its key was imported (see Changed).
- Flatpak update runs always reported no updates, since the agent expected the output of an interactive run.
- Syncing holds into `pacman.conf` overwrote every `IgnorePkg` line with the list of the first one. All lines are read and written back as one.
- A package or Flatpak listed under both install and remove was installed and removed every cycle. Saving such a declaration is refused, and the agent lets remove win.
- On Arch and Alpine the agent tried to install osquery every hour and flagged the agent declaration. It no longer tries there.
- Update windows whose start equals their end never opened, and a window shorter than the check in interval could pass without an update run. Such windows are refused, and the agent starts a cycle as soon as the window of an installing rule opens.
- The console said that empty weekdays of an update rule meant every day, while the agent used the weekdays of the declaration. The hint now says that empty uses the weekdays above.
- The first update ring ignored `deferral_days` and `require_approval`, so a ring that became first (after the ring before it was removed) lost its gate. Both apply to every ring now; approving the first ring approves up to the tenant's newest wave.
- Devices on a blueprint pilot lost their update ring and the catalog apps scoped to their blueprint. The original blueprint of a pilot copy now counts for both.
- After a new enrollment the wave numbers of the previous enrollment blocked ring gated installs. A new enrollment clears them, so every source is due in the next window.
- Ring groups were checked after trimming spaces but stored untrimmed, so they never matched.
- Devices whose pending update query failed counted as reporting and up to date in the fleet counts, and their Updates tab said up to date. They are left out of the counts, and the tab shows "Pending updates unknown" with the error.
- The Home count of devices failing `updates.security` for more than 14 days left out devices whose update status was unknown.
- Arch, Alpine, Tumbleweed and Slowroll devices showed 0 security updates but failed `updates.security`. The agent flags every pending OS update on these distributions as security, and the fleet counts do the same for older agents.

**Software deployment and removal**
- Removing a package or catalog app also removed whatever apt or dnf took with it (removing one app could take `gnome-core`), and the packages the agent depends on since 0.28.0 were not protected. Every removal now refuses protected packages, the agent's dependencies included, and any removal that would take more than the requested packages (see Changed).
- `apt-get install` for downgrades, selected upgrades, catalog and artifact installs could remove other packages without a guard. It runs with `--no-remove` now (see Changed).
- Removing the agent left its package sources, holds, store lock and Flatpak filters in place, and a deb purge deleted the saved original sources. The removal now restores them (see Added).
- On Arch every package install ran `pacman -Syu`, a full upgrade outside any update rule, and repeated it for names `pacman -Q` did not list (see Changed).
- Uploaded packages were installed outside the agent's package lock and passed the Proxmox VE apt guard. They now take the lock and, on Debian, the same apt path as every other install.
- Uploaded scripts ignored their shebang and always ran under `/bin/sh` (see Changed).
- Artifact downloads stopped after 30 minutes, started from zero at every attempt and held up the check in. An interrupted download now resumes where it stopped, and each attempt takes at most 10 minutes.
- Failed artifacts were downloaded and run again at every check in. Retries back off from 15 minutes up to 24 hours, and a script stops after 3 failures until a new upload.
- An artifact installed once was never installed again, so rolling back an artifacts item had no effect. A different upload under the same path or package installs again, also as a downgrade.
- When two items declared the same artifact path or package, both entries were kept and the later item did not win. The later item now replaces the earlier entry.
- More than 100 artifacts merged from several items made the whole artifacts declaration invalid. The limit of 100 applies per item now.
- A rejected or expired artifact upload stayed as awaiting approval: the file stayed stored, used quota, and uploading it again was refused (see Changed).
- The reason of an upload was checked only after the file and its row were stored, and approval reasons were limited in bytes while the console counts characters. The reason is checked first, and the limit of 500 counts characters.
- Artifact references of an item were not checked again on approval, rollback and restore, and an artifact could be deleted while an item using it was saved. Both are checked in the same transaction now.
- A catalog package install counted as success even when the app was not detected afterwards, so it was installed again every cycle. It now fails with "not detected", which asks for a detect name, and is retried after one hour.
- Long text sent by the agent could be cut in the middle of a UTF-8 character, and the server then dropped the software request.
- A Flatpak newly added to the catalog could not be installed until the next full cycle, since the catalog filter of its remote was not updated yet.
- The catalog only Flathub filter blocked Flatpaks declared for install in `com.limdm.flatpak`. Declared install IDs pass the filter now.
- `only_managed_remotes` disabled remotes declared in `com.limdm.flatpak` every cycle.
- Approving a Flatpak request by linking it to an existing catalog app could link to an app the device never receives (paused, out of scope, unsigned or from another remote). This is refused with 409 now.
- Approved Flatpak requests expired after 90 days, and the app then blocked new requests. Approvals no longer expire; the 90 days apply only to the Requests list.
- Fleet import and the found remotes took origin and URL from a single device. They use the value most devices report, and the import skips Flatpaks whose devices disagree on the origin.
- A fleet import with repeated IDs created duplicate catalog apps.
- Catalog package lists refused Fedora package names with capitals, such as `NetworkManager-openconnect-gnome`.
- The desktop app hid **My Requests** while the catalog had no apps.

**Repositories and sources**
- Debian repositories without components, or with components on a flat suite, were accepted and broke apt for every package. Validation now requires components unless the suite is flat (ends in `/`), refuses them on a flat suite and refuses mixing both (see Changed).
- Two apt sources for one repository with different `Signed-By` broke apt. Catalog repositories with the same URI and suite share one file, an app repository already served by another file is skipped, and a declared repository already served by a file outside LiMDM is skipped and reported as a repositories problem.
- Catalog app repository files were named by repository name only, so apps overwrote each other's repositories, and removing one app deleted a repository another app still used. Files are named by name and content now (see Changed) and follow the installed apps every cycle; saving an app whose repository name another app uses with other settings is refused with 409.
- Vendor repositories of installed catalog apps were never updated after a change of key, URL or suite. They are written again every cycle.
- An invalid repositories declaration deleted every LiMDM source and turned sources an admin had disabled back on. While the declaration is invalid the agent keeps the current sources.
- On SUSE a failed `rpm --import` was retried only when the key file changed. Failed imports are retried every cycle.
- A changed URL of a managed Flatpak remote never reached devices that already had the remote. The agent updates the URL now.
- The source edit template turned metalink and mirrorlist URLs into `baseurl` and enabled disabled entries. It skips disabled entries and refuses metalink and mirrorlist sources with 422.
- The signature column of a device's repositories was wrong for rpm sources and for `trusted=yes`. It now shows whether a source is pinned to its key, checked against any trusted key, has only signed metadata or is not checked; older agents show the previous column.
- `install.sh` added a second osquery apt source on hosts that already had one, which broke apt. It adds its own only when osquery is missing and no other source names the osquery repository.

**Agent updates**
- The agent confirmed an update at its first start, so a release that crashed later or could not check in was never rolled back. An update is confirmed only after the first successful check in.
- The watchdog judged an update after 15 minutes even while the package install still ran. It waits while the install runs, for up to one hour.
- Agent package downloads were cut off by the server's 5 minute write timeout. They may take 30 minutes now, the agent's own limit.
- Installs that did not complete on one device counted toward the fleet wide block of a release, which could not be lifted. They are only written to the audit log and retried at the next check in.
- Releases without a signature, or with one that does not verify against `LIMDM_RELEASE_PUBLIC_KEY`, were rolled out, refused by the agents and then blocked. They are no longer offered or handed to `install.sh`, and the signature is fetched again on the next run.
- An update offered more than 20 minutes earlier and still not installed made the poll answer pending every time, so the device checked in every 10 seconds. An offered version is no longer reported as pending; it is retried at the normal check in.
- A release was marked complete although packages listed in its `SHA256SUMS` were missing. It is fetched again on the next hourly run.
- One broken release stopped the import of all older releases.
- After a rollback the same version could never be installed again. The agent reinstalls a version the package manager already has.
- An update request on a device that was already current stayed set and skipped the next rollout. It is cleared at the next check in.
- Prerelease versions such as `1.2.0-rc1` compared equal to the final version, so an agent on a release candidate never got the final release. They now count as older.
- On Arch the agent update and uploaded pacman packages resolved new dependencies from sync databases that were never refreshed. When `pacman -U` fails, the agent refreshes with `pacman -Syu` and tries again. The agent update download also resumes after an interruption.
- The agent update dialog offered versions older than the installed one, which the server dropped silently. It lists only newer versions, and the API answers 422 for a version that is not newer.
- The history charts still looked for the release approval removed in 0.28.0. A new audit entry `agent_release.fetch` ("Agent version available") is written once per new release and marks the charts.

**CVE matching**
- The CVE import held a transaction open during the download and failed on the database timeouts. The import transaction is exempt from them now.
- A release the feed had no data for counted as patched, so all findings of its devices were deleted. Findings stay until data for the release arrives, and the Alpine feed is fetched again (at most hourly) while a device runs a branch without data.
- On Fedora a failed `dnf updateinfo --with-cve` listing was ignored and the server remediated the device's findings. It is reported as the device's pending error now, and the findings stay.
- OSV records without a CVE ID gave all their fixes to their first CVE. Only `UBUNTU-CVE` records are imported; Ubuntu USN records are skipped.

**Console**
- Saving a catalog app rewrote its openSUSE repositories, dropped `key_file` and lost extra repositories and sources. The editor keeps them unchanged, and `key_file` stays until a key is pasted.
- **Stop managing** a Flatpak remote acted at once without confirmation. It asks first now.
- **Approval before every wave** on the tenant's first ring was accepted but ignored. It now holds every new wave until it is approved: the form says so, and the ring shows "approved up to wave" and **Approve** like the rings after it.
- The ring form edited only the first blueprint of a ring and dropped the others on save.
- In the all tenants view **Start a new wave** and **Add ring** worked only on the default tenant. They are hidden there with a hint to pick a tenant.
- Icon changes of required apps and apps with a vendor repository were lost under four eyes. The approval carries the icon now.
- The device page offered **Add to catalog** and request decisions to tenant and scoped admins, whom the server refuses.
- **Refresh now** and the settings link of the CVE feeds were shown to tenant admins, whom the server refuses.
- Hold, release and downgrade were offered on retired and wiped devices.
- The Home security count counted more devices than the list it linked to. It links to `updates:security` now, which uses the same rule.
- Flathub search errors were shown as no apps found. The search answers 502 on errors.
- The CVE list stayed stale after a feed import finished.
- Several apt sources from one file could be shown wrongly in a device's source list.
- Discard in the app editor kept a chosen or removed icon.

### Changed
- **Breaking**: a Debian repository needs components unless its suite is flat (ends in `/`), a flat suite must have none, and URLs with whitespace or commas are refused, on save and on the agent. A stored declaration that breaks this turns invalid; the agent then keeps the current source files until it is fixed.
- **Breaking**: a repository signing key must be a complete armored block (BEGIN line, body, END line). Items with a truncated key fail validation the next time they are saved.
- **Breaking**: on Debian and Ubuntu the agent turns off the distribution's unattended-upgrades (`/etc/apt/apt.conf.d/99-limdm-no-auto-upgrade`) while an OS update rule is not off, and removes the file otherwise.
- **Breaking**: removals that would take more packages than requested are refused (checked with `apt-get -s` on Debian and Ubuntu, `rpm -e --test` on Fedora and SUSE), and so are removals of packages the agent depends on. This applies to the packages declaration, catalog removals and `software_remove`.
- **Breaking**: every `apt-get install` runs with `--no-remove`. Installs, downgrades, selected upgrades, catalog and artifact installs that would remove a package now fail with apt's error.
- **Breaking**: without an unrestricted `third_party` install rule (same window and weekdays, no repositories, no rings) `os_all` installs the distribution packages of a fresh pending list instead of running `apt-get upgrade`, `dnf upgrade` or `zypper update`. On Fedora `os_security` installs distribution security updates by name instead of running `dnf upgrade --security`. Mode `all` without rules behaves as before.
- **Breaking**: on SUSE declared holds become zypper locks; the agent manages only the locks it set itself.
- **Breaking**: on Arch package installs no longer run a full upgrade every time. They use `pacman -S --needed` and fall back to `pacman -Syu` at most once a day when that fails; a name another package provides counts as installed.
- **Breaking**: on Debian `updates.reboot` also fails when the `/vmlinuz` or `/boot/vmlinuz` link names another kernel than the running one, so devices that passed before can fail.
- **Breaking**: uploaded scripts run under the interpreter of their shebang instead of `/bin/sh`.
- **Breaking**: the Fedora pending query runs `dnf check-update` with `-y`, which imports repository keys automatically.
- **Breaking**: catalog repository files are renamed to `limdm-app-<name>-<hash>`. The first full cycle after the update removes the old `limdm-app-<name>` files and writes the new ones.
- **Breaking**: "Last update run" in the desktop app and the CLI (`LastUpdateRun`) now means the last successful OS update. Flatpak and third party runs and failed runs no longer set it.
- **Breaking**: rejected or expired artifact uploads are deleted, row and stored file.
- **Breaking**: update windows with the same start and end (such as `00:00-00:00`) and package or Flatpak items that list a name under both install and remove fail validation.
- **Breaking**: existing data is signed at start only on a new database. A direct upgrade from before 0.17 leaves catalog apps, remotes and user lists unsigned until they are saved again; upgrade through 0.28.1 first.
- An agent update is confirmed only after its first successful check in. If the first cycle and check in take longer than the 15 minute watchdog grace, the new version is rolled back.
- Agent releases without a valid signature are no longer rolled out; the console lists still show them.
- An agent on a prerelease (`-rc1`, `-SNAPSHOT`) counts as older than the final version in the outdated list and for offers.
- An admin **Update agent** on a device already offered the same version waits for its next check in instead of forcing fast polling.
- `POST /api/v1/devices/{id}/agent-update` answers 422 for an explicit version that is not newer than the installed one. Bulk agent updates are unaffected.
- `deferral_days` and `require_approval` apply to the first ring too: a first ring with a deferral waits, and approving the first ring approves up to the tenant's newest wave.
- Fleet counts of reporting devices leave out devices whose pending update query failed, and fleet security counts include every OS update on Arch, Manjaro, Alpine, Tumbleweed and Slowroll, also from older agents.
- On Arch, Alpine, Tumbleweed and Slowroll the agent flags every pending OS update as security; on Tumbleweed the security count now adds the needed patches instead of replacing them.
- The Home security count links to `updates:security`.
- In the all tenants view of a multi tenant install, Rings hides wave start and ring creation.
- CVE feed errors no longer contain the URL (for example "HTTP 503" or "v3.21/main: HTTP 404"), and redacted feed URLs in the feed status and the audit log have no query or fragment.
- A device on a release the feed has no data for keeps its findings until data arrives. The Alpine feed may be fetched hourly while a device runs a branch without data.
- A failed `dnf updateinfo --with-cve` listing shows as the device's pending error. Ubuntu USN records are no longer imported, only `UBUNTU-CVE` records.
- New 409 and 422 refusals: approve or approve for everyone of a Flatpak request matching a paused, out of scope or other remote catalog app; approve for everyone of a request only or paused app with a vendor repository under four eyes; a vendor repository name used by another app with other settings; a source edit template for a metalink or mirrorlist rpm source.
- Approval reasons are limited to 500 characters instead of 500 bytes.
- The fleet import skips Flatpaks whose devices disagree on the origin.
- Tenant accounts no longer receive `config.s3` from `GET /api/v1/packages`.
- `GET /api/v1/software/flathub/search` answers 502 when Flathub cannot be reached.
- The catalog `AppSource` repositories carry `key_file` in the API.
- Device repositories carry a `check` field (`pinned`, `global`, `metadata` or `none`); `signed` keeps its meaning for older consumers.
- Artifacts are limited to 100 per saved item; a merged declaration may hold up to 1000. The artifact merge replaces by path or package name, so a child blueprint's file or newer package wins over the base.
- The catalog only Flathub filter also allows Flatpaks declared for install; a newly declared app installs one cycle after the filter is written.
- Artifact downloads take at most 10 minutes per attempt and resume from the part already on disk. Failed artifacts report "failed N times, next attempt ...", and scripts stop after 3 failures until a new upload.
- An artifact rolled back to an earlier upload installs again, scripts included.
- Catalog installs from packages fail with "not detected" when the agent cannot see the app afterwards.
- On Fedora and SUSE the `gpg-pubkey` entries of removed LiMDM keys are erased from the rpm database; dnf imports a key again from a repository's `gpgkey` when it needs it.
- A declared apt repository whose URI and suite another file outside LiMDM already serves is not written and is reported as a repositories problem.
- Commands that time out get SIGTERM to their process group and SIGKILL two minutes later; errors read "timed out after ...". Every command gets `ZYPP_LOCK_TIMEOUT=300`, and Arch full upgrades may take two hours.
- A new enrollment forgets the update runs and ring waves of the previous one, so every source is due in the next window.
- `install.sh` and `scripts/install-agent.sh` check `/etc/limdm/device.pem` before the token and writes the osquery apt source only when osquery is missing and no other source names its repository.

## 0.28.1 (2026-11-30)

### Fixed
- A new agent release reached the server only up to 6 hours after it was published: the server looked for releases at start and then every 6 hours, so a release published shortly after a restart waited, and the update action of a device did nothing meanwhile. The server looks every hour now; Settings, Agents and updates, **Check for versions** still fetches at once.
- The install script installed everything with a wrong, revoked, expired or used up enrollment token, or when the agent could not reach the server, and ended with "installed" although the agent never came online. It now asks the server whether it accepts the token (from `LIMDM_TOKEN` or an existing `/etc/limdm/enroll.conf`) before it writes the config or installs a package, over TLS pinned to the CA fingerprint, and stops with a clear message when the server is unreachable or refuses the token. When enrollment still fails during the installation, the script exits with an error instead of reporting success. The check is the new agent API endpoint `POST /api/v1/enroll/check` (204 or the 403 of enroll); it uses no token use and counts failures against the rate limit of enrollment. A device already enrolled updates without a check.

### Changed
- A wiped device no longer offers actions that cannot run. When a wipe command reports ok, the server records it (`wiped_at` on the device in the list and detail of the API), expires every command still queued for the device and refuses new ones with 409: commands, bulk actions, agent updates and remote shells, also through the admin API and four eyes approvals. Bulk commands and agent updates skip wiped devices and report them as `skipped`; tags stay editable. The device page shows when and by which method the device was wiped, hides **Sync now** and **Remote shell**, and its actions menu offers only **Retire device** and **Edit device details**.

## 0.28.0 (2026-11-30)

### Fixed
- New devices got an old agent: the install script and the rollout offered only a version an admin had approved, so a device enrolled after 0.27.0 was published still installed 0.25.0. Devices now always get the newest release.
- Wipe offered only best effort on Arch, CachyOS and Alpine devices with an NVMe or SATA disk that supports a firmware erase: their packages cannot recommend `nvme-cli` and `hdparm`. The agent installs both with its other missing tools and right before a wipe, and probes the wipe method again afterwards; a best effort result is probed again every 15 minutes instead of every 6 hours, so tools installed by hand count soon.
- Wipe with nvme-cli 3 (Arch, CachyOS and other rolling distributions) reported "nvme id-ctrl output unreadable" and fell back to best effort: nvme-cli 3 prints a deprecation warning before the JSON. The agent reads the JSON after such text and uses `nvme id ctrl` when `id-ctrl` is gone.

### Changed
- The agent packages depend on `nftables`, `audit` (`auditd` on Debian and Ubuntu), `nvme-cli` and `hdparm` in every format (deb, rpm, pacman, apk) instead of recommending some of them for deb and rpm only; the agent installed most of them later anyway. On Debian and Ubuntu installing `auditd` starts the audit daemon. On Alpine `nvme-cli` comes from the community repository, which must be enabled. `ufw`, `firewalld` and the desktop packages stay optional.
- **Breaking**: agent updates are automatic and immediate, as in other MDMs. Every release the server fetched and verified is available at once and reaches every device within 6 hours, each device at its own fixed point in that window. Approving versions, the update policy (automatic on or off, delay, pilot tag, rollout window) and blocking versions by hand are gone from the console and the API (`PUT /api/v1/agents/policy` and `POST /api/v1/agents/releases/{version}/{op}` are removed, `GET /api/v1/agents` has no `policy` and releases carry `fetched_at` instead of `approved_at` and `approved_by`, `/api/v1/stats/updates` reports `agent_released` instead of `agent_approved`). The stored policy is no longer read. A version that keeps failing or rolling back is still blocked automatically and the next release supersedes it. The update action per device stays: it shows while the agent is older than the newest release, names the target version and installs at the next check in without waiting for the window; Settings, Agents and updates links to the outdated devices for a bulk update. The device filter `agent:<0.28.0` finds devices on an older agent.

## 0.27.0 (2026-11-29)

This release fixes the findings of a full code audit of 0.26.1: every finding was confirmed by two independent reviews before it was fixed.

### Security
- Admins of the default tenant could approve user requests about global accounts (add, update, credential reset) and so receive their initial or reset credentials. Requests about global accounts can now only be decided in the global view.
- One admin could switch four eyes off, weaken its options, swap the OIDC issuer, client or secret, change the allowed domain or role groups, or enable local login without a second admin. While four eyes is on, these settings changes now wait for approval (see Changed).
- An OIDC login whose email was `local:<name>` signed in as the local break glass account of that name. Only plain email addresses are accepted from the identity provider now, and the `local:` prefix is refused.
- Local login ran the Argon2 password check inside a transaction that held the account's row lock, so a burst of logins could use up the database pool. The password is checked before the transaction (unknown names hash a dummy so timing stays equal) and at most four checks run at once.
- A credential reset left the old recovery codes and a pending TOTP enrollment valid as second factor. The reset now removes both.
- Auditors with a device scope could read approvals of devices outside their scope and approvals that concern no device at all. They now see only approvals for devices in their scope; the pending counts on the home page and in the event stream follow the same rule.
- A device could send any number of command results in one check in, and each was written to the audit log, also for command IDs it never received. Results are capped at 500 per check in, unknown IDs are ignored, a check in escrows at most 64 recovery keys and records at most 50 software requests.
- The agent listener honoured `X-Forwarded-For`, so a client could pick its own address for the enrollment rate limit. The agent listener now uses the connection address (after the PROXY header).
- A denied request wrote its raw request path into the audit log with no length limit. The path is cleaned (NUL removed, UTF-8 repaired) and cut to 200 characters.
- The blueprint of a device and of an enrollment token was checked against the caller's tenant, so a global admin could bind a tenant's device to another tenant's blueprint. It is now checked against the tenant of the device or token.
- A single escape sequence in a shell transcript with a huge cursor count could make the server allocate gigabytes while rendering the transcript text. Cursor counts and line width are capped at 4096 columns.
- Shell transcript text could be read through the API without an audit entry. Reading a transcript is now audited like other audited reads, and the console stops polling a session once it has ended, so this does not write an entry every few seconds.
- Any auditor could start any number of full audit chain verifications at the same time, each holding a database connection. Concurrent full verifications (and the daily run) now share one scan per instance.
- A second attach to a running remote shell on the same relay instance replaced the live leg's mailbox and cut off the session. It is now refused with 409 and the live session continues.
- Deleting the `data-signed-v1` settings row made the next start sign every catalog, remote and device row, including rows planted directly in the database. Signing of existing data now runs only when no row is signed yet, and it also leaves a `data-signed-v1` marker file in the CA directory.
- `PATCH /api/v1/users/{login}` without `disabled`, `scope_tags` or `scope_groups` enabled a disabled account and removed its device scope. Fields left out now keep their stored value.
- Global admins could assign library items of another tenant to a blueprint; the agent then silently dropped them. A blueprint now accepts only items of its own tenant and shared items of the default tenant.
- The pilot list of a shared blueprint showed device IDs of other tenants. Each tenant now sees only its own pilot devices.
- Report emails of the all tenants view could go out through a tenant's SMTP channel. Global reports now use only global email channels, both when sending and when the schedule is saved.
- The CVE feed status showed global feed URLs (with any credentials in them) and their errors to every reader. URLs are redacted in errors and in the list, and hidden from tenant accounts.
- Rotating the session key never resealed the secrets of backup targets and of the S3 package store, so they could no longer be opened after the old key was removed. Rotation (and its dry run) now covers them.
- **Breaking**: backup targets (S3, B2, WebDAV) on loopback or link local addresses were refused only when a proxy was set. They are refused without a proxy too; private networks stay allowed.
- Key rotation notices sent from the CLI also reached channels owned by tenants. They now pass the same event and tenant filter as every other notice.
- Notification targets in NAT64 ranges (`64:ff9b::/96`) passed the address check, so a tenant channel could reach internal IPv4 addresses. The embedded IPv4 address is now checked with the same rules, and `64:ff9b:1::/48` is refused.
- With **Allow root** on, the helpdesk role also got root shells and shells as privileged accounts. Allow root now applies to admins only; the agent also refuses privileged accounts for helpdesk, and the device API reports `allow_root` per caller role.
- Plaintext passwords in pending user commands stayed in the database forever for devices that never came back or were retired. Open commands now expire after 7 days (at once for retired devices) and their secret payload is cleared, also by the hourly prune.
- The agent checked the age of signed commands and shell requests against its own clock, so a device with a wrong clock accepted old commands. It now uses the server time of the last check in for these checks, for pruning done commands and for power action delays.
- After a new enrollment the agent kept the old record's signed sequence, user list and catalog, so the previous users kept their sudo rights. A new enrollment resets this state, and the previous users are locked once the new record's user list arrives.
- Confirming an escrow while the device was in lost mode bound the TPM again, so the disk unlocked without the recovery key. TPM binding is refused in lost mode, from the agent and from the CLI.
- Custom file checks gave an admin a regular expression oracle on any file root can read, such as `/etc/shadow`. Content tests (`contains`, `not_contains`) are refused on secret paths at validation and on the agent, which resolves symlinks first, and the agent reads content only from files every user can read. **Breaking**: content tests on files that are not world readable (a 0600 `authorized_keys`, for example) now fail.
- `disk.tpm` passed for TPM key slots that ignored the declared PIN and PCRs. The check now fails when no TPM token on the volume matches the declaration.
- Idle lock enforcement trusted any running unit named like the agent's locker, which a user could start themselves. The agent now checks the unit's binary and arguments, stops a foreign unit of that name, detects compositors renamed through a symlink, and restarts the locker when the idle time changes.
- `limdm recovery-key --all` added a second recovery key to volumes that were already escrowed, so the escrowed key stayed valid forever. It no longer adds a key to escrowed or pending volumes; with a TPM declaration it binds the TPM with the passphrase, with or without a PIN.
- The offline lock was never enforced on running sessions. It now counts as a device lock: console sessions are ended and the device is relocked every minute.
- Removing `--unrestricted` from the GRUB settings did not take effect: once added it stayed. With a boot loader item that sets `unrestricted: false` the agent restores the original menu entries and regenerates `grub.cfg`.
- `accounts.admins` missed admins outside the supplementary sudo or wheel members: members by primary group, of other groups sudoers grants, and users sudoers names directly. All of them are reported now (root excluded), with the detail `unapproved admins: ...`.
- A `DISPLAY` or `WAYLAND_DISPLAY` variable kept a text console session alive through a device lock. Only a verified compositor in the same session keeps it now.
- The desktop socket decided too leniently whether a caller was local: when the client exited before its cgroup was read it counted as local, seatless sessions (user manager, cron) counted as local, and clients started under `user@.service` or `systemd-run --user` escaped the check. A session now counts as local only when it is active, has a seat and is a user session; anything unknown counts as remote.
- Script parameters of declarations were shown unmasked to desktop and SSH users. Script parameters are now masked as a whole, as are keys containing `pass` or `pwd`.
- Undeclared local accounts were locked but kept their running sessions and the groups the declaration had added. The groups are removed and the sessions ended.
- Ending a support shell left background processes of the session running as the target user. The shell now runs in its own systemd scope, and ending it ends the logind session and kills the scope.
- The check for privileged accounts ignored `doas` rules and sudoers lines that name a user by `#<uid>`. Both are recognized now.
- The log file reader followed a parent directory swapped for a symlink after its checks. It now opens every path component without following symlinks and opens the file relative to the checked directory.
- Templates could exhaust server memory and CPU through `replace` and nested `range`. `replace` fails when its result would exceed the template output limit, and a `range` inside another `range` is refused.
- **Breaking**: files declarations could write to `/srv`, `/etc/opt` and `/var/opt` without script permission, although programs run content from there. Only `/etc/motd.d/` stays free; the other paths need `allow_scripts` on the device and four eyes approval.
- The osquery SQL guard missed tables after an alias named `window` and table names given as string literals (`IN 'name'`). Both are checked now.
- A services declaration could enable `debug-shell.service`, a root shell on tty9. Enabling shell, rescue, emergency and power targets is refused; disabling them stays possible.
- sshd options `Banner`, `TrustedUserCAKeys`, `AuthorizedKeysFile` and `AuthorizedPrincipalsFile` accepted any path. `Banner` is limited to `none`, `/etc/issue` and `/etc/issue.net`, key files to paths under `/etc/ssh/` or relative to the home directory.
- The polkit check blocked only pkexec, while rules for `org.freedesktop.machine1` or systemd unit management also grant root. Granting rules for the policykit and machine1 namespaces and for systemd unit management are refused; rules that deny or require admin authentication stay possible.
- The install command shown in the console put the enrollment token in sudo's command line, visible in the process list. It now exports `LIMDM_TOKEN` and passes it with `sudo --preserve-env=LIMDM_TOKEN` (see Changed).
- Editing a user whose account comes from a directory group pinned an empty device scope, which gave a scoped role the whole fleet. The account now keeps the scope tags its group mapping grants.
- The vulnerability heatmap tooltip inserted tenant names into HTML unescaped. They are escaped now.

### Fixed

**Server**
- An empty user list from Google deactivated every directory user and locked their devices. The sync now stops with "Google sync failed: no users from Google, nothing changed".
- Accounts seeded from the environment were never enabled again or given their role again, so a disabled seeded admin stayed locked out. A restart now enables them and applies the role from the environment.
- Removing a tenant logo always failed with a database error.
- The last admin guard counted accounts derived from directory groups with a stale admin role, so the last real admin could be removed.
- An approval reason over 500 characters answered 500 instead of 422; the message is translated now.
- Automatic blocking of an agent release counted any failure report of any three devices, including download errors and reports for versions the device was never offered. Only real install failures of the offered version since the last approval count now, and the threshold is three devices or 5 % of the devices that tried, whichever is higher.
- Large artifact downloads always timed out after two minutes on the agent and had no limit on the server. Downloads get a write deadline that grows with the file size, share the agent package download slots, and the agent allows up to 30 minutes.
- A device whose chosen agent version was blocked or removed never updated again. It now falls back to the policy version in the same check in.
- Enrollment reported database errors as an invalid token. They now answer 503 (with `Retry-After` when the database is busy) and are logged.
- An instance with a partially downloaded agent release never completed it. A release counts as present only after all its packages are in place; files with a matching checksum are not downloaded again.
- The render preview of templates and the script results answered 500 for tenant and scoped accounts.
- `install.sh` asked GitHub's rate limited API for the latest release. It now installs the newest approved, unblocked version and falls back to the latest release only when none is approved.
- An invalid recovery key in a check in aborted the whole check in with an unlogged 400. Only that case answers 400 now, with a warning in the log; other errors answer 500 or 503.
- Text from devices (versions in update failures, tamper messages) reached notifications without a length limit. It is cut to fixed limits.
- A software request notice was sent even when no request was recorded; it now lists only the requests actually recorded.
- The database TLS check ignored fallback hosts when the first host was local. Every host is checked on its own now.
- Templates in library items were never rendered, because the check for a template did not match the stored JSON.
- The approvals list failed for tenant bound accounts and tokens.
- The fleet workload list failed for tenant bound accounts.
- Exports were cut off after five minutes by the console's write timeout; they may now run for 15 minutes, matching the query timeout.
- An idempotent replay of a stored 4xx answer lost its body and `Retry-After`. Error answers are replayed with their problem details, and 409 and 429 answers are no longer stored, so a retry runs again.
- `Idempotency-Key` always failed with 409 for console sessions; the header is ignored for sessions now.
- A library item's ETag was read in a separate query from its content, so a concurrent save could be lost. Item and ETag are read together, and a save answers with the stored row and its ETag.
- Approval requests that failed in the database answered 422 or 400 with raw database text. They now answer 500 or 503; only an over long reason answers 422.
- The source shown for a device's blueprint ignored the tenant filter the assignment itself uses.
- The `Bearer` scheme in the `Authorization` header was matched case sensitively.
- A full audit chain verification ran as one statement and failed on large chains at the 30 second statement timeout. It now reads the chain in batches.
- The device timeline answered 500 once a script result had lost its command.
- Remote console input was relayed between instances in one message, so a paste over about 6 KB ended the session. Input is split into small parts, and a failed relay ends the session cleanly.
- A device supplied check detail with a very long number broke the update statistics.
- The activity category filter scanned only the newest 2000 entries and silently dropped older matches. The page now offers a cursor to continue.
- The device timeline hid entries dated more than one hour ahead.
- A device that moved to a private address kept its old location; location is now set only for public addresses.
- Saving settings decoded the request into the running settings, so a rejected request still changed them, log ingestion could race with the save, and tenant log quotas could not be removed. The request is decoded into a copy; tenant quotas sent in a request replace the stored ones.
- Deleting a parent blueprint silently removed the inherited configuration from its children. It is refused with 409 and names the child blueprints.
- Deleting a pilot copy or its blueprint during a pilot lost the devices' previous assignment. It is refused with 409 while the pilot runs.
- The inheritance check missed descendants and could race with a concurrent save, so a chain deeper than the limit made affected devices fail every check in. The check now runs under a lock in the save transaction and covers cycles and the full depth.
- The library list held a database connection while it asked for more, which could deadlock a full pool.
- Adopting firewall rules in the global view put the new item in the wrong tenant; it goes to the blueprint's tenant now.
- Restoring a deleted item or blueprint recreated it in the default tenant. Versions now remember tenant and sharing, and a restore uses them while the tenant exists (see Changed).
- Compliance counts per blueprint were grouped by name, although names are unique per tenant only.
- Promoting a pilot silently overwrote changes saved to the blueprint during the pilot. Promote is refused with 409 then.
- The one time signing of existing items wrote its marker even when reading the items failed halfway.
- Taking over sources gave the tenth and later entries invalid repository names.
- CVE findings of dnf and zypper devices were deleted whenever the device could not list pending updates. They stay while the list fails and are marked remediated instead of deleted when they leave the list.
- The compliance policy locked a device again after a manual unlock and lifted manual locks. A manual lock or unlock during the same noncompliance now takes precedence.
- Report schedules with only email recipients failed to save.
- The "report ready" link pointed to an API route that refuses browser navigation; it opens the console's reports page now.
- Scheduled reports buffered the whole export in memory before the 64 MB check. The buffer now stops at the limit and the run fails as too large.
- Devices without update status broke the device updates API.
- CVE matching of all devices raced with check ins and stopped at the first failing device. It locks each device like a check in and continues past errors.
- Signed evidence silently dropped the newest changes beyond 200000. It keeps the newest changes, marks the bundle with `changes_truncated` and says so in the PDF.
- One due or failing CVE feed downloaded every active feed again; only due feeds are imported now.
- Duplicate fixes in a CVE feed kept the highest fixed version by text instead of by version.
- Compliance history kept counting retired devices forever; retiring a device (also in a backup replay) now removes it from the history.
- The vulnerability device count counted a device twice when its findings had different states.
- Scheduled ring and wave audit entries were filed as global instead of under their tenant.
- Scheduled evidence reports ignored the number of days and were served as `text/csv`; they now use the days and are served as JSON or PDF.
- The source and result of update runs reported by devices were stored without a length limit.
- A restore failed on device log rows, because the new database had no log partitions yet. The partitions are created during the restore, also for existing archives.
- Backup and restore transactions were ended by the idle transaction timeout.
- Failed backup runs were not recorded.
- Backup retention outside schedules could not be lowered: zeros reverted to the defaults 3, 7, 4 and 12. Defaults apply only when no retention is stored.
- SFTP targets ignored cancellation and had no handshake timeout, so a silent host could hang the backup lock forever.
- SFTP host key pins for Ed25519 and RSA keys failed, because ECDSA was negotiated first. The pinned key type is now offered first, and a fingerprint pin tries each type.
- Restoring an older archive skipped data migrations that came after it. A restore now runs the migrations again after it commits.
- A package upload or delete during a backup made the backup fail.
- Pruning backups on S3 buckets with Object Lock or versioning only added delete markers. The current version is deleted by its version ID; while a lock is active the prune is retried at the next run.
- A reconnected HSM broke signing until the server was restarted. The PKCS#11 session logs in again and retries once.
- Concurrent changes to backup settings could overwrite each other; they are serialized now.
- `limdm-server restore-test` replaced the running audit key before recording its result.
- Deleting a backup target ignored the log archive stored on it. It is refused while Settings, Logs uses the target or archived days are stored on it.
- A partial or running log restore could be archived again over the complete archive.
- Two log archive runs could run at the same time and corrupt archives; only one runs across all instances now.
- With an archive retention below the log retention, log partitions were never dropped. Such settings are refused, and pruning skips days whose partition still exists.
- A log export answered 200 with a truncated or empty file when the query failed. It now ends with "ERROR: export incomplete, run it again".
- Log archive queries ran under the 30 second statement timeout and failed on large days.
- A manual audit chain verification that found a break did not send the `audit.broken` notice.
- Log lines resent by a device with a substituted timestamp were stored twice.
- Log alert rules with regular expressions that PostgreSQL rejects were saved and never fired. They are refused with 422.
- One notification channel whose secret could not be opened stopped all notifications. That channel is skipped and stays listed so it can be fixed.
- Pruning the log archive removed the manifest and the record even when deleting objects failed. They are removed only after every object is gone, and the manifest is verified first.
- Log archive retention was enforced only while archiving ran without errors. Pruning now runs on every log maintenance run, also with archiving off.
- Discord notices longer than Discord's limits were lost; title and description are cut to fit.
- An audit key switch that did not commit left the key file ahead of the database. The next start detects it and redoes the switch.
- Retention never deleted old lock, unlock, lost, found and wipe commands. They are deleted now, except the newest of each type per device.
- Deleting a device in the global view wrote its audit entry without the tenant.
- Notification emails had no `Message-ID` header.
- Exception, acceptance and alert name limits counted bytes while the console counted characters; they count characters now.
- Merging repositories matched by name only and dropped repositories of other distribution families with the same name.
- Domain checks rejected labels with `--`, so every internationalized (`xn--`) domain failed.
- The server could hang on shutdown when startup failed after the background jobs had started.
- The console TLS certificate was read once at start, so renewed certificates were never used. The server reloads the certificate when the files change and keeps the last good pair when a new one fails to load.

**Agent**
- Temporary errors during a self update (download, network, disk, a held dpkg lock) counted as failed versions, and three of them blocked the release. Only signature and checksum failures are reported now; everything else is retried. dpkg waits up to 10 minutes for its lock.
- After a new enrollment recovery keys never reached the new record, because the agent still saw them as escrowed. A new enrollment escrows them again.
- Package and artifact downloads were cut off by a two minute client timeout. Downloads may take up to 30 minutes.
- A declared proxy was forced on the agent's own connection to the server without fallback. When the proxy fails, the agent retries the request directly.
- The watchdog reported tamper while the agent waited in its automatic restart delay.
- When signature filtering left no Flatpak remotes, the agent fell back to Flathub even if the server signs its data. The fallback is used only for unsigned servers.
- The obsoletes section of `dnf check-update` (dnf4) was read as bogus third party updates.
- `state.json`, `device.pem` and `ca.crt` were replaced without fsync and could be empty after a power loss.
- Services declarations checked only whether a unit was running, never whether it was enabled. Enable and disable now also act on the unit file state (and the default runlevel on OpenRC).
- `limdm-agent enroll` while the agent was running left it on the old device ID and server. The running agent is restarted after a successful enrollment.
- Downloaded agent packages piled up in `/var/lib/limdm/updates`; at most one stays now.
- `artifacts-done.json` was written non atomically, and a file that could not be read made the agent run every artifact again. It is written atomically, and a broken file stops artifact installs instead.
- A device whose clock lagged behind the server delayed reboots by that lag.
- Errors writing the dnf5 proxy drop in were discarded when `dnf.conf` existed.
- Lost mode in the same check in as a key rotation could leave the disk without a usable key slot. Lost mode keeps the newly rotated key, and the previous recovery key is removed only after the new one is known to open the volume.
- Lost mode discarded a device lock that was active before it; found mode returns to the lock.
- TPM binding needed `systemd-cryptenroll --unlock-key-file`, which exists only from systemd 253. The key is passed through the environment now, which works from systemd 248, never on the command line.
- `disk.tpm` counted every LUKS volume, including USB sticks it can never bind; it covers system volumes now.
- `logging.sudo` failed permanently on devices without sudo; it reports not applicable there.
- Screen lock and login screen settings removed from a declaration were never reverted. The managed files are removed when the item or a key is removed.
- The password quality check read `pwquality.conf` before its drop ins, the opposite of libpwquality, and the fix left conflicting lines in the main file.
- The PAM hook accepted local passwords that the PAM password policy then rejected. With `pam_pwquality` in the stack and `pwscore` installed, the password is checked first and refused with a translated message.
- Custom file checks on a hanging mount or a FIFO could block the check in loop forever. File tests time out after 10 seconds and read only regular files.
- `logging.journald` passed on systems without systemd once its fix had failed. On OpenRC it checks for a running syslog service; on systemd it also requires persistent storage.
- Audit rules missed the 32 bit syscall interface on amd64 and changes to `/etc/localtime`.
- The network certificate was issued again on every full check in, because the renewal flag was never cleared. Older network certificates of the device are now revoked as superseded when a new one is issued.
- The firewall backend was chosen by distribution family instead of by the firewall actually running. The agent uses firewalld if active, else ufw, and reports an error when neither runs.
- nftables rules carried live counters, so removing a rule was refused and the inventory was sent again every cycle.
- Packages on hold in dpkg were reported as not installed.
- Package holds wiped local pins and released holds an admin had set by hand. The agent now adds and removes only its own entries.
- The nftables file was written before it loaded successfully, so a failed load was never retried.
- OS updates on dnf and zypper ran with only their own repository enabled, so dependencies from other repositories failed.
- An outbound deny rule could go live before the allow rules for the server were in place. The deny is set last, and old allow rules are kept while any new one failed.
- One failing apt repository blocked every install and update. Repository errors are now a warning while at least one list was refreshed.
- The Flatpak update rule failed every day on hosts without Flatpak; it reports no updates there.
- Screen lockers running as the user could not run the SSO check of the PAM hook, so a locked password trapped the session. The hook now asks the agent over its socket, which runs the same checks and the device flow for that user.
- An account locked while undeclared stayed locked after it was declared again unlocked.
- Journal messages over 4096 bytes were shipped empty.
- A failed `dconf update` was never retried and the item was reported active. The agent runs it again while the database is missing or older than its key files.
- A script timeout killed only the interpreter; its child processes kept running as root. The whole process group is killed now.
- A log line over 4 MiB stalled a file source until the file was rotated, then its data was lost.
- The SSO device flow at login ignored the declared proxy.
- An update rule with its own window ignored the days of the declaration.
- Removing a firewall rule for SSH on a port other than 22 was not flagged as risky. The agent now uses the declared and the running SSH ports.
- Removing the agent queued the tamper event and then stopped the agent before it was sent. The removal now waits up to 30 seconds for the event to reach the server.

**Console**
- The edit dialog of a device, opened before the device details had loaded, cleared tags, users and attributes on save. It is offered only after the details load and sends only changed fields.
- The edit dialog pinned devices that inherit their blueprint to the default blueprint on save. Inheriting stays the default choice, and a default blueprint set on the device has its own option.
- `j` and `k` in an open dialog moved the side sheet to another device and retargeted the dialog.
- The shell page polled forever, and ended sessions filled the audit log with 403 entries. Polling stops when a session ends or fails.
- The home page cached only seven pending approvals under the inbox's key, so the inbox showed too few.
- Expired protective commands were shown as waiting for the device.
- Every device check in refetched every device query, including full package lists. Only the queries of that device are refetched, other lists at most every 10 seconds.
- A bulk selection survived filter changes, so bulk actions also hit devices no longer shown.
- A click in the fleet grid showed no device unless it was among the first 200 rows.
- Packages with several versions of the same name and architecture collided in the package list.
- Text limits counted UTF-16 units while the server counts UTF-8 bytes; the fields and their counters count bytes now.
- "Find in fleet" turned a partial package filter into an exact package match. It is offered only for an exact package name.
- The command palette searched only the first 100 library items and blueprints.
- CSV export links were offered to helpdesk users, who then got audited 403 answers.
- Column headers of the device list kept the old language after a language switch. A language change also no longer reconnects a live shell.
- Device attributes named like built in object properties (`constructor`, `valueOf`) were rejected.
- The live terminal never released its terminal instance.
- The user sheet split scope group names on spaces, which corrupted the device scope. Groups are separated by commas only.
- The hidden "clear secret" choice stayed on after saving and discarded the next OIDC client secret.
- Blueprint and item saves sent no `If-Match`, so concurrent edits were lost. Both editors now send the version they loaded and show a conflict when someone else saved first.
- A new webhook signing secret was shown only in a four second toast. It opens in a dialog with a copy button.
- A JSON map of the wrong shape crashed the blueprint editor and lost the edits. It is shown as a problem and blocks saving.
- Renaming a backup schedule or target in its edit dialog created a duplicate; the name is read only when editing.
- Discard kept a chosen or removed logo, and the next save applied it anyway.
- A user change waiting for four eyes approval was shown as saved.
- Pilot device choices included devices of child blueprints, which the server refuses. Only the blueprint's own devices are offered.
- The backup schedule preview could show the answer of an older input.
- The CRL token button was shown to tenant admins, although the API refuses them.
- The token form sent hidden scope tags after the role was switched.
- Rollback and restore were offered on shared read only objects and always failed.
- The syslog target check rejected IPv6 targets the server accepts.
- Arch packages were not detected as pacman packages on upload.
- Quick ranges in the log explorer stayed anchored to the time the page was loaded unless live mode was on.
- The device field of the log explorer brought back a cleared device filter after a moment.
- Exception and acceptance expiry dates were shown without year and one day off.
- "Clear filters" in the empty state of the vulnerability list did nothing.
- The unit picker in the log explorer built `unit:` for lines without a unit, which broke the search.
- Live tail emptied the log list and closed the open entry every minute.
- Saved log views stored the device filter unquoted and unvalidated.
- KEV added and due dates were shown one day early west of UTC.
- The query suggestion for `field.` inserted the invalid key `field:`.
- The first update ring was detected by its position value, which was wrong when rings shared a position.
- Adding an exception directly treated an answer waiting for approval as added; it shows "requested" now.
- The live event stream never recovered after one failed reply. It reconnects with a growing delay and sends you to the login page when the session has ended.
- Dates without time were read as UTC, so day labels were one day early west of UTC.
- The map editor dropped entries or edited the wrong row while a key was typed. Duplicate keys are marked instead of merged.
- Charts kept stale colors and labels after an OS theme change or a language switch.
- Tab in the JSON editor could save content other than what was shown.
- Settings forms discarded unsaved edits whenever the server values were refreshed.
- Exports saved an error answer as the export file. They now download through the API client and show an error instead.
- The evidence export in the command palette was shown to every role and, without audit rights, replaced the console with an error page.
- Pressing Enter in the save view dialog could create the same saved view twice.

**CLI, tray and packaging**
- The Caddy `request_body` limit of 2 MB blocked package uploads, although the server allows 512 MiB. Package uploads are exempt; the server enforces its own limit.
- In the Docker setup Caddy stayed detached from the network after the limdm container restarted. It now restarts itself after two minutes without an answer from limdm (see Changed).
- Removing the agent on SUSE left a `pam_exec` line in `common-auth-pc`. Every PAM file the agent changed is restored now.
- Removing the server package left `limdm-server` running. Removal (not an upgrade) stops and disables the service.
- `keygen` silently overwrote an existing release signing key; it refuses now.
- The tray refreshed from two goroutines at once.
- A tray menu entry did not open its page when the LiMDM app window was already open.
- The fail2ban jail file set a `[DEFAULT] ignoreip` that replaced the host's own list for every jail (see Changed).
- Release provenance attestations skipped the Arch and Alpine agent packages.

### Changed
- **Breaking**: enabling four eyes needs two active global admins; tenant admins no longer count, since they cannot decide global requests.
- **Breaking**: while four eyes is on, settings changes that weaken it are queued as an approval (`settings.save`, decided by global admins only) and the settings `PATCH` answers 202: turning four eyes or its options off, changing the SSO issuer, client, client secret, allowed domain or role groups, and enabling local login.
- **Breaking**: artifact downloads now share the agent package download slots (`LIMDM_UPDATE_DOWNLOADS`); raise it if many devices fetch artifacts at once.
- **Breaking**: the install command in the console now runs `sudo --preserve-env=LIMDM_TOKEN`. Sudoers rules that do not allow `ALL` may refuse to keep the variable.
- **Breaking**: S3 and B2 targets now send a `HEAD` before deleting an object, so the key needs read permission on the bucket.
- **Breaking**: the Docker `compose.yaml` and the `Caddyfile` changed (Caddy supervisor, upload limit). Take over the new files on existing installs. If limdm is down for more than two minutes, Caddy restarts until it answers.
- **Breaking**: the fail2ban jail no longer sets `[DEFAULT] ignoreip`. Add office or VPN addresses to `[DEFAULT]` in `jail.local`.
- New database columns (tenant and sharing of library item and blueprint versions) are added automatically at start. Versions saved before keep no tenant and restore into the caller's tenant as before.
- A restore runs the database migrations again after it commits, so data migrations newer than the archive run on the restored data.
- Saving tenant log quotas replaces the stored map instead of merging into it; retention still merges.
- Deleting a blueprint that has children or a running pilot answers 409, also through the admin API. Promoting a pilot answers 409 when the blueprint was saved during the pilot.
- Saving log settings with an archive retention above 0 but below the log retention answers 422. Archive pruning runs on every log maintenance run, also with archiving off.
- A device timestamp up to 24 hours ahead is stored as sent; missing or farther ahead timestamps get the arrival hour.
- A backup target cannot be deleted while archived log days reference it, even after the archive target was changed.
- With **Allow root** on, helpdesk no longer gets root or privileged shells, and the device API shows `allow_root: false` to helpdesk.
- Retiring a device expires its open commands at once, wipe and lock included.
- `install.sh` pins the newest approved agent version once one exists.
- A console session sending `Idempotency-Key` runs the request without idempotency instead of failing with 409; answers of 409 and 429 are no longer stored for replay. An approval request that fails in the database answers 500 or 503 instead of 422 or 400.
- Issuing a network certificate revokes the device's earlier network certificates (reason `superseded`), so they appear on the network CRL.
- `PUT` and `POST /api/v1/library-items` answer with the row as stored together with its ETag.
- The config preview API (`ConfigPreview.sample`) returns the effective `blueprint` of each sample device.
- Signed evidence bundles may carry `changes_truncated`; existing bundles are unchanged.
- The desktop socket counts a session as local only with a seat and a user session class. A tray started under `user@.service` is refused changing requests while the same user also has an SSH or cron session.
- Journal collection uses `journalctl --output-fields`, which needs systemd 236 or later.
- Masking for desktop and SSH users also hides keys whose names contain `pass` or `pwd`, such as `nopasswd` and `pwd_locked`.
- The support shell runs in a `systemd-run --scope` unit when `systemd-run` is available.
- `limdm recovery-key --all` binds the TPM with the passphrase on escrowed volumes instead of adding a second recovery key. `disk.tpm` counts only system volumes and also fails when PCRs or PIN differ from the declaration.
- `SIGUSR1` (sent by `tamper-report` and `recovery-key`) starts a quick check in; escrow requests and tamper events are sent at the start of every cycle. `limdm-agent tamper-report` waits up to 30 seconds and exits 1 when the event is still queued.
- apt updates run with `-q` instead of `-qq`, so fetched lists are visible in the output.
- firewalld egress policies created from now on get `REJECT` only after their allow rules are in; existing policies stay as they are.
- The polkit check now refuses only granting rules for root actions; rules that deny or require admin authentication for pkexec are allowed again.
- Exports in reports and activity are buttons that download through the API client instead of plain links.
- The footer of the login and error pages sits under the card at the card's width, version left, languages right.

## 0.26.2 (2026-11-29)

### Fixed
- Wipe: the plan covers every local file system with data (/, /home, /var, /srv, /opt), every data disk of /etc/fstab (also when not mounted; boot and recovery partitions, network, pseudo and removable or USB disks excluded) and the active swap partitions (a hibernation image holds the volume keys), not only the root: LUKS is used only when all of them are encrypted on every disk they span. Otherwise every disk that supports it is erased by firmware, the disks behind / last; disks without firmware erase or on remote storage get best effort, which then runs first. A local file system the agent cannot map to a disk (ZFS) means best effort. Before, /home on a second disk stayed readable while the result said forensic.
- Wipe, best effort: the key slots of the device's own LUKS volumes are erased first (failures get their own event), so a LUKS root next to a plain data disk without firmware erase stays unreadable; btrfs snapshots (snapper, timeshift in the top level subvolume, timeshift rsync) are deleted before the files, and snapshots that remain are reported; network mounts below /home (automounted NFS homes) are not deleted on the server.
- Wipe: a forensic method without a disk to erase (a wipe resumed after an agent restart) runs best effort and records it, so a further restart resumes again instead of only rebooting. A resumed wipe keeps the temporary ATA passwords the server already has; the console gets a "wipe resumed" event without them.
- Wipe: nvme-cli steps are retried with --force toggled (nvme-cli 1.x does not know it for format, newer versions may ask for confirmation).
- Wipe: "device wiped" is logged only when every LUKS volume was erased.
- Wipe method probe every six hours of wall clock time instead of hourly (hdparm -I may wake a disk from standby), and again after the clock was set back.
- Approve and install: after the install was reported, a later approval with install installs the app again.
- Recovery key escrow also covers volumes that /etc/crypttab names by PARTUUID=, LABEL=, PARTLABEL= (quoted or not, labels with special characters) or a /dev link (also LVM and other device mapper volumes), resolved through the udev links without a disk scan.
- Migration 13 no longer clears install on Flatpak requests (servers that already ran it keep its result; approve those again).
- Desktop, tray and CLI say the wiped device restarts or shuts down.

## 0.26.1 (2026-11-29)

### Changed
- The documentation moved to [docs.limdm.com](https://docs.limdm.com/); the `docs/` folder is gone from the repository. The console's help, the glossary, the **Docs** links of library items and every other link open the matching page there. A test checks every link against a list of known pages that the documentation site verifies.

## 0.26.0 (2026-11-29)

### Added
- Wipe for devices whose root file system is not on LUKS, in tiers: an NVMe firmware erase (`nvme sanitize` with crypto or block erase, else `nvme format` with crypto or user data erase), an ATA secure erase (enhanced if supported) for SATA disks that are not frozen, else a best effort deletion of homes, network and VPN secrets, SSH keys and, last, the device key, followed by `fstrim`. Firmware erases are forensic, best effort is not and says so. With several disks (md RAID, LVM, btrfs) a firmware erase is used only when every disk supports one. See [Wipe](https://docs.limdm.com/security/wipe/).
- The agent reports the wipe method in the inventory (`wipe`: method, forensic, disks, reason, HDD), probed read only at most once an hour; the wipe dialog shows it before you confirm, warns for best effort and for the hours an HDD erase takes, and says "method unknown" for agents older than 0.26.
- The audit entry of a wipe names the method the device reported.
- `nvme-cli` and `hdparm` are Recommends of the deb and rpm agent packages.

### Changed
- For the new tiers the agent answers `wipe started: <method>, forensic yes/no, at <time>` first, waits up to three minutes until the server has it, then erases, reports `wipe finished` if it still can and powers off (`systemctl poweroff --force`, `poweroff -f`, sysrq). Devices with a LUKS root are wiped and restarted as before.

## 0.25.2 (2026-11-29)

### Fixed
- Wipe: the wiped marker lived in `/var/lib/limdm` and survived the restart, so a device whose root volume was not erased restarted after every boot and never asked for escrow again. It lives in `/run/limdm` now; the old file is removed at start.
- Wipe is refused when the root file system is not on a LUKS volume (only a USB stick or a second disk encrypted) instead of reporting the data as unrecoverable; the result names the root volume when its erase failed.
- Wipe restarts the device also when every erase failed, so the disks need their passphrase again.
- Wipe reports its result with a quick check in right away; the restart waits up to one more minute for it.
- Approve and install installed the app again after the user removed it, every cycle. The install now runs once; apps approved for everyone are not installed again after a removal. Approvals from before 0.25.0 for apps that are available now no longer start installing (migration 13).
- A server that kept answering "pending" starved the agent's full cycle (converging, inventory, certificate renewal); quick check ins reuse the last full cycle only within the check in interval.
- While check ins failed, pending polls still started a quick check in every few seconds; they wait for the backoff now.
- Desktop notifications garbled umlauts and other non ASCII text.
- Slack and Discord channels lost their language when saved and sent English texts.
- Recovery key escrow asked for encrypted USB sticks and other attached LUKS disks every few minutes; it covers volumes in `/etc/crypttab` and below `/` and `/home`. Wipe and lost mode still act on every LUKS volume.
- The desktop answered "agent is starting" until the first cycle ended (minutes on a new device), so the recovery key button did nothing; the socket serves the escrow state from the start.
- The tray and the LiMDM app showed every escrow error as a wrong passphrase and the tray offered to try again after "could not store the key"; they show the agent's reason now and ask again only for a rejected passphrase.
- Every desktop info request ran two `journalctl` processes; journal lines come only on request (`limdm log`, the log page, the tray's log dialog).
- `boot.password` passed on any device booted from a unified kernel image under Secure Boot, even with GRUB unprotected or a loader editor on. GRUB and the editors are checked first and together; the UKI counts only where no other loader exists and when the running image has a `.cmdline` section.
- The boot loader item stopped at a failing editor before setting the GRUB password, could rewrite an unreadable config, wrote non atomically, and edited `limine.conf` even when a Limine binary had an enrolled config hash, which stops the boot; it leaves such a config alone and reports it.
- Volumes on eMMC and some SD controllers counted as removable (lsblk `HOTPLUG`), so an unencrypted root passed `require_all`. Removable means `RM` or USB transport now, and system mounts are never removable.
- On Proxmox VE, `apt-get autoremove --purge` and package downgrades bypassed the guard that keeps `proxmox-ve` and `pve-manager`.
- The name of a requested app went unescaped into the notification markup.

## 0.25.1 (2026-11-28)

### Added
- Software requests of users appear in the console's inbox (the bell and the navigation badge count them, a new group **Software requests** links each one to its decision) within seconds while the console is open. The event stream's `inbox` event carries `requests` for global readers with audit rights.
- Wipe: the command result names the planned restart time; every restart attempt and its error is an agent event in the device's activity and in the journal.
- While a wiped device waits for its restart, the tray, the LiMDM app and `limdm status` show "This device was wiped by IT and restarts now" (six languages).
- The device message field has six lines, can be resized and counts its characters (1000 at most).

### Changed
- Device commands (lock, unlock, wipe, lost mode, message, restart, shell and every other) reach the agent within one poll: a pending poll starts a quick check in that skips converging and the inventory, and a second one reports the results at once. For five minutes after a poll found something the agent polls every 10 seconds. The normal poll interval is 30 seconds instead of one minute, so the first command arrives within about 40 seconds.
- The tray and the LiMDM app ask the agent every 15 seconds; the agent refreshes their data after every command and check in and reports the lock, lost mode and wipe state live.
- Host name confirmations (wipe, lost mode, delete) show the host name to type as code.
- Wipe restart: after `systemctl reboot --force` and `--force --force` the agent tries `reboot -f`, then sysrq sync, remount read only and reboot; masking sleep is bounded to 20 seconds.

### Fixed
- A lock or other command reached the device only minutes after the poll found it: the check in that fetched it first converged every declaration and read the full inventory.
- After an unlock the tray and the app kept showing the device as locked until the end of the next cycle.
- After a wipe the desktop asked again to escrow the recovery key (the erased key slots looked unescrowed); the agent no longer asks while the device waits for its restart.
- Multi line fields in dialogs showed a single line: next to other fields the field grid stretched them, and the compact density gave them the height of a one line input.

## 0.25.0 (2026-11-28)

### Added
- The agent reports the EFI system partition (`role: esp`) and removable or hotplugged media (`removable`) in the volume inventory; the device page shows **not required** and **removable media** instead of a red "none".
- Declared settings install the packages they need when they apply: dconf settings install dconf, OpenVPN network profiles the NetworkManager OpenVPN plugin.
- App requests: **Approve and install** next to **Approve** in the request list and on the device's Requests tab. The agent installs the app at once on the requesting device; the request shows installing, installed or install failed with the error. API: optional body `{"install": true}` on `POST /api/v1/software/requests/{id}/approve` (and `approve-all`); the request list and the device detail return `install`, `install_state` and `install_error`. The audit log records `catalog.request.approve+install`.
- Users get a desktop notification in their language when IT decides their request, and when an app approved with install is installed or fails.
- Proxmox VE 8 and 9 nodes are recognised (`/etc/pve`, `pveversion`). The inventory reports `os_product` ("Proxmox VE 8.4") and `proxmox` (version, node, corosync cluster); the console shows them in the device header. See [Proxmox VE](https://docs.limdm.com/installation/agent/proxmox/).
- Blueprint rule field `os.product` ("Product"), for example `contains proxmox`.
- Reboot and shutdown dialogs on a Proxmox VE node show how many VMs and containers are running.
- The update status carries `pending_warning`: on Proxmox VE a 401 of the enterprise repository (no subscription) no longer hides the pending updates of the other repositories, the updates tab shows a warning instead.

### Changed
- **Breaking**: **Approve** alone no longer makes the agent install an app on request; the user installs it from the desktop app. Requests approved before 0.25 keep being installed by the agent, and agents before 0.25 still install every approved request.
- The recovery key passphrase dialog opens by itself while a LUKS volume has no escrowed key: half a minute after login and within a minute of the agent reporting the volume. Closing it postpones it by ten minutes; it returns at the next login until the key is escrowed. One dialog per user; the daily notification stays.
- The separate menu entry **Disk recovery key** is gone, GNOME lists only the LiMDM app; the passphrase is entered in the dialog, the tray entry or the app's page Disk Encryption. `limdm-desktop --now` is removed.
- Desktop app, software requests: the text says IT either lets the user install the app or installs it for them, instead of promising an automatic install.
- The check `mac.enabled` names the active kernel security modules when neither AppArmor nor SELinux is enabled. The agent still installs nothing for it and never edits the kernel command line.
- The answer to an app request arrives within about 10 to 20 seconds instead of at the next check in: while a request is open the agent polls every 10 seconds (at most 24 hours per request), and the poll reports a decision made since the last check in.
- Proxmox VE: full upgrades and the pending list use `apt-get dist-upgrade`; every apt transaction of the agent is simulated first and refused when it would remove `proxmox-ve` or `pve-manager`.
- Proxmox VE: `com.limdm.hostname` refuses a rename and leaves `/etc/hosts` alone; firewall declarations are not enforced (pve-firewall owns the host firewall) and `firewall.active` checks `pve-firewall status`; no automatic reboot after updates.
- Proxmox VE: `net.forwarding` is not applicable, `ssh.baseline` accepts `PermitRootLogin prohibit-password`, `ssh.strict` does not require `AllowTcpForwarding no`. Catalog version 2026.11.3.
- Software removal refuses `proxmox-ve`, `pve-manager`, `pve-cluster`, `pve-qemu-kvm`, `lxc-pve`, `zfsutils-linux`, `corosync` and the Proxmox kernels (headers stay removable).
- Pending updates from the Proxmox repositories count as distribution updates on a Proxmox VE node.

### Fixed
- "All Set: every disk has a recovery key" appeared while the agent reported a missing key: the agent started the helper in its first cycle after a start, before the desktop socket had any data, and the helper read the empty answer (and error answers) as nothing to do. The socket now answers that the agent is starting, and the helper treats errors as unknown.
- Password quality on Arch and its derivatives (CachyOS) and Alpine: remediation adds `pam_pwquality.so` to `/etc/pam.d/system-auth` or `/etc/pam.d/base-password`, and the check reads Alpine's stack.
- auditd remediation installs `audit` on Arch and Alpine (it asked for Debian's `auditd`).
- `require_all` disk encryption no longer fails on the ESP or on USB media.
- Packages named `pve-*` or `proxmox-*` are no longer matched against the Debian Security Tracker (no Debian `linux` findings on the Proxmox kernel).
- The firewall inventory classifies the pve-firewall chains (`PVEFW-*`), the `proxmox-firewall` tables and the guest interfaces as system rules.
## 0.24.1 (2026-11-28)

### Added
- Boot loader check and item for systemd-boot and Limine: `boot.password` passes when their editor is off, and `com.limdm.bootloader` turns it off (`editor no` in `loader.conf`, `editor_enabled: no` in `limine.conf`), since neither loader has a password. extlinux and syslinux (Alpine with BIOS) get `ALLOWOPTIONS 0`. A unified kernel image booted with Secure Boot passes, since its kernel command line is signed. Fedora devices without GRUB report the systemd-boot or Limine result (or not applicable) instead of failing.

### Fixed
- Dialog buttons wrap on narrow screens instead of running out of the dialog.

## 0.24.0 (2026-11-28)

### Added
- CachyOS is supported like Manjaro and EndeavourOS (pacman family, `ID_LIKE=arch`).
- Derivatives checked and documented: Kubuntu and the other Ubuntu flavours, LMDE, Zorin, elementary OS, TUXEDO OS, KDE neon, AnduinOS, Kali, Nobara, BigLinux, Garuda and Omarchy. Distributions that name only Manjaro in `ID_LIKE` (BigLinux) map to the pacman family.
- CVE matching for derivatives: Ubuntu derivatives (Linux Mint, Pop!_OS, Zorin, elementary OS, TUXEDO OS, KDE neon, AnduinOS) use the Ubuntu feed by their `UBUNTU_CODENAME`, LMDE the Debian feed by `DEBIAN_CODENAME`, and the Arch family (Manjaro, EndeavourOS, Garuda, CachyOS, BigLinux) the Arch feed. A feed downloads when only derivatives of its base are in service. Kali and Raspberry Pi OS stay unmatched. The agent reports `os_like` and `os_base_codename` for this; older agents keep working without derivative matching.
- Findings matched through a base feed show "via Ubuntu feed" (or Debian, Arch) on the device's known vulnerabilities and in the device list of a vulnerability; the API returns `via` on these findings.

### Fixed
- Pending updates from elementary OS' own Launchpad PPAs count as distribution updates, not third party.

### Changed
- Software removal refuses `pacman`, `openssh` and the kernel packages of Arch and its derivatives (`linux`, `linux-lts`, `linux-zen`, `linux-hardened`, `linux-rt`, Manjaro's `linuxNNN`, `linux-cachyos` and its variants); headers and module packages stay removable.

## 0.23.1 (2026-11-27)

### Fixed
- French texts: hyphens restored (pare-feu, au-delà, en-têtes, ci-dessous, ci-dessus, elle-même, non-conformité).
- Changelog heading of 0.23.0.

## 0.23.0 (2026-11-27)

### Added
- French, Spanish, Italian and Russian next to German and English in the console, the server texts, e-mails, the GTK app, the tray, `limdm` and agent notifications. Russian has the one, few and many plural forms.
- Console: the browser language picks the first language LiMDM speaks, else English; profile, user menu and command palette switch it. Catalogs of the four new languages load per area only when used.
- Agent events carry a stable key and parameters (`internal/api/events.go`); the device timeline and the activity page show them in the reader's language, also for events of older agents.
- Notification channels have a language (`config.lang`) for e-mail, Slack and Discord; webhooks stay English.
- Device side catalogs: `internal/locale` (embedded JSON, used by `limdm`, `limdm-desktop`, notifications and the PAM prompt) and gettext `.po` files for the GTK app, installed to `/usr/share/limdm/locale/` by every package.
- `https://docs.limdm.com/development/i18n/`: how each part picks its language, where the texts live, the checks and one glossary of product terms per language.
- Tests fail on a missing key in any language, wrong plural forms, changed printf verbs, hardcoded visible console text, and an audit action, command type or agent event without a label; Playwright walks the main pages in every language.

### Changed
- Problem Details of the admin API, check titles, audit action labels and the sign in and error pages follow the caller's language (`Content-Language` on problems). JSON fields, codes and exit codes stay language independent.
- The evidence PDF falls back to English for Russian (built in WinAnsi fonts).
- The GTK app uses gettext instead of English and German pairs; the tray and `limdm` follow `LC_ALL`, `LC_MESSAGES`, `LANG`, the system locale and `LANGUAGE`.

### Fixed
- The device timeline showed raw keys and English agent lines ("command.wipe command.wipe", "declarations updated (token …)"); it now shows translated labels and events.
- Built in check titles read the same in the console, the GTK app and `limdm`.

## 0.22.0 (2026-11-27)

### Added
- Interactive API reference at `/api/v1/docs` (Swagger UI 5.34.1, vendored, no third party requests): authorize with a bearer token (kept in memory only) or use the console session with its CSRF token. Roles, scopes, tenants, four eyes and audit apply unchanged.
- "API reference" entry in the console user menu.
- `scripts/vendor-swagger-ui.sh` to refresh the vendored Swagger UI.

### Changed
- OpenAPI document: tags with descriptions, per operation security, Problem Details responses for 401 and 403, request body examples, warnings on operations that act on devices or delete data; title "LiMDM Admin API". Paths, operationIds and schemas are unchanged.
- `/api/v1/docs` allows `data:` and `blob:` images for that page only; the console CSP is unchanged.

### Fixed
- Wipe forces the restart: sleep is blocked after `luksErase`, a device that slept through the two minutes restarts as soon as it wakes up, inhibitors are ignored, and the agent falls back to `systemctl reboot --force --force` and `/proc/sysrq-trigger`. The device restarts instead of powering off.

## 0.21.2 (2026-11-27)

### Added
- Log file sources accept patterns with `*` and `?` (`/var/log/*.log`, `/srv/*/logs/*.log`) and directories ending in `/`; every match passes the same checks as a plain path, rotated and compressed copies are skipped, at most 200 files per entry. `/srv/<name>/logs/` is allowed like `/srv/<name>/log/`.

## 0.21.1 (2026-11-27)

### Security
- Log archive format `LIMDMLG2`: every object is encrypted with its own key (HKDF-SHA256 of the tenant's data key and a random 32 byte salt), so AES-GCM nonces never repeat across objects; the header binds tenant, device and day and a restore refuses an object moved to another name. `LIMDMLG1` objects of 0.21.0 stay readable.

## 0.21.0 (2026-11-27)

### Upgrade notes
- New key kind `logs` in the server key management (created in `LIMDM_CA_DIR` at first start, or as PKCS#11 object `limdm-logs`); it wraps the per tenant data keys of the encrypted log archive.
- Log collection is off by default; it starts only when a `com.limdm.logging` item is assigned. Older agents refuse the new declaration type.

### Added
- Log collection declaration `com.limdm.logging`: journald, Docker and Podman containers and files, with filters, masking of secrets, rate and volume limits and an offline buffer. Off by default, refused on personal devices unless allowed.
- Log store on the server: daily partitions, retention 1 to 90 days, per device and tenant quotas, disk guard, deduplication.
- Logs area and device Logs tab: search across devices with a query language, histogram, context, live tail, saved views, audited export, alert rules on notification channels (evaluated in the scope of the account that saved them; notifications carry no log text).
- Encrypted log archive to S3 compatible storage or Backblaze B2 (AES-256-GCM, per tenant data keys wrapped by the `logs` key, rotation through Settings, Keys, verified uploads), restore from the console or `limdm-server logs restore`.
- Settings, Logs section and notification events `logs.alert` and `logs.guard`.
- Custom log directories: `roots` in `com.limdm.logging` lets file sources live in further directories (at least two levels deep, for example `/opt/app/logs`), editable in the item form.

### Changed
- The console loads area translations with their routes (first load 212 KB instead of 286 KB).

### Security
- Log file sources are limited to `/var/log/` and `/srv/<name>/log/`; the agent opens them without following links and refuses files or directories writable by others.
- Custom log roots must name a log directory (a path component `log` or `logs`) and never reach credential stores of other services (TLS and VPN keys, Docker, Kubernetes, database and identity data, sudoers) or dot directories in home directories.
- Custom log roots keep the same rules (no `/`, no bare top level directory, never in secret locations such as `/etc/shadow`, `/etc/ssh/`, `/root/`, `/home/*/.ssh`, `/boot`), are checked on save and on the agent, and saving an item with roots needs four eyes approval when it is on; the audit entry lists the roots.

## 0.20.2 (2026-11-27)

### Fixed
- The toast after a container or VM action showed "state: unknown": the end state is read from the one line result the agent reports (`... | state: running`).

## 0.20.1 (2026-11-27)

### Added
- The Containers and VMs tab follows a start, stop or restart: a spinner in the row, then the new state or the agent's error, polling with backoff (2, 3, 5, 10 s) for at most 3 minutes and not while the page is hidden.
- A Refresh button on the Containers and VMs tab asks the device to sync and shows when the inventory was last confirmed and the cooldown left; `checked_at` and `sync_wait` in `GET /api/v1/devices/{id}/workloads`.

### Changed
- After a workload action the agent waits up to 30 s for the end state, adds `state: ...` to the result and checks in at once; it reads the workload inventory at most every 15 s.
- `sync` is accepted once per device and 30 s (429 with Retry-After); `workload_action` answers 409 while another action for the same workload or 5 actions in all wait for the device.

### Fixed
- The activity showed the raw key `devices.type.workload_action`; workload and firewall rule commands have labels, and a test checks every command type.

## 0.20.0 (2026-11-27)

### Upgrade notes
- Agents report the source version of Debian packages, so every agent sends its package list once more after the update; CVE matches are recomputed at server start.

### Added
- Vulnerabilities page (main navigation, palette) with severity, remediation and top software cards, filters, sorting, paging, CSV export, column chooser, full screen and a detail sheet with packages, devices, CISA KEV and references.
- `GET /api/v1/vulnerabilities`, `/summary`, `/{cve}`, `POST /{cve}/accept` and `/{cve}/reopen`; risk acceptance per CVE (optionally one device or package) with reason and expiry, audited.
- CVE findings keep first detected, last seen and remediated; CVSS v3 scores from the Ubuntu OSV vectors; optional CISA KEV feed (off by default).

### Changed
- A distribution CVE feed is downloaded only while at least one device runs that distribution; the feed state shows "no devices, skipped".
- CVEs of pending dnf and zypper updates are recorded as findings.

### Fixed
- Debian packages whose binary version differs from the source version (postgresql 17+278+deb13u1 from postgresql-common 278+deb13u1) were matched as vulnerable; the agent now reports the source version and the matching compares it.
- Form fields line up with subgrid rows only in containers that hold nothing but fields; filter bars with other controls are no longer shifted.

## 0.19.1 (2026-11-27)

### Fixed
- A CVE feed switched on in the settings starts within five minutes instead of at the next full hour.
- Form fields of one row line up even when one of them shows an error; the required name of a new library item is flagged only after it was touched.

### Security
- The sign in return target only accepts pages of the console app (`/app/...`) and is rebuilt behind that prefix.

## 0.19.0 (2026-11-27)

### Upgrade notes
- Enrollment tokens are limited to 500 uses and 30 days. Existing tokens above these limits are cut down once at the first start.
- **Breaking:** EAP-TLS device certificates take the DNS SAN from the device ID under the new network certificate domain (Settings, Network; empty leaves it out) and the email SAN only from directory verified addresses. RADIUS policies that matched the reported host name must match the new names (see `https://docs.limdm.com/security/network/`).
- CVE data feeds (Debian, Ubuntu, Arch, Alpine) are off by default. Switch each on under Settings, CVE data and watch disk and memory during the first import.
- A firewall declaration without zones, outbound filtering or templates runs exactly the commands it ran before.
- Agents up to 0.18 reject a firewall item that uses `keep` or `remove` (0.19.0-rc builds reject `remove`); update the agents before keeping or discarding foreign rules. A rule in a `remove` list is deleted in every agent cycle, so it stays gone after a reboot; the agent never reloads the nftables service (that would flush Docker, NetBird and CrowdSec tables).

### Added
- Update rings with waves, deferral, pause and resume and optional approval (`/api/v1/update-rings`, `/api/v1/update-waves`); devices get an update gate at check in.
- Update rules per source in `com.limdm.updates` (`os_security`, `os_all`, `third_party` with `repos`, `flatpak`; modes off, notify and install, each with its own window and ring) and `security_max_days`.
- Pending updates per device with versions, origin, security flag, severity and CVEs, and the last run per source (`GET /api/v1/devices/{id}/updates`).
- Fleet view of open security updates and CVEs and the installed versions of a package (`/api/v1/updates/fleet`, `/api/v1/updates/package-versions`); console area Updates and the device tab Updates.
- Daily import of CVE data: Debian Security Tracker, Ubuntu OSV, Arch Security Tracker and Alpine secdb (Settings, CVE data, a switch and URL per feed, download limit; Refresh now under Updates, Security; `GET /api/v1/updates/cve-feeds`, `POST /api/v1/updates/cve-feeds/refresh`). Installed versions are matched with the version rules of dpkg, pacman and apk; dnf and zypper devices report CVEs themselves.
- Compliance checks `updates.security_age` and `agent.tpm_key`; device commands `package_hold` and `package_downgrade` (four eyes).
- TPM bound agent key: with a TPM 2.0 the agent keeps its mTLS key in the TPM and the server attests it at enrollment (TPM2_Certify plus credential activation). Tenant and global setting "require TPM bound key"; the device page shows the key type.
- Settings, Enrollment with enrollment token limits and defaults; network certificate domain setting.
- Recurring scripts on a schedule (local times, weekdays, per device jitter), at most once per slot and optionally again when they change (`run_on_change`); the library editor lists the last run per device.
- File content and firewall rules as templates (hostname, ID, tags, tenant, primary user, custom device attributes), rendered per device on the server, with a preview for one device in the library editor.
- Custom device attributes (device edit dialog, `PATCH /api/v1/devices/{id}` `attributes`).
- Firewall zones (firewalld zones, interface and source rules on ufw and nftables) and outbound filtering (allow or deny with egress rules; DNS, DHCP, NTP and the LiMDM server stay reachable).
- Host firewall on Alpine with nftables.
- The device timeline shows compliance check changes and, with the audit permission, audit entries about the device (`kind=compliance|audit`).
- The device overview has cards for updates, firewall and connection.
- Shell transcripts replay in a read only terminal on the session page, with a plain text view and downloads of the raw bytes (.log) and the text (.txt); `GET /api/v1/shell-sessions/{sid}/transcript` returns the raw bytes of an ended session (admins and auditors, audited).
- Typography tokens (six size roles with line heights) in the console design tokens.
- Tab bars show a fade and arrow buttons where tabs are cut off.
- `limdm checks --strict` exits with code 2 when a check fails; checks are listed failing first, then by level and ID.

- Containers and VMs tab on the device page: Docker, Podman, LXC, LXD, Incus, Proxmox (pct, qm) and libvirt workloads with tool versions, a read only inventory per device and a fleet list (`GET /api/v1/devices/{id}/workloads`, `GET /api/v1/workloads`).
- Start, shut down and restart of containers and VMs (`workload_action`), off by default: needs `workload_control` in `com.limdm.agent` and the admin role (helpdesk when Settings, Approvals allow it), optional four eyes for stop and restart; graceful shutdown only, audited.
- `com.limdm.hostname` declaration: sets the host name from reverse DNS (forward confirmed), DNS, the DMI serial, a device template or a fixed name, with `/etc/hosts`, `/etc/mailname` and a pretty name; names from DNS apply only when stable over two check ins and at most hourly.
- Item editor preview of the computed host name for one device with a warning, and a host name card on the device page; agents report `hostname_info` and notes in the declaration status, including a warning when Postfix or Exim keeps another host name.
- Template variables `.Serial`, `.MAC`, `.Vendor` and `.Model` for file, firewall and hostname templates.
- Firewall inventory per device: the agent reports backend, default policies and every rule of ufw, firewalld, nftables or iptables (read only); the device page has a Firewall tab grouping managed, foreign and system rules (`GET /api/v1/devices/{id}/firewall`).
- Foreign firewall rules can be adopted into a firewall library item (a new item goes into a blueprint the admin picks, with a second confirmation for the global default or a blueprint that reaches more devices), kept as an exception (`keep` in `com.limdm.firewall`) or discarded through the new `remove` list of `com.limdm.firewall`: every agent deletes a listed foreign rule in every cycle, so it stays gone after a reboot; rules of LiMDM, container, VPN and protection tools are never removed, and items with a `remove` list need four eyes approval when it is on (`POST /api/v1/devices/{id}/firewall/rules/{rid}/{adopt|keep|remove}`). The signed command `firewall_remove_rule` removes one rule at once (running ruleset only for nftables and iptables).

### Changed
- Enrollment tokens default to 1 use and 1 day; every use is audited with the token it used.
- Flatpak is its own update source: mode `all` without rules still updates it, `security` does not.
- The agent reports the source package of packages (Debian source, Alpine origin, Arch pkgbase); every agent sends its package list once more after the update.
- Desktop users are edited as rows with directory and device account suggestions instead of free text lines.
- Device notices are ordered security, compliance, information and fold behind a button.
- Empty lists use the EmptyState component everywhere, with a next step where one exists.
- The bulk action bar is fixed to the bottom of the content column, keeps the last row visible and scrolls its actions sideways on phones.
- The tray shows the device state by badge shape (check mark, exclamation mark, cross) and in its tooltip, not by color alone, with a symbolic logo for light and dark panels.
- "Check In Now" is "Sync Now" in the tray, desktop app and CLI; the desktop app and the CLI say Blueprint (`limdm blueprint`, `limdm profiles` stays as an alias).
- Rules of Docker, Podman, libvirt, Kubernetes, VPN agents (NetBird, Tailscale, ZeroTier, wg-quick tables), fail2ban and CrowdSec are system rules in the firewall inventory: shown, never adopted, kept or removed. Rules on addresses of local container bridges (Docker hairpin NAT and masquerade) count as Docker's. LiMDM's own tables, `inet limdm_fw` of early agents included, are managed.

### Fixed
- An update run without changes is reported as "no updates", not "installed"; unattended-upgrade mail noise is filtered.
- The neutral status pill meets WCAG AA contrast in light and dark mode.
- The device header no longer repeats the operating system.
- Remove buttons in filter chips have a 24 px target.
- Software removal on the device page uses the console's dialog instead of the browser's confirm().
- The plain text of shell transcripts applies terminal line editing and strips every escape sequence, so shell redraws collapse to what was visible.
- The live remote shell terminal no longer triggers CSP violations from xterm's inline styles.
- The desktop app no longer rebuilds its page every minute and no longer drops typed text.

### Security
- EAP-TLS certificates no longer take the DNS SAN from the reported host name or the email SAN from device reported users.
- The desktop socket refuses `shell-end` and journal lines to SSH sessions.
- Docs state that `allow_scripts` is no protection against administrators and which controls apply instead (four eyes, signed commands, audit).

## 0.18.1 (2026-11-26)

### Changed
- Remote shells are allowed per policy: **Remote shell** in the **Agent** declaration (`com.limdm.agent`, `remote_shell`) instead of a local opt in on each device. The server refuses a start without it and the console says why in the start dialog; the local `allow_remote_shell` keeps working on the agent.

### Fixed
- Form fields in a row line up when their help texts differ in height.
- CrowdSec: `deploy/crowdsec/parsers/s02-enrich/limdm-console-whitelist.yaml` keeps `http-crawl-non_statics` from banning admins while the console loads icons and API responses.

## 0.18.0 (2026-11-26)

### Upgrade notes
- The console app under `/app/` is the only console. The classic server rendered console is removed; its page addresses redirect to the matching console app page.
- `limdm-server local-admin` needs the CA directory (`LIMDM_CA_DIR`, for example through `-env`) once a server has started, to key its audit entry; without it the command stops instead of breaking the audit chain.

### Added
- Console app (React, served by the server itself, strict CSP, German and English, light and dark, compact density, keyboard and screen reader support, down to 390 px): home, inbox, devices, compliance, configuration, activity, reports and settings, with a command palette and global search.
- Home: KPIs, tenant comparison, first steps with deep links, failed command trend, open security updates and current agents with daily history.
- Inbox, activity and reports pages; event annotations in the compliance history.
- Scheduled reports (daily, weekly, monthly) for saved report presets, sent as a link to notification channels or e-mail, run as the owner with current rights, audited.
- Devices area: list with query language (German aliases, `status:locked`, `kind`), side sheet, device page with six tabs, every device action, remote shell, bulk actions and the add device flow.
- Compliance area: score and trend, framework cards, checks and controls with drill down to devices, remediation hints, heatmap, risk exceptions, history at a date, policies and custom checks, evidence export with SHA-256 check.
- Signed evidence export (`evidence.json`, Ed25519 with the command key) and PDF evidence report (`evidence.pdf`), both audited; `limdm-server evidence verify FILE`.
- Risk exception requests through four eyes approval (`POST /api/v1/exception-requests`, approval action `exception.add`) for the helpdesk and admins.
- Configuration area: blueprints with a visual tree editor, library forms for all 33 declaration types, versions with diff, rollback and restore, software catalog and package repository; pilot rollout of blueprint changes (promote or abort).
- Titles, help texts, sections, choices, widgets and limits in English and German for every declaration schema; `lang` parameter, `/api/v1/schemas` with description, documentation link and four eyes flag.
- New library items start from the example payload of their type, or from a source or Flatpak remote a device reported (`GET /api/v1/config/library/template`).
- Settings area: every administration section, profile with the date notation, help and glossary.
- Audited tenant switch through the API (`tenant.switch`).
- Sign in returns to the page it started from through a checked `next` target.
- Admin API endpoints for all of the above: session API (`/api/v1/me`, live events, saved views), statistics (`/stats/fleet`, `/stats/compliance`, `/stats/attention`, `/stats/tenants`, `/stats/commands`, `/stats/updates`, `/stats/annotations`), `/onboarding`, `/commands`, `/activity`, `/audit/status`, `/audit/verify`, `/compliance`, `/compliance/history`, `/compliance/policies`, `/exports/{kind}`, `/report-schedules`, `/report-runs/{id}`, device detail, packages, timeline, retire, delete, agent update, recovery key view, remote shell, bulk actions, enrollment tokens, configuration and software, settings, users, tenants, keys, backup, notification channels, directory, network, agents and profile. Every endpoint is in `openapi.json`.

### Removed
- The classic server rendered console (templates, page handlers, `actions.js`, `blueprint-editor.js`, `shell.js`); old bookmarks redirect to the console app.

### Changed
- The tenant isolation test walks every admin API route.
- `@tanstack/react-table` stays on 8.x; Dependabot skips its major updates until the data grid is migrated.
- Console and API share one function per action (settings, users, tenants, backup, directory, agents, network, profile, channels, software, packages), so roles, scope, tenant, four eyes and audit are the same; rejected requests carry an HTTP status.
- Approval decisions take a reason (stored, audited); the console app requires one to reject.
- With four eyes approval on, adding a risk exception becomes a request; the approving admin is recorded as approver.
- `PATCH /api/v1/devices/{id}` also sets desktop users and the primary user; device list items carry desktop, memory_mb and auto_locked.

### Fixed
- `limdm-server local-admin` wrote its audit entry without the HMAC key, which broke a keyed audit chain; the audit function now refuses to write into a keyed chain without the key.
- Tenant and scoped accounts no longer see or assign directory people outside their devices.
- Device scoped callers are refused on every configuration route.
- A shadowed embedded field (`enabled` in login) appeared twice in the schema.

## 0.17.0 (2026-11-26)

### Upgrade notes
- **Breaking:** the agent needs OpenSSL 3. `/install.sh` and `scripts/install-agent.sh` stop at once with "this system is not supported by the LiMDM agent (OpenSSL 3 required)" when `openssl pkeyutl -rawin` (Ed25519) is missing, and the agent packages depend on `openssl >= 3` (`openssl-3` on SUSE). Ubuntu 20.04, Debian 11, RHEL, Rocky and Alma 8, CentOS Stream 8, openSUSE Leap 15, SLES 15 and Alpine 3.16 and older are no longer supported. `LIMDM_SKIP_SIGNATURE` is gone; sign your own builds with your own release key.
- **Breaking:** notification targets in private networks are refused unless the private networks option on **Settings, Notifications** (Compliance webhook card) is on. Global channels to an internal SIEM or mail relay need that setting.
- **Breaking:** tenant webhook channels sign with their own per tenant secret over `timestamp.tenant.body`; tenant receivers must switch to the new secret and message.
- **Breaking:** the audit log now defaults to a retention of 3 years instead of forever. Set **Settings, Data retention** before the upgrade if you must keep it longer.
- **Breaking:** declared file paths with symlink components (for example `/bin` on merged `/usr`) now fail; declare the real path.
- **Breaking:** osquery 4 or newer is required (`--enable_tables`).
- **Breaking:** PgBouncer is supported in session mode only; transaction or statement pooling breaks advisory locks and notifications.
- **Breaking:** once backups are configured, the server deb and rpm make a backup before every package upgrade, and a failed backup stops the upgrade (`LIMDM_SKIP_UPGRADE_BACKUP=1` in the environment of apt or dnf skips it). Check that the backup targets are reachable before upgrading.
- The first start migrates installed packages from `devices.packages` into `device_packages` and partitions `device_metrics` by day; at 50,000 devices plan a few minutes.
- `LIMDM_LOG_LEVEL`, `LIMDM_ACCESS_LOG`, `LIMDM_AUDIT_API_READS`, `LIMDM_UPDATE_DOWNLOADS`, `LIMDM_MAX_CHECKINS`, `LIMDM_AGENT_PROXY_PROTOCOL`, `LIMDM_SYSLOG` and `LIMDM_SYSLOG_CA` are only initial values of **Settings, Operations** now; once saved in the console the stored values win.
- Library item and blueprint names are unique per tenant instead of globally.

### Added
- `limdm-server backup create|list|verify|restore|restore-test` and scheduled backups: age encrypted, command key signed archives of database, CA directory and uploads to local, S3 (Object Lock, multipart), Backblaze B2, SFTP and WebDAV targets, with weekly checksum verification, audit entries, failure notifications and metrics.
- Several backup schedules in **Settings, Backup**: every N hours with offset, weekdays at times, monthly on a day, strict cron; each with its own targets, time zone (DST safe) and retention (keep last, days, daily, weekly, monthly, yearly), a general rule for archives outside a schedule, previews of the next runs and of what is kept. Create, edit, pause, resume, run now and delete in the console, audited.
- Backup before package upgrades (deb and rpm pre install script).
- Restore window that re-pins device certificates renewed after the backup; `-replay` re-applies revocations from an audit export or syslog.
- **Settings, Data retention**: a period per data type (audit log, device events, compliance history, commands, script results, diagnostics, shell transcripts, metrics, notification log).
- Package repository (**Software, Packages**) and the `com.limdm.artifacts` declaration: per tenant storage (local or S3) with quotas, four eyes approval of uploads, hash verified install on devices with `allow_scripts`.
- **Settings, Operations**: log level, access log, audited API reads, download and check in limits, PROXY protocol sources and syslog target with CA, applied at runtime on every instance and audited.
- Signatures for catalog apps, managed Flatpak remotes and device user lists, verified by server and agent (`signed_data`, `signed_users`).
- Four eyes approval for root effective library items (including `com.limdm.artifacts`), required catalog apps or apps with a package repository, and admin API tokens (console and admin API, `202` with the approval).
- SCIM allowed networks; per tenant webhook signing secret; setting to let global channels reach private networks; `LIMDM_RELEASE_PUBLIC_KEY`.
- Admin API for approvals, risk exceptions, API tokens and tenants; `/api/v1/docs` reference page; token scopes (`read`, `commands`, `library`, `audit`, `admin`).
- `Idempotency-Key` for command requests; `ETag` and `If-Match` for library items and blueprints, checked in the transaction of the save.
- `422` problem details name the request field (`errors: [{field, message}]`); all problem details carry `urn:limdm:problem:<code>` and `code`.
- Staggered agent rollout (`spread_hours`, default 24 h).
- `LIMDM_DB_MAX_CONNS`, PROXY protocol v2 on the agent listener, syslog over `tcp+tls://`.
- `X-Request-ID` on every answer; `limdm_http_request_duration_seconds` histogram.
- Sizing table in https://docs.limdm.com/operations/; https://docs.limdm.com/operations/backup/, https://docs.limdm.com/operations/retention/, https://docs.limdm.com/console/software/packages/.

### Changed
- Installed packages are stored in `device_packages` (one row per package) and written by diff at check in; package filters, the packages CSV export and the device page read it.
- Audit entries and device events of a check in are written at its commit.
- The schema is applied only when its hash changed; new indexes are built concurrently.
- `device_metrics` is partitioned by day; whole days are dropped by the metrics retention.
- Busy database and overload answer `503` with `Retry-After`.
- Agent honors `Retry-After`, backs off failed check ins, runs at lower CPU and I/O priority and keeps volatile values out of the status hash.
- Enrollment and API token failure limits count per address and token.
- Group mappings never grant admin through SCIM only groups, nor at all while four eyes is on.
- Local lockout per account and client network.
- `/install.sh` and `install-agent.sh` verify the release signature (OpenSSL 3 required).
- Without "Sessions may run as root" the remote shell also refuses accounts in sudo, wheel or admin and accounts with sudoers rules, NOPASSWD included.
- The desktop socket refuses app changes, key escrow, SSO confirmation and reboot deferral from SSH sessions of the same user.
- Archive names carry the schedule name; an existing daily backup hour becomes the schedule `daily`.
- Server settings, the package store and package uploads and deletes check the role inside their handlers, not only through the route.

### Fixed
- Database writes could make devices install packages, add repositories or grant sudo without a signature (contrary to https://docs.limdm.com/security/).
- Custom compliance check queries are validated with a SQLite style tokenizer and may read only an allowlist of local osquery tables; quoted or schema qualified names no longer bypass the check. osqueryi runs with `--enable_tables` and `--disable_tables`, and check details carry only row counts and a bounded compared value.
- The helpdesk role can no longer reset, lock or unlock accounts with uid 0, admin group membership or sudo rules; accounts with uid 0 are refused for every role.
- The PAM SSO device flow no longer starts from `su`, `sudo`, with any `PAM_RHOST`, on a pseudo terminal or from a remote logind session; polkit needs a local seat session.
- Managed files are written and removed without following symlinks; undeclared files are removed only when they still hold the content LiMDM wrote.
- The remote lock no longer trusts `LockedHint` or running locker processes; sessions without a self locking desktop always get the agent's locker.
- Diagnostics redact the user fields of failed logins, tokens in URLs, all `Authorization` headers and common token formats.
- Discord markdown and links from device text.
- Unauthenticated permanent lockout of break glass accounts.
- https://docs.limdm.com/operations/ claimed that devices reconnect after any restore; devices that renewed their certificate after the backup were locked out.
- Pool deadlock in the check in under load.
- Syslog skipped device events committed out of order.
- The rate limiter dropped all counters at 50,000 keys.
- Over long device filters returned the whole fleet.
- Group blueprints crossed tenants.
- Concurrent first starts of a new version could deadlock.

## 0.16.0 (2026-11-26)

### Upgrade notes
- **Breaking:** stop every server instance before the first 0.16 instance starts. The audit chain switches to keyed hashes with a recorded switch point; an instance with an outdated audit key refuses to write entries. See [Upgrades](https://docs.limdm.com/operations/upgrades/#upgrading-from-015-to-016).
- **Breaking:** `/healthz` is a liveness check only. Point load balancers and monitoring at `/readyz`.
- **Breaking:** the release workflow needs the variable `UPDATE_PUBKEY` and the secret `RELEASE_SIGNING_KEY`; agent self updates fail closed without a release key.
- Set `LIMDM_TRUSTED_PROXIES` when the reverse proxy is not on loopback. New variables: `LIMDM_DRAIN_SECONDS`, `LIMDM_MULTI_TENANT`, `LIMDM_SYSLOG`, `LIMDM_KEY_PROVIDER`, `LIMDM_PKCS11_*`.
- The webhook signing secret is migrated automatically: receivers keep working.
- Key rotation needs agents 0.16 or newer.

### Added
- Multi tenancy for MSPs and groups of companies, off by default (`LIMDM_MULTI_TENANT=true` shows the tenant pages and switcher). Tenant list for global administrators (create, rename, disable), tenant switcher and global audit view.
- Per tenant branding (company name, logo, accent color) with the global branding as fallback, shown in the console and on the tenant's devices.
- Shared library items and blueprints of the Default tenant, readable by every tenant.
- Enrollment tokens enroll into their tenant; API tokens, console users and notification channels belong to a tenant or are global.
- Several server instances behind a load balancer on one PostgreSQL database ([High availability](https://docs.limdm.com/installation/high-availability/)). Settings reload on every instance, remote shell sessions are relayed between instances, background jobs run once with leader handover.
- `/readyz` readiness check (database, schema, keys, notifications), graceful shutdown with `LIMDM_DRAIN_SECONDS`, and `LIMDM_TRUSTED_PROXIES` for load balancers whose `X-Forwarded-For` is trusted.
- An instance with a different CA directory, or one missing the audit switch point, refuses to start.
- Key rotation without enrolling devices again for the device CA, network CA, command signing key and session key (`limdm-server keys status|rotate|finish`, Settings, Security, Keys card with progress, audited, notification event `keys.rotate`).
- PKCS#11 HSM key provider (`LIMDM_KEY_PROVIDER=pkcs11`, `LIMDM_PKCS11_MODULE`, `LIMDM_PKCS11_TOKEN`, `LIMDM_PKCS11_PIN`) in a separate build with `-tags pkcs11`; `limdm-server sign -pkcs11 LABEL`.
- `LIMDM_SESSION_KEY` accepts several comma separated keys, the new one first; sealed values are sealed again with the new key in the background.
- The webhook signing secret is its own sealed value, unaffected by session key rotations and rotatable with `limdm-server keys rotate webhook` or the Keys card.
- https://docs.limdm.com/installation/keys/ with key inventory, HSM setup, rotation runbooks and compromise procedure; https://docs.limdm.com/console/ with every console page and the role matrix; docs/README.md as index.
- Admin REST API under `/api/v1/` with API tokens (roles, read only, expiry, revocation, audited), OpenAPI 3.1 at `/api/v1/openapi.json`; the 202 approval answer (`approval_id`), token `scope_tags`, tenant handling and `tenant_id` of audit entries are documented there.
- Prometheus metrics at `/metrics`, protected by API tokens of the metrics, admin or auditor role.
- Device filter by installed package with version comparison (`pkg=openssl < 3.0.13`) and Packages CSV export.
- Four eyes approval for wipe, lost mode, scripts, console role changes and optionally recovery key views and remote shell sessions (Settings, Security; Approvals page).
- Device scopes for helpdesk and auditor accounts (tags, directory groups), enforced server side; console roles from directory groups or the OIDC groups claim.
- Optional MFA requirement for OIDC console sign in (`amr`, or configured `acr` values).
- Optional audit log retention with a signed checkpoint at the cut; deletion of retired devices with their personal data.
- Risk exceptions with reason, owner, approver and expiry; only active ones reach devices; shown on the compliance page and in the evidence export (`exceptions.csv`).
- Notification events for recovery key views, wipe and lost mode, scripts, role changes, approval requests and a broken audit chain.
- Version history for library items and blueprints with diff, rollback and restore of deleted objects; a review step shows the change and the affected devices before saving.
- Keyed (HMAC-SHA256) audit chain with recorded switch point; JSON Lines audit export and `limdm-server audit verify|key`; "Verify whole chain" action; audit paging and date filtered exports.
- Syslog (RFC 5424, UDP or TCP) forwarding of audit entries and device events via `LIMDM_SYSLOG`.
- Compliance history per device and check with a report at any date (console and CSV).
- Catalog version reported by the agent; CIS recommendation numbers with benchmark edition and BSI requirement IDs in check references.
- Custom compliance checks (`com.limdm.customchecks`): read only osquery queries or file, sysctl, package and service conditions, with severity, level and framework references; they count like built in checks.
- Remote support shell: audited interactive terminal from the console to a device over the existing mTLS channel. Off by default, needs `allow_remote_shell` at enrollment and the server setting. Transcripts for admins and auditors, `limdm support end` on the device.
- `limdm-agent enroll --allow-remote-shell`, `allow_remote_shell` in enroll.conf, `LIMDM_ALLOW_REMOTE_SHELL` for install.sh.
- Patch management in `com.limdm.updates`: weekdays, package holds, autoremove, snap refresh control.
- Restart announcement after updates; the user can postpone within the limits of the declaration.
- Owner and group in `com.limdm.files`.
- Firewall rules with source networks.
- Declarations `com.limdm.dconf` and `com.limdm.localusers` (with SSH keys).
- Script parameters, script timeout, structured script results on the device page, bulk scripts for admins.
- Diagnostics command "Collect logs" with a redacted, audited download.
- SUSE family support (openSUSE Leap, Tumbleweed, SLES, SLED) with zypper for packages, security patches and updates, zypper repositories, package source backup and osquery.
- Printers declaration `com.limdm.printers` (CUPS via lpadmin, driverless IPP Everywhere or PPD, default printer, duplex, paper size, managed `limdm-` queues).
- Inventory reports TPM presence, version and LUKS volumes bound to the TPM.
- `tpm2` option in `com.limdm.diskencryption` binds LUKS volumes to the TPM 2.0 with systemd-cryptenroll (configurable PCRs, optional PIN), plus the compliance check `disk.tpm`.
- `com.limdm.network` declaration: WLAN (WPA2/WPA3 personal and enterprise), wired 802.1X (EAP-TLS, PEAP, TTLS) with CA pinning and server domain match, WireGuard with device generated keys, OpenVPN import, applied as NetworkManager keyfiles.
- EAP-TLS device certificates from a separate network CA, issued from agent CSRs over mTLS, renewed automatically, revoked on retire and wipe.
- Network certificates page with network CA download, CRL download and a bearer token for RADIUS CRL fetches. Issued certificates and WireGuard public keys on the device page.
- Help page with glossary, device states, roles and device actions by impact; documentation links in page headers; status tooltips.
- The library item editor shows a type description, a field reference generated from the payload types, a live JSON check, a Format button and a documentation link.
- First steps checklist on the overview; empty states with an action.
- Copy buttons for tokens, install commands, enroll.conf, fingerprint and credentials; password repeat field and generator for local device accounts.
- Blueprint source on the device page and assignments in the blueprint list.
- Mobile menu button; keyboard navigation in action menus.
- Tests check every relative documentation link, every `LIMDM_` variable in https://docs.limdm.com/operations/environment/ and every declaration type in https://docs.limdm.com/library/.

### Changed
- **Breaking:** `/healthz` no longer queries the database; use `/readyz` for load balancers.
- **Breaking:** the audit chain keeps one key segment per command key (`audit-keys`); `limdm-server audit key` prints one line per segment; an instance with an outdated audit key refuses to write entries.
- **Breaking:** geolocation (ipwho.is) and the DNS over HTTPS fallback are opt in through a server setting, default off.
- **Breaking:** without `allow_scripts`, `com.limdm.files` writes only to plain text allowlist locations.
- **Breaking:** undeclared files and firewall rules are removed from devices.
- **Breaking:** the helpdesk role gets exactly the device commands its description promises, from one server side list.
- Agents adopt a new command key only from a rollover record signed by the pinned key, accept new device CAs over the mTLS channel and renew certificates when the server asks.
- The device scope filter also filters by tenant; tenant accounts reach only tenant aware routes (deny by default), and every device route checks the device centrally.
- Audit entries record their tenant, hashed as a fifth field when set; audit CSV, JSON Lines and the API return `tenant_id`.
- Declaration resolution loads only library items of the device's tenant and of the Default tenant.
- Syslog forwarding continues from its stored position after a restart or leader change.
- Every instance downloads agent packages into its own release directory.
- Device list filters combine (AND); search, status counts and paging run in the database (200 devices per page).
- Finished commands are pruned after 180 days; `device_events` rows can only be deleted by the retention job.
- The desktop login client secret is stored encrypted on the server; existing items are migrated at startup.
- Evidence CSV includes agent version, catalog version, CIS benchmark and generation time; every export is audited with its SHA-256.
- Command audit entries link enqueue and result via command ID with the device as target.
- Check results carry an optional `severity`; osquery runs with `--disable_extensions`.
- Network secrets are masked in the library editor and the audit log; saving the mask keeps the stored value.
- The rpm package keeps only dependency names that Fedora and SUSE share; iproute, procps-ng and gnupg2 are weak dependencies.
- Repositories accept `family: suse` and key files under `/usr/lib/rpm/gnupg/keys`.
- Console errors render inside the layout, translated, with technical detail and a back link.
- Confirmation before irreversible or disruptive actions; security actions ordered by impact with explanations.
- Notification channels and the compliance webhook share one Settings tab.
- Check titles, check details and audit actions are shown translated and readable; German terms unified.
- Every document in docs/ was checked against the code and rewritten where it was wrong or incomplete.

### Fixed
- Four eyes approval covers every change to an administrator account (add, disable or enable, credential reset; new credentials go to the approver), refuses approvals by the creator of the requesting API token, and binds a remote shell approval to its local user; an approval is used only when the session really starts.
- A key rotation whose database transaction failed left `keys.json` on the new keys while the database named the old ones; `keys.json` is now replaced only after the commit.
- A session key rotation changed the webhook signature and broke every receiver.
- The proxy declaration reaches the agent; dnf4, pacman, apk and flatpak honor it.
- New firewall rules apply while the firewall is active.
- Self updates fail closed without a release key; a release fails without a signing key.
- Failed OIDC sign ins are written to the audit log.
- The agent no longer labels policy exclusions "documented exception (risk accepted)".
- Concurrent settings saves and SCIM updates on different instances no longer overwrite each other.
- Device assign, retire, delete and agent update requests check the device scope; ending a remote shell checks the device scope; revoking an unknown risk exception answers 404.
- Key status and rotation are limited to global administrators.
- https://docs.limdm.com/compliance/ no longer claims a CIS reference for every check.
- The stale "will be configured here" integrations text and hard coded English sentences in templates are gone.
- The compliance webhook card shows that the signature covers the timestamp and the body.

## 0.15.0 (2026-11-26)

### Added
- `limdm` command line for users on the device: `info` shows everything about the device and the agent; `software list|install|remove|request|search|request-new|requests`, `checks`, `profiles`, `certificates`, `log`, `sync`, `sso` and `recovery-key` do what the LiMDM app does. Packaged with the agent.

### Changed
- Agent events report changes only: the same event is sent at most once every 6 hours, tamper reports always.

### Fixed
- The software store lock rule was deleted and rewritten on every cycle, which sent "software stores read only" each time.

## 0.14.0 (2026-11-25)

### Added
- Settings, Security: a password policy (minimum length, character classes, no user name) for passwords set in the console, on devices and for local console accounts.

### Changed
- Hints sit below their fields and start with a capital letter; option labels too. The email kind reads "E-Mail (SMTP)" in German.

### Fixed
- Login items without `mode` from before 0.11 (they carry `local_password`) keep login mode instead of turning into sessions.
- Firewall rules with ports outside 1..65535 or reversed ranges are rejected; declaration tokens match for payloads with `&`, `<` or `>`.
- Agent: commands older than 8 days are refused, a reused command ID after a database restore runs, re-enrollment forgets the previous server's key and command IDs.
- Agent: maintenance windows, reboot checks and script intervals count suspended time; tamper reports are never dropped from a full queue, and text inside other events no longer counts as tamper.
- Agent: the desktop socket works without logind, package manager calls run one at a time, a broken renewed certificate keeps the current one, terminals are ended on Alpine without utmp, a stuck update on OpenRC is reported and offered again.
- Checks: dnf5 security advisories counted, deb822 comment stanzas left intact when a source is disabled, SDDM and LightDM drop-ins checked for autologin, sshd checks without host keys, Match Address blocks for local networks, installed NTP daemons kept, stricter `ptrace_scope` and `tcp_syncookies` kept.
- Console: blueprints from directory groups show in the device list, filter and counts; helpdesk sees no audit details; insecure remotes can be blocked; Enter in the bulk tag field adds the tag; Retire, Remove from catalog and Revoke ask first; "Approve for everyone" keeps a required app required.
- Docker: the state volume belongs to the nonroot user; fail2ban bans rejected enrollments on port 8444.
- Review of the 0.13 fixes: Google sync survives duplicate rows from older versions and address clashes; app request texts are sanitized (a NUL from the desktop socket blocked check ins); an address an active person holds is never treated as disabled; deleting a user whose current address is also a previous one works; a lock sent in lost mode stays after Found; IT locked accounts stay locked on unlock.
- Agent: the desktop socket without logind admits only users on a virtual console; device locks end SSH terminals but keep console started compositors; Arch PAM line goes before pam_systemd_home; re-enrollment is detected at start; users.json survives switching the login off; dnf totals and EPEL advisories are counted; SSH Match Address contexts are evaluated separately; unreadable dconf databases fail the check; NTP unit names per distribution; successful scripts with background children no longer fail; declaration tokens ignore HTML escapes.
- Server: OIDC outage at start keeps local login and settings usable; proxies without a port and proxy only DNS work for notifications; the agent TLS certificate copy is race free; the rate limiter stays bounded; SCIM PUT is serialized with PATCH; insecure remotes cannot be allowed; console items saved under 0.12 with a broken signature are marked in the library.
- Console: row menus open as a bottom sheet on phones; channel errors stay on the Integrations tab; more German texts; focus ring on the kind picker; helpdesk sees no dead links and no empty column.

## 0.13.0 (2026-11-25)

### Added
- Device events are paged, 50 per page.
- Integrations settings: kind picker, event grid, channel actions in a menu.

### Fixed
- Library items saved in the console verify after the JSONB round trip (signatures cover canonical JSON).
- Arch and Alpine: the PAM line gets its `auth sufficient` prefix; a broken line from 0.12.0 is replaced.
- Two repository items with `disable` on one device no longer fail every check in; a later Flatpak remote item wins.
- NUL bytes, invalid UTF-8 and `"checks": null` from devices no longer break check ins, the device page or the export.
- Background children of scripts no longer hang the agent; commands arrive in the order they were created.
- Lost mode survives the offline lock and an unlock; failed password releases are retried.
- Switching off the desktop login releases the SSO password locks; `user_lock` stays in force.
- The desktop socket no longer blocks the agent while the identity provider answers.
- dconf databases and new config directories are readable by sessions despite `UMask=0077`.
- pacman and apk run the post upgrade hook (agent updates on Arch and Alpine), and the removal hook checks the release.
- The device page no longer holds a transaction while taking more pool connections; exports stream without the 30 s limit and mark themselves incomplete on errors.
- Rate limits group IPv6 clients by /64 and drop idle keys; enrollment counts only failures.
- Status chips on the device list keep search and filters.
- "Device user disabled" is notified once per device; Flathub search without hits shows its message.
- The server starts when OIDC discovery fails and retries it in the background; the schema runs inside the migration lock.
- The legacy compliance webhook uses the SSRF protected client; proxies from the environment are checked against the target.
- Google sync: a renamed primary email updates the same user, archived users count as inactive, deleted groups are removed, SCIM users are not taken over, and a key saved during a sync is kept.
- Directory users keep their previous addresses, so a suspension also reaches device accounts listed under an old email.
- SCIM: concurrent PATCH requests are serialized, `name.*` changes update the display name, a new primary email wins, an email clash answers 409, `remove` of members with an empty list removes none.
- Agent TLS certificate renews itself before it expires; a database error during device authentication is no longer answered as "certificate revoked".
- Release signatures uploaded after a release was imported are added later; an older agent version picked for a device is dropped instead of being offered forever.
- Concurrent settings saves no longer overwrite each other; viewing a recovery key keeps a pending rotation.

## 0.12.0 (2026-11-25)

### Added
- Agent for CentOS Stream and other RHEL rebuilds, Arch (pacman) and Alpine (apk, OpenRC).
- Library items are signed with `command.key`; changed items are not delivered.
- RFC 9457 problem details for the agent API; `https://docs.limdm.com/api/agent-api/`.
- Notifications to email, Slack, Discord and webhooks with per channel events; a confirmation dialog for destructive actions.
- Catalog installs and removals show progress and an outcome banner.

### Changed
- Database sessions get statement, lock and idle transaction timeouts.
- Enrollment is rate limited per address; Flathub search and icons per device, cached for an hour.
- A second enrollment of the same machine ID is recorded in the audit log (`device.duplicate`).
- One check in per device at a time; background loops survive panics and run on one instance only.
- **Breaking:** the session cookie is `__Host-limdm_session`; everybody signs in once again after the update.

## 0.11.0 (2026-11-25)

### Added
- SSO session mode like Platform SSO and Passport: the first login binds the account with SSO, later logins use the local password until reconfirmation or the offline grace ends.
- Directory suspensions and deletions lock device accounts at the next poll.
- Signed commands (Ed25519, checked by the agent), fallback DNS over HTTPS, local users and admin rights from the console.
- SSH and disk encryption compliance checks.
- Device page header with key facts; protective actions (lock, lost mode, wipe, uninstall) stay visible as notices.
- greetd, swaylock, hyprlock, i3lock and other greeters and lockers run the desktop login.

### Changed
- **Breaking:** the default SSO mode is `session`; the strict behavior stays available as mode `login`, and SSO can be switched off per item.
- Faster frontend: charts load only on the overview, command output on demand, one delegated event listener.

## 0.10.2 (2026-11-25)

### Added
- Device tags as chips, tag filter, selection with bulk actions.
- Clickable device counts everywhere (catalog installs, Flatpaks, remotes, blueprints).
- Install and remove catalog apps remotely, per device and in bulk.
- Action menus with flyout submenus; native desktop dialogs.
- The tray menu shows who manages the device, its state and the agent version.

### Changed
- The blueprint editor offers only library items not assigned yet; catalog apps without icon or summary are completed from Flathub.

## 0.10.1 (2026-11-25)

### Added
- App requests for apps outside the catalog from the desktop app, with approval in the console.
- Flathub search in the console (Add app); vendor package repositories per catalog app (Debian and Fedora), seeded with Mullvad VPN, Tailscale, NetBird and 50 more Flathub apps.
- Managed Flatpak remotes (`catalog_remotes`, Flathub seeded) and the policy `only_managed_remotes`.
- Import of Flatpaks installed on devices into the catalog; `com.limdm.softwarestore` declaration for the store policy per blueprint.

### Fixed
- `/var/cache/limdm` was 0700, so catalog icons were unreadable for the desktop app.

## 0.10.0 (2026-11-25)

### Added
- Software catalog for self service installs without admin rights: catalog and requests in the console (Software page), detection across Flatpak and packages on the agent, Software page with search and categories in the desktop app.

## 0.9.2 (2026-11-25)

### Added
- `com.limdm.screenlock`: screen lock and login screen privacy on GNOME, Budgie, Cinnamon, MATE (dconf locks), KDE and wlroots desktops; login managers GDM, SDDM and LightDM (hide users, no autologin).

### Changed
- The item editor swaps the example settings when the type changes; a certificate upload replaces the example entry.

### Fixed
- Review fixes for the screen lock: login screen changes only with `hide_users` or `allow_autologin`, the idle locker follows remediate and exclude, desktops without a supported locker fail the check.

## 0.9.1 (2026-11-25)

### Added
- Desktop app: Profiles page (declarations with secrets masked), Certificates, full log, logo and dark mode.
- PEM and CRT upload (bundles) in the library editor for certificates.

### Changed
- The Agents page hides versions older than every agent in use.

## 0.9.0 (2026-11-25)

### Added
- GTK 4 and libadwaita desktop app (`/usr/lib/limdm/limdm-desktop-ui`); LiMDM logo for console, favicon and app icons.

### Fixed
- The desktop helper starts reliably through `systemd-run --user`; the agent installs the GTK typelibs on desktops.

## 0.8.5 (2026-11-25)

### Changed
- Due agent updates trigger an immediate check in (`/api/v1/poll`), except while an offered version installs.

## 0.8.4 (2026-11-25)

### Added
- Command `message` (console "Send message…"); a lock notifies the user first.
- Desktop helper autostart through a global systemd user unit and XDG autostart.

### Changed
- With `network_info: false` the server stores no public address and no location.
- The restart and shutdown delay counts from sending; users are notified.

## 0.8.3 (2026-11-25)

### Added
- Installation guide with host hardening, fail2ban filters and jails and CrowdSec (`deploy/fail2ban`, `deploy/crowdsec`).
- The server logs failed OIDC sign ins with reason and client address.

### Changed
- Settings tabs carry real labels in English and German; row actions are aligned and dialogs centered.

## 0.8.2 (2026-11-25)

### Added
- Update a single device to a chosen agent version.
- Settings in tabs (General, SSO, Monitoring, Branding, Integrations); grouped and filterable library table; recovery key in a dialog with copy.
- Tray icon for the desktop helper (StatusNotifierItem).

### Changed
- Packages depend on the tools the agent calls; desktop tools are installed only on desktops.

## 0.8.1 (2026-11-25)

### Added
- Flatpak applications and remotes (system and per user) in the inventory; `com.limdm.flatpak` remotes with `scope` and `disabled`.
- The agent installs zenity or kdialog on devices with a desktop; helper dialogs follow the GNOME HIG.
- The overview shows escrowed recovery keys.

### Fixed
- Signals reach only the agent's main process.

## 0.8.0 (2026-11-25)

### Added
- Agent self updates with automatic rollback: Agents page with versions from GitHub releases, rollout policy (automatic, pilot tag, delay), three failed devices block a version.
- The release workflow signs the checksums with `RELEASE_SIGNING_KEY`.
- Public address of every check in with location lookup.

## 0.7.0 (2026-11-25)

### Added
- Desktop login: local password after SSO.
- Lost mode and remote wipe; lost mode blocks logins and ends sessions.
- Tamper protection: the agent refuses manual stops, a watchdog restarts it and reports tampering.
- Device page Network tab (interfaces, VPN clients, DNS); profile with tabs and the version in the sidebar.

### Changed
- Routine agent events go to `device_events` instead of the audit log.
- SCIM follows RFC 7643 and 7644 (scimType, filters per resource, PATCH).

### Fixed
- SCIM DELETE did not reach devices; administrators removed from the environment kept access.
- A lost renewal response no longer locks a device out.

## 0.6.0 (2026-11-25)

First tagged release. It contains all work since the initial commit on 2026-11-24.

### Added
- Server and agent: declarative model with typed declarations, mTLS agent channel with a private device CA and CSR based enrollment, OIDC console login with PKCE, compliance checks for CIS Level 1 and 2 with safe remediation, desktop login through the OIDC device flow, append only hash chained audit log, signed agent self updates.
- Local admin fallback with TOTP (`LIMDM_LOCAL_LOGIN`, `limdm-server local-admin add|reset|disable|enable|list`), osquery inventory, sidebar console with light and dark theme.
- Library and blueprints as assignment maps with nested conditions and inheritance; declaration types for package sources, CA certificates, sysctl, kernel modules, sshd options, login banner, DNS, NTP, proxy, Flatpak and recurring scripts.
- Directory: SCIM 2.0 server and Google Workspace sync; console roles admin, helpdesk and auditor; all server settings in the console with sealed secrets; compliance policies with grace period, signed webhook and automatic lock; history charts; English and German console.
- Disk encryption recovery key escrow (`com.limdm.diskencryption`), polkit, sudo and boot loader password declarations.
- Desktop helper (`limdm-desktop`) with the agent socket, company name and logo branding, disabling package sources with backup, profile page with TOTP and recovery codes.
- Agent deployment from the console: `/install.sh`, `enroll.conf` for mass deployment, `LIMDM_RELEASE_REPO`.
- Container image (distroless, non root), Docker Compose with Caddy, `LIMDM_AGENT_HOSTS`.

### Changed
- **Breaking:** priority blueprints were migrated to the assignment map model.

### Fixed
- Every form post failed the CSRF check; device actions and inventory views.
