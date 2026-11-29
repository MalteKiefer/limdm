# Changelog

All notable changes, newest first. Versions follow [Semantic Versioning](https://semver.org).
Dates are release tag dates. **Breaking** marks changes that need action from operators or
change behavior they rely on.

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
