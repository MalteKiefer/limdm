# Wipe

**Wipe** (device page, Actions menu, admins only) erases a lost or stolen device for good. It
is confirmed by typing the host name, waits for a second administrator with four eyes
approval on, and is written to the audit log together with the method the device reported.
The agent picks the best method the device supports, from read only probes, best first.

| Tier | Method | When | Forensic |
|---|---|---|---|
| 0 | `luks`: erase the LUKS headers | the root file system is on LUKS | yes |
| 1 | `nvme-sanitize-crypto`, `nvme-sanitize-block`, `nvme-format-crypto`, `nvme-format` | the root disk is NVMe and supports sanitize (crypto erase, else block erase) or format (crypto erase, else user data erase) | yes |
| 2 | `ata-erase-enhanced`, `ata-erase` | the root disk is SATA with ATA security: supported, not frozen, not enabled | yes |
| 3 | `best-effort` | everything else | no |

**Forensic** means the data cannot be read back, not even with lab tools: the LUKS volume
key is gone (tier 0), the drive's firmware discarded its encryption key or erased every block
(tiers 1 and 2). Best effort deletes files, which leaves their content on the disk until it is
overwritten; trim on an SSD makes recovery harder, not impossible.

## Detection

The agent follows the root file system to its disks: `findmnt -T /`, then `lsblk -s` through
LVM, crypt mappings, md RAID and partitions; a btrfs over several disks counts every device
in `/sys/fs/btrfs/<uuid>/devices`. Each disk is probed read only: `nvme id-ctrl -o json`
(SANICAP, OACS, FNA) for NVMe, `hdparm -I` (security section) for everything else. Without
`nvme-cli` or `hdparm` (Recommends of the deb and rpm packages) the probe fails and the next
tier applies. With several disks a firmware erase is used only when every disk supports one,
otherwise the wipe is best effort: a half erased RAID keeps the data. A virtual disk, a USB
bridge, a SAS disk or ZFS root ends at best effort.

The result goes to the inventory as `wipe` (`method`, `forensic`, `disk`, `detail` with the
reason a better tier does not apply, `hdd` for a rotating disk) and is probed again at most
once an hour. The wipe dialog shows it before you confirm; for best effort and for an HDD it
shows a warning. An agent older than 0.26 reports nothing: the dialog says the method is
unknown, and such an agent wipes only devices with an encrypted root and refuses the others.

## Order

Tier 0 works as before ([disk-encryption.md](disk-encryption.md#lost-or-stolen-devices)): the
headers are erased, the result is reported, and the device restarts. For tiers 1 to 3 the
running system loses its own disk, so the order is:

1. Probe again (an ATA disk can be frozen after a resume) and decide the method.
2. Answer the command with `wipe started: <method>, forensic yes/no, at <time>`, the disks,
   the reason for best effort and, for ATA, the temporary password (only needed to unlock a
   drive whose erase was interrupted), and check in right away.
3. Wait until the server has that result, at most three minutes. Sleep is blocked meanwhile,
   `/run/limdm/wiped` keeps escrow prompts off.
4. Erase. NVMe: `nvme sanitize <controller> --sanact=4` (crypto) or `--sanact=2` (block), else
   `nvme format <namespace> --ses=2 --force` (crypto) or `--ses=1`. ATA: set a random
   temporary user password (`hdparm --user-master u --security-set-pass`), then
   `--security-erase-enhanced` or `--security-erase`. The agent locks itself in memory first
   so it keeps running without its disk. When a firmware erase fails, the ATA password is
   taken off again and the best effort deletion runs instead.
5. Report `wipe finished: <method>` as an agent event and wait up to one minute for it. After
   a firmware erase this works only while the network stack and the TLS session still run
   from memory; the device timeline may end with `wipe started`.
6. Power off: `systemctl poweroff --force` (30 seconds), `systemctl poweroff --force --force`
   (15 seconds), `poweroff -f` (15 seconds), then sysrq (sync, remount read only, power off).

An NVMe sanitize runs in the drive after the command returns and continues after a power
cycle until it is done. An ATA secure erase blocks until the drive is done: an SSD needs
minutes, a large HDD several hours (the drive states the time; the agent allows twice that).
The device must stay powered on until it ends.

## Best effort

Deleted with `rm -rf --one-file-system --preserve-root` (never across a mount point):

* the content of `/home` and `/root` (user data, user SSH and GPG keys, browser profiles)
* `/etc/NetworkManager/system-connections`, `/etc/wireguard`, `/etc/openvpn`,
  `/etc/ipsec.secrets`, `/etc/ipsec.d/private`, `/etc/swanctl/private`, `/etc/wpa_supplicant`,
  `/var/lib/iwd` (WLAN and VPN secrets)
* the SSH host keys `/etc/ssh/ssh_host_*`, `/etc/krb5.keytab`
* the LiMDM SSO client secret (`/etc/limdm/login.json`) and network profile keys
  (`/var/lib/limdm/network`)
* after the end was reported, the LiMDM device key (`/etc/limdm/device.pem`), last

Then `fstrim -av`, `sync` and power off.

Not covered: data outside these paths (`/srv`, `/opt`, `/var`, databases, other mounted
disks and partitions, swap, `/tmp` on disk), file content that stays on the disk after the
deletion, and copies elsewhere (backups, cloud sync). For a device with sensitive data and
only best effort, encrypt the disk ([disk-encryption.md](disk-encryption.md)) or remove and
destroy the disk.
