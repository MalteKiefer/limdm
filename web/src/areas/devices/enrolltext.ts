// The install command and enroll.conf of the add device flow. The token goes
// through the environment, not sudo's argv, which every local user can read:
// assigned for sudo alone, not exported into the admin's shell, and with a
// leading space, so shells with HISTCONTROL ignorespace (the bash default of
// most distributions) keep the line out of the history file.

// curl, or wget where curl is missing (Ubuntu Desktop ships only wget)
const fetchScript = (publicURL: string) => `if command -v curl >/dev/null; then curl -fsSL ${publicURL}/install.sh; else wget -qO- ${publicURL}/install.sh; fi`

export const installCommand = (publicURL: string, token?: string) =>
  token ? ` ${fetchScript(publicURL)} | LIMDM_TOKEN=${token} sudo --preserve-env=LIMDM_TOKEN sh` : `${fetchScript(publicURL)} | sudo sh`

export const enrollConf = (agentURL: string, fingerprint: string, token: string) =>
  [`server = "${agentURL}"`, `fingerprint = "${fingerprint}"`, `token = "${token}"`, 'allow_scripts = false', 'allow_remote_shell = false'].join('\n')

// With the WireGuard hub: the bundle file of a token (its id is the token's
// SHA-256) and the console installer run next to it on the device; the
// installer enrolls through the bundle's tunnel and deletes the file. It
// takes only a bundle that is root's and not writable by others (it holds
// the token and the tunnel keys), so the command hands the download to root
// first.
export const bundleName = (id: string) => `limdm-enroll-${id.slice(0, 8)}.json`

export const bundleCommand = (publicURL: string, id: string) =>
  `sudo chown root:root ${bundleName(id)} && sudo chmod 600 ${bundleName(id)} && ${fetchScript(publicURL)} | LIMDM_BUNDLE=${bundleName(id)} sudo --preserve-env=LIMDM_BUNDLE sh`
