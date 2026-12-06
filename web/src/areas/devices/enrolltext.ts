// The install command and enroll.conf of the add device flow. The token goes
// through the environment, not sudo's argv, which every local user can read:
// assigned for sudo alone, not exported into the admin's shell, and with a
// leading space, so shells with HISTCONTROL ignorespace (the bash default of
// most distributions) keep the line out of the history file.

// curl, or wget where curl is missing (Ubuntu Desktop ships only wget)
const fetchScript = (publicURL: string) => `if command -v curl >/dev/null; then curl -fsSL ${publicURL}/install.sh; else wget -qO- ${publicURL}/install.sh; fi`

// The options install.sh reads from the environment; each one set goes
// through sudo the same way as the token.
export type InstallOpts = { scripts?: boolean; shell?: boolean; keepBundle?: boolean }

const optVars = (o: InstallOpts = {}) =>
  [o.scripts && 'LIMDM_ALLOW_SCRIPTS', o.shell && 'LIMDM_ALLOW_REMOTE_SHELL', o.keepBundle && 'LIMDM_KEEP_BUNDLE'].filter((v): v is string => !!v)

// VAR=value pairs and the matching sudo --preserve-env list
const envFor = (first: string, value: string, o?: InstallOpts) => {
  const vars = optVars(o)
  return { assign: [`${first}=${value}`, ...vars.map((v) => `${v}=true`)].join(' '), keep: [first, ...vars].join(',') }
}

export const installCommand = (publicURL: string, token?: string, o?: InstallOpts) => {
  if (!token) return `${fetchScript(publicURL)} | sudo sh`
  const e = envFor('LIMDM_TOKEN', token, { ...o, keepBundle: false })
  return ` ${fetchScript(publicURL)} | ${e.assign} sudo --preserve-env=${e.keep} sh`
}

export const enrollConf = (agentURL: string, fingerprint: string, token: string, o: InstallOpts = {}) =>
  [`server = "${agentURL}"`, `fingerprint = "${fingerprint}"`, `token = "${token}"`, `allow_scripts = ${!!o.scripts}`, `allow_remote_shell = ${!!o.shell}`].join('\n')

// With the WireGuard hub: the bundle file of a token (its id is the token's
// SHA-256) and the console installer run next to it on the device; the
// installer enrolls through the bundle's tunnel and deletes the file. It
// takes only a bundle that is root's and not writable by others (it holds
// the token and the tunnel keys), so the command hands the download to root
// first.
export const bundleName = (id: string) => `limdm-enroll-${id.slice(0, 8)}.json`

export const bundleCommand = (publicURL: string, id: string, o?: InstallOpts) => {
  const e = envFor('LIMDM_BUNDLE', bundleName(id), o)
  return `sudo chown root:root ${bundleName(id)} && sudo chmod 600 ${bundleName(id)} && ${fetchScript(publicURL)} | ${e.assign} sudo --preserve-env=${e.keep} sh`
}
