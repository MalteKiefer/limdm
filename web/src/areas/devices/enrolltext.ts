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
