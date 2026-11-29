// The install command and enroll.conf of the add device flow. The token goes
// through the environment, not sudo's argv, which every local user can read.

export const installCommand = (publicURL: string, token?: string) => (token ? `export LIMDM_TOKEN=${token}; curl -fsSL ${publicURL}/install.sh | sudo --preserve-env=LIMDM_TOKEN sh` : `curl -fsSL ${publicURL}/install.sh | sudo sh`)

export const enrollConf = (agentURL: string, fingerprint: string, token: string) =>
  [`server = "${agentURL}"`, `fingerprint = "${fingerprint}"`, `token = "${token}"`, 'allow_scripts = false', 'allow_remote_shell = false'].join('\n')
