package agent

import "github.com/maltekiefer/limdm/internal/api"

// DesktopPrivacy tells the user what the device reports to IT and what IT
// may do on it (limdm privacy, the app's privacy page), from the policy in
// force: works councils and GDPR Art. 13 ask for it.
type DesktopPrivacy struct {
	LoggedInUsers bool `json:"logged_in_users"` // usernames of sessions in the inventory
	NetworkInfo   bool `json:"network_info"`    // IP addresses in the inventory
	// log shipping (com.limdm.logging) and its sources
	Logs         bool     `json:"logs"`
	LogJournal   bool     `json:"log_journal,omitempty"`
	UserJournals bool     `json:"user_journals,omitempty"` // lines of user sessions, beyond sudo, su and sshd
	LogContainer bool     `json:"log_containers,omitempty"`
	LogFiles     []string `json:"log_files,omitempty"`
	CustomChecks int      `json:"custom_checks"`
	// what IT may do besides lock, lost mode and wipe, which it always may
	RemoteScripts bool `json:"remote_scripts"`
	RemoteShell   bool `json:"remote_shell"`
	Workloads     bool `json:"workload_control"`
}

// desktopPrivacy builds the privacy view of the policy and the local
// enrollment options (allow_scripts, allow_remote_shell).
func desktopPrivacy(p *api.Policy, cfg Config) DesktopPrivacy {
	v := DesktopPrivacy{
		LoggedInUsers: p.Privacy.LoggedInUsers, NetworkInfo: p.Privacy.NetworkInfo,
		CustomChecks:  len(p.Extra.CustomChecks),
		RemoteScripts: cfg.AllowScripts, RemoteShell: p.RemoteShell || cfg.AllowRemoteShell, Workloads: p.WorkloadControl,
	}
	if l := p.Extra.Logging; l != nil && l.Enabled {
		v.Logs, v.LogJournal, v.UserJournals, v.LogContainer, v.LogFiles = true, l.Journald, l.Journald && l.UserJournals, l.Containers, l.Files
	}
	return v
}
