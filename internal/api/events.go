package api

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Agent events are English lines ("declarations updated (token 42)") that
// the agent writes from the formats below and sends with its check in
// (CheckinRequest.Events). ParseEvent finds the key and the parameters of a
// line again, also for events of older agents, so the console and the
// desktop tools show the event in the reader's language: the server
// catalogs translate the English format (internal/server/i18n*.go) and
// FormatEvent fills it. Keys are stable; a changed English text keeps its key.
// TestEventFormatsComplete (internal/agent) checks that every literal format
// of the agent is here.

// EventFormats are the English formats of agent events by key; %s, %d and
// %v take one parameter each, in order.
var EventFormats = map[string]string{
	"of_requested_by":                                  "%s of %s requested by %s",
	"of_requested_by_failed":                           "%s of %s requested by %s failed: %v",
	"luks_volume_bound_to_the_tpm":                     "LUKS volume %s bound to the TPM (PCR %s)",
	"added_to_group":                                   "added %s to group %s",
	"added_flatpak_remote":                             "added Flatpak remote %s",
	"added_package_source":                             "added package source %s",
	"adding_flatpak_remote_failed":                     "adding Flatpak remote %s failed: %v",
	"agent_update_to_did_not_complete":                 "agent update to %s did not complete; it will be offered again",
	"agent_update_to_failed":                           "agent update to %s failed: %v",
	"agent_update_to_rolled_back_to":                   "agent update to %s rolled back to %s",
	"agent_updated_from_to":                            "agent updated from %s to %s",
	"agent_config_from_backup":                         "agent configuration unusable, running from its backup: %v",
	"autoremove":                                       "autoremove: %s",
	"boot_loader_password_configuration_updated":       "boot loader password configuration updated",
	"branding":                                         "branding: %v",
	"cannot_lock_the_session_of_no":                    "cannot lock the %s session of %s: no logind aware locker and no swaylock or i3lock",
	"certificate_renewal_failed":                       "certificate renewal failed: %v",
	"client_certificate_renewed":                       "client certificate renewed",
	"command_executed_error":                           "command %d (%s) executed, error=%v",
	"command_refused":                                  "command %d (%s) refused: %v",
	"command_signing_key_pinned_unsigned_commands":     "command signing key pinned; unsigned commands are refused from now on",
	"command_signing_key_rolled_over_to":               "command signing key rolled over to the key announced by the pinned one",
	"company_account_of_confirmed_in_the":              "company account of %s confirmed in the session",
	"created_local_user_admin":                         "created local user %s (admin %v)",
	"created_local_user_declared":                      "created local user %s (declared)",
	"created_user":                                     "created user %s (%s)",
	"declarations_updated_token":                       "declarations updated (token %s)",
	"deleted_user_home_kept":                           "deleted user %s (home kept %v)",
	"device_locked_ended":                              "device locked: ended %s",
	"device_locked_no_server_contact_for":              "device locked: no server contact for more than %d hours",
	"device_unlocked_server_reachable_again":           "device unlocked: server reachable again",
	"device_wiped":                                     "device wiped",
	"device_retired_management_released":               "device retired by IT: management released, the agent stays idle until the device is enrolled again",
	"device_retired_release_partly_failed":             "device retired: releasing the management partly failed: %v",
	"wipe_restart_scheduled_at":                        "wipe restart scheduled at %s",
	"wipe_restart_failed":                              "wipe restart failed: %s: %v",
	"wipe_restart_accepted_waiting":                    "wipe restart: %s accepted, waiting %s",
	"wipe_restart_failed_still_running":                "wipe restart failed: the device is still running, power it off",
	"wipe_erase_failed_best_effort":                    "wipe erase of %s failed, deleting what best effort reaches: %v",
	"wipe_finished":                                    "wipe finished: %s",
	"wipe_resumed":                                     "wipe resumed after an agent restart: %s",
	"wipe_power_off_failed":                            "wipe power off failed: %s: %v",
	"disabled":                                         "disabled %s",
	"disabled_flatpak_remote":                          "disabled Flatpak remote %s (%s)",
	"deleted_forged_flatpak_remote":                    "deleted Flatpak remote %s (%s): not the managed repository",
	"unmanaged_flatpak_remote_kept":                    "unmanaged Flatpak remote %s (%s) kept: %d installed refs (%s)",
	"enabled":                                          "enabled %s",
	"enabled_flatpak_remote":                           "enabled Flatpak remote %s (%s)",
	"escrow_requests":                                  "escrow requests: %v",
	"firewall_rule_removed_by_command":                 "firewall rule removed by command: %s",
	"firewall_rule_removed_by_policy":                  "firewall rule removed by policy: %s",
	"firewall_rule_removed":                            "firewall rule removed: %s",
	"firewall_rule_missing_added_again":                "firewall rule missing, added again: %s",
	"firewall_nftables_table_inet_limdm_loaded":        "firewall: nftables table inet limdm loaded",
	"granted_admin_to":                                 "granted admin to %s",
	"hostname_changed_from_to_source":                  "hostname changed from %s to %s (source %s)",
	"identity_restored_from_backup":                    "device certificate restored from %s: /etc/limdm was rolled back (snapshot)",
	"imported_openvpn_profile":                         "imported OpenVPN profile %s",
	"installed_flatpak":                                "installed %s (Flatpak %s)",
	"installed_packages":                               "installed %s (packages %s)",
	"installed":                                        "installed %v",
	"installed_cups_for_the_printer_declaration":       "installed CUPS for the printer declaration",
	"installed_pam_oidc_login":                         "installed PAM OIDC login",
	"installed_flatpak2":                               "installed flatpak %s",
	"installed_missing_tools":                          "installed missing tools %v",
	"installed_osquery":                                "installed osquery %s",
	"installed_uploaded":                               "installed uploaded %s %s (%s)",
	"installing_failed":                                "installing %s failed: %v",
	"installing_agent":                                 "installing agent %s",
	"installing_missing_tools_failed":                  "installing missing tools %v failed: %v",
	"internal_error_in":                                "internal error in %s: %v",
	"keeping_the_lock_screen_enabled":                  "keeping the lock screen enabled: %v",
	"kept_no_longer_declared":                          "kept %s (no longer declared): %v",
	"local_password_of_locked_until_the":               "local password of %s locked until the next SSO confirmation",
	"local_password_of_unlocked":                       "local password of %s unlocked",
	"local_password_of_unlocked_desktop_login":         "local password of %s unlocked: desktop login switched off",
	"local_user_has_uid_declared_not":                  "local user %s has uid %s, declared %d: not renumbered",
	"lock_screen_lockdown":                             "lock screen lockdown: %v",
	"locked_local_user_declared":                       "locked local user %s (declared)",
	"locked_local_user_no_longer_declared":             "locked local user %s (no longer declared)",
	"locked_removed_user":                              "locked removed user %s",
	"locked_user":                                      "locked user %s",
	"locking_the_session_of_failed":                    "locking the session of %s failed: %v",
	"log_lines_dropped_by_the_rate_limit":              "log lines dropped by the rate limit or daily volume: %s",
	"lost_mode_activated":                              "lost mode activated",
	"lost_mode_ended":                                  "lost mode ended",
	"management_tunnel_not_up":                         "management tunnel %s not up: %v",
	"management_tunnel_lan_server":                     "management tunnel: the server address %s lies in the network %s: that address of the local network is reached through %s instead (a gateway or DNS server there stops working); IT should choose a WireGuard pool no device network uses",
	"management_tunnel_lan_device":                     "management tunnel: the device's tunnel address %s lies in the network %s: hosts there may reach the device at that address; IT should choose a WireGuard pool no device network uses",
	"management_tunnel_back_to_last":                   "management tunnel from the server (endpoint %s) got no handshake within %v: back to the last working tunnel (endpoint %s)",
	"management_tunnel_retry_refused":                  "management tunnel %s got no handshake within %v: trying the tunnel the server sent last (endpoint %s)",
	"management_tunnel_not_stored":                     "management tunnel not stored in agent.json: %v",
	"management_tunnel_filter_not_loaded":              "management tunnel %s: inbound filter not loaded: %v",
	"management_tunnel_refused":                        "management tunnel from the server refused: %v",
	"management_tunnel_bypass_fallback":                "management tunnel %s got no handshake within %v with its UDP routed past the other VPN (%s): trying again through the other VPN; kept while it works, until the endpoint or uplink changes, for at most %v",
	"management_tunnel_rpfilter_skip":                  "management tunnel %s: its UDP to %s goes through the other VPN, not past it on %s: the reverse path filter of %s is strict (rp_filter=1) and the table %s, which marks the hub's answers, is not loaded (nftables missing?)",
	"management_tunnel_nm_dropin":                      "management tunnel %s: NetworkManager drop in: %v",
	"management_tunnel_nm_managed":                     "management tunnel %s: NetworkManager still manages it (state %s) although %s marks it unmanaged: overridden by %s",
	"management_tunnel_mark_not_set":                   "management tunnel %s: firewall mark not set: %v",
	"management_tunnel_bypass_not_set":                 "management tunnel %s: routing past other VPNs not set up, another VPN may carry or block its UDP to %s: %v",
	"management_tunnel_restored":                       "management tunnel %s: %s removed since the last check (another program or the network configuration), restored",
	"network_certificate_issued_valid_until":           "network certificate issued, valid until %s",
	"network_certificate_request_failed":               "network certificate request failed: %v",
	"network_certificate_unusable":                     "network certificate unusable: %v",
	"network_profiles_updated_managed":                 "network profiles updated (%d managed)",
	"offline_lock":                                     "offline lock: %v",
	"package_source_disabled":                          "package source %s disabled",
	"package_source_enabled_again":                     "package source %s enabled again",
	"package_source_not_disabled":                      "package source %s not disabled: %v",
	"package_sources_updated":                          "package sources updated",
	"packages_held":                                    "packages held: %v",
	"packages_released":                                "packages released: %v",
	"pamac_aur_builds_off":                             "pamac AUR builds off: %v",
	"password_of_reset":                                "password of %s reset",
	"printer_removed":                                  "printer %s removed",
	"printer_set_up":                                   "printer %s set up",
	"reboot_scheduled_at_after_updates":                "reboot scheduled at %s after updates",
	"reboot_scheduled_to_finish_installing":            "reboot scheduled at %s to finish installing %s",
	"recovery_key_created_for_from_the":                "recovery key created for %s from the desktop (uid %d)",
	"recovery_key_for_from_the_desktop_failed":         "recovery key for %s from the desktop failed: %v",
	"recovery_key_for_from_the_desktop_not_stored":     "recovery key for %s from the desktop not stored: %v",
	"does_not_know_the_disk_passphrase_of":             "%s does not know the disk passphrase of %s",
	"recovery_key_for_escrowed":                        "recovery key for %s escrowed",
	"recovery_key_for_rotated_waiting_for":             "recovery key for %s rotated, waiting for escrow",
	"refused_a_command_key_rollover_keeping":           "refused a command key rollover: %v; keeping the pinned key",
	"refused_new_device_cas_from_the":                  "refused new device CAs from the server: %v",
	"refused_new_device_cas_none_trusted":              "refused new device CAs from the server: none of them is trusted now",
	"refused_the_from_the_server":                      "refused the %s from the server: %v",
	"releasing_local_passwords":                        "releasing local passwords: %v",
	"repeated_times_since":                             "repeated %d times since %s: %s",
	"remediated":                                       "remediated %s",
	"remediation_failed":                               "remediation %s failed: %v",
	"remote_shell_as_opened_by":                        "remote shell as %s opened by %s",
	"remote_shell_as_requested_by_not_opened":          "remote shell as %s requested by %s not opened: %v",
	"remote_shell_as_opened_by_ended":                  "remote shell as %s opened by %s ended: %v",
	"removed_on_it_s_request":                          "removed %s %s on IT's request",
	"removed_flatpak":                                  "removed %s (Flatpak %s)",
	"removed_snap":                                     "removed %s (snap %s)",
	"removed_user_flatpak_not_allowed":                 "removed Flatpak %s of %s: remote %s is not allowed by the catalog",
	"removed_no_longer_declared":                       "removed %s (no longer declared)",
	"removed_packages":                                 "removed %s (packages %s)",
	"removed_uninstall_script_skipped":                 "removed %s, its uninstall script was skipped: %v",
	"removed_from_group":                               "removed %s from group %s",
	"removed":                                          "removed %v",
	"removed_pam_oidc_login":                           "removed PAM OIDC login",
	"removed_flatpak2":                                 "removed flatpak %s",
	"removing_previous_recovery_key_of":                "removing previous recovery key of %s: %v",
	"removing_the_lock_screen_lockdown":                "removing the lock screen lockdown: %v",
	"removing_the_package_source_of":                   "removing the package source of %s: %v",
	"renewed_certificate_unusable_keeping_the_current": "renewed certificate unusable, keeping the current one: %v",
	"restart_postponed_to_by_of":                       "restart postponed to %s by %s (%d of %d)",
	"restart_cancelled_at_the_device_scheduled":        "restart cancelled at the device, scheduled again for %s",
	"a_check_in_cycle_ran_for_waiting":                 "a check in cycle ran for %s, waiting in %s",
	"check_in_refused_queues_set_aside":                "check in refused (%v), queues set aside in %s",
	"revoked_admin_from":                               "revoked admin from %s",
	"shell_of_set_to":                                  "shell of %s set to %s",
	"snap_refresh":                                     "snap refresh: %s",
	"snap_refresh_drift":                               "snap refresh: changed locally, set to %s again",
	"software_stores_read_only":                        "software stores read only: %v",
	"started_the_idle_screen_lock_for":                 "started the idle screen lock for %s (%s session)",
	"store_lock":                                       "store lock: %v",
	"store_pkg_outside":                                "package transaction outside LiMDM by %s: %s %s",
	"store_guard_removed":                              "store lock guard %s removed or changed, restored",
	"stored_time_in_the_future":                        "stored time in the future (clock jump) reset: %s",
	"storing_network_certificate_failed":               "storing network certificate failed: %v",
	"storing_renewed_certificate_failed":               "storing renewed certificate failed: %v",
	"storing_the_device_cas_failed":                    "storing the device CAs failed: %v",
	"tamper":                                           "tamper: %s",
	"the_server_accepts_this_device_again":             "the server accepts this device again: management resumes",
	"the_server_sent_a_different_command":              "the server sent a different command signing key; keeping the pinned one",
	"trusted_ca_certificates_updated_managed":          "trusted CA certificates updated (%d managed)",
	"trusted_device_cas_updated":                       "trusted device CAs updated (%d)",
	"unlocked_local_user_declared":                     "unlocked local user %s (declared)",
	"unlocked_user":                                    "unlocked user %s",
	"updates_updated":                                  "updates (%s): %d updated",
	"updates":                                          "updates (%s): %s",
	"updates_no_updates":                               "updates (%s): no updates",
	"workload_error":                                   "workload %s %s (%s): %s, error=%v",
	"wrote":                                            "wrote %s",
}

type eventPattern struct {
	key     string
	re      *regexp.Regexp
	literal int
}

var eventVerb = regexp.MustCompile(`%(?:\[(\d+)\])?[sdv]`)

var eventPatterns = sync.OnceValue(func() []eventPattern {
	out := make([]eventPattern, 0, len(EventFormats))
	for k, f := range EventFormats {
		var b strings.Builder
		b.WriteString("^")
		last := 0
		for _, m := range eventVerb.FindAllStringIndex(f, -1) {
			b.WriteString(regexp.QuoteMeta(f[last:m[0]]))
			b.WriteString("(.*?)")
			last = m[1]
		}
		b.WriteString(regexp.QuoteMeta(f[last:]) + "$")
		out = append(out, eventPattern{k, regexp.MustCompile(b.String()), len(eventVerb.ReplaceAllString(f, ""))})
	}
	// the most specific format wins: "...: none of them is trusted now" before "...: %v"
	slices.SortFunc(out, func(a, b eventPattern) int {
		if a.literal != b.literal {
			return b.literal - a.literal
		}
		return strings.Compare(a.key, b.key)
	})
	return out
})

// ParseEvent returns the key and parameters of an event text (without its
// time stamp), or "" when no format matches.
func ParseEvent(text string) (key string, params []string) {
	for _, p := range eventPatterns() {
		if m := p.re.FindStringSubmatch(text); m != nil {
			return p.key, m[1:]
		}
	}
	return "", nil
}

// FormatEvent fills a format (an entry of EventFormats or its translation)
// with params: %s, %d and %v take the next parameter, %[n]s the n-th, so a
// translation may reorder them. A missing parameter stays empty.
func FormatEvent(format string, params []string) string {
	next := 0
	return eventVerb.ReplaceAllStringFunc(format, func(v string) string {
		i := next
		if m := eventVerb.FindStringSubmatch(v); m[1] != "" {
			n, _ := strconv.Atoi(m[1])
			i = n - 1
		} else {
			next++
		}
		if i < 0 || i >= len(params) {
			return ""
		}
		return params[i]
	})
}
