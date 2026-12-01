package agent

import "regexp"

// Without privacy.network_info the inventory keeps addresses on the device;
// shipped log lines must not carry them either. wpa_supplicant and
// NetworkManager log the SSID and the BSSID of every association (a BSSID
// locates the device through public Wi-Fi databases), DHCP clients the
// leased addresses. Addresses in security lines (failed logins, sudo) stay:
// they name the attacker, not the person using the device.
var (
	netMasks = []maskRule{
		{regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b`), "***"},                                    // MAC, BSSID
		{regexp.MustCompile(`(?i)(\bssid'?\s*(?:[=:]\s*|value\s+|\s))('[^']*'|"[^"]*"|[^\s,;)\]]+)`), "${1}***"}, // SSID=x, 'ssid' value 'x', SSID 'x'
	}
	ipMasks = []maskRule{
		{regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`), "***"},
		{regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b`), "***"},
		{regexp.MustCompile(`(?i)\b[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*\b)?`), "***"},
	}
)

// maskNetwork hides network locations in s; addresses only when ips is set.
func maskNetwork(s string, ips bool) string {
	for _, m := range netMasks {
		s = m.re.ReplaceAllString(s, m.repl)
	}
	if ips {
		for _, m := range ipMasks {
			s = m.re.ReplaceAllString(s, m.repl)
		}
	}
	return s
}
