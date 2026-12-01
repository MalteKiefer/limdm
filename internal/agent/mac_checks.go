package agent

import (
	"fmt"
	"strings"
)

// apparmorProfiles lists the loaded AppArmor profiles as "name (mode)"; a
// variable for tests.
var apparmorProfiles = "/sys/kernel/security/apparmor/profiles"

// appArmorModes maps each loaded profile to its mode.
func appArmorModes(s string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		i := strings.LastIndex(l, " (")
		if i < 0 || !strings.HasSuffix(l, ")") {
			continue
		}
		m[l[:i]] = l[i+2 : len(l)-1]
	}
	return m
}

// appArmorGaps lists why an enabled AppArmor confines nothing (CIS 1.3.1.3):
// no profile loaded in enforce or complain mode (aa-teardown), or
// apparmor.service disabled so none is loaded at the next boot.
func appArmorGaps() []string {
	var gaps []string
	if exists(apparmorProfiles) {
		active := 0
		for _, mode := range appArmorModes(readFile(apparmorProfiles)) {
			if mode == "enforce" || mode == "complain" || mode == "kill" {
				active++
			}
		}
		if active == 0 {
			gaps = append(gaps, "no profile is loaded in enforce or complain mode")
		}
	}
	if systemd() {
		if f := unitStatus("apparmor.service").file; f == "disabled" || f == "masked" {
			gaps = append(gaps, "apparmor.service is "+f+", no profile is loaded at boot")
		}
	} else if runit() {
		if g := voidAppArmorGap(readFile(voidAppArmor)); g != "" {
			gaps = append(gaps, g)
		}
	}
	return gaps
}

// voidAppArmor is read by Void's runit core service (runit-void-apparmor):
// it loads the profiles at boot only with APPARMOR=complain or enforce.
var voidAppArmor = "/etc/default/apparmor"

func voidAppArmorGap(conf string) string {
	switch v := strings.Trim(strings.TrimSpace(iniKey(conf, "APPARMOR")), `"'`); v {
	case "complain", "enforce":
		return ""
	case "":
		return "APPARMOR is not set in " + voidAppArmor + ", no profile is loaded at boot"
	default:
		return "APPARMOR=" + v + " in " + voidAppArmor + ", no profile is loaded at boot"
	}
}

// appArmorEnforcing names the profiles in complain mode (CIS 1.3.1.4).
func appArmorEnforcing(profiles string) (string, string) {
	modes := appArmorModes(profiles)
	var complain []string
	enforce := 0
	for _, name := range sortedKeys(modes) {
		switch modes[name] {
		case "complain":
			complain = append(complain, name)
		case "enforce", "kill":
			enforce++
		}
	}
	if len(complain) > 0 {
		shown := complain
		if len(shown) > 10 {
			shown = append(shown[:10:10], fmt.Sprintf("%d more", len(complain)-10))
		}
		return fail, fmt.Sprintf("%d AppArmor profiles in complain mode: %s (aa-enforce)", len(complain), strings.Join(shown, ", "))
	}
	if enforce == 0 {
		return fail, "no AppArmor profile is loaded in enforce mode"
	}
	return pass, "AppArmor profiles enforcing"
}
