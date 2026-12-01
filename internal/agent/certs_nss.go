package agent

import (
	"fmt"
	"time"
)

// NSS programs on openSUSE (Firefox, Chromium, Thunderbird) load the built
// in Mozilla roots of mozilla-nss-certs as libnssckbi.so, not p11-kit, so a
// declared CA never reaches them. p11-kit-nss-trust provides libnssckbi.so
// from p11-kit's trust store (the system roots plus the anchors); it
// conflicts with mozilla-nss-certs, which zypper removes in the same
// transaction. Fedora's NSS uses p11-kit already.
const suseNSSTrust = "p11-kit-nss-trust"

var (
	nssTrustTried time.Time
	nssTrustErr   error
)

// suseNSSTrustArgs are the zypper package arguments: "!name" removes name.
func suseNSSTrustArgs(certsInstalled bool) []string {
	if certsInstalled {
		return []string{suseNSSTrust, "!mozilla-nss-certs"}
	}
	return []string{suseNSSTrust}
}

// ensureNSSTrust installs p11-kit-nss-trust on openSUSE while CAs are
// declared; a failure is tried again after an hour, not every cycle.
func (a *Agent) ensureNSSTrust(declared bool) error {
	if !declared || a.host.family != "suse" || a.host.isInstalled(suseNSSTrust) {
		return nil
	}
	if time.Since(nssTrustTried) < time.Hour {
		return nssTrustErr
	}
	nssTrustTried = time.Now()
	nssTrustErr = nil
	if err := a.host.install(suseNSSTrustArgs(a.host.isInstalled("mozilla-nss-certs"))...); err != nil {
		nssTrustErr = fmt.Errorf("NSS programs such as Firefox do not trust the declared CAs, installing %s failed: %w", suseNSSTrust, err)
		return nssTrustErr
	}
	a.event("installed missing tools %v", []string{suseNSSTrust})
	return nil
}
