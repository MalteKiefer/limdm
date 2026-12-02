package agent

import (
	"os"
	"slices"
	"strings"
)

// gdmProfileMinimal is the GDM dconf profile the agent wrote before it
// respected the vendor profile; it is also the profile for systems that
// ship none.
const gdmProfileMinimal = "user-db:user\nsystem-db:gdm\nfile-db:/usr/share/gdm/greeter-dconf-defaults\n"

// gdmVendorProfiles in the order dconf searches XDG_DATA_DIRS after
// /etc/dconf/profile.
var gdmVendorProfiles = []string{"/usr/local/share/dconf/profile/gdm", "/usr/share/dconf/profile/gdm"}

func gdmVendorProfile() string {
	for _, f := range gdmVendorProfiles {
		if exists(f) {
			return readFile(f)
		}
	}
	return ""
}

func profileHasGDMDB(p string) bool {
	return slices.Contains(strings.Fields(p), "system-db:gdm")
}

// withGDMDB adds system-db:gdm after the user-db lines of a profile and
// keeps every other database (Fedora: local, site and distro, where
// authselect puts the smartcard and fingerprint settings).
func withGDMDB(p string) string {
	lines := strings.Split(strings.TrimRight(p, "\n"), "\n")
	i := 0
	for j, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "user-db:") {
			i = j + 1
		}
	}
	return strings.Join(slices.Insert(lines, i, "system-db:gdm"), "\n") + "\n"
}

// gdmProfileTarget is what /etc/dconf/profile/gdm needs so the greeter
// reads system-db:gdm. etc and vendor are the contents of the /etc and
// the first vendor profile ("" when missing). want is "" when the profile
// in effect already has it; remove is set when /etc holds the agent's old
// minimal profile, which shadows a vendor profile that has it.
func gdmProfileTarget(etc, vendor string) (want string, remove bool) {
	if etc != "" {
		switch {
		case etc == gdmProfileMinimal && profileHasGDMDB(vendor) && vendor != etc:
			return "", true
		case profileHasGDMDB(etc):
			return "", false
		}
		return withGDMDB(etc), false
	}
	switch {
	case profileHasGDMDB(vendor):
		return "", false
	case vendor == "":
		return gdmProfileMinimal, false
	}
	return withGDMDB(vendor), false
}

func gdmProfileOK() bool {
	want, _ := gdmProfileTarget(readFile(gdmProfile), gdmVendorProfile())
	return want == ""
}

// ensureGDMProfile makes the greeter read system-db:gdm without dropping
// the databases of the vendor profile; it reports whether it changed a
// file.
func ensureGDMProfile() (bool, error) {
	want, remove := gdmProfileTarget(readFile(gdmProfile), gdmVendorProfile())
	switch {
	case remove:
		return true, os.Remove(gdmProfile)
	case want != "":
		return writeIfChanged(gdmProfile, want, 0o644)
	}
	return false, nil
}
