package locale

import "strings"

// DetailPrefixes are check details of the agent followed by device data,
// like the console's (internal/server checkDetailPrefixes): the prefix is
// translated, the data stays.
var DetailPrefixes = []string{"not encrypted: ", "encrypted: ", "missing: ", "not enforced: ", "empty password: ",
	"other UID 0 accounts: ", "unapproved admins in ", "unapproved admins: ", "no recovery key escrowed for ", "update status unknown: ",
	"osquery is not packaged for ", "GRUB password set in ", "documented exception (risk accepted)",
	"neither AppArmor nor SELinux enabled, kernel security modules: ", "not synchronised: ", "clock offset to the server: "}

// Detail translates a check detail that is a known text or starts with one
// of DetailPrefixes; anything else stays as the agent wrote it.
func Detail(lang, d string) string {
	if t := T(lang, d); t != d {
		return t
	}
	for _, p := range DetailPrefixes {
		if rest, ok := strings.CutPrefix(d, p); ok {
			return T(lang, p) + rest
		}
	}
	return d
}
