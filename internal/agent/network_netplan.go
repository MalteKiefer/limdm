package agent

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Ubuntu's NetworkManager stores every connection it writes itself (an
// import, a change over D-Bus from GNOME Settings or nmcli) through netplan:
// /etc/netplan/90-NM-<uuid>.yaml, rendered to
// /run/NetworkManager/system-connections/netplan-*.nmconnection. That copy
// shadows the keyfile LiMDM writes with the same UUID, so it is tracked over
// nmcli instead of by file name.

// nmConn is one row of `nmcli -t -f UUID,TYPE,NAME,FILENAME connection show`.
type nmConn struct{ UUID, Type, Name, File string }

// nmConns lists NetworkManager's connections, nil without nmcli or a
// running NetworkManager.
func nmConns() []nmConn {
	if !hasCmd("nmcli") {
		return nil
	}
	out, err := run(30*time.Second, "nmcli", "-t", "-f", "UUID,TYPE,NAME,FILENAME", "connection", "show")
	if err != nil {
		return nil
	}
	return parseNMConns(out)
}

// parseNMConns reads nmcli's terse output: fields split by ':', with ':'
// and '\' in values escaped by a backslash.
func parseNMConns(out string) []nmConn {
	var conns []nmConn
	for _, l := range strings.Split(out, "\n") {
		var f []string
		var cur strings.Builder
		for i := 0; i < len(l); i++ {
			switch {
			case l[i] == '\\' && i+1 < len(l):
				i++
				cur.WriteByte(l[i])
			case l[i] == ':':
				f = append(f, cur.String())
				cur.Reset()
			default:
				cur.WriteByte(l[i])
			}
		}
		if f = append(f, cur.String()); len(f) == 4 {
			conns = append(conns, nmConn{UUID: f[0], Type: f[1], Name: f[2], File: f[3]})
		}
	}
	return conns
}

// netplanBacked: the connection lives in netplan, not in a keyfile.
func (c nmConn) netplanBacked() bool {
	return strings.HasPrefix(c.File, "/run/NetworkManager/") && strings.HasPrefix(filepath.Base(c.File), "netplan-")
}

// netplanCopies are the UUIDs of keyfile profiles LiMDM wrote (the UUID is
// derived from the name) that NetworkManager moved to netplan after a
// local change. They shadow the keyfile, declared or removed.
func netplanCopies(conns []nmConn) []string {
	var uuids []string
	for _, c := range conns {
		if c.netplanBacked() && c.UUID == nmUUID(c.Name) {
			uuids = append(uuids, c.UUID)
		}
	}
	return uuids
}

// dropNetplanCopies deletes those copies (NetworkManager removes their
// netplan YAML too); the keyfile written next takes over again.
func dropNetplanCopies(conns []nmConn) (bool, error) {
	uuids := netplanCopies(conns)
	var errs []error
	for _, u := range uuids {
		errs = append(errs, nmDelete(u))
	}
	return len(uuids) > 0, errors.Join(errs...)
}

// nmDelete removes a connection with all its storage (keyfile or netplan).
func nmDelete(uuid string) error {
	if out, err := run(30*time.Second, "nmcli", "connection", "delete", "uuid", uuid); err != nil {
		return fmt.Errorf("nmcli connection delete %s: %w: %s", uuid, err, strings.TrimSpace(out))
	}
	return nil
}

// importedUUID is the UUID in nmcli's "Connection 'x' (<uuid>) successfully added."
var importedUUID = regexp.MustCompile(`\(([0-9a-fA-F-]{36})\)`)
