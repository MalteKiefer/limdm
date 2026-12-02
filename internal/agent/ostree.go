package agent

import "fmt"

// ostreeMarker exists on image based systems (Fedora Silverblue, Kinoite,
// bootc, Endless OS): the booted deployment is read only, dnf or apt
// cannot change it, rpm-ostree or bootc stage a new one.
var ostreeMarker = "/run/ostree-booted"

var errOstree = fmt.Errorf("%w: image based system (ostree): update it with rpm-ostree or bootc", errUnsupported)

func ostreeBooted() bool { return exists(ostreeMarker) }
