#!/bin/sh
# Install the LiMDM agent with its mandatory dependency osquery.
#
#   sudo LIMDM_RELEASE_PUBLIC_KEY=<hex> sh install-agent.sh ./limdm-agent_<version>_<arch>.deb|.rpm|.pkg.tar.zst|.apk|.xbps
#   (Debian, Ubuntu, Fedora, RHEL, openSUSE, SLES, Arch, Manjaro, Alpine, Void
#   Linux with the _amd64.xbps or, on musl, the _amd64-musl.xbps package)
#
# Checks the package against limdm_<version>_SHA256SUMS and its Ed25519
# signature limdm_<version>_SHA256SUMS.sig from the same release, both next to
# the package, with the release public key in LIMDM_RELEASE_PUBLIC_KEY (the
# RELEASE_KEY line of your server's /install.sh). There is no way to skip it:
# packages you build yourself are signed with your own release key.
# Needs OpenSSL 3 (Ed25519 verification), older systems are not supported;
# a missing openssl command is installed from the distribution first.
# On apt, dnf and zypper systems it adds the official osquery repository, trusting only the embedded signing key
# (fingerprint 1484 120A C4E9 F8A1 A577  AEEE 97A8 0C63 C9D8 B80B), then installs
# osquery and the given agent package. Enroll afterwards with `limdm-agent enroll`.
#
# With the enrollment bundle of the console (WireGuard only servers) it enrolls
# right away through the bundle's bootstrap tunnel:
#   sudo LIMDM_RELEASE_PUBLIC_KEY=<hex> sh install-agent.sh <package> --bundle FILE [--keep-bundle]
#   (or LIMDM_ENROLL_BUNDLE=FILE); needs the wireguard kernel module and iproute2.
# The bundle holds the token and the bootstrap keys: it is deleted after a
# successful enrollment unless --keep-bundle.
set -eu

usage="usage: install-agent.sh <limdm-agent package file> [--bundle FILE [--keep-bundle]]"
pkg=${1:?$usage}
bundle=${LIMDM_ENROLL_BUNDLE:-}
keep_bundle=
if [ $# -ge 2 ]; then
    case "$#:$2:${4:-}" in
        3:--bundle:|4:--bundle:--keep-bundle) ;;
        *) echo "$usage" >&2; exit 1 ;;
    esac
    bundle=$3
    [ $# -eq 4 ] && keep_bundle=1
fi
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ -f "$pkg" ] || { echo "package $pkg not found" >&2; exit 1; }
# the bundle enrolls through a WireGuard tunnel: check for it before installing
if [ -n "$bundle" ]; then
    # it holds the token and the bootstrap keys and names the server the
    # device will trust: no symbolic link, root's and writable only by root.
    # The agent reads this file itself (checked again on the open file) and
    # limits it to root; no copy by root of a file someone else may edit.
    [ ! -L "$bundle" ] || { echo "enrollment bundle $bundle is a symbolic link: name the file itself" >&2; exit 1; }
    [ -f "$bundle" ] || { echo "enrollment bundle $bundle not found" >&2; exit 1; }
    # stat -c works with GNU coreutils and busybox alike
    owner=$(stat -c %u "$bundle") && mode=$(stat -c %a "$bundle") || exit 1
    if [ "$owner" != 0 ] || [ $((0$mode & 022)) -ne 0 ]; then
        echo "enrollment bundle $bundle must be owned by root and writable only by root: chown root: $bundle; chmod 600 $bundle" >&2
        exit 1
    fi
    [ $((0$mode & 044)) -eq 0 ] || echo "warning: $bundle is readable by others: the agent limits it to root when it enrolls" >&2
    # an enrolled device: the agent decides. A bundle of the same server
    # enrolls a device without tunnel (the hub rollout) without release,
    # anything else needs the release from the console
    [ ! -f /etc/limdm/device.pem ] || echo "note: this device is enrolled: a bundle of the same server enrolls it again when it has no WireGuard tunnel yet, otherwise only when IT released it for re-enrollment in the console and it checked in since" >&2
    command -v ip >/dev/null 2>&1 || { echo "the ip command (iproute2) is missing: install the iproute2 package and run again" >&2; exit 1; }
    [ -d /sys/module/wireguard ] || modprobe wireguard 2>/dev/null || { echo "WireGuard kernel support is missing (modprobe wireguard failed): the agent needs Linux 5.6 or newer, or the wireguard module" >&2; exit 1; }
fi
# os_family FILE: the package family from os-release ID and ID_LIKE, as the
# agent decides it (familyOf); the package managers present count only on
# unknown systems: Fedora packages apt-get, dnf is installable on Arch and SUSE.
os_family() {
    like=" $([ -f "$1" ] && . "$1"; printf '%s %s' "${ID:-}" "${ID_LIKE:-}") "
    case "$like" in
        *" debian "*|*" ubuntu "*) echo debian ;;
        *" suse "*|*" opensuse "*|*" sles "*) echo suse ;;
        *" fedora "*|*" rhel "*|*" centos "*) echo fedora ;;
        *" arch "*|*" manjaro "*) echo arch ;;
        *" alpine "*) echo alpine ;;
        *" void "*) echo void ;;
        *) for m in apt-get:debian zypper:suse dnf:fedora pacman:arch apk:alpine xbps-install:void; do
               if command -v "${m%:*}" >/dev/null 2>&1; then echo "${m#*:}"; break; fi
           done ;;
    esac
    return 0
}
family=$(os_family /etc/os-release)
[ -n "$family" ] || { echo "unsupported distribution: needs apt-get, dnf, zypper, pacman, apk or xbps-install" >&2; exit 1; }
# image based systems (Fedora Silverblue, Kinoite, bootc, Endless OS): the
# package manager cannot change the booted deployment
[ ! -e /run/ostree-booted ] || { echo "image based system (ostree): the package manager cannot install the LiMDM agent into the booted deployment; rpm-ostree and bootc systems are not supported yet" >&2; exit 1; }
# The release signature needs OpenSSL 3: Ed25519 verification of raw input
# (pkeyutl -rawin). Older systems are not supported, there is no way around it.
openssl_ok() {
    command -v openssl >/dev/null 2>&1 || return 1
    case "$(openssl version 2>/dev/null)" in "OpenSSL "[3-9].*|"OpenSSL "[1-9][0-9].*) ;; *) return 1 ;; esac
    case "$(openssl pkeyutl -help 2>&1)" in *-rawin*) ;; *) return 1 ;; esac
}
# desktop and minimal images (Fedora Workstation, Alpine, Debian containers)
# ship the library without the openssl command; the package dependency comes
# too late, the signature is checked before the agent package is installed
if ! command -v openssl >/dev/null 2>&1; then
    echo "installing the openssl command for the release signature check" >&2
    case "$family" in
        debian) apt-get update -qq || :; DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends openssl ;;
        fedora) dnf install -y -q --setopt=install_weak_deps=False openssl ;;
        suse) zypper --non-interactive install --no-recommends openssl-3 || zypper --non-interactive install --no-recommends openssl ;;
        arch) pacman -S --needed --noconfirm openssl ;;
        alpine) apk add --no-interactive openssl ;;
        void) xbps-install -Sy openssl ;;
    esac || :
    command -v openssl >/dev/null 2>&1 || { echo "the openssl command is missing and could not be installed: install the openssl package and run again" >&2; exit 1; }
fi
openssl_ok || { echo "this system is not supported by the LiMDM agent: OpenSSL 3 or newer required, found $(openssl version 2>/dev/null)" >&2; exit 1; }

# verify_sums KEY SUMS SIG: the Ed25519 release signature (hex) over
# "limdm SHA256SUMS v1\n" and the sums file, with the hex public KEY.
hex2bin() { tr -d ' \n\r' | awk '{ h = "0123456789abcdef"; s = tolower($0); for (i = 1; i < length(s); i += 2) printf "\\%03o", (index(h, substr(s, i, 1)) - 1) * 16 + index(h, substr(s, i + 1, 1)) - 1 }'; }
verify_sums() {
    d=$(mktemp -d) || return 1
    printf "$(printf '302a300506032b6570032100%s' "$1" | hex2bin)" > "$d/key.der"
    printf "$(hex2bin < "$3")" > "$d/sig"
    { printf 'limdm SHA256SUMS v1\n'; cat "$2"; } > "$d/msg"
    ok=0
    openssl pkeyutl -verify -pubin -keyform DER -inkey "$d/key.der" -rawin -in "$d/msg" -sigfile "$d/sig" >/dev/null 2>&1 || ok=1
    rm -rf "$d"
    return $ok
}

key=${LIMDM_RELEASE_PUBLIC_KEY:-}
case "$key" in ''|*[!0-9a-fA-F]*) echo "set LIMDM_RELEASE_PUBLIC_KEY to the release public key (hex)" >&2; exit 1 ;; esac
[ ${#key} -eq 64 ] || { echo "LIMDM_RELEASE_PUBLIC_KEY: 64 hex characters" >&2; exit 1; }
for c in awk sha256sum; do command -v "$c" >/dev/null 2>&1 || { echo "$c is required" >&2; exit 1; }; done
file=$(basename "$pkg")
ver=$(printf '%s' "$file" | sed -n 's/^limdm-agent_\([^_]*\)_linux_.*/\1/p')
sums=$(dirname "$pkg")/limdm_${ver}_SHA256SUMS
[ -n "$ver" ] && [ -f "$sums" ] && [ -f "$sums.sig" ] || { echo "place limdm_${ver}_SHA256SUMS and limdm_${ver}_SHA256SUMS.sig of the release next to the package" >&2; exit 1; }
# work on private copies: the package directory may be writable by others,
# who could swap the file between the checksum and the install
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
cat "$sums" > "$tmp/sums"
cat "$sums.sig" > "$tmp/sums.sig"
cat "$pkg" > "$tmp/$file"
pkg=$tmp/$file
verify_sums "$key" "$tmp/sums" "$tmp/sums.sig" || { echo "release signature of $sums invalid" >&2; exit 1; }
want=$(awk -v f="$file" '$2 == f || $2 == "*" f { print $1 }' "$tmp/sums")
got=$(sha256sum "$pkg" | cut -d ' ' -f 1)
[ -n "$want" ] && [ "$want" = "$got" ] || { echo "checksum mismatch for $file" >&2; exit 1; }

key=$(cat <<'KEY'
-----BEGIN PGP PUBLIC KEY BLOCK-----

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
=4n44
-----END PGP PUBLIC KEY BLOCK-----
KEY
)

# the package scripts leave the enrollment hint to this script
export LIMDM_INSTALLER=1
# the package manager by os-release (os_family above), as the agent decides it
if [ "$family" = debian ]; then
    # osquery or its repository set up already (Fleet, osquery's own docs): a
    # second entry for the same URI with another Signed-By breaks every apt run
    if ! command -v osqueryi >/dev/null 2>&1 && ! grep -rqs --exclude=limdm-osquery.sources pkg.osquerypackages.com /etc/apt/sources.list /etc/apt/sources.list.d; then
        install -d -m 0755 /etc/apt/keyrings
        printf '%s\n' "$key" > /etc/apt/keyrings/limdm-osquery.asc
        chmod 0644 /etc/apt/keyrings/limdm-osquery.asc
        cat > /etc/apt/sources.list.d/limdm-osquery.sources <<'SRC'
# Managed by LiMDM. Local changes are overwritten.
Types: deb
URIs: https://pkg.osquerypackages.com/deb
Suites: deb
Components: main
Architectures: amd64 arm64
Signed-By: /etc/apt/keyrings/limdm-osquery.asc
SRC
    fi
    # an unreachable osquery repository never blocks the agent: it retries osquery hourly
    apt-get update -qq || echo "apt-get update failed for some sources" >&2
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q osquery || echo "osquery not installed, the agent retries it" >&2
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$pkg"
elif [ "$family" = fedora ]; then
    # osquery or its repository set up already (Fleet, osquery's own docs):
    # no second repository for the same URL. The content is the agent's.
    if ! command -v osqueryi >/dev/null 2>&1 && ! grep -rqs --exclude=limdm-osquery.repo pkg.osquerypackages.com /etc/yum.repos.d; then
        install -d -m 0755 /etc/pki/rpm-gpg
        printf '%s\n' "$key" > /etc/pki/rpm-gpg/RPM-GPG-KEY-limdm-osquery
        cat > /etc/yum.repos.d/limdm-osquery.repo <<'REPO'
# Managed by LiMDM. Local changes are overwritten.
[limdm-osquery]
name=osquery
baseurl=https://pkg.osquerypackages.com/rpm/$basearch/
enabled=1
gpgcheck=1
repo_gpgcheck=0
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-limdm-osquery
REPO
    fi
    # an unreachable osquery repository never blocks the agent: it retries
    # osquery hourly. No weak dependencies: Recommends would pull the dnf4
    # stack and firewalld; the agent installs what it needs itself
    dnf install -y -q --setopt=install_weak_deps=False osquery || echo "osquery not installed, the agent retries it" >&2
    dnf install -y -q --setopt=install_weak_deps=False "$pkg"
elif [ "$family" = suse ]; then
    # openSUSE Leap, Tumbleweed, SLES: the osquery rpm repository works with zypper;
    # the key is imported into rpm first, so zypper does not ask whether to trust it;
    # osquery signs its rpms but not repomd.xml, hence repo_gpgcheck=0
    install -d -m 0755 /etc/pki/rpm-gpg
    printf '%s\n' "$key" > /etc/pki/rpm-gpg/RPM-GPG-KEY-limdm-osquery
    rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-limdm-osquery
    cat > /etc/zypp/repos.d/limdm-osquery.repo <<'REPO'
# Managed by LiMDM. Local changes are overwritten.
[limdm-osquery]
name=osquery
baseurl=https://pkg.osquerypackages.com/rpm/$basearch/
enabled=1
gpgcheck=1
repo_gpgcheck=0
pkg_gpgcheck=1
autorefresh=1
type=rpm-md
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-limdm-osquery
REPO
    # a missing osquery never blocks the agent: the agent retries it hourly.
    # No Recommends: they would pull a dnf stack and firewalld onto SUSE
    zypper --non-interactive refresh limdm-osquery && zypper --non-interactive install --no-recommends osquery ||
        echo "osquery not installed, the agent retries it" >&2
    # the agent package is not signed itself; its checksum comes from the release
    zypper --non-interactive install --allow-unsigned-rpm --no-recommends "$pkg"
elif [ "$family" = arch ]; then
    # Arch, Manjaro: osquery is not packaged, the agent uses its native inventory
    pacman -U --noconfirm "$pkg"
elif [ "$family" = alpine ]; then
    # Alpine: no osquery either; the package is unsigned, its checksum comes from the release
    apk add --allow-untrusted "$pkg"
else
    # Void Linux: no osquery either. xbps installs only from repositories: a
    # local one in the private directory holds the package under its canonical
    # name; it needs no signature, the checksum comes from the release.
    # xbps refuses every install while xbps itself is outdated.
    xpkg="limdm-agent-$(printf '%s' "$ver" | tr -- - .)_1"
    cp "$pkg" "$tmp/$xpkg.$(xbps-uhelper arch).xbps"
    xbps-rindex -a "$tmp/$xpkg.$(xbps-uhelper arch).xbps"
    xbps-install -Syu xbps
    xbps-install -y -R "$tmp" "$xpkg"
fi
# one hint, and none on an enrolled device (the package only updated the agent)
if [ -n "$bundle" ]; then
    # deletes the bundle once enrolled, unless --keep-bundle
    limdm-agent enroll --bundle "$bundle" ${keep_bundle:+--keep-bundle} ||
        { echo "the agent is installed, but enrolling with $bundle failed (see above)" >&2; exit 1; }
elif [ -f /etc/limdm/device.pem ]; then
    echo "installed"
else
    echo "installed. enroll with: limdm-agent enroll --server URL --fingerprint FP --token-file FILE (or --token-file - to type it)"
fi
