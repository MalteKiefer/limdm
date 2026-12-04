# Security policy

## Reporting a vulnerability

Report vulnerabilities privately, by e-mail to
[security@limdm.com](mailto:security@limdm.com) or through
[GitHub private vulnerability reporting](https://github.com/MalteKiefer/limdm/security/advisories/new).
Do not open a public issue, pull request or discussion for it.

Include the affected version (server, agent or both), a description of the issue, its
impact and steps to reproduce it. You will get an answer within five working days.

## Supported versions

| Version | Security fixes |
|---|---|
| 0.43.x | yes |
| older than 0.43 | no |

Only the latest release line receives security fixes.

## Release integrity

Every release asset (archives, `.deb`, `.rpm`, checksums, the agent install script) and the
server container image `ghcr.io/maltekiefer/limdm-server` carry a GitHub build provenance
attestation signed with Sigstore. Archives and packages come with an SPDX SBOM.

```sh
gh attestation verify limdm-agent_<version>_amd64.deb --repo MalteKiefer/limdm
gh attestation verify oci://ghcr.io/maltekiefer/limdm-server:<version> --repo MalteKiefer/limdm
```

Agent self updates are additionally signed with an Ed25519 release key: the release
workflow signs the `SHA256SUMS` file, and the public half is compiled into the agent. The
private key is a CI secret of the protected `release` environment (required reviewers, tag
ruleset), not an offline key: whoever can approve a release run can sign. The release
workflow fails when the key or the public key is missing. Agents refuse unsigned or wrongly
signed releases and downgrades; an agent built without a public key (for example a local
`make build`) refuses every self update.

## Security model

See [Security](https://docs.limdm.com/security/) for the trust model: mTLS with a pinned device CA,
signed commands, certificate rotation and revocation, OIDC with optional MFA for
administrators, four eyes approval, the keyed hash chained audit log, key rotation and HSM
support, and data minimisation. Key handling and the compromise procedure are in
[Keys](https://docs.limdm.com/installation/keys/).

## WireGuard hub

Optional (`LIMDM_WG_ENDPOINT`), on host installs (deb, rpm, tarball) with the drop in
/usr/share/limdm/limdm-server-wireguard.conf (`CAP_NET_ADMIN`, `AF_NETLINK`); the distroless
container has neither `ip`, `nft` nor the capability.

- What it protects: with the hub on, the agent API takes requests only through the tunnel
  interface (default `limdmhub0`); the only public LiMDM port of the agents is the UDP port of
  the hub. A peer address counts only for a connection that arrived at the hub address,
  read from the socket: `X-Forwarded-For` and PROXY headers never name a peer or the host. A
  device address works only with that device's client certificate (mTLS stays inside the
  tunnel), a bootstrap slot reaches only the enrollment routes and only with its own token,
  an admin peer only the console. The console stays public unless `LIMDM_WG_CONSOLE_ONLY=true`.
- nftables: the hub keeps its own table `inet limdm_wg` and touches no other. Input from the
  hub interface reaches only the agent port of the hub address (admin peers also the console
  ports); nothing is forwarded to or from it; the host opens no connection into the tunnel
  (output only established); no other interface may send pool addresses or reach the agent
  port. Every sync (once a minute and at each change) reloads the table atomically and checks
  interface, address, key and peers in the kernel. firewalld and ufw keep their own rules:
  allow the UDP port and the interface there (`firewall-cmd --zone=trusted --add-interface=limdmhub0`,
  `ufw allow in on limdmhub0`).
- Break glass: on the host, `limdm-server wg-admin add LOGIN` prints console access shown once,
  or an SSH port forward to the hub address (`ssh -L 8443:10.88.0.1:8443 host`, the console
  listener must listen there). Only connections to and from the hub address count as the host,
  a reverse proxy on loopback does not.
- Keys: devices and admin peers make or get their private key once (devices keep theirs, the
  server stores only public keys). The hub's private key is wg-hub.key in the CA directory:
  back it up with the CA (a change triggers a backup), give every instance the same file. It
  cannot be rotated by push: a lost or changed hub key means every device enrolls again.
- Rollout: turning the hub on cuts off every device without a tunnel at once, and so does
  turning it off or moving its pool or port (the server refuses to start then unless
  `LIMDM_WG_FORCE=true`). Release enrolled devices in the console while the agent port is still
  public, let them check in, switch the offline lock off for the change, then enable the hub
  and run the bundle installer. In a cluster enable it only once every instance runs this
  version; instances refuse settings that differ from the running ones.
