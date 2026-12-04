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
| 0.45.x | yes |
| older than 0.45 | no |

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
container has neither `ip`, `nft` nor the capability. Setup: [WireGuard server](https://docs.limdm.com/wireguard/server/).

- What it protects: with the hub on, the agent API takes requests only through the tunnel
  interface (default `limdmhub0`); the only public LiMDM port of the agents is the UDP port of
  the hub. A peer address counts only for a connection that arrived at the hub address,
  read from the socket: `X-Forwarded-For` and PROXY headers never name a peer or the host. A
  device address works only with that device's client certificate (mTLS stays inside the
  tunnel), a bootstrap slot reaches only the enrollment routes and only with its own token,
  an admin peer only the console. The console stays public unless `LIMDM_WG_CONSOLE_ONLY=true`;
  it knows no host exemption (a request from the hub address, e.g. a proxy upstream there,
  is outside the tunnel). Admin peers, recognised by the socket alone, skip the console's
  allowed and blocked networks whatever their role only with the opt in; without it the lists
  apply to them too (an allow list names the pool to let them in). The opt in needs the console listener
  reached directly through the tunnel: on the hub address or all addresses, no reverse proxy
  (`LIMDM_TRUSTED_PROXIES` is refused with it). The agent listener still lets the host reach
  it through the hub address (a server that manages itself; mTLS applies, TLS ends there), but
  never the enrollment routes, and logs the first such request: never point a proxy at the hub
  address. With the hub the agent listener reads no PROXY header, and PROXY sources or trusted
  proxies overlapping the pool are refused (start and Settings). The pool must lie in one RFC 1918 range and overlap
  no network of another host interface (refused at start).
- nftables: the hub keeps its own table `inet limdm_wg` and touches no other. Input from the
  hub interface reaches only the agent port of the hub address (admin peers also the console
  ports); nothing is forwarded to or from it; the host opens no connection into the tunnel
  (output only established); no other interface may send pool addresses or reach the agent
  port. Every sync (once a minute and at each change) reloads the table atomically and checks
  interface, address, key and peers in the kernel; every 10 seconds a missing table is loaded
  again. Revocations never fail open: a revoked peer stops counting at once and leaves the
  interface even when the link or filter step fails. The interface is never left open
  without a filter: when the table is gone and cannot be loaded, every peer is taken off the
  interface (the link stays) until a load succeeds. firewalld and ufw keep their own rules:
  open only the UDP port publicly and on the hub interface only the agent port (plus the
  console ports with `LIMDM_WG_CONSOLE_ONLY`), never a trusted zone or allow all for the
  interface, so the host firewall stays a second layer
  ([firewalld and ufw](https://docs.limdm.com/wireguard/troubleshooting/#firewalld-and-ufw)).
- Agent side: the tunnel `limdm0` is set up by the agent through the kernel module and marked
  unmanaged for NetworkManager (conf.d drop in), so NetworkManager and the desktop leave it
  alone by default; when another NetworkManager configuration or a runtime `nmcli` override
  manages `limdm0` anyway, the agent reports a device event. On every device with a tunnel
  `limdm0` sets the firewall mark `0x1092` and the rule `to <hub address> lookup main`
  (preference 43) keeps the hub address on `limdm0` ahead of other VPNs' tables; only the hub
  /32 is routed into `limdm0`, other traffic of the device keeps its routes. When the
  endpoint's route is a catch all route of a full tunnel VPN (OpenVPN `redirect-gateway` or
  `def1`, FortiClient, openfortivpn, openconnect and AnyConnect full tunnel, route based
  NetworkManager VPNs including NetworkManager WireGuard) and the endpoint is public, the rule
  `fwmark 0x1092 lookup 4242` (preference 42) sends the encrypted UDP through table 4242, one
  route to the endpoint via the physical uplink. Preferences 42 and 43, table 4242 and the
  mark are reserved on such devices. A VPN route that targets the endpoint specifically is
  respected, and when the bypass gets no handshake within 3 minutes the agent falls back to
  normal routing (device event). `"wg_bypass": false` in /etc/limdm/agent.json turns the
  bypass off on a device (rule 43 and the drop in stay). Policy based IPsec (strongSwan,
  libreswan xfrm policies) is not bypassed; a passthrough policy for UDP to the endpoint
  helps only without a virtual IP. Trade off: with the bypass the local network sees the hub
  endpoint and the timing of the tunnel, the content stays encrypted. A VPN kill switch that
  drops UDP outside its tunnel (Mullvad, for example) drops the bypassed packets: the agent
  falls back through the VPN, with an outage of a few minutes after each network change and
  every 24 hours, unless the kill switch has an exception for UDP to the address and port of
  `LIMDM_WG_ENDPOINT`. A kill switch made of routes may not stop the bypass. A removed rule,
  mark or drop in is restored at the next check and reported as a device event; the table
  4242 route is restored without an event. These are device events, not tamper audit
  entries: root on the device can suppress them. The rules carry `protocol kernel`, which
  systemd-networkd does not remove as foreign. The agent leaves
  `net.ipv4.conf.all.src_valid_mark=1` set after the tunnel is removed
  ([other VPNs](https://docs.limdm.com/wireguard/troubleshooting/#other-vpns)).
- Break glass: on the host (over SSH), `limdm-server wg-admin add LOGIN` prints console access
  shown once, for an enabled account in an enabled tenant.
- Keys: devices and admin peers make or get their private key once (devices keep theirs, the
  server stores only public keys). The hub's private key is wg-hub.key in the CA directory:
  back it up with the CA (a change triggers a backup), give every instance the same file. It
  cannot be rotated by push: a lost or changed hub key means every device enrolls again.
- Rollout: turning the hub on cuts off every device without a tunnel at once, and so does
  turning it off or moving its pool or port (the server refuses to start then unless
  `LIMDM_WG_FORCE=true`, which is refused where nothing needs it). Switch the offline lock off
  for the change, enable the hub, then run the bundle installer on the enrolled devices: the
  agent takes a bundle without a console release only when its CA fingerprint is the pinned
  /etc/limdm/ca.crt and the device has no tunnel yet; retire the old records afterwards. A
  used enrollment slot answers only the enrollment it made (same WireGuard and certificate
  public key) for 10 minutes. Slots of revoked tokens count toward the tenant quota during
  their quarantine; with several tenants and no `LIMDM_WG_TENANT_QUOTA` each holds at most
  1000 addresses. Under outbound deny the agent opens UDP to the bundle endpoint and TCP to the
  hub agent port only for the enrollment (/etc/limdm/enroll-egress.json), closed by its next
  firewall sync, at the latest after one hour. Agent 0.45 changes the routing of every device with a
  tunnel: raise the release hold and try it on one device per distribution and VPN client
  first ([Upgrades](https://docs.limdm.com/operations/upgrades/#agent-045)). In a cluster an instance with the hub refuses to start next to
  a live one without it, and one without the hub stops its agent API (503), with
  `console_only` also its console (403), once the hub is on; instances refuse settings that differ from the running ones.
