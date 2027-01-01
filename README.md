# ITDoc · Agent

[ITDoc](https://wiki.itdoc.app) documents IT infrastructure in one place and keeps it in line
with reality. This repository is its **discovery, monitoring and integration agent**: a single
Go binary for Windows and Linux, also published as a container image
(`ghcr.io/itdocapp/agent`, amd64, arm64 and arm/v7). The API and the deployment files are in
[ITDocApp/backend](https://github.com/ITDocApp/backend).

## Features

- **Network discovery.** Scans the networks configured in ITDoc (ICMP ping, TCP ports, ARP
  table for MAC addresses), resolves names with reverse DNS and NetBIOS, and sends what it
  finds to **Discovered** for review ([discovery guide](https://wiki.itdoc.app/en/guide/discovery)).
- **Device details.** Reads serial number, model, firmware and ports over SNMP and SSH,
  following the collection templates defined in ITDoc; devices with their own credentials or
  added by hand are read directly at their address.
- **Monitoring.** Checks whether documented devices are online.
- **Configuration backups.** Saves the running configuration of Cisco, Aruba, MikroTik,
  FortiGate and OPNsense/pfSense devices, with secrets masked
  ([configuration backups](https://wiki.itdoc.app/en/guide/config-backups)).
- **Integrations.** Reads management systems through data-only templates (HTTP and SSH steps,
  JMESPath mapping): Proxmox VE, VMware vCenter, switches, Active Directory, Entra ID, Azure,
  Google Cloud and AWS. ITDoc keeps clusters, hosts, VMs, networks and people aligned
  ([integrations](https://wiki.itdoc.app/en/guide/integrations)).
- **Signed self-update.** Installs only releases signed with the project's Ed25519 key.

All configuration (networks, credentials, templates, integrations) is done in ITDoc under
**Data sources**; the agent polls it with ETags and gets a 304 when nothing changed.

## Install

In ITDoc, create a data source of type *Agent* and an API credential with the
**Network discovery and monitoring** permission (`discovery:write`). Binaries are attached to
every [release](https://github.com/ITDocApp/agent/releases).

**Windows service** (administrator prompt):

```
itdoc-agent.exe install -url https://itdoc.example.com/api/v1 -key -
```

**Linux (systemd):**

```
sudo ./itdoc-agent install -url https://itdoc.example.com/api/v1 -key -
```

With `-key -` the key is pasted when asked, so it stays out of the shell history (or use
`-key-file <path>`). The data folder (`C:\ProgramData\ITDoc Agent`, `/var/lib/itdoc-agent`)
is readable only by administrators; the agent refuses to start if it cannot protect it.

**Container:**

```
docker run -d --name itdoc-agent --network host --cap-add NET_RAW \
  -e ITDOC_SERVER_URL=https://itdoc.example.com/api/v1 -e ITDOC_API_KEY=itd_ak_... \
  -v itdoc-agent:/data ghcr.io/itdocapp/agent:0.1.0-alpha
```

`--network host` lets it see MAC addresses of local networks, `NET_RAW` allows ICMP ping. In
a container the agent does not update itself: pull the new image tag (`:latest` exists from
the first stable release; until then use the version tag).

Other commands: `status`, `start`, `stop`, `restart`, `uninstall`, `version`, `run` (foreground)
and `scan -network 192.168.1.0/24 -v` to test a scan without sending anything. The variables
`ITDOC_SERVER_URL`, `ITDOC_API_KEY`, `ITDOC_DATA_DIR`, `ITDOC_LOG_LEVEL` and `ITDOC_CA_BUNDLE`
(PEM of an internal CA) override `agent.json`.

## What it sees

- **MAC addresses** come from the ARP table, so only on segments where the agent has an
  interface (behind a router you see the router). Install one agent per site, or read the
  router's ARP table with an SNMP template.
- **Random MACs** of phones and tablets are recognised and handled by the network's policy.
- **Without ICMP rights** (administrator or `CAP_NET_RAW`) hosts are found through TCP ports
  only; the log says so.

## Security

- **Credentials** are encrypted in ITDoc and reach the agent sealed (libsodium sealed box) to
  its X25519 key, which stays in `agent.key`. Each credential can list the hosts it may be
  sent to; the agent sends the secret nowhere else.
- **Read only.** SSH runs only read commands (`show …`, `display …`, `get …`, `/… print`) and
  refuses shell metacharacters. Configuration backups use one fixed command per driver,
  written in the code. SSH integrations are **off by default** and can be turned on only on the
  host (`integration_ssh: "on"`); they run only commands an ITDoc administrator approved,
  optionally restricted further by `integration_ssh_commands` in `agent.json`.
- **Pinned trust.** SSH host keys are pinned on first connection; HTTPS accepts a certificate
  valid for the host or the single fingerprint an administrator accepted in ITDoc. There is no
  option to skip verification. Requests go only to the configured host and port, without
  proxies or redirects.
- **Signed updates.** An update is installed only if its Ed25519 signature (version, platform
  and SHA-256) matches the public key built into the binary.
- **Limits.** Responses up to 16 MB, 20,000 requests and 100,000 objects per read, 4 parallel
  requests, 20 minutes in total.

## Documentation

The guide is at **[wiki.itdoc.app](https://wiki.itdoc.app)**: see
[installing an agent](https://wiki.itdoc.app/en/guide/agent-installation), [discovery](https://wiki.itdoc.app/en/guide/discovery), [integrations](https://wiki.itdoc.app/en/guide/integrations),
[configuration backups](https://wiki.itdoc.app/en/guide/config-backups) and [installation](https://wiki.itdoc.app/en/guide/installation).

## Release

GitHub Actions (`.github/workflows/release.yml`) publish a release when a `vX.Y.Z` tag is
pushed: the `ghcr.io/itdocapp/agent` image, binaries for every platform with `SHA256SUMS`
and, when the `AGENT_RELEASE_KEY` secret is set, the signed `manifest.json`.

Once, for signed automatic updates:

1. create the signing key and keep it off every server:
   `go run ./cmd/itdoc-release keygen -out release.key`;
2. store `release.key` in the `AGENT_RELEASE_KEY` secret and the printed public key in the
   `AGENT_RELEASE_PUBLIC_KEY` variable;
3. on installations that want automatic updates, set
   `ITDOC_AGENT_RELEASE_MANIFEST_URL=https://github.com/ITDocApp/agent/releases/latest/download/manifest.json`.
   `releases/latest` skips pre-releases: during the alpha use
   `https://github.com/ITDocApp/agent/releases/download/<tag>/manifest.json`.

By hand: `make dist VERSION=1.2.0 RELEASE_PUBLIC_KEY=<public key>`, then
`make sign VERSION=1.2.0 BASE_URL=<binaries URL> KEY=release.key`. Run `make oui` before a
release to load the full IEEE vendor table into `internal/oui/oui.txt`.

## Develop

Go 1.26. Read [AGENTS.md](AGENTS.md) (rules, conventions, how to verify a change) and
[CONTRIBUTING.md](CONTRIBUTING.md). Before every commit: `scripts/check`.

| Package | Role |
|---|---|
| `cmd/itdoc-agent` | CLI and service |
| `cmd/itdoc-release` | signing key and manifest |
| `internal/config` | `agent.json` and environment variables |
| `internal/api` | client of the ITDoc `/agent/*` API |
| `internal/keys` | X25519 key pair, opening sealed credentials |
| `internal/secure` | protected data folder for the API key, private key and SSH known hosts |
| `internal/remote` | credentials opened from the configuration |
| `internal/scanner` | addresses to scan, ping/TCP, ARP table |
| `internal/resolve` | reverse DNS, NetBIOS |
| `internal/oui` | vendor from MAC, random MACs |
| `internal/collect` | SNMP, SSH, collection templates |
| `internal/backup` | configuration backups: cleanup, secret masking, scheduling |
| `internal/monitor` | online/offline of linked devices |
| `internal/directory` | LDAP / Active Directory reads for integrations |
| `internal/flow` | integration template engine: HTTP and SSH steps, JMESPath |
| `internal/tlsutil` | trusted authorities, verified or pinned TLS client |
| `internal/updater` | signature check, download, binary replacement |
| `internal/service` | Windows service / systemd unit |
| `internal/agent` | orchestration: registration, polling, scans, monitoring, updates |

## Repositories

| Repository | What it holds |
|---|---|
| [backend](https://github.com/ITDocApp/backend) | Laravel API, workers, MCP server, Docker Compose and Helm deployment |
| [frontend](https://github.com/ITDocApp/frontend) | Vue web app and Android app |
| [agent](https://github.com/ITDocApp/agent) | discovery, monitoring and integration agent (Go) |
| [wiki](https://github.com/ITDocApp/wiki) | the guide published at wiki.itdoc.app |

## License

ITDoc is free software: you can redistribute it and modify it under the terms of the GNU
Affero General Public License, version 3 (`AGPL-3.0-only`), in [LICENSE](LICENSE).
Contributions are welcome under the same license: see
[CONTRIBUTING.md](CONTRIBUTING.md).
