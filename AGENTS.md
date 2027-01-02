# AGENTS.md: ITDoc agent

Instructions for AI coding agents (Claude Code, Codex, Copilot, Cursor and others) and for
people who contribute to this repository. Read it before you change anything.

The ITDoc agent is one Go binary (Windows service, systemd unit or container) that runs
inside a customer network. It reads its configuration from the ITDoc API, scans the
configured networks (ICMP, TCP, ARP, reverse DNS, NetBIOS), reads devices with SNMP and SSH
following collection templates, reads management systems (vCenter, Proxmox, cloud
directories) through integration templates, monitors linked devices and reports everything
to ITDoc. It updates itself only with signed releases.

| Repository | What it holds |
|---|---|
| [ITDocApp/backend](https://github.com/ITDocApp/backend) | Laravel API: the `/api/v1/agent/*` endpoints this agent calls |
| [ITDocApp/frontend](https://github.com/ITDocApp/frontend) | Web and Android app |
| [ITDocApp/wiki](https://github.com/ITDocApp/wiki) | User guide, https://wiki.itdoc.app |

## Verify every change

```sh
scripts/check                        # gofmt, go vet, all tests (with -race when cgo works): what CI runs
scripts/check --fix                  # format first
scripts/check ./internal/collect/... # only some packages
make dist                            # binaries for every platform in dist/
```

A change is done when `scripts/check` passes on your machine and new behaviour has tests.
CI runs the checks on Linux and Windows and builds every binary and the image.

## Architecture

| Package | Role |
|---|---|
| `cmd/itdoc-agent` | CLI and service entry point |
| `cmd/itdoc-release` | release signing key and signed manifest |
| `internal/config` | `agent.json` and environment variables |
| `internal/api` | client of the ITDoc agent API |
| `internal/keys` | X25519 key pair; opens the credentials ITDoc seals for this agent |
| `internal/remote` | credentials opened from the configuration |
| `internal/scanner` | addresses to scan, ping/TCP, ARP table |
| `internal/resolve` | reverse DNS, NetBIOS |
| `internal/oui` | vendor from MAC address (`make oui` refreshes the table) |
| `internal/collect` | SNMP, SSH, collection templates, interfaces |
| `internal/backup` | configuration backups: cleaning, masking secrets, schedule |
| `internal/monitor` | online/offline of linked devices |
| `internal/updater` | signature check, download, binary replacement |
| `internal/service` | Windows service / systemd unit |
| `internal/agent` | orchestration: registration, polling, scans, monitoring, updates |

- **ITDoc decides, the agent executes.** Networks, credentials, templates and schedules come
  from the API (polled with ETag). Never add local configuration that ITDoc should own.
- **Standard library first.** Add a dependency only when the standard library cannot do it
  reasonably, and say why in the pull request.
- Everything must build with `CGO_ENABLED=0` for every platform in the `Makefile`.
- Platform specific code goes in files with build tags (`_windows.go`, `_linux.go`), with
  the same behaviour tested on both where possible.

## Security

The agent runs inside networks with credentials to their devices: treat it as a privileged
component.

- Credentials arrive sealed for this agent's X25519 key and are opened only in memory.
  Never log them, never write them to disk, never send them back to the API.
- SSH runs only the commands that ITDoc approved for the template (approved command list):
  never build a command from device output or from unapproved template text.
- Configuration backups go through the masking in `internal/backup` before they leave the
  agent.
- Every TLS connection is verified: a valid chain (an extra CA can be configured) or, for
  the systems ITDoc reads, the certificate fingerprint pinned in ITDoc (`internal/tlsutil`).
  Never add an option that skips verification.
- Self-update accepts only binaries listed in a manifest signed with the release key built
  into the binary (`internal/updater`). Keep that check intact.
- Report vulnerabilities privately (see `SECURITY.md`).

## Conventions

- Go version from `go.mod`; `gofmt` formatting; `go vet` clean.
- Table-driven tests next to the code (`*_test.go`); network access in tests goes through
  local listeners or fakes, never the internet.
- Code, comments, logs and commit messages are in English. Log lines are for
  administrators: say what happened and what to check.
- Keep the agent API compatible: agents of older versions still talk to newer ITDoc
  servers, and newer agents must cope with fields an older server does not send.

## Branches and releases

- Work on a branch of its own for each change, never on `main`, and open a pull request.
- Do not create or move release tags: a maintainer tags `main` when CI is green on that
  commit, with the same tag on backend, frontend and agent.
- CI never builds images; only the release workflow does, for a tag, after the checks pass.
  Keep it that way when you change `.github/workflows/`.

## What not to do

- Do not add telemetry or calls to any host other than the configured ITDoc server and the
  devices and systems ITDoc asks to read.
- Do not commit `release.key`, `agent.json`, API keys or captures of real networks.
- Do not weaken a test to make it pass.
