# Contributing to ITDoc

Thank you for helping. ITDoc is free software under the AGPL-3.0: every contribution is
published under the same license.

## Before you start

- Small fixes: open a pull request directly.
- New features or larger changes: open an issue first, so we agree on the shape before you
  write the code.
- Security problems: never in public, see [SECURITY.md](SECURITY.md).

## Working on the code

1. Read [AGENTS.md](AGENTS.md): architecture rules, conventions and the layout of the
   repository. The same rules apply to people and to AI agents.
2. Run `scripts/check` once to see that your Go toolchain works. To try the agent against a
   real ITDoc, start the backend development stack (see the backend's AGENTS.md).
3. Make the change with its tests, then run `scripts/check` until it passes.
4. Open a pull request against `main` and fill in the template.

## Contributing with an AI agent

Agents are welcome. `AGENTS.md` (and `CLAUDE.md`, which points to it) tells them how this
code is organised and how to check their work. You stay responsible for what you submit:

- read and understand every line before you open the pull request;
- run `scripts/check` yourself, do not trust a summary that says it passed;
- keep pull requests small and about one thing;
- say in the pull request which parts an agent wrote.

## Reviews

A maintainer reviews every pull request. We look at correctness, security, tests and
whether the change follows AGENTS.md. CI must be green before merging.

## Branches and releases

- Every change has a branch of its own (for example `fix/rack-view-scroll`, `feat/snmp-v3`,
  `docs/install-docker`) and reaches `main` through a pull request. Nobody pushes to `main`
  directly.
- CI runs on every push to every branch and on every pull request: checks and tests only,
  no image is built.
- A release is a tag `vX.Y.Z` on `main` (with a suffix, such as `-alpha` or `-rc.1`, for a
  pre-release), set only when CI is green on that commit. The release workflow runs the same
  checks again and builds the images and the release files only if they pass. Backend,
  frontend and agent always get the same tag.

## License of contributions

Contributions are welcome from everyone, with no agreement to sign. By opening a pull request you
agree that your contribution is released under the same license as the project, the GNU Affero
General Public License version 3 (`AGPL-3.0-only`). You keep the copyright of your work.
