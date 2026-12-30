# Changelog

## 0.1.1

- Track executables in `~/.local/bin`, `~/bin` and `~/.cargo/bin`, where
  `curl | sh` installers, pipx and `cargo install` drop new commands.
  Default `scan` counts them instead of listing every binary. Snapshot
  format 5: take a new snapshot after upgrading.
- Add `startupdiff --version`.
- Shorter README with a demo and comparison; full coverage and limits
  moved to `docs/coverage.md`.
- PyPI-ready packaging metadata and a tag-triggered trusted-publishing
  workflow (not live until the PyPI pending publisher is configured; see
  `docs/releasing.md`).
- Realistic installer scenario tests: curl | sh, npm -g, AI agent
  session, clean install, large binaries.
- Quieter `scan`: verified unchanged package files no longer force exit 1,
  inert git hooks (`.sample`, non-executable) and `sudoers.d` names that
  sudo skips are ignored, empty hooks/permissions/`authorized_keys` and read-only
  sandbox mode grant nothing, "no crontab" and provably absent SSH homes
  are not unread gaps, connected UDP sockets are not listeners, log-read
  groups (`adm`, `systemd-journal`) are not access, settings key
  reordering is not a change, and macOS no longer prints a permanent
  ownership warning.
- Single-file `startupdiff.pyz` build (`tools/make_zipapp.py`) for
  GitHub releases, with `SHA256SUMS`.

## 0.1.0

- Scan startup and access settings on Linux and macOS without a baseline.
- Compare snapshots with `snapshot` and `diff`, or use `run` to check changes around a command.
- Group system files that match Linux package records in the default scan report.
- Export findings and skipped checks as JSON.
