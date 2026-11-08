# Changelog

## 0.1.0 (unreleased)

First public release.

- `pre-ship check` and a pre-commit hook that refuse a commit adding a hardcoded email address or URL
  (staged lines by default; `--all`, `--since REF`, `--strict`), with an allowlist, `pre-ship-allow` markers and
  `[hardcoded]` settings.
- `pre-ship scan` runs Semgrep, Bandit, Grype and the built-in check, groups the findings into actions, and
  shows a verified version to upgrade to for vulnerable dependencies (PyPI and npm, checked with Grype and OSV)
  with the commands for pip, pip-tools, poetry, uv, pipenv, npm, pnpm and yarn.
- Pre-push hook (report only, or blocking on High and Critical).
- Hooks fail open: a hook blocks only when pre-ship explicitly reports a finding. Crashes, hangs, a broken
  install and a missing Python let git carry on. `PRE_SHIP_SKIP` and `git config pre-ship.skip` skip the hooks;
  hooks have time limits (`PRE_SHIP_HOOK_TIMEOUT`).
- `pre-ship overrides` lists the ways to skip checks and which are in effect in a repository.
- Terminal, JSON and Markdown reports.
- Scanners installed on first use from a hash-pinned lock (Semgrep, Bandit) and a checksum-verified download (Grype).
