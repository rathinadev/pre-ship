# Skipping and overriding pre-ship

You can always get past pre-ship, and a problem inside the tool never stops a commit, a push or
a release. This page lists every way to skip or override a check. To see what is in effect in the
repository you are in, run:

```bash
pre-ship overrides
```

## A problem in the tool never blocks you

A hook blocks only when the tool reports a real finding: a hardcoded email or URL in a commit, or
(with `install-hook --blocking`) a High or Critical action in a push. Anything else lets git carry
on, usually with a one-line message.

| What goes wrong | What happens |
|---|---|
| A bug or crash inside pre-ship | One line (`unexpected ...`), git carries on. `PRE_SHIP_DEBUG=1` shows the details. |
| A syntax or import error in the installed code | `could not start`, git carries on. |
| The installed files are damaged or the tool is killed | git carries on. |
| The tool hangs | After 60 seconds (commit check) or 600 seconds (push scan) it is stopped and git carries on. Change the limit with `PRE_SHIP_HOOK_TIMEOUT=<seconds>`. |
| A git app with a short PATH | The hook uses the Python it was installed with, so it still runs. |
| pre-ship was uninstalled or moved to another Python | `python not found`, git carries on. |
| A broken `.pre-ship.toml` | The message names the file, git carries on. |
| No network, or the scanners can't be installed | Reported, git carries on. A scan that can't complete exits 2, never 1. |

## Skip everything

| How | Use it for |
|---|---|
| `git commit --no-verify` or `git push --no-verify` | skipping the hooks once; this is standard git |
| `PRE_SHIP_SKIP=1 git commit ...` | skipping once; also skips `pre-ship scan` and `check` in scripts and CI |
| `git config pre-ship.skip true` | skipping in this clone; add `--global` for every clone |
| `pre-ship uninstall-hook` (`--pre-commit` for the commit hook) | removing the hook |

`PRE_SHIP_SKIP` set to nothing, `0`, `false`, `no` or `off` does not skip. A skip prints one line saying why, so it is
visible in the log.

## Hardcoded emails and URLs

| How | Scope |
|---|---|
| `pre-ship-allow` in a comment on the line (`#`, `//`, `/* */`, `<!-- -->`, `--`) | that line |
| `pre-ship-allow: email` or `pre-ship-allow: url` | one kind on that line |
| `pre-ship-allow-next-line` | the line below |
| `pre-ship-allow-file` in a file's first ten lines | the whole file |
| `allow_domains`, `allow_emails`, `allow_urls` under `[hardcoded]` in `.pre-ship.toml` | a domain, an address pattern or a URL pattern, repository-wide |
| `exclude` under `[hardcoded]` (folders, files, wildcards) | paths that are not checked |
| `pre-ship check --exclude PATTERN` | one run |
| `tests = true`, `comments = true`, `strict = true`, `emails = false`, `urls = false`, `scan = false` under `[hardcoded]` | switching parts of the check on or off |

JSON files can't hold comments: allow the address in `.pre-ship.toml`, exclude the file, or add a
value such as `"_note": "pre-ship-allow"` on the same line. Placeholder and reference addresses
(`example.com`, `localhost`, W3C and licence links, `github.com`, documentation sites) are allowed
without any setting.

## Findings from Semgrep and Bandit

Each scanner reads its own marker, so a comment for one does not silence the other:

| Marker | Silences |
|---|---|
| `# nosec` | Bandit on that line |
| `# nosemgrep` (or `# nosemgrep: rule-id`) | Semgrep on that line |
| both on one line | both |

Other ways to change what you see:

- `exclude = ["tests/", "*.json"]` in `.pre-ship.toml` hides results under those paths from the
  report. It is display only: the scanners still run, the summary counts what was hidden, and hidden
  results do not count towards `--fail-on`.
- `--severity high` (or `critical`, `medium`, `low`, `info`) sets the lowest severity shown, and
  `--all` also shows Low, Info and code-quality findings.

## Vulnerable dependencies

pre-ship has no per-advisory ignore. The options are:

- Upgrade to the version it recommends (`pre-ship show N` prints the command).
- Hide a whole lockfile with `exclude`. This hides every finding in that file, so use it sparingly.
- Record an accepted risk, with its reason, in your own tracker or risk register.

`pre-ship scan --no-verify` is **not** a skip: it only turns off the check of recommended versions
against PyPI and npm. It is separate from `git commit --no-verify`.

## What the hardcoded check covers

By default it reads every text file, including UTF-16 and BOM files, files up to 25 MB and whole long
lines. What it leaves out is listed here so nothing is a surprise:

| Left out by default | Why | Check it anyway |
|---|---|---|
| The lines of a merge being completed | they were checked on their own branches | `pre-ship check --all` |
| Symlinks | the target is checked where it lives; a link out of the repository is never read | |
| Images, archives, executables and other binary files; files over 25 MB | no text to read; `check --all` says how many it could not read | |
| `node_modules/`, `vendor/`, `dist/`, `build/`, `.venv/`, `.next/`, `coverage/` and `.map` files | third-party or generated | `--strict` |
| URLs in comments, docs, test files, package metadata, `.github/`, lockfiles, minified files and SVGs | mostly references or generated content; emails in all of them are still checked | `--strict` |
| `CODEOWNERS` emails, `git@host` addresses | not hardcoded values in code | `--strict` (CODEOWNERS) |

`pre-ship check --strict`, or `strict = true` under `[hardcoded]`, checks all of it: the only paths left
out are `.git/` and what you list in `exclude`.

## Scripts and CI

| Exit code | Meaning |
|---|---|
| `0` | completed; nothing reached `--fail-on` (the default never fails on findings) |
| `1` | something reached `--fail-on`, or `check` found a hardcoded email or URL |
| `2` | pre-ship could not complete: a tool problem, not a finding |

A pipeline that should never fail because of the tool can treat `2` as success, run `check --warn`
(always exit 0), or set `PRE_SHIP_SKIP=1`.

## Environment variables

| Variable | Effect |
|---|---|
| `PRE_SHIP_SKIP=1` | skip hooks, `scan` and `check` |
| `PRE_SHIP_HOOK_TIMEOUT=<seconds>` | how long a hook may run before it is stopped (default 60 for the commit check, 600 for the push scan; a value that is not a positive number is ignored; at most 3600) |
| `PRE_SHIP_DEBUG=1` | show the full details of an unexpected error |
| `PRE_SHIP_PYTHON=<path>` | the Python (3.11 to 3.13) used for the scanners' private environment |
| `PRE_SHIP_HOME=<folder>` | where the scanners and reports live (default `~/.pre-ship`) |
| `PRE_SHIP_BLOCKED_FILE` | set by the hooks themselves; do not set it |
| `PRE_SHIP_<SETTING>` | any setting from `.pre-ship.toml`, for example `PRE_SHIP_SEVERITY=high` or `PRE_SHIP_HARDCODED_ALLOW_DOMAINS=a.com,b.com` |
