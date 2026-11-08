# Using pre-ship

pre-ship checks a git repository before you commit and before you push. It runs Semgrep, Bandit and
Grype on the whole working tree, groups the findings into actions (one per rule or package) with the
lowest safe version to upgrade to, and has a built-in check that stops hardcoded email addresses and
URLs from being committed. It runs on your machine: nothing is uploaded and no account or API key is
needed.

**On this page:** [Install](#install) · [Use](#use) · [Options](#options) · [Pre-push hook](#pre-push-hook) ·
[Pre-commit hook and the hardcoded email/URL check](#pre-commit-hook-hardcoded-emails-and-urls) ·
[Skipping and overriding](overrides.md) · [Keeping up to date](#keeping-up-to-date) ·
[Configuration](#configuration) · [Troubleshooting](#troubleshooting)

## Requirements

- macOS or Linux (x86-64 or arm64)
- Python 3.11 or newer to install pre-ship, and a Python between 3.11 and 3.13 for the scanners'
  private environment (pre-ship finds one on its own; `PRE_SHIP_PYTHON=/path/to/python3.12` picks one)
- git
- network access on the first run, to install the scanners

## Install

```bash
pipx install pre-ship
pre-ship version
```

`pip install pre-ship` works too. The first scan installs Semgrep, Bandit and Grype into `~/.pre-ship`
(a minute or two) from a hash-pinned list; after that a scan takes seconds to a few minutes.
`pre-ship setup` does only the install.

In each repository, install the hooks you want. Both are optional and independent:

```bash
pre-ship install-hook --pre-commit   # blocks a commit that adds a hardcoded email or URL
pre-ship install-hook                # reports on every push
```

## Use

Run it from inside a git repository, or give it the path of one. It always scans the
whole repository, even when you start in a subfolder.

```bash
pre-ship                      # scan the repository you are in
pre-ship /path/to/repo        # scan another repository (also: pre-ship scan /path/to/repo)
pre-ship show 3               # action 3 in full, with the commands to apply it
pre-ship show 3 /path/to/repo # the same for a repository you are not in
pre-ship --all --details      # everything, every action expanded
pre-ship --format markdown    # a table to paste into a pull request
pre-ship --format json --output report.json
pre-ship check                # hardcoded emails and URLs in what you staged (see the pre-commit hook below)
pre-ship install-hook --pre-commit   # block commits that add one
pre-ship overrides            # the ways to skip checks, and which are in effect here
```

The path can come before or after the command, and `pre-ship /path/to/repo show 3` works
too. `show` reads the report saved by the last scan of that repository; outside a
repository and without a path it shows the last scan you ran and says which repository
that was.

For a dependency action it shows a recommended version, checked against PyPI or npm,
Grype and OSV, and the commands for the package manager that owns the lockfile. Run
them, then run `pre-ship` again; the action should be gone.

Exit codes: `0` completed, `1` an action reached `--fail-on` (or `check` found something), `2` the
scan could not be completed. The default never fails on findings. See
[overrides.md](overrides.md) for scripts and CI.

## Options

`pre-ship scan` (the default command):

| Option | What it does |
|---|---|
| `--severity LEVEL` | lowest severity to show: critical, high, medium (default), low, info |
| `--all` | also show Low and Info findings and code-quality findings |
| `--details` | print every action in full |
| `--no-color` | plain output |
| `--format table\|json\|markdown` | the report format (default table); JSON is described in [output-schema.md](output-schema.md) |
| `--output FILE` | write the report to FILE instead of the terminal |
| `--out DIR` | also keep the raw scanner output in DIR |
| `--quiet` | print only the summary line |
| `--verify` / `--no-verify` | check recommended versions against PyPI and npm (on by default, off in the hook); this is not a skip |
| `--refresh` | ignore the 24-hour cache of registry data |
| `--hashes` | print file hashes for the recommended versions |
| `--fail-on LEVEL` | exit 1 if any action is at or above LEVEL (default: never) |

`pre-ship show N [PATH]` takes `--no-color` and `--hashes`. `pre-ship check` has its own options,
described under the pre-commit hook below.

## Pre-push hook

```bash
pre-ship install-hook              # report only, the push always continues
pre-ship install-hook --blocking   # stops the push on a High or Critical action
pre-ship uninstall-hook
pre-ship install-hook /path/to/repo   # the hook commands also take a repository path
```

A problem in pre-ship never blocks a push (see [overrides.md](overrides.md)): a crash, a missing
Python, scanners that can't be installed or a scan that takes longer than 10 minutes lets the push
carry on, with a one-line message. With `--blocking` only a real High or Critical action stops it.
`git push --no-verify` skips the hook once. It does not overwrite a hook it did not create.

## Pre-commit hook: hardcoded emails and URLs

`pre-ship check` looks for email addresses and URLs written into the code, so new ones
don't get committed. It is built in (no scanner to install) and fast: by default it reads only
the lines added in the staged changes, about a fifth of a second for a normal commit.

```bash
pre-ship install-hook --pre-commit          # blocks a commit that adds a hardcoded email or URL
pre-ship install-hook --pre-commit --warn   # reports it but never blocks
pre-ship uninstall-hook --pre-commit
git commit --no-verify                         # skip the check once
```

The pre-commit and pre-push hooks are independent; install either or both. Every way to skip or
override them is in [overrides.md](overrides.md), and `pre-ship overrides` shows what is in effect. A hook remembers the
Python it was installed with, so git apps with a short PATH (VS Code, GitHub Desktop) still
run it. Reinstall the hook after you reinstall pre-ship or move it to a different Python.

You can also run the check yourself, or in CI:

```bash
pre-ship check                    # the staged changes (what the hook runs)
pre-ship check --all              # every file in the repository
pre-ship check --since origin/main  # only what a branch or pull request changed
pre-ship check --all --format json
pre-ship check --all --warn       # list them, exit 0
pre-ship check --all --strict     # leave nothing out (docs, comments, tests, lockfiles, vendored folders)
pre-ship check --staged           # the default, written out
pre-ship check --all --exclude tests/ --exclude "*.json"   # skip paths for one run
```

It exits 1 when it finds something and 0 when clean. A full `pre-ship scan` also runs it on the
whole repository and groups the results into two actions, "Hardcoded email address in code" and
"Hardcoded URL in code" (Medium; a URL with a password in it is High).

**What it ignores by default.** Emails and URLs at placeholder or reference addresses are not
reported: `example.com`, `test.com`, `*.test`, `localhost` and loopback addresses, W3C and schema
namespaces, licence links, `github.com`, common documentation sites and Google Fonts. URLs are
not checked in comment lines, documentation files (`.md`, `.rst`, `.txt`), test files, package
metadata (`package.json`, `pyproject.toml`), `.github/`, lockfiles, minified files or SVGs; emails
in all of those are still checked. `CODEOWNERS` emails, `git@host` addresses and
`*@users.noreply.github.com` are ignored. Vendored and generated folders (`node_modules/`, `dist/`,
`build/`, `.venv/`), images, archives and other binary files are skipped. The full list, and
`--strict` to check everything, is in [overrides.md](overrides.md).

**Allowing one on purpose.**
- On the line, or the line before it: `pre-ship-allow` in a comment, in any comment style (`#`, `//`,
  `/* */`, `<!-- -->`, `--`): for example `# pre-ship-allow`, `// pre-ship-allow: url` or
  `# pre-ship-allow-next-line`. With `: email` or `: url` only that kind is allowed.
- JSON and other files that cannot hold comments: allow the address in `.pre-ship.toml` (`allow_emails = ["security@yourcompany.com", "*@noreply.yourcompany.com"]`), exclude the file, or add a value such as `"_note": "pre-ship-allow"` on the same line.
- For a whole file: put `pre-ship-allow-file` in a comment in its first ten lines.
- For a one-off run: `pre-ship check --all --exclude tests/ --exclude "*.json"`.
- For a whole domain, address, folder or file pattern, in `.pre-ship.toml` (reviewed like any other change):

```toml
[hardcoded]
allow_domains = ["yourcompany.com", ".corp.internal"]   # emails and URLs on these domains and their subdomains
allow_emails = ["security@yourcompany.com", "*@noreply.yourcompany.com"]
allow_urls = ["https://github.com/yourorg/*"]
exclude = ["tests/fixtures/", "bankconfig/configuration_files/", "*.json", "src/seed.py"]   # not checked
comments = false                                   # true also checks URLs in comments and docs
tests = false                                      # true also checks URLs in test files
strict = false                                     # true checks everything: docs, comments, tests, lockfiles, vendored folders
emails = true                                      # false turns the email check off
urls = true                                        # false turns the URL check off
scan = true                                        # false leaves the check out of a full scan
```

## Keeping up to date

| What | How |
|---|---|
| Vulnerability database and rules | Refreshed automatically at the start of every run. |
| PyPI and npm package data | Fetched when an upgrade is checked and cached for 24 hours. `--refresh` looks again. |
| pre-ship and the scanners | `pre-ship upgrade` checks PyPI and shows the command to install a newer release (`pipx upgrade pre-ship` or `pip install --upgrade pre-ship`). The next run reinstalls the scanners if the new release changed their versions. |

What changed in each version is in [CHANGELOG.md](../CHANGELOG.md).

## What it installs and where

Everything lives in `~/.pre-ship` (or `PRE_SHIP_HOME`): the Python environment with Semgrep and Bandit
(`venv/`), Grype (`bin/`) and its database (`grype-db/`), the last report, and the 24-hour registry
cache. The repository is only read. To remove it all: `pipx uninstall pre-ship` and delete `~/.pre-ship`.

## Configuration

Optional `.pre-ship.toml` in the repository root and `~/.config/pre-ship/config.toml`.
Precedence: defaults, user config, repository config, environment, flags. Unknown keys
produce a warning. The top-level settings and `[registry]` never change what Semgrep, Bandit and Grype
scan; `severity` and `exclude` only change what is shown. The `[hardcoded]` settings (above) change
what the built-in email and URL check reports.

```toml
severity = "medium"              # display floor only
exclude = ["tests/", "**/migrations/"]   # hides results under these paths from the display
fail_on = ""                     # "" = report only

[registry]
verify = "auto"                  # auto: manual runs yes, hook no; or "always" / "never"
index_url = "https://pypi.org/simple"
npm_registry = "https://registry.npmjs.org"
internal_packages = ["yourorg-*", "@yourorg/*"]   # never looked up
second_opinion = "osv"           # or "none"
min_release_age_days = 7

```

## Network access

| Host | Used for |
|---|---|
| pypi.org (or `PIP_INDEX_URL`) | installing pre-ship and the scanners, package versions, `upgrade` |
| github.com | downloading Grype on setup |
| semgrep.dev | Semgrep rules, every run |
| grype.anchore.io | Grype database, every run |
| registry.npmjs.org (or your mirror) | package versions |
| api.osv.dev | advisories for candidate versions |

Proxy variables (`HTTPS_PROXY` and the like) are honoured by every step.

## Troubleshooting

| What you see | Cause and fix |
|---|---|
| `pre-ship: command not found` after installing | The folder pipx installs commands into isn't on your `PATH`. Run `pipx ensurepath` and open a new terminal. |
| `installing the scanners needs Python 3.11 to 3.13 and none was found` | Install one, for example `brew install python@3.12`, or set `PRE_SHIP_PYTHON=/path/to/python3.12`. pre-ship itself runs on any Python from 3.11, but the scanners' private environment needs 3.11 to 3.13. |
| The first run can't install the scanners | It needs pypi.org and github.com (and your proxy settings if you use one). Fix the network, then run `pre-ship setup --repair`. In a hook, a failed setup is reported and the push still goes through. |
| `invalid choice: '...'` | The first word is not a command or an existing folder. Check the spelling and the path; the commands are scan, show, check, overrides, install-hook, uninstall-hook, setup, upgrade and version. |
| `couldn't set up the scanners in ... Set PRE_SHIP_HOME` | The folder for the scanners (`~/.pre-ship` by default) can't be written. Point `PRE_SHIP_HOME` at a folder you own. |
| `semgrep FAILED exit 2` | Semgrep couldn't download its rules from semgrep.dev. Check your network or proxy and run again. The result is marked incomplete and the exit code is 2. |
| `unexpected ...Error` | A bug or an odd machine setup. Run again with `PRE_SHIP_DEBUG=1` to see the details and send them to the security team. |
| A commit is refused with "hardcoded values in the staged changes" | The commit adds an email or URL that is not on the allowlist. Move it to configuration or an environment variable, add `pre-ship-allow` in a comment on that line, or allow its domain in `.pre-ship.toml`. `git commit --no-verify` skips the check once. |
| `skipped because PRE_SHIP_SKIP is set` / `... pre-ship.skip is true` | A skip switch is on. Unset the variable or run `git config --unset pre-ship.skip`; `pre-ship overrides` shows what is set. |
| `took longer than N seconds; skipping the check` | The hook hit its time limit (60 s for the commit check, 600 s for the push scan) and let git carry on. Raise it with `PRE_SHIP_HOOK_TIMEOUT=<seconds>`. |
| `python not found at ... (was pre-ship uninstalled?)` or `could not start the check` | pre-ship was uninstalled or moved to another Python. The check was skipped and git carried on. Reinstall the hook with `pre-ship install-hook` once pre-ship is installed again. |
| `'.' isn't inside a git repository` | You ran a scan from a folder that is not in a repository. Go into one, or pass its path: `pre-ship scan /path/to/repo`. |


## Notes

- Git worktrees work.
- Scanners run directly on your machine with your permissions; they only read the repository.
- Windows is not supported yet.
