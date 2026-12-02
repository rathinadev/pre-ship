# pre-ship

Stop hardcoded emails, URLs and known vulnerabilities before they ship. One tool for the commit and the push,
running Semgrep, Bandit and Grype and giving you one short list of what to fix.

```text
$ pre-ship
pre-ship 0.1.0   myapp · main · 96be12e
  semgrep   1.179.0   ok     7s     1 findings
  bandit    1.9.4     ok     0s     3 findings
  grype     0.119.0   ok     3s     5 findings
  hardcoded built-in  ok     0s     0 findings

2 actions to fix (6 findings):  1 High · 1 Medium

  #  SEVERITY  WHAT TO DO                                 WHERE
  1  HIGH      Upgrade requests to 2.33.0                 requirements.txt
              5 vulnerabilities: GHSA-x84v-xcm2-53pg, GHSA-j8r2-6x86-q33q +3 more · verified
  2  MEDIUM    Detected MD5 hash algorithm which is ...   app.py:2
              insecure-hash-algorithm-md5 · CWE-327
```

**Why pre-ship**

- **One list, not three reports.** Findings from every scanner are grouped into actions, one per rule or package.
- **A fix you can paste.** For a vulnerable dependency it shows the lowest version with no known vulnerability,
  checked against PyPI, npm, Grype and OSV, and the install command for pip, uv, poetry, npm, pnpm or yarn.
- **Checks what scanners don't.** Hardcoded emails and URLs (real addresses, customer data, environment
  endpoints) are checked on the lines you add, in about a fifth of a second.
- **Never in your way.** A crash, hang or broken install lets git carry on, and every check can be skipped.

pre-ship is a command-line tool and a pair of git hooks:

- **Pre-commit:** refuses a commit that adds a hardcoded email address or URL, so real addresses,
  customer data and environment endpoints stay out of your code. It only looks at the lines you add, so it is fast
  (about a fifth of a second) and old code never blocks you.
- **Pre-push / scan:** runs [Semgrep](https://semgrep.dev), [Bandit](https://github.com/PyCQA/bandit) and
  [Grype](https://github.com/anchore/grype) on the whole working tree and groups the findings into a short list of
  actions, one per rule or package. For a vulnerable dependency it shows the lowest version with no known
  vulnerability, checked against PyPI, npm, Grype and OSV, and the command to install it.

It runs on your machine. Nothing is uploaded and no account or API key is needed. The scanners are installed on
the first run from a hash-pinned list, into their own environment.

A problem in pre-ship never blocks a commit or a push: crashes, hangs and a broken install let git carry on, and
every check can be skipped. See [Skipping and overriding](https://github.com/rathinadev/pre-ship/blob/main/docs/overrides.md).

## Install

```bash
pipx install pre-ship      # or: pip install pre-ship
```

Requires Python 3.11 or newer, git, and macOS or Linux (x86-64 or arm64).

## Quick start

```bash
cd your-repo
pre-ship                          # scan the repository and show what to fix
pre-ship show 3                   # action 3 in full, with the commands to apply it
pre-ship install-hook --pre-commit   # block commits that add a hardcoded email or URL
pre-ship install-hook                # report on every push
pre-ship overrides                # the ways to skip checks, and which are in effect here
```

## Commands

| Command | What it does |
|---|---|
| `scan [PATH]` | scan this repository, or the one at PATH, and show the actions (the default) |
| `show N [PATH]` | show one action from the last scan in full, with the commands to apply it |
| `check [PATH]` | look for hardcoded emails and URLs in the staged changes (or `--all`, `--since REF`) |
| `overrides [PATH]` | list the ways to skip or override checks and which are in effect here |
| `install-hook` / `uninstall-hook` `[PATH]` | run pre-ship before every git push, or with `--pre-commit` check every commit; or remove the hook |
| `setup` | install or repair Semgrep, Bandit and Grype |
| `upgrade` | check PyPI for a newer release and show how to install it |
| `version` | show the version, the scanners and the vulnerability database |

## Documentation

- [Using pre-ship](https://github.com/rathinadev/pre-ship/blob/main/docs/usage.md): install, options, hooks, configuration, troubleshooting
- [Skipping and overriding](https://github.com/rathinadev/pre-ship/blob/main/docs/overrides.md): every way to skip or override a check
- [JSON output](https://github.com/rathinadev/pre-ship/blob/main/docs/output-schema.md)
- [Releasing](https://github.com/rathinadev/pre-ship/blob/main/docs/releasing.md) · [Changelog](https://github.com/rathinadev/pre-ship/blob/main/CHANGELOG.md)

## License

Apache-2.0. See [LICENSE](https://github.com/rathinadev/pre-ship/blob/main/LICENSE) and
[NOTICE](https://github.com/rathinadev/pre-ship/blob/main/NOTICE).
