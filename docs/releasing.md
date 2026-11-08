# Releasing pre-ship

Releases are published to PyPI from GitHub Actions with trusted publishing: there is no PyPI token to store or
rotate. Every action in the workflows is pinned to a full commit SHA.

## One-time setup

1. On PyPI (and TestPyPI), add a **pending publisher** for the project `pre-ship`: owner `rathinadev`,
   repository `pre-ship`, workflow `release.yml`, environment `pypi` (and `testpypi`).
2. In the GitHub repository settings, create the environments `pypi` and `testpypi`, and add a required reviewer
   to `pypi` so a release needs one click of approval.
3. Turn on two-factor authentication on the PyPI account.

## Release checklist

1. Set `__version__` in `src/pre_ship/__init__.py` and move the `CHANGELOG.md` entry from "unreleased" to the
   version and date.
2. Merge the pull request. `ci.yml` builds the package, installs it into a clean environment, smoke-tests it and
   checks the pinned scanner packages for known vulnerabilities.
3. Optional dry run: start the **release** workflow by hand (workflow dispatch). It publishes to TestPyPI.
4. Tag and push:

   ```bash
   git tag vX.Y.Z <commit>
   git push origin vX.Y.Z
   ```

5. The workflow checks the tag against `__version__`, builds the wheel and sdist, publishes to PyPI after the
   `pypi` environment is approved, and creates the GitHub release with the changelog section as its notes.
6. Check it: `pipx install pre-ship==X.Y.Z && pre-ship version`.

A tag that published nothing may be deleted. A tag that published is never moved; fix forward with the next patch
version. Version numbers: patch for fixes and scanner bumps, minor for new options, fields or commands, major for
removed options or a JSON or exit-code break.

## Documentation checklist

When a release adds or changes a command, option, setting or environment variable, update in the same pull request:
the table in `README.md`, `docs/usage.md`, `docs/overrides.md` if it is a way to skip or override something,
`docs/output-schema.md` for JSON output, the `--help` text, and `CHANGELOG.md`. The README is what PyPI shows, and it
only changes when a new version is published.

## Updating a scanner

| Event | What to do |
|---|---|
| New Semgrep or Bandit | Read the release notes. Edit `scanners.in`, regenerate the lock and check the result (below). Update `src/pre_ship/data/scanners.toml`. |
| New Grype | Verify the release (publisher, the published checksums, the GitHub digest). Record the SHA-256 of the four archives (`darwin_amd64`, `darwin_arm64`, `linux_amd64`, `linux_arm64`) in `scanners.toml`. |
| A scanner changes its output and a parser stops reading it | Patch the parser and release a patch version. Until then users see "couldn't read <scanner> output" and exit 2. |
| A released version is bad | Release a fixed patch version and yank the bad one on PyPI. |
| New vulnerability data, rules or package versions | Nothing; they arrive at scan time. |

Users pick up a changed scanner version on their next run after upgrading: the installed set is stamped with a hash of
the lock and the pins, and a mismatch reinstalls it.

### Regenerating the scanner lock

```bash
uv pip compile scanners.in --universal --python-version 3.12 --generate-hashes \
  --no-header --no-annotate -o src/pre_ship/data/scanners.lock
```

Then check every pinned package the way pre-ship checks a candidate upgrade: scan the package list with Grype and OSV
and read the result before committing. A pinned version that pulls a vulnerable transitive dependency is a reason to
pick another version.
