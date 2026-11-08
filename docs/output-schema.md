# JSON output (`--format json`)

Progress goes to stderr, so stdout is only the JSON. `schema_version` stays the same
when fields are added and goes up only when a field is renamed or removed.

```json
{
  "schema_version": 1,
  "tool": {"name": "pre-ship", "version": "0.1.0"},
  "repo": {"name": "orders-service", "branch": "feature/refund-api", "commit": "a1b2c3d…", "uncommitted_files": 3},
  "scope": {"mode": "all", "files": 412, "severity_floor": "Medium", "security_only": true},
  "scanners": [
    {"name": "semgrep", "version": "1.179.0", "status": "ok", "seconds": 38, "findings": 22, "warnings": ["12 files could not be fully parsed"]},
    {"name": "grype", "version": "0.119.0", "status": "ok", "seconds": 7, "findings": 15, "warnings": [], "database_built": "2026-10-12"},
    {"name": "hardcoded", "version": "built-in", "status": "ok", "seconds": 0, "findings": 9, "warnings": []}
  ],
  "complete": true,
  "summary": {"actions": 6, "findings": 23, "by_severity": {"Critical": 1, "High": 2, "Medium": 3},
              "hidden": {"below_floor": 14, "code_quality": 5, "excluded": 0}},
  "actions": [ ]
}
```

| Field | Meaning |
|---|---|
| `scanners[].status` | `ok`, `failed` or `missing`. `detail` carries the reason when it is not `ok`. |
| `complete` | `false` when a scanner failed; the exit code is then 2. |
| `scope.security_only` | `false` when `--all` was used. |
| `summary.hidden` | what the display filters hid: below the severity floor, code quality, excluded paths. |

## Actions

Every action has `id` (local to one run), `rank`, `kind`, `severity`, `title` and
`findings`. The rest depends on `kind`.

**`upgrade_dep`**

```json
{
  "kind": "upgrade_dep",
  "package": {"name": "urllib3", "ecosystem": "python", "installed": ["2.6.0"], "declared_in": ["poetry.lock"]},
  "upgrade": {
    "minimum": "2.7.0", "recommended": "2.8.0", "state": "verified",
    "checked": [
      {"version": "2.7.0", "verdict": "vulnerable", "advisories": ["GHSA-xxxx-xxxx-xxxx"], "count": 1, "severity": "High", "sources": ["grype", "osv"]},
      {"version": "2.8.0", "verdict": "clean", "lower_advisories": 0, "sources": ["grype", "osv"]}
    ],
    "apply": ["poetry update urllib3", "poetry show urllib3"]
  }
}
```

`upgrade.state` is one of:

| State | Meaning |
|---|---|
| `verified` | `recommended` is the lowest published version at or above `minimum` with no known vulnerability at the severity floor. |
| `none_clean` | no such version exists yet; `minimum` is still the lowest fix. |
| `not_verified` | the registry or advisories could not be checked, or the package is internal. |
| `not_applicable` | an ecosystem the registries don't cover (for example OS packages). |

Each `checked[].verdict` is `clean`, `vulnerable`, `yanked`, `deprecated` or
`incompatible` (the version needs a newer Python than the project's).

**`code_change`**: `rule` (`id`, `scanner`, `cwe`, `owasp`, `fix`) and `places`
(`file`, `line`). The built-in scanner `hardcoded` (version `built-in`) reports the rules
`email-in-source`, `url-in-source` and `url-with-credentials`. Findings from secret rules carry the location only.

**`rebase_image`**: OS packages from a container image; rebuild on a newer base image.

## `check --format json`

```json
{
  "scope": "the staged changes",
  "count": 2,
  "matches": [
    {"rule": "email-in-source", "value": "dev.team@yourcompany.com", "file": "config.py", "line": 1},
    {"rule": "url-in-source", "value": "https://api.yourcompany.com/v1", "file": "config.py", "line": 2}
  ]
}
```

`scope` is `the staged changes`, `the whole repository` or `the changes since <ref>`. `rule` is
`email-in-source`, `url-in-source` or `url-with-credentials` (its `value` is empty, so a password is
never printed). The exit code is 1 when `count` is above 0 (unless `--warn`), otherwise 0.

## `overrides --format json`

```json
{
  "repository": "/path/to/repo",
  "environment": {"PRE_SHIP_SKIP": "1"},
  "git_config_skip": {"scope": "local", "value": "true"},
  "hooks": {"pre-commit": "blocks a commit that adds a hardcoded email or URL"},
  "settings_changed_from_defaults": {"hardcoded.allow_domains": ["yourcompany.com"]},
  "allow_markers": [{"file": "a.py", "line": 1, "text": "E = ...  # pre-ship-allow"}],
  "scanner_markers": 3
}
```

`repository` is `null` outside a git repository, and then only `environment` and `git_config_skip`
are filled in. `scanner_markers` counts `nosec` and `nosemgrep` comments.

Each entry in `findings` has `fingerprint`, `scanner`, `severity`, `rule`, `file`,
`line`, `cve`, `aliases`, `package`, `installed` and `fixed_in`.
