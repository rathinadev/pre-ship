# Contributing

Thanks for helping. The short version:

```bash
git clone https://github.com/rathinadev/pre-ship && cd pre-ship
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
pre-ship --help
```

- pre-ship has no runtime dependencies. Please keep it that way; the only code it ships from elsewhere is the
  vendored `packaging` library (see `NOTICE`).
- Anything that downloads or installs code must be pinned by hash (the scanner lock, the Grype checksums, the
  GitHub Actions SHAs) and checked before it is added.
- A hook must never block because of a problem in pre-ship itself. Only an explicit finding may exit 1 through the
  blocked-file signal in `hook.py`.
- When you add or change a command, option, setting or environment variable, update `README.md`, `docs/usage.md`,
  `docs/overrides.md` if it is a way to skip something, `docs/output-schema.md` for JSON, the `--help` text and
  `CHANGELOG.md` in the same pull request.
- Keep commit messages short and in the imperative.
