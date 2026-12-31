# Contributing

Thanks for looking. This is a small, offline, zero-runtime-dependency
tool; please keep it that way.

- Build and test: `npm install`, then `npm test` (builds with strict
  TypeScript, then runs the explicit test file list).
- New parsers need unit tests, and malformed input must become a
  finding, never a silent skip.
- Environment values are never printed or stored. Variable names only.
- No exploit code, no running setuid binaries, no setting dangerous
  variables. Defensive evidence only.
- Run `npm run preflight` before opening a pull request.
