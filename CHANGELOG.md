# Changelog

## Unreleased

- Evidence-discipline hardening: scoped sudoers Defaults, line
  continuations and SETENV tags are audited; env_delete no longer
  subtracts from env_keep/env_check (with env_reset on, the default,
  those lists decide inheritance and env_delete is only a blacklist
  for the env_reset-off case); wildcard and value-pattern sudoers
  entries are matched instead of dropped; systemd drop-ins and
  EnvironmentFile contents are read
  (names only); configuration that exists but cannot be read, and
  directories the setuid walk cannot enter, are REVIEW findings
  instead of silent skips; EXPOSED requires complete changelog
  evidence (a non-empty changelog searched, none empty, unreadable
  or carrying a not-fixed mention in its own bullet); dpkg Status
  is respected and conflicting package/library glibc versions are a
  REVIEW finding; glibc below the affected range and weak musl
  name-only evidence are explicit findings; a policy allowlist can
  no longer suppress a critical EXPOSED finding; a scoped sudoers
  env_keep/env_check removal or replacement no longer clears
  entries kept for other scopes (an unscoped removal or
  replacement clears generic entries, but not command-scoped
  ones: sudo applies generic, host, user and runas Defaults in
  file order first and command Defaults in a second pass, per
  sudoers(5), so a variable kept by a Defaults!/path line in
  env_keep or env_check survives an unscoped removal or
  replacement wherever it appears, while a user, host or runas
  keep followed by an unscoped removal clears in file order),
  include directives apply at the position
  where they appear, a value-pattern entry is distinct from the
  plain name when entries are removed, and any !env_reset
  occurrence is flagged even when env_reset is re-enabled later in
  the same file, with no false parse error for flag toggles; and a
  removal or replacement in an @includedir file whose name sudo
  skips (contains "." or ends in "~", per sudoers(5)) no longer
  clears env_keep/env_check entries, while kept variables in such
  a file are still audited conservatively and an explicitly
  @include-d dotted file still removes normally.

## 0.1.0 - 2026-12-31

- First release. `inventory` and `check` for a root filesystem tree:
  glibc or musl evidence, CVE-2026-136270 patch-evidence search in
  package changelogs, locale presence, setuid/setgid inventory, and
  environment inheritance audit across sudoers, systemd, cron and PAM.
- Verdicts EXPOSED (exit 2), REVIEW (exit 1), CLEAR (exit 0), with
  policy allowlist expiry, baseline diff, receipt JSON and SARIF.
- `replay` synthetic rootfs cases, `explain`, `init`, `playbook`,
  stdio MCP server, and a composite GitHub Action.
