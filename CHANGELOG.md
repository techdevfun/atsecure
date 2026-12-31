# Changelog

## 0.1.0 - 2026-12-31

- First release. `inventory` and `check` for a root filesystem tree:
  glibc or musl evidence, CVE-2026-136270 patch-evidence search in
  package changelogs, locale presence, setuid/setgid inventory, and
  environment inheritance audit across sudoers, systemd, cron and PAM.
- Verdicts EXPOSED (exit 2), REVIEW (exit 1), CLEAR (exit 0), with
  policy allowlist expiry, baseline diff, receipt JSON and SARIF.
- `replay` synthetic rootfs cases, `explain`, `init`, `playbook`,
  stdio MCP server, and a composite GitHub Action.
