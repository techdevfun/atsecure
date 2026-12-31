# Examples

Two synthetic, format-faithful rootfs data trees. They are data files
only: git cannot store setuid mode bits, so the setuid fixtures live in
`atsecure replay` and in the test suite, which generate them in temp
directories.

- `patched/` - glibc 2.36 with changelog evidence for CVE-2026-136270.
  `atsecure check --root examples/patched` returns CLEAR (exit 0).
- `env-keep/` - the same patched tree, plus a sudoers file that keeps
  OUTPUT_CHARSET and LD_PRELOAD. The check returns REVIEW (exit 1)
  naming both variables.
- `policy.example.json` - an allowlist entry with owner, rationale and
  expiry. Expired or incomplete entries suppress nothing and become
  REVIEW findings. Policy can suppress REVIEW findings only; it can
  never suppress a critical EXPOSED finding.
