# atsecure

Prove the glibc CVE-2026-136270 patch actually landed on a machine or image, instead of assuming the update took. atsecure reads a root filesystem tree offline, inventories the setuid surface and environment inheritance that make the bug reachable, and returns a gate verdict with a receipt you can attach to the change record.

![atsecure demo: replay EXPOSED, patched CLEAR, env_keep REVIEW](demo/atsecure-demo.gif)

The demo above is rendered from real CLI output in [demo/transcript.txt](demo/transcript.txt): a vulnerable synthetic tree verdicts EXPOSED, the same tree with changelog patch evidence verdicts CLEAR, and a patched tree whose sudoers keeps OUTPUT_CHARSET and LD_PRELOAD verdicts REVIEW.

## Why this exists

Advisory GLIBC-SA-2026-0033, published 8 December 2026 at CVSS 7.8, covers CVE-2026-136270: OUTPUT_CHARSET was not sanitized for AT_SECURE (setuid/setgid) programs in glibc 2.2 through 2.44. The upstream fix lands in glibc 2.45, with distribution backports available since 8 December 2026. Wakefield published its analysis on 29 December 2026 showing local root in lab tests, under conditions that include a local account, a reachable setuid program, translation data, and changes made in 2020. No exploitation in the wild was reported in the sources checked on 2026-12-31.

A scanner that matches package versions against a CVE database tells you a fix exists. It does not tell you whether this rootfs took it, which setuid binaries make it reachable, or what environment your privileged services inherit. atsecure answers those three questions from the tree itself, with no network and no database to keep fresh.

atsecure is defensive evidence tooling. It never runs setuid binaries, never sets OUTPUT_CHARSET or any other dangerous variable, never executes scanned code, and never prints environment values, only variable names.

## Install from source

Requires Node.js 20 or newer. There are no runtime dependencies.

```bash
git clone https://github.com/techdevfun/atsecure.git
cd atsecure
npm install
npm run build
node dist/cli.js --help
```

The npm package name is reserved for a future release; until it is published, install from source as above.

## Five-minute quickstart

```bash
# See the four verdict shapes on synthetic trees (generated locally)
node dist/cli.js replay

# Inventory a rootfs tree: OS, libc evidence, patch-evidence search
# locations, locale, setuid binaries, environment inheritance
node dist/cli.js inventory --root /path/to/rootfs

# Gate it: verdict, findings, receipt JSON for the change record
node dist/cli.js check --root /path/to/rootfs --out receipt.json
echo "exit code: $?"

# Try the bundled examples
node dist/cli.js check --root examples/patched    # CLEAR, exit 0
node dist/cli.js check --root examples/env-keep   # REVIEW, exit 1
```

Point `--root` at an extracted image rootfs, a mounted snapshot, or a live root read-only (`--root /`). If you extracted a rootfs as a non-root user, original file ownership is lost; record it in an owners manifest (`{"usr/bin/su": 0}`) and pass `--owners owners.json`.

## Commands

| Command | What it does |
| --- | --- |
| `inventory --root <dir> [--json]` | OS identity, glibc/musl evidence, changelog search locations, locale presence, setuid/setgid binaries, sudo/systemd/cron/PAM environment surface |
| `check --root <dir> [--json] [--sarif f] [--out receipt.json] [--policy p.json] [--baseline receipt.json]` | Verdict plus findings; policy allowlist with expiry; baseline diff; SARIF for code scanning |
| `replay` | Four synthetic rootfs cases: vulnerable, patched, env_keep, musl |
| `explain [cve\|env\|limits]` | Advisory facts, why inheritance matters, honest limits, with sources and checked date |
| `init [--dir <dir>]` | Writes an example policy and a GitHub workflow snippet; refuses to overwrite |
| `playbook` | First-hour operator steps as text; changes nothing |
| `mcp` | Stdio MCP server exposing `inventory`, `check` and `explain` tools |

## Verdicts

| Verdict | Exit | Meaning |
| --- | --- | --- |
| EXPOSED | 2 | glibc in 2.2-2.44, package changelogs were searched and carry no CVE-2026-136270 / GLIBC-SA-2026-0033 evidence, a root-owned setuid binary is present, and locale/translation data is present |
| REVIEW | 1 | Patch state unknown (no changelog to search, unreadable changelog, or undetectable glibc version), or an inheritance/surface finding: sudo env_keep or env_reset off, systemd root service or cron setting a dangerous variable, non-root or world-writable setuid, setuid in a world-writable directory, expired allowlist entry, unparseable config |
| CLEAR | 0 | glibc 2.45 or newer, musl/non-glibc, or patch evidence found, and no REVIEW findings |

## How patch evidence works

Version-in-range is not proof, in either direction. Distributions backport the fix without bumping the upstream version, so atsecure searches the package changelogs in the tree (`usr/share/doc/libc6/changelog.Debian.gz` and friends, gzip handled) for `CVE-2026-136270` or `GLIBC-SA-2026-0033`, and lists every location it searched with its status: searched, absent, or unreadable.

- Changelog searched, no mention, plus root setuid and locale: EXPOSED, with each precondition named as evidence.
- No changelog to search, or an unreadable one: REVIEW. Unknown is reported as unknown, never upgraded to EXPOSED and never downgraded to CLEAR.
- Changelog mentions the fix: patch evidence found, even though the version still reads 2.36.

The dangerous-variable registry (version 2026-12-31.1) follows the glibc UNSECURE_ENVVARS family, with OUTPUT_CHARSET as the CVE case, plus the LD_*, LC_* and MALLOC_* prefix families. Every entry carries its provenance and a sanitization status that is stated only where a source supports it; unknown stays "unknown".

## GitHub Action

```yaml
name: atsecure
on: [push, pull_request]
permissions:
  contents: read
jobs:
  atsecure:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: techdevfun/atsecure@v0.1.0
        with:
          root: rootfs
          fail-on: review
```

Inputs: `root` (tree to check) and `fail-on` (`review` by default, or `exposed`, or `never`). Outputs: `verdict` and `findings`. The step exits with the verdict code when the verdict meets the fail-on threshold.

## How it compares

Checked 2026-12-31. Sources are listed at the end of this README.

| Capability | atsecure | Trivy / Grype | Lynis | Distribution advisory |
| --- | --- | --- | --- | --- |
| Matches packages against a CVE database | No, by design | Yes, core function | Partial (vulnerable package checks) | Publishes the fix |
| Proves the fix landed in this rootfs (changelog evidence) | Yes | Indirectly, via fixed-version matching | No | No |
| Inventories setuid/setgid surface | Yes | No | General file-permission tests; no setuid inventory receipt | No |
| Audits env inheritance (sudo, systemd, cron) | Yes | No | Partial hardening checks | No |
| CI gate verdict with receipt and SARIF | Yes | Yes | Report file, no gate receipt | No |
| Works offline with no database | Yes | Database download, cacheable for air-gap | Yes | Web page |
| Covers every CVE, SBOM, secrets, IaC | No | Yes | Broad host hardening | Per-distribution |

### Where rivals beat us

- Trivy and Grype cover the whole CVE landscape across OS and language packages, with EPSS/KEV prioritization in Grype and secret, license and IaC scanning in Trivy. atsecure covers one CVE deeply and nothing else; keep your scanner.
- Lynis audits the whole host (kernel, auth, logging, compliance profiles) with years of tests behind it. atsecure looks at one privilege boundary.
- osquery can collect setuid inventory across a fleet continuously. atsecure is a per-tree, per-change receipt, not fleet telemetry.
- Distribution advisories remain the authority on which package version is fixed for your release. atsecure reads the evidence those packages leave behind; it does not replace the advisory.

## Honest limits

- A rootfs tree is a definition of a machine, not the machine. Running processes may still map an older libc after an on-disk update; restart or reboot, then re-check.
- Changelog absence means unknown patch state, not exposure. Some images strip documentation; those trees verdict REVIEW until you supply better evidence.
- A glibc version inside 2.2-2.44 is not proof of exploitability. The published research needed a local account, a reachable setuid program, translation data, and 2020-era conditions. atsecure reports preconditions, not exploitability.
- musl systems are not affected by this glibc issue and verdict CLEAR on that axis, with the musl evidence shown.
- atsecure does not patch anything. Patch through your distribution, then use the receipt to prove it.
- The setuid walk skips proc, sys and dev at the tree top, never follows symlinks, and caps visited entries (truncation is a REVIEW finding, never silent).

## Roadmap

- Publish to the npm registry (name checked free on 2026-12-31; pending an owner token decision). Until then, install from source.
- RPM changelog evidence for RHEL-family trees, alongside the current dpkg path.
- File-capability inventory next to the setuid inventory.

## Sources

- GLIBC-SA-2026-0033 advisory record and glibc fix commit, via sourceware.org, checked 2026-12-31.
- Wakefield analysis of CVE-2026-136270, published 29 December 2026, checked 2026-12-31.
- Trivy and Grype capability summaries, checked 2026-12-31: https://stackradar.io/blog/trivy-vs-grype and https://techloghub.com/compare/trivy-vs-grype
- Lynis test coverage, checked 2026-12-31: https://onlysecurity.com/blog/ksec_worldwide/suid-sgid-and-file-capabilities-a-linux-review-checklist/

## License

MIT. See [LICENSE](LICENSE).
