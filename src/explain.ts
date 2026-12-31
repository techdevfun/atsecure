// Background text with sources, checked date and caveats. Facts are
// limited to the advisory record checked on 2026-12-31. This tool is
// defensive evidence only: no exploit instructions, ever.

export type ExplainTopic = "cve" | "env" | "limits";

const CHECKED = "Checked 2026-12-31.";

export function explain(topic: ExplainTopic = "cve"): string {
  if (topic === "env") {
    return [
      "Why environment inheritance into privileged programs matters",
      "",
      "When the kernel starts a setuid, setgid or file-capability program,",
      "it marks the process AT_SECURE. glibc then removes a fixed list of",
      "dangerous variables (UNSECURE_ENVVARS in sysdeps/generic/unsecvars.h)",
      "before main runs: loader controls such as LD_PRELOAD, conversion and",
      "catalog paths such as GCONV_PATH and NLSPATH, and similar entries.",
      "",
      "That list is maintained by hand. CVE-2026-136270 is what a miss looks",
      "like: OUTPUT_CHARSET, a translation setting, was never on the list,",
      "so a value chosen by an unprivileged caller reached gettext charset",
      "conversion inside privileged programs for glibc 2.2 through 2.44.",
      "",
      "The same inheritance question applies one layer up. sudo env_keep,",
      "a systemd root service Environment= line, or a cron environment",
      "assignment can deliberately carry a dangerous variable across a",
      "privilege boundary. atsecure audits those three surfaces plus PAM",
      "environment files against its registry, and records variable names",
      "only, never values.",
      "",
      CHECKED,
    ].join("\n");
  }
  if (topic === "limits") {
    return [
      "Honest limits",
      "",
      "- atsecure reads a root filesystem tree (a mounted image, an",
      "  extracted rootfs, or a live root read-only). A tree is a",
      "  definition of a machine, not the machine: running processes may",
      "  still map an older libc after an on-disk update.",
      "- Patch evidence means a package changelog in the tree mentions",
      "  CVE-2026-136270 or GLIBC-SA-2026-0033. A missing or unreadable",
      "  changelog is unknown patch state (REVIEW), never proof of",
      "  exposure and never proof of patching.",
      "- A glibc version inside 2.2-2.44 is not proof of exploitability.",
      "  The published research needed a local account, a reachable",
      "  setuid program, translation data, and conditions from changes",
      "  made in 2020. Version, surface and locale are preconditions,",
      "  not an exploit.",
      "- musl systems are not affected by this glibc issue; atsecure",
      "  reports them as not-glibc with the evidence it found.",
      "- atsecure does not patch anything, does not run setuid binaries,",
      "  does not set dangerous variables, and does not execute scanned",
      "  code. It produces evidence and a gate verdict.",
      "",
      CHECKED,
    ].join("\n");
  }
  return [
    "CVE-2026-136270 (GLIBC-SA-2026-0033)",
    "",
    "Advisory GLIBC-SA-2026-0033 was published on 8 December 2026 with",
    "CVSS 3.1 score 7.8. OUTPUT_CHARSET was not sanitized for AT_SECURE",
    "(setuid/setgid) programs in glibc 2.2 through 2.44. The upstream",
    "fix lands in glibc 2.45, and distribution backports have been",
    "available since 8 December 2026.",
    "",
    "Wakefield published its analysis on 29 December 2026 and showed",
    "local root in lab tests. The conditions reported include a local",
    "account, a reachable setuid program, at least one translation",
    "language present, and changes made in 2020. No exploitation in the",
    "wild was reported in the sources checked, and the issue was not in",
    "the CISA KEV catalog as of 29 December 2026.",
    "",
    "What operators need is proof, per machine or image: which glibc is",
    "installed, whether the distribution fix actually landed, which",
    "setuid binaries exist, and what environment privileged services",
    "inherit. That proof is what atsecure produces, offline.",
    "",
    "Sources: GLIBC-SA-2026-0033 advisory record; Wakefield analysis",
    "published 29 December 2026; distribution advisories from",
    "8 December 2026. " + CHECKED,
  ].join("\n");
}

export function playbook(): string {
  return [
    "First-hour operator playbook (text only; atsecure changes nothing)",
    "",
    "1. Patch glibc through your distribution. The fix is upstream in",
    "   glibc 2.45 and in distribution backports since 8 December 2026.",
    "   A package available is not a package installed.",
    "2. Prove it per machine or image: run atsecure check against the",
    "   rootfs and keep the receipt JSON with the change record. A",
    "   REVIEW verdict means patch state is unknown; find the changelog",
    "   or the package record before calling the machine patched.",
    "3. Inventory the pair that makes this reachable: local accounts and",
    "   root-owned setuid binaries together (atsecure inventory lists",
    "   the setuid surface). Shared hosts, jump boxes and CI runners",
    "   go first, because local access there is routine.",
    "4. Strip environment inheritance by default: remove dangerous",
    "   variables from sudo env_keep, systemd root service Environment=",
    "   lines and cron assignments. atsecure names the variables; it",
    "   never prints their values.",
    "5. Restart or reboot so running processes stop mapping the old",
    "   libc, then re-run atsecure and diff against the first receipt",
    "   with --baseline.",
  ].join("\n");
}
