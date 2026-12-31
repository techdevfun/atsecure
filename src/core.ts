// atsecure core: inventory a root filesystem tree, judge patch evidence
// for CVE-2026-136270, and audit the privileged surface (setuid/setgid
// binaries plus environment inheritance) that makes the bug reachable.
//
// Defensive evidence tool. It never runs setuid binaries, never sets
// OUTPUT_CHARSET or any other dangerous variable, never executes
// scanned code, and works fully offline. Environment values are never
// recorded, only variable names.

import * as fs from "node:fs";
import * as path from "node:path";
import * as zlib from "node:zlib";
import {
  compareVersions,
  glibcVersionFromLibcName,
  glibcVersionFromPackageVersion,
  inAffectedRange,
  parseCronEnv,
  parseDpkgStatus,
  parseOsRelease,
  parsePamEnv,
  parseSudoers,
  parseSystemdUnit,
  searchChangelog,
  type ParseIssue,
} from "./parsers.js";
import { lookupVariable, REGISTRY_VERSION } from "./registry.js";

export const VERSION = "0.1.0";
export { REGISTRY_VERSION };

export type Verdict = "EXPOSED" | "REVIEW" | "CLEAR";
export type Severity = "critical" | "review" | "info";

export interface Finding {
  code: string;
  severity: Severity;
  message: string;
  path?: string;
  variable?: string;
  evidence: string[];
}

export interface SetuidBinary {
  path: string;
  mode: string;
  setuid: boolean;
  setgid: boolean;
  ownerUid: number;
  ownerGid: number;
  worldWritable: boolean;
  parentWorldWritable: boolean;
}

export interface EnvSurfaceItem {
  kind: "sudoers" | "systemd" | "cron" | "pam";
  path: string;
  detail: string;
  variables: string[];
}

export interface SearchedLocation {
  path: string;
  status: "searched" | "absent" | "unreadable";
  matchedTerms: string[];
}

export interface Inventory {
  root: string;
  os: { id?: string; versionId?: string; prettyName?: string; source?: string };
  libc: {
    kind: "glibc" | "musl" | "unknown";
    version?: string;
    evidence: string[];
  };
  patchEvidence: {
    found: boolean;
    searched: SearchedLocation[];
  };
  locale: { present: boolean; evidence: string[] };
  setuidBinaries: SetuidBinary[];
  walk: { entriesVisited: number; truncated: boolean; skippedDirs: string[] };
  envSurface: EnvSurfaceItem[];
  parseIssues: Array<{ path: string; issues: ParseIssue[] }>;
}

const SKIP_TOP_DIRS = new Set(["proc", "sys", "dev"]);
const DEFAULT_MAX_ENTRIES = 250000;

function rel(root: string, abs: string): string {
  const r = path.relative(root, abs);
  return r === "" ? "." : r.split(path.sep).join("/");
}

function readText(abs: string): string | undefined {
  try {
    return fs.readFileSync(abs, "utf8");
  } catch {
    return undefined;
  }
}

function exists(abs: string): boolean {
  try {
    fs.lstatSync(abs);
    return true;
  } catch {
    return false;
  }
}

function listDirNames(abs: string): string[] {
  try {
    return fs.readdirSync(abs).sort();
  } catch {
    return [];
  }
}

// --- inventory pieces -------------------------------------------------

function inventoryOs(root: string, inv: Inventory): void {
  for (const candidate of ["etc/os-release", "usr/lib/os-release"]) {
    const abs = path.join(root, candidate);
    const text = readText(abs);
    if (text === undefined) continue;
    const parsed = parseOsRelease(text);
    inv.os = {
      id: parsed.id,
      versionId: parsed.versionId,
      prettyName: parsed.prettyName ?? parsed.name,
      source: candidate,
    };
    if (parsed.issues.length > 0) {
      inv.parseIssues.push({ path: candidate, issues: parsed.issues });
    }
    return;
  }
}

const LIB_DIRS = [
  "lib",
  "lib64",
  "usr/lib",
  "usr/lib64",
  "lib/x86_64-linux-gnu",
  "usr/lib/x86_64-linux-gnu",
  "lib/aarch64-linux-gnu",
  "usr/lib/aarch64-linux-gnu",
];

function inventoryLibc(root: string, inv: Inventory): void {
  const evidence: string[] = [];
  let glibcVersion: string | undefined;
  let musl = false;

  // dpkg package evidence.
  const dpkgText = readText(path.join(root, "var/lib/dpkg/status"));
  if (dpkgText !== undefined) {
    const parsed = parseDpkgStatus(dpkgText);
    if (parsed.issues.length > 0) {
      inv.parseIssues.push({ path: "var/lib/dpkg/status", issues: parsed.issues });
    }
    const libc6 = parsed.packages.get("libc6");
    if (libc6) {
      const version = glibcVersionFromPackageVersion(libc6);
      evidence.push(`dpkg package libc6 version ${libc6} (var/lib/dpkg/status)`);
      if (version) glibcVersion = version;
    }
    if (parsed.packages.has("musl")) {
      musl = true;
      evidence.push(`dpkg package musl version ${parsed.packages.get("musl")}`);
    }
  }

  // apk package evidence (Alpine and friends).
  const apkText = readText(path.join(root, "lib/apk/db/installed"));
  if (apkText !== undefined && /^P:musl$/m.test(apkText)) {
    musl = true;
    evidence.push("apk package musl present (lib/apk/db/installed)");
  }

  // Library file evidence: libc.so.6 symlink target, libc-X.Y.so names,
  // musl loader names. Symlinks are read, never followed into execution.
  for (const dir of LIB_DIRS) {
    const absDir = path.join(root, dir);
    for (const name of listDirNames(absDir)) {
      if (name.startsWith("libc.musl") || name.startsWith("ld-musl")) {
        musl = true;
        evidence.push(`musl library ${dir}/${name}`);
      }
      const version = glibcVersionFromLibcName(name);
      if (version) {
        evidence.push(`glibc library file ${dir}/${name}`);
        if (!glibcVersion) glibcVersion = version;
      }
      if (name === "libc.so.6") {
        let target = "";
        try {
          target = fs.readlinkSync(path.join(absDir, name));
        } catch {
          target = "";
        }
        evidence.push(
          target
            ? `glibc soname ${dir}/libc.so.6 -> ${target}`
            : `glibc soname ${dir}/libc.so.6`,
        );
        const targetVersion = glibcVersionFromLibcName(path.basename(target));
        if (targetVersion && !glibcVersion) glibcVersion = targetVersion;
      }
    }
  }

  if (glibcVersion || evidence.some((line) => line.includes("glibc"))) {
    inv.libc = { kind: "glibc", version: glibcVersion, evidence };
  } else if (musl) {
    inv.libc = { kind: "musl", evidence };
  } else {
    inv.libc = { kind: "unknown", evidence };
  }
}

const CHANGELOG_CANDIDATES = [
  "usr/share/doc/libc6/changelog.Debian.gz",
  "usr/share/doc/libc6/changelog.gz",
  "usr/share/doc/glibc/changelog.gz",
  "usr/share/doc/glibc/changelog",
  "usr/share/doc/libc6/changelog.Debian",
  "usr/share/doc/libc6/changelog",
];

function inventoryPatchEvidence(root: string, inv: Inventory): void {
  const searched: SearchedLocation[] = [];
  let found = false;
  for (const candidate of CHANGELOG_CANDIDATES) {
    const abs = path.join(root, candidate);
    if (!exists(abs)) {
      searched.push({ path: candidate, status: "absent", matchedTerms: [] });
      continue;
    }
    let text: string | undefined;
    try {
      const raw = fs.readFileSync(abs);
      text = candidate.endsWith(".gz")
        ? zlib.gunzipSync(raw).toString("utf8")
        : raw.toString("utf8");
    } catch {
      text = undefined;
    }
    if (text === undefined) {
      searched.push({ path: candidate, status: "unreadable", matchedTerms: [] });
      continue;
    }
    const result = searchChangelog(text);
    searched.push({ path: candidate, status: "searched", matchedTerms: result.matchedTerms });
    if (result.found) found = true;
  }
  inv.patchEvidence = { found, searched };
}

function inventoryLocale(root: string, inv: Inventory): void {
  const evidence: string[] = [];
  if (exists(path.join(root, "usr/lib/locale/locale-archive"))) {
    evidence.push("locale archive present (usr/lib/locale/locale-archive)");
  }
  const localeDirs = listDirNames(path.join(root, "usr/lib/locale")).filter(
    (name) => name !== "locale-archive",
  );
  if (localeDirs.length > 0) {
    evidence.push(`${localeDirs.length} locale directories under usr/lib/locale`);
  }
  const shareLocale = listDirNames(path.join(root, "usr/share/locale"));
  if (shareLocale.length > 0) {
    evidence.push(`${shareLocale.length} translation directories under usr/share/locale`);
  }
  inv.locale = { present: evidence.length > 0, evidence };
}

function inventorySetuid(
  root: string,
  inv: Inventory,
  maxEntries: number,
  owners: Record<string, number> = {},
): void {
  const binaries: SetuidBinary[] = [];
  const skipped: string[] = [];
  let visited = 0;
  let truncated = false;
  const stack: string[] = [root];
  while (stack.length > 0) {
    const dir = stack.pop() as string;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      visited++;
      if (visited > maxEntries) {
        truncated = true;
        stack.length = 0;
        break;
      }
      const abs = path.join(dir, entry.name);
      const relPath = rel(root, abs);
      // Never descend into kernel filesystems at the top of the tree.
      if (dir === root && SKIP_TOP_DIRS.has(entry.name)) {
        skipped.push(entry.name);
        continue;
      }
      if (entry.isSymbolicLink()) continue; // never follow symlinks
      if (entry.isDirectory()) {
        stack.push(abs);
        continue;
      }
      if (!entry.isFile()) continue;
      let stat: fs.Stats;
      try {
        stat = fs.lstatSync(abs);
      } catch {
        continue;
      }
      const mode = stat.mode;
      const setuid = (mode & 0o4000) !== 0;
      const setgid = (mode & 0o2000) !== 0;
      if (!setuid && !setgid) continue;
      let parentWorldWritable = false;
      try {
        parentWorldWritable = (fs.statSync(dir).mode & 0o002) !== 0;
      } catch {
        parentWorldWritable = false;
      }
      binaries.push({
        path: relPath,
        mode: (mode & 0o7777).toString(8).padStart(4, "0"),
        setuid,
        setgid,
        // An owners manifest (path -> uid) records ownership for
        // extracted rootfs trees, where extraction as a non-root user
        // loses the original uid. Real stat wins when no entry exists.
        ownerUid: owners[relPath] ?? stat.uid,
        ownerGid: stat.gid,
        worldWritable: (mode & 0o002) !== 0,
        parentWorldWritable,
      });
    }
  }
  binaries.sort((a, b) => a.path.localeCompare(b.path));
  inv.setuidBinaries = binaries;
  inv.walk = { entriesVisited: visited, truncated, skippedDirs: skipped };
}

function inventoryEnvSurface(root: string, inv: Inventory): void {
  // sudoers
  const sudoersFiles = ["etc/sudoers", ...listDirNames(path.join(root, "etc/sudoers.d")).map(
    (name) => `etc/sudoers.d/${name}`,
  )];
  for (const candidate of sudoersFiles) {
    const text = readText(path.join(root, candidate));
    if (text === undefined) continue;
    const parsed = parseSudoers(text);
    if (parsed.issues.length > 0) {
      inv.parseIssues.push({ path: candidate, issues: parsed.issues });
    }
    const detailParts: string[] = [];
    if (parsed.envReset !== null) detailParts.push(`env_reset ${parsed.envReset ? "on" : "off"}`);
    if (parsed.envKeep.length > 0) detailParts.push(`env_keep: ${parsed.envKeep.join(", ")}`);
    if (parsed.envDelete.length > 0) {
      detailParts.push(`env_delete: ${parsed.envDelete.join(", ")}`);
    }
    if (parsed.envCheck.length > 0) detailParts.push(`env_check: ${parsed.envCheck.join(", ")}`);
    inv.envSurface.push({
      kind: "sudoers",
      path: candidate,
      detail: detailParts.join("; ") || "no environment Defaults found",
      variables: [...parsed.envKeep],
    });
    // env_reset state is carried in detail; check() re-reads it from
    // the structured marker below.
    if (parsed.envReset === false) {
      inv.envSurface.push({
        kind: "sudoers",
        path: candidate,
        detail: "env_reset off (environment inherited by default)",
        variables: [],
      });
    }
  }

  // systemd units for root/system services
  for (const dir of ["etc/systemd/system", "usr/lib/systemd/system", "lib/systemd/system"]) {
    for (const name of listDirNames(path.join(root, dir))) {
      if (!name.endsWith(".service")) continue;
      const candidate = `${dir}/${name}`;
      const text = readText(path.join(root, candidate));
      if (text === undefined) continue;
      const parsed = parseSystemdUnit(text);
      if (parsed.issues.length > 0) {
        inv.parseIssues.push({ path: candidate, issues: parsed.issues });
      }
      const isRootService = !parsed.user || parsed.user === "root" || parsed.user === "0";
      if (!isRootService) continue;
      if (parsed.environmentNames.length === 0 && parsed.environmentFiles.length === 0) {
        continue;
      }
      inv.envSurface.push({
        kind: "systemd",
        path: candidate,
        detail: `User=${parsed.user ?? "(default root)"}; Environment names: ${
          parsed.environmentNames.join(", ") || "none"
        }${
          parsed.environmentFiles.length > 0
            ? `; EnvironmentFile: ${parsed.environmentFiles.join(", ")}`
            : ""
        }`,
        variables: [...parsed.environmentNames],
      });
    }
  }

  // cron environment assignments
  const cronFiles = [
    "etc/crontab",
    ...listDirNames(path.join(root, "etc/cron.d")).map((name) => `etc/cron.d/${name}`),
    ...listDirNames(path.join(root, "var/spool/cron/crontabs")).map(
      (name) => `var/spool/cron/crontabs/${name}`,
    ),
    ...listDirNames(path.join(root, "var/spool/cron")).map(
      (name) => `var/spool/cron/${name}`,
    ),
  ];
  for (const candidate of cronFiles) {
    const abs = path.join(root, candidate);
    let isFile = false;
    try {
      isFile = fs.lstatSync(abs).isFile();
    } catch {
      isFile = false;
    }
    if (!isFile) continue;
    const text = readText(abs);
    if (text === undefined) continue;
    const parsed = parseCronEnv(text);
    if (parsed.issues.length > 0) {
      inv.parseIssues.push({ path: candidate, issues: parsed.issues });
    }
    if (parsed.names.length === 0) continue;
    inv.envSurface.push({
      kind: "cron",
      path: candidate,
      detail: `environment assignments: ${parsed.names.join(", ")}`,
      variables: [...parsed.names],
    });
  }

  // PAM environment files
  for (const candidate of ["etc/security/pam_env.conf", "etc/environment"]) {
    const text = readText(path.join(root, candidate));
    if (text === undefined) continue;
    const parsed = parsePamEnv(text);
    if (parsed.issues.length > 0) {
      inv.parseIssues.push({ path: candidate, issues: parsed.issues });
    }
    if (parsed.names.length === 0) continue;
    inv.envSurface.push({
      kind: "pam",
      path: candidate,
      detail: `environment names: ${parsed.names.join(", ")}`,
      variables: [...parsed.names],
    });
  }
}

export interface InventoryOptions {
  maxEntries?: number;
  owners?: Record<string, number>;
}

export function inventory(rootInput: string, options: InventoryOptions = {}): Inventory {
  const root = path.resolve(rootInput);
  let stat: fs.Stats;
  try {
    stat = fs.statSync(root);
  } catch {
    throw new Error(`root does not exist: ${rootInput}`);
  }
  if (!stat.isDirectory()) throw new Error(`root is not a directory: ${rootInput}`);
  const inv: Inventory = {
    root,
    os: {},
    libc: { kind: "unknown", evidence: [] },
    patchEvidence: { found: false, searched: [] },
    locale: { present: false, evidence: [] },
    setuidBinaries: [],
    walk: { entriesVisited: 0, truncated: false, skippedDirs: [] },
    envSurface: [],
    parseIssues: [],
  };
  inventoryOs(root, inv);
  inventoryLibc(root, inv);
  inventoryPatchEvidence(root, inv);
  inventoryLocale(root, inv);
  inventorySetuid(root, inv, options.maxEntries ?? DEFAULT_MAX_ENTRIES, options.owners);
  inventoryEnvSurface(root, inv);
  return inv;
}

// --- policy and baseline ----------------------------------------------

export interface PolicyEntry {
  id?: string;
  code?: string;
  path?: string;
  owner?: string;
  rationale?: string;
  expiry?: string;
}

export interface Policy {
  allowlist: PolicyEntry[];
}

export function parsePolicy(text: string): Policy {
  const parsed = JSON.parse(text) as Record<string, unknown>;
  const list = Array.isArray(parsed.allowlist) ? parsed.allowlist : [];
  return { allowlist: list as PolicyEntry[] };
}

function policyMatches(entry: PolicyEntry, finding: Finding): boolean {
  if (entry.code && entry.code !== finding.code) return false;
  if (entry.path && entry.path !== finding.path) return false;
  if (!entry.code && !entry.path && !entry.id) return false;
  if (entry.id && entry.id !== finding.code && entry.id !== finding.path) return false;
  return true;
}

export interface BaselineDiff {
  newFindings: string[];
  resolvedFindings: string[];
}

function findingKey(finding: Finding): string {
  return [finding.code, finding.path ?? "", finding.variable ?? ""].join("|");
}

// --- check --------------------------------------------------------------

export interface CheckResult {
  verdict: Verdict;
  exitCode: number;
  findings: Finding[];
  suppressed: Finding[];
  inventory: Inventory;
  baselineDiff?: BaselineDiff;
}

export interface CheckOptions {
  policy?: Policy;
  baseline?: { findings?: Finding[] };
  now?: Date;
  maxEntries?: number;
  owners?: Record<string, number>;
}

export function check(rootInput: string, options: CheckOptions = {}): CheckResult {
  const inv = inventory(rootInput, { maxEntries: options.maxEntries, owners: options.owners });
  const findings: Finding[] = [];
  const now = options.now ?? new Date();

  const rootSetuid = inv.setuidBinaries.filter((b) => b.setuid && b.ownerUid === 0);
  const changelogSearched = inv.patchEvidence.searched.filter((s) => s.status === "searched");
  const changelogUnreadable = inv.patchEvidence.searched.filter(
    (s) => s.status === "unreadable",
  );

  // glibc patch state: the evidence discipline is the product.
  if (inv.libc.kind === "glibc") {
    if (!inv.libc.version) {
      findings.push({
        code: "GLIBC_VERSION_UNKNOWN",
        severity: "review",
        message:
          "glibc is present but its version could not be determined, so patch state for CVE-2026-136270 is unknown.",
        evidence: inv.libc.evidence,
      });
    } else if (inAffectedRange(inv.libc.version)) {
      if (inv.patchEvidence.found) {
        findings.push({
          code: "GLIBC_PATCH_EVIDENCE_FOUND",
          severity: "info",
          message: `glibc ${inv.libc.version} is in the affected range 2.2-2.44, and package changelog evidence for the CVE-2026-136270 fix was found.`,
          evidence: [
            ...inv.libc.evidence,
            ...changelogSearched
              .filter((s) => s.matchedTerms.length > 0)
              .map((s) => `${s.path} mentions ${s.matchedTerms.join(", ")}`),
          ],
        });
      } else if (changelogSearched.length === 0) {
        findings.push({
          code: "GLIBC_PATCH_STATE_UNKNOWN",
          severity: "review",
          message: `glibc ${inv.libc.version} is in the affected range 2.2-2.44, but no package changelog could be searched, so patch state is unknown (not proven exposed, not proven patched).`,
          evidence: [
            ...inv.libc.evidence,
            `searched: ${inv.patchEvidence.searched.map((s) => `${s.path} (${s.status})`).join(", ")}`,
          ],
        });
      } else if (rootSetuid.length > 0 && inv.locale.present) {
        findings.push({
          code: "GLIBC_EXPOSED_CVE_2026_136270",
          severity: "critical",
          message:
            "All preconditions are present: affected glibc without patch evidence, a root-owned setuid binary, and locale/translation data.",
          evidence: [
            `glibc ${inv.libc.version} in affected range 2.2-2.44`,
            ...inv.libc.evidence,
            `no CVE-2026-136270 / GLIBC-SA-2026-0033 mention in searched changelogs: ${changelogSearched.map((s) => s.path).join(", ")}`,
            `root-owned setuid binaries: ${rootSetuid.map((b) => b.path).join(", ")}`,
            ...inv.locale.evidence,
          ],
        });
      } else {
        findings.push({
          code: "GLIBC_PATCH_STATE_UNKNOWN",
          severity: "review",
          message: `glibc ${inv.libc.version} is in the affected range with no patch evidence in the searched changelogs, but a reachability precondition is missing in this tree (root setuid present: ${rootSetuid.length > 0}, locale present: ${inv.locale.present}), so this is REVIEW, not EXPOSED.`,
          evidence: [
            ...inv.libc.evidence,
            `searched changelogs: ${changelogSearched.map((s) => s.path).join(", ")}`,
          ],
        });
      }
    } else if (compareVersions(inv.libc.version, "2.45") >= 0) {
      findings.push({
        code: "GLIBC_FIXED_VERSION",
        severity: "info",
        message: `glibc ${inv.libc.version} is at or past the upstream fix version 2.45.`,
        evidence: inv.libc.evidence,
      });
    }
  } else if (inv.libc.kind === "musl") {
    findings.push({
      code: "NOT_GLIBC",
      severity: "info",
      message: "musl libc detected; CVE-2026-136270 is a glibc issue and does not apply.",
      evidence: inv.libc.evidence,
    });
  } else {
    findings.push({
      code: "GLIBC_VERSION_UNKNOWN",
      severity: "review",
      message:
        "No glibc or musl evidence was found in this tree, so libc patch state is unknown. Absence of setuid binaries alone is not CLEAR.",
      evidence: inv.libc.evidence.length > 0 ? inv.libc.evidence : ["no libc evidence found"],
    });
  }
  if (changelogUnreadable.length > 0 && inv.libc.kind === "glibc") {
    findings.push({
      code: "CHANGELOG_UNREADABLE",
      severity: "review",
      message: "A package changelog exists but could not be read, so patch evidence is incomplete.",
      evidence: changelogUnreadable.map((s) => s.path),
    });
  }

  // Environment inheritance surface.
  for (const item of inv.envSurface) {
    if (item.kind === "sudoers" && item.detail.startsWith("env_reset off")) {
      findings.push({
        code: "SUDO_ENV_RESET_OFF",
        severity: "review",
        message: "sudoers disables env_reset, so the caller environment is inherited by privileged commands by default.",
        path: item.path,
        evidence: [item.detail],
      });
      continue;
    }
    for (const variable of item.variables) {
      const entry = lookupVariable(variable);
      if (!entry) continue;
      const code =
        item.kind === "sudoers"
          ? "SUDO_ENV_KEEP_DANGEROUS"
          : item.kind === "systemd"
            ? "SYSTEMD_ENV_DANGEROUS"
            : item.kind === "cron"
              ? "CRON_ENV_DANGEROUS"
              : "PAM_ENV_DANGEROUS";
      findings.push({
        code,
        severity: "review",
        message: `${item.kind} configuration keeps or sets ${variable}, a dangerous variable for privileged programs (${entry.why})`,
        path: item.path,
        variable,
        evidence: [item.detail, `registry: ${entry.family}, sanitized: ${entry.sanitized}`],
      });
    }
  }

  // Setuid surface hygiene.
  for (const binary of inv.setuidBinaries) {
    if (binary.setuid && binary.ownerUid !== 0) {
      findings.push({
        code: "SETUID_NONROOT_OWNER",
        severity: "review",
        message: `setuid binary owned by uid ${binary.ownerUid}, not root.`,
        path: binary.path,
        evidence: [`mode ${binary.mode}, owner uid ${binary.ownerUid} gid ${binary.ownerGid}`],
      });
    }
    if (binary.worldWritable) {
      findings.push({
        code: "SETUID_WORLD_WRITABLE",
        severity: "review",
        message: "setuid/setgid binary is world-writable.",
        path: binary.path,
        evidence: [`mode ${binary.mode}`],
      });
    }
    if (binary.parentWorldWritable) {
      findings.push({
        code: "SETUID_IN_WORLD_WRITABLE_DIR",
        severity: "review",
        message: "setuid/setgid binary sits in a world-writable directory.",
        path: binary.path,
        evidence: [`mode ${binary.mode}`],
      });
    }
  }

  // Unparseable inputs are findings.
  for (const issueGroup of inv.parseIssues) {
    findings.push({
      code: "PARSE_ERROR",
      severity: "review",
      message: `Could not fully parse ${issueGroup.path}; its environment inheritance cannot be judged from this tree.`,
      path: issueGroup.path,
      evidence: issueGroup.issues.map((i) => `line ${i.line}: ${i.message}`),
    });
  }
  if (inv.walk.truncated) {
    findings.push({
      code: "WALK_TRUNCATED",
      severity: "review",
      message: `Setuid walk stopped at the entry cap (${inv.walk.entriesVisited} entries); the inventory may be incomplete.`,
      evidence: [`entries visited: ${inv.walk.entriesVisited}`],
    });
  }

  // Policy allowlist with expiry.
  const suppressed: Finding[] = [];
  let active = findings;
  if (options.policy) {
    const expiredFindings: Finding[] = [];
    for (const entry of options.policy.allowlist) {
      const expiry = entry.expiry ? new Date(entry.expiry) : undefined;
      const expired =
        !expiry || Number.isNaN(expiry.getTime()) || expiry.getTime() < now.getTime();
      if (expired) {
        expiredFindings.push({
          code: "POLICY_ALLOWLIST_EXPIRED",
          severity: "review",
          message: `Policy allowlist entry (${entry.code ?? entry.id ?? entry.path ?? "unnamed"}, owner ${entry.owner ?? "unknown"}) has expired or has no valid expiry, so it no longer suppresses anything.`,
          path: entry.path,
          evidence: [
            `expiry: ${entry.expiry ?? "(missing)"}`,
            `rationale: ${entry.rationale ?? "(missing)"}`,
          ],
        });
      }
    }
    active = findings.filter((finding) => {
      const match = options.policy?.allowlist.find((entry) => {
        const expiry = entry.expiry ? new Date(entry.expiry) : undefined;
        const valid =
          expiry !== undefined &&
          !Number.isNaN(expiry.getTime()) &&
          expiry.getTime() >= now.getTime();
        return valid && policyMatches(entry, finding);
      });
      if (match && finding.severity !== "info") {
        suppressed.push(finding);
        return false;
      }
      return true;
    });
    active = [...active, ...expiredFindings];
  }

  const hasCritical = active.some((f) => f.severity === "critical");
  const hasReview = active.some((f) => f.severity === "review");
  const verdict: Verdict = hasCritical ? "EXPOSED" : hasReview ? "REVIEW" : "CLEAR";
  const exitCode = verdict === "EXPOSED" ? 2 : verdict === "REVIEW" ? 1 : 0;

  let baselineDiff: BaselineDiff | undefined;
  if (options.baseline) {
    const before = new Set((options.baseline.findings ?? []).map(findingKey));
    const after = new Set(active.map(findingKey));
    baselineDiff = {
      newFindings: [...after].filter((key) => !before.has(key)).sort(),
      resolvedFindings: [...before].filter((key) => !after.has(key)).sort(),
    };
  }

  return { verdict, exitCode, findings: active, suppressed, inventory: inv, baselineDiff };
}

// --- receipt and SARIF --------------------------------------------------

export interface Receipt {
  tool: string;
  version: string;
  registryVersion: string;
  generatedAt: string;
  root: string;
  verdict: Verdict;
  exitCode: number;
  counts: { findings: number; critical: number; review: number; info: number; suppressed: number };
  findings: Finding[];
  suppressed: Finding[];
  inventorySummary: {
    os: Inventory["os"];
    libc: Inventory["libc"];
    locale: Inventory["locale"];
    setuidBinaries: SetuidBinary[];
    envSurface: EnvSurfaceItem[];
    walk: Inventory["walk"];
  };
  patchEvidence: Inventory["patchEvidence"];
  baselineDiff?: BaselineDiff;
}

export function receipt(result: CheckResult, now: Date = new Date()): Receipt {
  const inv = result.inventory;
  return {
    tool: "atsecure",
    version: VERSION,
    registryVersion: REGISTRY_VERSION,
    generatedAt: now.toISOString(),
    root: inv.root,
    verdict: result.verdict,
    exitCode: result.exitCode,
    counts: {
      findings: result.findings.length,
      critical: result.findings.filter((f) => f.severity === "critical").length,
      review: result.findings.filter((f) => f.severity === "review").length,
      info: result.findings.filter((f) => f.severity === "info").length,
      suppressed: result.suppressed.length,
    },
    findings: result.findings,
    suppressed: result.suppressed,
    inventorySummary: {
      os: inv.os,
      libc: inv.libc,
      locale: inv.locale,
      setuidBinaries: inv.setuidBinaries,
      envSurface: inv.envSurface,
      walk: inv.walk,
    },
    patchEvidence: inv.patchEvidence,
    baselineDiff: result.baselineDiff,
  };
}

export function sarif(result: CheckResult): Record<string, unknown> {
  const rules = [...new Set(result.findings.map((f) => f.code))].map((code) => ({
    id: code,
    name: code,
    shortDescription: { text: code },
  }));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "atsecure",
            version: VERSION,
            informationUri: "https://github.com/techdevfun/atsecure",
            rules,
          },
        },
        results: result.findings
          .filter((f) => f.severity !== "info")
          .map((f) => ({
            ruleId: f.code,
            level: f.severity === "critical" ? "error" : "warning",
            message: { text: f.message },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.path ?? "." },
                },
              },
            ],
          })),
      },
    ],
  };
}
