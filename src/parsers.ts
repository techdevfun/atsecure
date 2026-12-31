// Parsers for the definition files atsecure reads. Every parser is
// total: malformed input produces parse errors in the result instead of
// being silently skipped, because a file this tool cannot read is a
// file whose environment inheritance it cannot judge.

export interface ParseIssue {
  line: number;
  message: string;
}

function unquote(value: string): string {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2)
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

// --- os-release -------------------------------------------------------

export interface OsRelease {
  id?: string;
  versionId?: string;
  prettyName?: string;
  name?: string;
  issues: ParseIssue[];
}

export function parseOsRelease(text: string): OsRelease {
  const out: OsRelease = { issues: [] };
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, index) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const eq = line.indexOf("=");
    if (eq <= 0) {
      out.issues.push({ line: index + 1, message: "os-release line without KEY=value" });
      return;
    }
    const key = line.slice(0, eq).trim();
    const value = unquote(line.slice(eq + 1));
    if (key === "ID") out.id = value;
    else if (key === "VERSION_ID") out.versionId = value;
    else if (key === "PRETTY_NAME") out.prettyName = value;
    else if (key === "NAME") out.name = value;
  });
  return out;
}

// --- dpkg status ------------------------------------------------------

export interface DpkgStatus {
  packages: Map<string, string>;
  issues: ParseIssue[];
}

export function parseDpkgStatus(text: string): DpkgStatus {
  const packages = new Map<string, string>();
  const issues: ParseIssue[] = [];
  const stanzas = text.split(/\n\s*\n/);
  stanzas.forEach((stanza, stanzaIndex) => {
    const trimmed = stanza.trim();
    if (!trimmed) return;
    let pkg: string | undefined;
    let version: string | undefined;
    for (const rawLine of trimmed.split(/\r?\n/)) {
      if (/^\s/.test(rawLine)) continue; // continuation line
      if (rawLine.trim().startsWith("#")) continue; // fixture/provenance comment
      const colon = rawLine.indexOf(":");
      if (colon <= 0) {
        issues.push({
          line: stanzaIndex + 1,
          message: `dpkg stanza ${stanzaIndex + 1} has a line without a field name`,
        });
        continue;
      }
      const field = rawLine.slice(0, colon).trim();
      const value = rawLine.slice(colon + 1).trim();
      if (field === "Package") pkg = value;
      else if (field === "Version") version = value;
    }
    if (pkg && version) packages.set(pkg, version);
    else if (pkg || version) {
      issues.push({
        line: stanzaIndex + 1,
        message: `dpkg stanza ${stanzaIndex + 1} is missing Package or Version`,
      });
    }
  });
  return { packages, issues };
}

// Extract the upstream glibc version from a distribution package
// version such as "2.36-9+deb12u7", "2.39-0ubuntu8.3" or "2.40-1".
export function glibcVersionFromPackageVersion(packageVersion: string): string | undefined {
  const match = packageVersion.match(/^(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!match) return undefined;
  return match[3] ? `${match[1]}.${match[2]}.${match[3]}` : `${match[1]}.${match[2]}`;
}

// Extract a version from a libc file name such as "libc-2.36.so" or
// "libc.so.6" (the latter carries no version and returns undefined).
export function glibcVersionFromLibcName(fileName: string): string | undefined {
  const match = fileName.match(/^libc-(\d+)\.(\d+)(?:\.(\d+))?\.so$/);
  if (!match) return undefined;
  return match[3] ? `${match[1]}.${match[2]}.${match[3]}` : `${match[1]}.${match[2]}`;
}

export function compareVersions(a: string, b: string): number {
  const pa = a.split(".").map((part) => Number.parseInt(part, 10) || 0);
  const pb = b.split(".").map((part) => Number.parseInt(part, 10) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff < 0 ? -1 : 1;
  }
  return 0;
}

// Affected range for CVE-2026-136270 per GLIBC-SA-2026-0033:
// glibc 2.2 through 2.44 inclusive. Fix upstream in 2.45.
export function inAffectedRange(version: string): boolean {
  return compareVersions(version, "2.2") >= 0 && compareVersions(version, "2.45") < 0;
}

// --- changelog patch evidence ----------------------------------------

export interface ChangelogSearch {
  found: boolean;
  matchedTerms: string[];
  matchedLines: number[];
}

export const PATCH_EVIDENCE_TERMS = ["CVE-2026-136270", "GLIBC-SA-2026-0033"];

export function searchChangelog(text: string): ChangelogSearch {
  const matchedTerms: string[] = [];
  const matchedLines: number[] = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, index) => {
    for (const term of PATCH_EVIDENCE_TERMS) {
      if (line.includes(term)) {
        if (!matchedTerms.includes(term)) matchedTerms.push(term);
        matchedLines.push(index + 1);
      }
    }
  });
  return { found: matchedTerms.length > 0, matchedTerms, matchedLines };
}

// --- sudoers ----------------------------------------------------------

export interface SudoersDefaults {
  envKeep: string[];
  envDelete: string[];
  envCheck: string[];
  envReset: boolean | null;
  issues: ParseIssue[];
}

function splitVarList(value: string): string[] {
  return unquote(value)
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter((item) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(item));
}

export function parseSudoers(text: string): SudoersDefaults {
  const out: SudoersDefaults = {
    envKeep: [],
    envDelete: [],
    envCheck: [],
    envReset: null,
    issues: [],
  };
  const lists: Record<string, string[]> = {
    env_keep: out.envKeep,
    env_delete: out.envDelete,
    env_check: out.envCheck,
  };
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, index) => {
    const line = raw.replace(/#.*$/, "").trim();
    if (!line) return;
    if (!/^Defaults\b/.test(line)) return;
    const rest = line.replace(/^Defaults\b/, "").trim();
    // Split on commas that are not inside quotes.
    const parts: string[] = [];
    let current = "";
    let inQuote = false;
    for (const ch of rest) {
      if (ch === '"') inQuote = !inQuote;
      if (ch === "," && !inQuote) {
        parts.push(current);
        current = "";
      } else {
        current += ch;
      }
    }
    if (current.trim()) parts.push(current);
    for (const partRaw of parts) {
      const part = partRaw.trim();
      if (!part) continue;
      if (part === "env_reset") {
        out.envReset = true;
        continue;
      }
      if (part === "!env_reset") {
        out.envReset = false;
        continue;
      }
      const match = part.match(/^(env_keep|env_delete|env_check)\s*(\+|-)?=\s*(.+)$/);
      if (match) {
        const list = lists[match[1] as string] as string[];
        const vars = splitVarList(match[3] as string);
        if (match[2] === "-") {
          for (const v of vars) {
            const at = list.indexOf(v);
            if (at >= 0) list.splice(at, 1);
          }
        } else if (match[2] === "+") {
          for (const v of vars) if (!list.includes(v)) list.push(v);
        } else {
          list.length = 0;
          list.push(...vars);
        }
        continue;
      }
      if (/^env_(keep|delete|check|reset)\b/.test(part)) {
        out.issues.push({
          line: index + 1,
          message: `unparseable sudoers Defaults entry: ${part.slice(0, 60)}`,
        });
      }
    }
  });
  return out;
}

// --- systemd unit -----------------------------------------------------

export interface SystemdUnit {
  user?: string;
  environmentNames: string[];
  environmentFiles: string[];
  issues: ParseIssue[];
}

export function parseSystemdUnit(text: string): SystemdUnit {
  const out: SystemdUnit = { environmentNames: [], environmentFiles: [], issues: [] };
  let section = "";
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, index) => {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) return;
    const sectionMatch = line.match(/^\[([^\]]+)\]$/);
    if (sectionMatch) {
      section = sectionMatch[1] as string;
      return;
    }
    const eq = line.indexOf("=");
    if (eq <= 0) {
      out.issues.push({ line: index + 1, message: "systemd unit line without key=value" });
      return;
    }
    if (section !== "Service") return;
    const key = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
    if (key === "User") {
      out.user = value;
    } else if (key === "Environment") {
      // Environment= may carry several NAME=value pairs, possibly
      // quoted. Only names are recorded, never values.
      const tokens = value.match(/"[^"]*"|'[^']*'|\S+/g) ?? [];
      for (const token of tokens) {
        const clean = unquote(token);
        const nameMatch = clean.match(/^([A-Za-z_][A-Za-z0-9_]*)=/);
        if (nameMatch) {
          if (!out.environmentNames.includes(nameMatch[1] as string)) {
            out.environmentNames.push(nameMatch[1] as string);
          }
        } else if (clean) {
          out.issues.push({
            line: index + 1,
            message: "systemd Environment entry without NAME=value shape",
          });
        }
      }
    } else if (key === "EnvironmentFile") {
      out.environmentFiles.push(value.replace(/^-/, ""));
    }
  });
  return out;
}

// --- cron and PAM environment ----------------------------------------

export interface EnvAssignments {
  names: string[];
  issues: ParseIssue[];
}

export function parseCronEnv(text: string): EnvAssignments {
  const out: EnvAssignments = { names: [], issues: [] };
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, index) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const match = line.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    if (match) {
      if (!out.names.includes(match[1] as string)) out.names.push(match[1] as string);
      return;
    }
    // A line that looks like a broken assignment is a finding, not a
    // silent skip. Schedule lines start with a digit, *, @ or a name
    // followed by whitespace, and are not assignments.
    if (/^[A-Z][A-Z0-9_]*\s+\S/.test(line) && !/^\S+\s+(\S+\s+){4,}/.test(line)) {
      out.issues.push({
        line: index + 1,
        message: "cron line looks like a malformed environment assignment",
      });
    }
  });
  return out;
}

export function parsePamEnv(text: string): EnvAssignments {
  const out: EnvAssignments = { names: [], issues: [] };
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, index) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    // pam_env.conf shape: NAME DEFAULT=value OVERRIDE=value
    // /etc/environment shape: NAME=value
    const match = line.match(/^([A-Za-z_][A-Za-z0-9_]*)\b/);
    if (match && (line.includes("=") || /\b(DEFAULT|OVERRIDE)\b/.test(line))) {
      if (!out.names.includes(match[1] as string)) out.names.push(match[1] as string);
    } else {
      out.issues.push({ line: index + 1, message: "unparseable PAM environment line" });
    }
  });
  return out;
}
