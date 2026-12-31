// Parsers for the definition files atsecure reads. Every parser is
// total: malformed input produces parse errors in the result instead of
// being silently skipped, because a file this tool cannot read is a
// file whose environment inheritance it cannot judge. The same rule
// applies in core.ts to files that exist but cannot be read at all:
// they become REVIEW findings, never a silent skip.

import { createHash } from "node:crypto";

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

// Join backslash line continuations into logical lines, keeping the
// 1-based number of the first physical line. sudoers, systemd units
// and systemd environment files all use this convention; a value split
// across lines must not lose its second half.
export function logicalLines(text: string): Array<{ text: string; line: number }> {
  const physical = text.split(/\r?\n/);
  const out: Array<{ text: string; line: number }> = [];
  let current: string | undefined;
  let startLine = 1;
  physical.forEach((raw, index) => {
    if (current === undefined) {
      current = raw;
      startLine = index + 1;
    } else {
      current += raw;
    }
    if (/\\$/.test(current) && index < physical.length - 1) {
      current = current.slice(0, -1);
      return;
    }
    out.push({ text: current, line: startLine });
    current = undefined;
  });
  if (current !== undefined) out.push({ text: current, line: startLine });
  return out;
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

export interface DpkgNotInstalled {
  name: string;
  version?: string;
  status: string;
}

export interface DpkgStatus {
  // Only packages whose Status says they are actually installed
  // ("install ok installed", "hold ok installed"). A stanza left
  // behind by a removed package ("deinstall ok config-files") is not
  // evidence that the library is on the system.
  packages: Map<string, string>;
  notInstalled: DpkgNotInstalled[];
  issues: ParseIssue[];
}

export function parseDpkgStatus(text: string): DpkgStatus {
  const packages = new Map<string, string>();
  const notInstalled: DpkgNotInstalled[] = [];
  const issues: ParseIssue[] = [];
  const stanzas = text.split(/\n\s*\n/);
  stanzas.forEach((stanza, stanzaIndex) => {
    const trimmed = stanza.trim();
    if (!trimmed) return;
    let pkg: string | undefined;
    let version: string | undefined;
    let status: string | undefined;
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
      else if (field === "Status") status = value;
    }
    if (!pkg) {
      if (version || status) {
        issues.push({
          line: stanzaIndex + 1,
          message: `dpkg stanza ${stanzaIndex + 1} is missing Package`,
        });
      }
      return;
    }
    // Multi-arch stanzas may carry an :arch suffix on the name.
    const baseName = pkg.split(":")[0] as string;
    if (status !== undefined) {
      const parts = status.split(/\s+/);
      const installed = parts.length === 3 && parts[1] === "ok" && parts[2] === "installed";
      if (!installed) {
        notInstalled.push({ name: baseName, version, status });
        return;
      }
      if (version) packages.set(baseName, version);
      else {
        issues.push({
          line: stanzaIndex + 1,
          message: `dpkg stanza for ${baseName} is installed but has no Version`,
        });
      }
      return;
    }
    // No Status field: real dpkg status files always carry one, so a
    // record without it is ambiguous. The version is still recorded
    // (fixture-style trees), but the ambiguity is a parse issue and
    // therefore a REVIEW finding, never silent.
    issues.push({
      line: stanzaIndex + 1,
      message: `dpkg stanza for ${baseName} has no Status field; installed state is ambiguous`,
    });
    if (version) {
      if (!packages.has(baseName)) packages.set(baseName, version);
    } else {
      issues.push({
        line: stanzaIndex + 1,
        message: `dpkg stanza for ${baseName} is missing Version`,
      });
    }
  });
  return { packages, notInstalled, issues };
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
  // Mentions whose own context says the fix is not in: "NOT fixed",
  // "reverted", "still vulnerable" and friends. A negated mention is
  // not patch evidence; it makes patch state ambiguous (REVIEW).
  negatedTerms: string[];
  negatedLines: number[];
}

export const PATCH_EVIDENCE_TERMS = ["CVE-2026-136270", "GLIBC-SA-2026-0033"];

const NEGATION_PATTERNS: RegExp[] = [
  /\bnot\s+(yet\s+)?(fixed|patched|addressed|resolved|applied)\b/i,
  /\bno\s+fix\b/i,
  /\bunfixed\b/i,
  /\bunpatched\b/i,
  /\brevert(ed|s|ing)?\b/i,
  /\bstill\s+vulnerable\b/i,
  /\bremains?\s+vulnerable\b/i,
  /\bdoes\s+not\s+fix\b/i,
  /\bdid\s+not\s+fix\b/i,
  /\bwithout\s+(a\s+)?fix\b/i,
  /\bfix\s+(is\s+)?pending\b/i,
  /\bpending\s+fix\b/i,
  /\bwill\s+be\s+fixed\b/i,
  /\bto\s+be\s+fixed\b/i,
  /\bfix\s+in\s+progress\b/i,
];

function lineIsNegated(line: string): boolean {
  return NEGATION_PATTERNS.some((pattern) => pattern.test(line));
}

// A new bullet, a version header, a maintainer footer or a blank
// line ends the context of a changelog mention. Negation is judged
// inside the mention's own bullet (or paragraph) only: a "reverted"
// in an unrelated bullet must not turn a real fix mention into a
// REVIEW, and a wrapped "still vulnerable" inside the same bullet
// must still negate it.
function isBulletStart(line: string): boolean {
  return /^\s*[-*+]\s/.test(line) || /^\s*\d+[.)]\s/.test(line);
}

function isChangelogBoundary(line: string): boolean {
  return (
    line.trim() === "" ||
    isBulletStart(line) ||
    /^ -- /.test(line) ||
    /^[A-Za-z0-9.+-]+ \([^)]*\)/.test(line)
  );
}

function mentionContext(lines: string[], index: number): string {
  let start = index;
  while (start > 0 && !isBulletStart(lines[start] as string)) {
    const previous = lines[start - 1] as string;
    if (isBulletStart(previous)) {
      start -= 1;
      break;
    }
    if (isChangelogBoundary(previous)) break;
    start -= 1;
  }
  let end = index;
  while (end + 1 < lines.length) {
    const next = lines[end + 1] as string;
    if (isChangelogBoundary(next)) break;
    end += 1;
  }
  return lines.slice(start, end + 1).join("\n");
}

export function searchChangelog(text: string): ChangelogSearch {
  const matchedTerms: string[] = [];
  const matchedLines: number[] = [];
  const negatedTerms: string[] = [];
  const negatedLines: number[] = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, index) => {
    for (const term of PATCH_EVIDENCE_TERMS) {
      if (!line.includes(term)) continue;
      const context = mentionContext(lines, index);
      if (lineIsNegated(context)) {
        if (!negatedTerms.includes(term)) negatedTerms.push(term);
        negatedLines.push(index + 1);
      } else {
        if (!matchedTerms.includes(term)) matchedTerms.push(term);
        matchedLines.push(index + 1);
      }
    }
  });
  return {
    found: matchedTerms.length > 0,
    matchedTerms,
    matchedLines,
    negatedTerms,
    negatedLines,
  };
}

// --- sudoers ----------------------------------------------------------

// One entry of a sudoers environment list. A plain name, a wildcard
// pattern and a value pattern are distinct list entries in sudo, so
// each carries an identity separate from its display name: removing
// "OUTPUT_CHARSET=UTF-8" must not remove a plain "OUTPUT_CHARSET"
// entry, and removing the plain name must not be assumed to remove
// the value-pattern entry. The identity of a value pattern holds a
// hash of the value, never the value itself, and is internal only:
// inventory and findings print names, never identities or values.
export interface SudoersEnvEntry {
  name: string;
  identity: string;
}

export interface SudoersEnvOp {
  kind: "keep" | "delete" | "check";
  op: "+" | "-" | "=";
  vars: string[];
  entries: SudoersEnvEntry[];
  // True when the Defaults line is scoped to a user, host, command
  // or runas list (Defaults:alice, Defaults@host,
  // Defaults!/usr/bin/su, Defaults>root). A scoped removal or
  // replacement only changes the list for that scope in sudo, so it
  // must never clear entries kept for everyone else.
  scoped: boolean;
  // True only for a command-scoped line (Defaults!/usr/bin/su).
  // sudo applies generic, host, user and runas Defaults in file
  // order first, then command Defaults in a second pass once the
  // command is known (sudoers(5)), so an entry added by a command
  // Defaults line survives an unscoped removal or replacement
  // wherever that removal appears in the file. The other scopes
  // have no second pass: a user/host/runas keep followed by an
  // unscoped removal is removed, in file order.
  commandScoped: boolean;
}

// Environment list operations and include directives in the order
// they appear in the file. sudo applies an included file at the
// position of its @include/@includedir line, so core.ts walks this
// sequence instead of applying a whole file before its includes.
export type SudoersEvent =
  | { type: "op"; op: SudoersEnvOp }
  | { type: "include"; include: { path: string; directory: boolean } };

export interface SudoersDefaults {
  envKeep: string[];
  envDelete: string[];
  envCheck: string[];
  // The env_keep list as sudo applies it. env_delete does not
  // subtract from it: with env_reset on (the default), sudo keeps a
  // variable when env_keep or env_check allows it, and env_delete is
  // only a blacklist for the env_reset-off case (which is its own
  // REVIEW finding). See sudoers(5), "Command environment".
  effectiveEnvKeep: string[];
  envReset: boolean | null;
  // True when any !env_reset occurs in the file, scoped or not, even
  // if a later env_reset re-enables it. For the scope or point in
  // the file where !env_reset applies, the caller environment is
  // inherited by default, so the occurrence itself is the finding;
  // the final flag state alone would hide it.
  envResetOffSeen: boolean;
  // SETENV tags on user specs and a Defaults setenv flag: both let a
  // caller carry environment across the privilege boundary.
  setenvTags: string[];
  setenvDefault: boolean;
  // @include / #include / @includedir / #includedir targets, in order.
  includes: Array<{ path: string; directory: boolean }>;
  envOps: SudoersEnvOp[];
  events: SudoersEvent[];
  issues: ParseIssue[];
}

// sudoers environment lists hold more than plain names: wildcard
// patterns ("LC_*", "OUTPUT_*") and value patterns
// ("OUTPUT_CHARSET=UTF-8") are standard syntax. None of them may be
// dropped silently. A wildcard token is kept as written so the core
// can match it against the dangerous-variable registry; a value
// pattern contributes its variable name plus an identity hashed from
// the value (the value itself is not recorded anywhere). A token in
// none of these shapes is a parse issue, so the verdict is REVIEW
// instead of a silent CLEAR.
const PLAIN_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const WILDCARD_NAME = /^[A-Za-z_*?][A-Za-z0-9_*?]*[*?][A-Za-z0-9_*?]*$/;

function splitVarList(
  value: string,
  lineNo: number,
  issues: ParseIssue[],
): SudoersEnvEntry[] {
  const entries: SudoersEnvEntry[] = [];
  for (const rawToken of unquote(value).split(/[\s,]+/)) {
    const token = unquote(rawToken.trim());
    if (!token) continue;
    if (PLAIN_NAME.test(token) || WILDCARD_NAME.test(token)) {
      entries.push({ name: token, identity: token });
      continue;
    }
    const eq = token.indexOf("=");
    if (eq > 0) {
      const name = token.slice(0, eq);
      const patternValue = token.slice(eq + 1);
      if (
        (PLAIN_NAME.test(name) || WILDCARD_NAME.test(name)) &&
        patternValue.length > 0
      ) {
        const digest = createHash("sha256").update(patternValue).digest("hex");
        entries.push({ name, identity: `${name}=value:${digest}` });
        continue;
      }
    }
    issues.push({
      line: lineNo,
      // Redact anything after "=": values are never printed.
      message:
        `unparseable sudoers environment variable token: ` +
        `${token.split("=")[0]?.slice(0, 60)}${eq >= 0 ? "=..." : ""}`,
    });
  }
  return entries;
}

// Apply one list operation to the audited list. Scope is the trap:
// sudo applies a scoped Defaults line only to its user, host,
// command or runas list, so a scoped "-=" or "=" tightens that one
// scope and leaves the variable kept for everyone else. The audit
// therefore only lets an unscoped "-=" remove entries and an
// unscoped "=" replace the list; a scoped "=" still records its
// entries as kept (for that scope), and a scoped "-=" removes
// nothing from the audited list. That is conservative: a scoped
// removal that happens to cover the only scope keeping a variable
// still verdicts REVIEW, never a silent CLEAR. Removal matches
// entry identity, so a value-pattern entry and the plain name are
// removed only by an entry of the same shape.
//
// Command scope is the second trap, in the opposite direction.
// sudo parses Defaults in two passes: generic, host, user and
// runas Defaults first, in file order, then command Defaults
// (Defaults!/path), which are applied later, once the command is
// known (sudoers(5)). So an entry added by a command Defaults
// line, by "+=" or as an entry of "=", is still kept for that
// command even when an unscoped "-=" or "=" later in the file
// removes or replaces the generic list: the generic operation ran
// in the first pass, before the command entry was added. Such an
// entry is marked commandScoped and an unscoped removal or
// replacement only clears entries without that mark. The mark is
// sticky: the same entry also kept generically is still kept for
// the command after the generic copy is removed. User, host and
// runas scopes get no mark, because sudo applies them in the
// first pass in file order, so an unscoped removal after them
// really does remove their entries.
interface HeldListEntry extends SudoersEnvEntry {
  commandScoped: boolean;
}

function applyListOp(
  list: HeldListEntry[],
  op: "+" | "-" | "=",
  entries: SudoersEnvEntry[],
  scoped: boolean,
  commandScoped: boolean,
): void {
  if (op === "-") {
    if (scoped) return;
    for (const entry of entries) {
      const at = list.findIndex(
        (held) => held.identity === entry.identity && !held.commandScoped,
      );
      if (at >= 0) list.splice(at, 1);
    }
    return;
  }
  if (op === "=" && !scoped) {
    // An unscoped replacement replaces the generic list only;
    // command-scoped entries are added by sudo in the second
    // pass, after this replacement has run.
    for (let at = list.length - 1; at >= 0; at--) {
      if (!(list[at] as HeldListEntry).commandScoped) list.splice(at, 1);
    }
  }
  for (const entry of entries) {
    const held = list.find((candidate) => candidate.identity === entry.identity);
    if (held) {
      if (commandScoped) held.commandScoped = true;
    } else {
      list.push({ ...entry, commandScoped });
    }
  }
}

// A Defaults parameter list starts at the first environment parameter
// keyword. Everything before it on a scoped Defaults line is the
// scope (user, host, command or runas list), which may itself
// contain commas and spaces: Defaults!/usr/bin/su, /bin/mount ...
const PARAM_START =
  /(^|\s)(!?(?:env_reset|setenv)\b|env_(?:keep|delete|check)\s*(?:\+|-)?=)/;

export function parseSudoers(text: string): SudoersDefaults {
  const out: SudoersDefaults = {
    envKeep: [],
    envDelete: [],
    envCheck: [],
    effectiveEnvKeep: [],
    envReset: null,
    envResetOffSeen: false,
    setenvTags: [],
    setenvDefault: false,
    includes: [],
    envOps: [],
    events: [],
    issues: [],
  };
  // Entry-identity lists behind the display-name lists above; the
  // names are filled in from these at the end of the parse.
  const lists: Record<string, HeldListEntry[]> = {
    env_keep: [],
    env_delete: [],
    env_check: [],
  };
  // Every env_reset/setenv flag occurrence counts as accounted
  // input, including one that only toggles a flag back to a state
  // it already had; counting final states instead would report a
  // false parse error on a file that toggles a flag.
  let flagOccurrences = 0;
  const kinds: Record<string, SudoersEnvOp["kind"]> = {
    env_keep: "keep",
    env_delete: "delete",
    env_check: "check",
  };
  for (const { text: raw, line: lineNo } of logicalLines(text)) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    // Include directives start with # or @ and must be read before
    // comment stripping. The included file is part of the surface;
    // core.ts follows it inside the root or reports it unreadable.
    const includeMatch = trimmed.match(/^[#@](includedir|include)\s+(\S+)/);
    if (includeMatch) {
      const include = {
        path: includeMatch[2] as string,
        directory: includeMatch[1] === "includedir",
      };
      out.includes.push(include);
      out.events.push({ type: "include", include });
      continue;
    }
    const line = raw.replace(/#.*$/, "").trim();
    if (!line) continue;
    if (!/^Defaults\b/.test(line)) {
      // User spec: a SETENV tag lets the caller set environment
      // variables for the privileged command. NOSETENV does not match
      // because the tag must start at a word boundary.
      if (/(^|[\s,])SETENV\s*:/.test(line)) {
        out.setenvTags.push(line.slice(0, 120));
      } else if (/\benv_(keep|delete|check|reset)\b/.test(line)) {
        out.issues.push({
          line: lineNo,
          message: `sudoers line mentions an environment option outside Defaults: ${line.slice(0, 60)}`,
        });
      }
      continue;
    }
    // Scoped Defaults: Defaults:user, Defaults@host,
    // Defaults!/path/to/command, Defaults>runas. A scoped env_keep
    // still carries the variable across the boundary for that
    // user/host/command/runas, so additions are audited like plain
    // ones; a scoped removal or replacement, though, only tightens
    // that one scope and must not clear the list for everyone else
    // (see applyListOp). A command-scoped addition is also marked,
    // because sudo applies command Defaults in a second pass after
    // the generic list, so a later unscoped removal or replacement
    // in the file cannot clear it either.
    const afterDefaults = line.replace(/^Defaults\b/, "");
    let rest: string;
    // The scope marker is attached directly to Defaults
    // (Defaults:root, Defaults!/usr/bin/su). A separated marker is a
    // parameter flag instead: Defaults !env_reset.
    const scopeMatch = afterDefaults.match(/^([:@!>])\s*(.*)$/);
    const scoped = scopeMatch !== null;
    const commandScoped = scopeMatch?.[1] === "!";
    if (scopeMatch) {
      const remainder = scopeMatch[2] as string;
      const paramAt = remainder.search(PARAM_START);
      rest = paramAt >= 0 ? remainder.slice(paramAt).trim() : "";
      if (!rest && /\benv_(keep|delete|check|reset)\b/.test(remainder)) {
        out.issues.push({
          line: lineNo,
          message: `unparseable scoped sudoers Defaults entry: ${line.slice(0, 60)}`,
        });
        continue;
      }
    } else {
      rest = afterDefaults.trim();
    }
    if (!rest) continue;
    const accountedBefore = out.envOps.length + out.issues.length + flagOccurrences;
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
        flagOccurrences++;
        out.envReset = true;
        continue;
      }
      if (part === "!env_reset") {
        flagOccurrences++;
        out.envReset = false;
        // The occurrence is recorded even when scoped, and a later
        // env_reset does not erase it: for that scope the caller
        // environment was inherited by default.
        out.envResetOffSeen = true;
        continue;
      }
      if (part === "setenv") {
        flagOccurrences++;
        out.setenvDefault = true;
        continue;
      }
      if (part === "!setenv") {
        flagOccurrences++;
        continue;
      }
      const match = part.match(/^(env_keep|env_delete|env_check)\s*(\+|-)?=\s*(.+)$/);
      if (match) {
        const name = match[1] as string;
        const op = (match[2] as "+" | "-" | undefined) ?? "=";
        const entries = splitVarList(match[3] as string, lineNo, out.issues);
        applyListOp(lists[name] as HeldListEntry[], op, entries, scoped, commandScoped);
        const envOp: SudoersEnvOp = {
          kind: kinds[name] as SudoersEnvOp["kind"],
          op,
          vars: entries.map((entry) => entry.name),
          entries,
          scoped,
          commandScoped,
        };
        out.envOps.push(envOp);
        out.events.push({ type: "op", op: envOp });
        continue;
      }
      if (/^env_(keep|delete|check|reset)\b/.test(part)) {
        out.issues.push({
          line: lineNo,
          message: `unparseable sudoers Defaults entry: ${part.slice(0, 60)}`,
        });
      }
    }
    // No silent skip: a Defaults line that mentions an environment
    // option but produced no operation, flag or issue is itself an
    // issue, because its inheritance cannot be judged.
    const accountedAfter = out.envOps.length + out.issues.length + flagOccurrences;
    if (/\benv_(keep|delete|check|reset)\b/.test(rest) && accountedAfter === accountedBefore) {
      out.issues.push({
        line: lineNo,
        message: `unparseable sudoers Defaults entry: ${line.slice(0, 60)}`,
      });
    }
  }
  // Display names from the entry-identity lists, deduplicated: a
  // plain entry and a value-pattern entry of the same variable are
  // two list entries but one name in the inventory.
  const namesOf = (entries: SudoersEnvEntry[]): string[] => [
    ...new Set(entries.map((entry) => entry.name)),
  ];
  out.envKeep = namesOf(lists.env_keep as HeldListEntry[]);
  out.envDelete = namesOf(lists.env_delete as HeldListEntry[]);
  out.envCheck = namesOf(lists.env_check as HeldListEntry[]);
  // Effective env_keep is the env_keep list itself. env_delete is
  // not subtracted: with env_reset on (the default) it does not
  // cancel env_keep or env_check, whatever the order or scope of
  // the entries; it is only a blacklist when env_reset is off, and
  // env_reset off is already a REVIEW finding on its own.
  out.effectiveEnvKeep = [...out.envKeep];
  return out;
}

// --- systemd unit -----------------------------------------------------

export interface SystemdEnvironmentFile {
  path: string;
  // A leading "-" in the unit makes a missing file acceptable to
  // systemd; an existing but unreadable file is still a problem.
  optional: boolean;
}

export interface SystemdUnit {
  user?: string;
  dynamicUser?: boolean;
  environmentNames: string[];
  // An empty Environment= assignment resets earlier assignments,
  // including ones from the base unit a drop-in overrides.
  environmentReset: boolean;
  environmentFiles: SystemdEnvironmentFile[];
  environmentFilesReset: boolean;
  passEnvironmentNames: string[];
  passEnvironmentReset: boolean;
  issues: ParseIssue[];
}

export function parseSystemdUnit(text: string): SystemdUnit {
  const out: SystemdUnit = {
    environmentNames: [],
    environmentReset: false,
    environmentFiles: [],
    environmentFilesReset: false,
    passEnvironmentNames: [],
    passEnvironmentReset: false,
    issues: [],
  };
  let section = "";
  for (const { text: raw, line: lineNo } of logicalLines(text)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const sectionMatch = line.match(/^\[([^\]]+)\]$/);
    if (sectionMatch) {
      section = sectionMatch[1] as string;
      continue;
    }
    const eq = line.indexOf("=");
    if (eq <= 0) {
      out.issues.push({ line: lineNo, message: "systemd unit line without key=value" });
      continue;
    }
    if (section !== "Service") continue;
    const key = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
    if (key === "User") {
      out.user = value;
    } else if (key === "DynamicUser") {
      out.dynamicUser = ["yes", "true", "on", "1"].includes(value.toLowerCase());
    } else if (key === "Environment") {
      if (value === "") {
        out.environmentNames = [];
        out.environmentReset = true;
        continue;
      }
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
            line: lineNo,
            message: "systemd Environment entry without NAME=value shape",
          });
        }
      }
    } else if (key === "EnvironmentFile") {
      if (value === "") {
        out.environmentFiles = [];
        out.environmentFilesReset = true;
        continue;
      }
      const optional = value.startsWith("-");
      const filePath = unquote(optional ? value.slice(1).trim() : value);
      out.environmentFiles.push({ path: filePath, optional });
    } else if (key === "PassEnvironment") {
      if (value === "") {
        out.passEnvironmentNames = [];
        out.passEnvironmentReset = true;
        continue;
      }
      for (const token of value.split(/\s+/)) {
        const name = token.split("=")[0] as string;
        if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
          if (!out.passEnvironmentNames.includes(name)) {
            out.passEnvironmentNames.push(name);
          }
        } else if (token) {
          out.issues.push({
            line: lineNo,
            message: "systemd PassEnvironment entry without a variable name",
          });
        }
      }
    } else if (key === "UnsetEnvironment") {
      // Recorded nowhere on purpose: unsetting is conservative to
      // ignore (a variable set and later unset still verdicts
      // REVIEW), never a silent CLEAR.
      continue;
    }
  }
  return out;
}

// --- systemd EnvironmentFile contents ---------------------------------

export interface EnvAssignments {
  names: string[];
  issues: ParseIssue[];
}

// EnvironmentFile format: NAME=value lines, # comments, optional
// quotes around values, backslash continuation. Only names are
// recorded, never values.
export function parseEnvironmentFile(text: string): EnvAssignments {
  const out: EnvAssignments = { names: [], issues: [] };
  for (const { text: raw, line: lineNo } of logicalLines(text)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const withoutExport = line.replace(/^export\s+/, "");
    const match = withoutExport.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    if (match) {
      if (!out.names.includes(match[1] as string)) out.names.push(match[1] as string);
    } else {
      out.issues.push({
        line: lineNo,
        message: "environment file line without NAME=value shape",
      });
    }
  }
  return out;
}

// --- cron and PAM environment ----------------------------------------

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
