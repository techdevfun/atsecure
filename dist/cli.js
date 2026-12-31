#!/usr/bin/env node
// atsecure CLI: patch evidence for CVE-2026-136270 plus a privileged
// surface audit (setuid binaries and environment inheritance).
// Defensive and offline: it never runs setuid binaries, never sets
// dangerous variables, and never executes scanned code.
import * as fs from "node:fs";
import * as path from "node:path";
import { check, inventory, parsePolicy, receipt, sarif, VERSION, } from "./core.js";
import { explain, playbook } from "./explain.js";
import { formatReplay, runReplay } from "./replay.js";
import { serveMcp } from "./mcp.js";
const HELP = `atsecure ${VERSION} - prove the glibc patch landed, audit the privileged surface

Usage:
  atsecure inventory --root <dir> [--json] [--owners owners.json]
  atsecure check --root <dir> [--json] [--sarif <file>] [--out receipt.json]
                 [--policy policy.json] [--baseline receipt.json]
                 [--owners owners.json]
  atsecure replay
  atsecure explain [cve|env|limits]
  atsecure init [--dir <dir>]
  atsecure playbook
  atsecure mcp

Verdicts and exit codes (check):
  EXPOSED  exit 2  affected glibc, complete changelog evidence with
                   no patch mention, root setuid and locale present;
                   policy can never suppress this verdict
  REVIEW   exit 1  patch state unknown (missing, empty, unreadable or
                   negated changelog evidence), unreadable config,
                   or an inheritance/surface finding needs a human
                   decision
  CLEAR    exit 0  fixed glibc, glibc below the affected range, musl
                   with package or loader evidence, or patch evidence
                   found, and no REVIEW findings

atsecure is defensive evidence tooling. It never runs setuid binaries,
never sets OUTPUT_CHARSET or any dangerous variable, and works offline.
Environment values are never printed, only variable names.
`;
function parseFlags(args) {
    const flags = { json: false };
    for (let i = 0; i < args.length; i++) {
        const arg = args[i];
        const next = () => {
            const value = args[++i];
            if (!value)
                throw new Error(`missing value for ${arg}`);
            return value;
        };
        if (arg === "--root")
            flags.root = next();
        else if (arg === "--json")
            flags.json = true;
        else if (arg === "--sarif")
            flags.sarif = next();
        else if (arg === "--out")
            flags.out = next();
        else if (arg === "--policy")
            flags.policy = next();
        else if (arg === "--baseline")
            flags.baseline = next();
        else if (arg === "--owners")
            flags.owners = next();
        else if (arg === "--dir")
            flags.dir = next();
        else
            throw new Error(`unknown flag: ${arg}`);
    }
    return flags;
}
function loadOwners(file) {
    if (!file)
        return undefined;
    const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
    const owners = {};
    for (const [key, value] of Object.entries(parsed)) {
        if (typeof value === "number")
            owners[key] = value;
    }
    return owners;
}
function formatInventory(inv) {
    const lines = [];
    lines.push(`root: ${inv.root}`);
    lines.push(`os: ${inv.os.prettyName ?? inv.os.id ?? "unknown"}${inv.os.source ? ` (from ${inv.os.source})` : ""}`);
    lines.push(`libc: ${inv.libc.kind}${inv.libc.version ? ` ${inv.libc.version}` : ""}`);
    for (const evidence of inv.libc.evidence)
        lines.push(`  evidence: ${evidence}`);
    lines.push(`patch evidence found: ${inv.patchEvidence.found ? "yes" : "no"}`);
    for (const searched of inv.patchEvidence.searched) {
        lines.push(`  searched: ${searched.path} (${searched.status}${searched.matchedTerms.length > 0 ? `, matched ${searched.matchedTerms.join(", ")}` : ""}${searched.negatedTerms.length > 0
            ? `, negated mention ${searched.negatedTerms.join(", ")}`
            : ""})`);
    }
    if (inv.unreadable.length > 0) {
        lines.push(`unreadable configuration: ${inv.unreadable.length} path(s)`);
        for (const item of inv.unreadable) {
            lines.push(`  ${item.path} (${item.what})`);
        }
    }
    lines.push(`locale/translation present: ${inv.locale.present ? "yes" : "no"}`);
    for (const evidence of inv.locale.evidence)
        lines.push(`  evidence: ${evidence}`);
    lines.push(`setuid/setgid binaries: ${inv.setuidBinaries.length}`);
    for (const binary of inv.setuidBinaries) {
        lines.push(`  ${binary.path} mode ${binary.mode} uid ${binary.ownerUid} gid ${binary.ownerGid}${binary.setuid ? " setuid" : ""}${binary.setgid ? " setgid" : ""}`);
    }
    lines.push(`walk: ${inv.walk.entriesVisited} entries${inv.walk.truncated ? " (truncated at cap)" : ""}${inv.walk.skippedDirs.length > 0 ? `, skipped ${inv.walk.skippedDirs.join(", ")}` : ""}${inv.walk.unreadablePaths.length > 0
        ? `, ${inv.walk.unreadablePaths.length} unreadable path(s)`
        : ""}`);
    lines.push(`environment inheritance surface: ${inv.envSurface.length} item(s)`);
    for (const item of inv.envSurface) {
        lines.push(`  [${item.kind}] ${item.path}: ${item.detail}`);
    }
    if (inv.parseIssues.length > 0) {
        lines.push(`parse issues: ${inv.parseIssues.length} file(s)`);
        for (const group of inv.parseIssues) {
            for (const issue of group.issues) {
                lines.push(`  ${group.path} line ${issue.line}: ${issue.message}`);
            }
        }
    }
    return lines.join("\n");
}
function formatCheck(result) {
    const lines = [];
    lines.push(`verdict: ${result.verdict} (exit ${result.exitCode})`);
    lines.push(`libc: ${result.inventory.libc.kind}${result.inventory.libc.version ? ` ${result.inventory.libc.version}` : ""}; patch evidence: ${result.inventory.patchEvidence.found ? "found" : "not found"}; ` +
        `setuid/setgid: ${result.inventory.setuidBinaries.length}; locale: ${result.inventory.locale.present ? "present" : "absent"}`);
    for (const finding of result.findings) {
        lines.push(`[${finding.severity}] ${finding.code}${finding.path ? ` ${finding.path}` : ""}${finding.variable ? ` ${finding.variable}` : ""}: ${finding.message}`);
        for (const evidence of finding.evidence)
            lines.push(`  evidence: ${evidence}`);
    }
    if (result.suppressed.length > 0) {
        lines.push(`suppressed by policy: ${result.suppressed.length} finding(s)`);
        for (const finding of result.suppressed) {
            lines.push(`  [suppressed] ${finding.code}${finding.path ? ` ${finding.path}` : ""}`);
        }
    }
    if (result.baselineDiff) {
        lines.push(`baseline diff: ${result.baselineDiff.newFindings.length} new, ${result.baselineDiff.resolvedFindings.length} resolved`);
        for (const key of result.baselineDiff.newFindings)
            lines.push(`  new: ${key}`);
        for (const key of result.baselineDiff.resolvedFindings)
            lines.push(`  resolved: ${key}`);
    }
    return lines.join("\n");
}
const EXAMPLE_POLICY = {
    allowlist: [
        {
            code: "SUDO_ENV_KEEP_DANGEROUS",
            path: "etc/sudoers.d/example",
            owner: "platform-team",
            rationale: "Replace with the real reason this finding is accepted, or delete the entry.",
            expiry: "2027-01-31",
        },
    ],
};
const EXAMPLE_WORKFLOW = [
    "name: atsecure",
    "",
    "on:",
    "  push:",
    "  pull_request:",
    "",
    "permissions:",
    "  contents: read",
    "",
    "jobs:",
    "  atsecure:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "      # Point root at an extracted rootfs or image tree in your repo.",
    "      - uses: techdevfun/atsecure@v0.1.0",
    "        with:",
    "          root: rootfs",
    "          fail-on: review",
    "",
].join("\n");
function init(dir) {
    fs.mkdirSync(dir, { recursive: true });
    const policyPath = path.join(dir, "atsecure-policy.json");
    const workflowDir = path.join(dir, ".github", "workflows");
    fs.mkdirSync(workflowDir, { recursive: true });
    const workflowPath = path.join(workflowDir, "atsecure.yml");
    for (const [file, content] of [
        [policyPath, JSON.stringify(EXAMPLE_POLICY, null, 2) + "\n"],
        [workflowPath, EXAMPLE_WORKFLOW],
    ]) {
        if (fs.existsSync(file))
            throw new Error(`refusing to overwrite existing file: ${file}`);
        fs.writeFileSync(file, content);
    }
    return [policyPath, workflowPath];
}
function main(argv) {
    const [command, ...rest] = argv;
    if (!command || command === "--help" || command === "-h" || command === "help") {
        process.stdout.write(HELP);
        return 0;
    }
    if (command === "--version" || command === "-v") {
        process.stdout.write(`atsecure ${VERSION}\n`);
        return 0;
    }
    if (command === "replay") {
        process.stdout.write(formatReplay(runReplay()) + "\n");
        return 0;
    }
    if (command === "explain") {
        const topic = (rest[0] ?? "cve");
        if (!["cve", "env", "limits"].includes(topic)) {
            throw new Error(`unknown explain topic: ${topic} (expected cve, env or limits)`);
        }
        process.stdout.write(explain(topic) + "\n");
        return 0;
    }
    if (command === "playbook") {
        process.stdout.write(playbook() + "\n");
        return 0;
    }
    if (command === "init") {
        const flags = parseFlags(rest);
        const written = init(flags.dir ?? ".");
        for (const file of written)
            process.stdout.write(`wrote ${file}\n`);
        return 0;
    }
    if (command === "mcp") {
        serveMcp();
        return 0;
    }
    if (command === "inventory") {
        const flags = parseFlags(rest);
        if (!flags.root)
            throw new Error("inventory requires --root <dir>");
        const inv = inventory(flags.root, { owners: loadOwners(flags.owners) });
        process.stdout.write((flags.json ? JSON.stringify(inv, null, 2) : formatInventory(inv)) + "\n");
        return 0;
    }
    if (command === "check") {
        const flags = parseFlags(rest);
        if (!flags.root)
            throw new Error("check requires --root <dir>");
        const policy = flags.policy
            ? parsePolicy(fs.readFileSync(flags.policy, "utf8"))
            : undefined;
        const baseline = flags.baseline
            ? JSON.parse(fs.readFileSync(flags.baseline, "utf8"))
            : undefined;
        const result = check(flags.root, {
            policy,
            baseline,
            owners: loadOwners(flags.owners),
        });
        const receiptJson = receipt(result);
        if (flags.out)
            fs.writeFileSync(flags.out, JSON.stringify(receiptJson, null, 2) + "\n");
        if (flags.sarif) {
            fs.writeFileSync(flags.sarif, JSON.stringify(sarif(result), null, 2) + "\n");
        }
        process.stdout.write((flags.json ? JSON.stringify(receiptJson, null, 2) : formatCheck(result)) + "\n");
        return result.exitCode;
    }
    throw new Error(`unknown command: ${command} (try atsecure --help)`);
}
try {
    process.exitCode = main(process.argv.slice(2));
}
catch (error) {
    process.stderr.write(`atsecure: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 64;
}
