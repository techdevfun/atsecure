// End-to-end CLI tests on synthetic rootfs trees generated in temp
// directories (git cannot store setuid mode bits, and a non-root test
// runner cannot chown fixtures to root, so ownership is recorded with
// the same --owners manifest an extracted rootfs would use).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const cli = path.join(repoRoot, "dist", "cli.js");

function run(args) {
  const result = spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function write(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content);
}

function makeTree(t, { changelog, sudoers, systemd, cron } = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "atsecure-e2e-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const root = path.join(tmp, "rootfs");
  write(root, "etc/os-release", 'PRETTY_NAME="Debian GNU/Linux 12"\nID=debian\nVERSION_ID="12"\n');
  write(root, "var/lib/dpkg/status", "Package: libc6\nVersion: 2.36-9+deb12u7\n\n");
  if (changelog !== undefined) {
    write(root, "usr/share/doc/libc6/changelog.Debian", changelog);
  }
  write(root, "usr/lib/locale/locale-archive", "placeholder\n");
  const su = path.join(root, "usr/bin/su");
  fs.mkdirSync(path.dirname(su), { recursive: true });
  fs.writeFileSync(su, "synthetic setuid fixture, never executed\n");
  fs.chmodSync(su, 0o4755);
  if (sudoers) write(root, "etc/sudoers.d/keep", sudoers);
  if (systemd) write(root, "etc/systemd/system/app.service", systemd);
  if (cron) write(root, "etc/crontab", cron);
  const owners = path.join(tmp, "owners.json");
  fs.writeFileSync(owners, JSON.stringify({ "usr/bin/su": 0 }));
  return { tmp, root, owners };
}

const CHANGELOG_NO_CVE = "glibc (2.36-9+deb12u7)\n\n  * Unrelated fix.\n";
const CHANGELOG_CVE = "glibc (2.36-9+deb12u8)\n\n  * Fix CVE-2026-136270 (GLIBC-SA-2026-0033).\n";

test("replay: EXPOSED, patched CLEAR, env_keep REVIEW, musl CLEAR", () => {
  const { status, stdout } = run(["replay"]);
  assert.equal(status, 0);
  assert.match(stdout, /verdict: EXPOSED \(exit 2\)/);
  assert.match(stdout, /GLIBC_EXPOSED_CVE_2026_136270/);
  assert.match(stdout, /verdict: CLEAR \(exit 0\)/);
  assert.match(stdout, /verdict: REVIEW \(exit 1\)/);
  assert.match(stdout, /SUDO_ENV_KEEP_DANGEROUS/);
  assert.match(stdout, /OUTPUT_CHARSET/);
  assert.match(stdout, /LD_PRELOAD/);
  assert.match(stdout, /NOT_GLIBC/);
});

test("check: vulnerable tree is EXPOSED with exit 2 and named preconditions", (t) => {
  const { root, owners } = makeTree(t, { changelog: CHANGELOG_NO_CVE });
  const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
  assert.equal(status, 2);
  assert.match(stdout, /verdict: EXPOSED/);
  assert.match(stdout, /glibc 2\.36 in affected range/);
  assert.match(stdout, /root-owned setuid binaries: usr\/bin\/su/);
  assert.match(stdout, /locale archive present/);
});

test("check: changelog with the CVE is CLEAR with exit 0", (t) => {
  const { root, owners } = makeTree(t, { changelog: CHANGELOG_CVE });
  const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
  assert.equal(status, 0);
  assert.match(stdout, /verdict: CLEAR/);
  assert.match(stdout, /GLIBC_PATCH_EVIDENCE_FOUND/);
});

test("check: missing changelog is REVIEW (unknown), never EXPOSED", (t) => {
  const { root, owners } = makeTree(t, {});
  const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
  assert.equal(status, 1);
  assert.match(stdout, /GLIBC_PATCH_STATE_UNKNOWN/);
  assert.match(stdout, /changelog\.Debian\.gz \(absent\)/);
});

test("check: sudo env_keep of dangerous variables is REVIEW naming them", (t) => {
  const { root, owners } = makeTree(t, {
    changelog: CHANGELOG_CVE,
    sudoers: 'Defaults env_keep += "OUTPUT_CHARSET LD_PRELOAD"\n',
  });
  const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
  assert.equal(status, 1);
  assert.match(stdout, /SUDO_ENV_KEEP_DANGEROUS etc\/sudoers\.d\/keep OUTPUT_CHARSET/);
  assert.match(stdout, /SUDO_ENV_KEEP_DANGEROUS etc\/sudoers\.d\/keep LD_PRELOAD/);
});

test("check: systemd root service and cron dangerous variables are REVIEW", (t) => {
  const { root, owners } = makeTree(t, {
    changelog: CHANGELOG_CVE,
    systemd: "[Service]\nEnvironment=GCONV_PATH=/tmp/x\nExecStart=/usr/bin/app\n",
    cron: "NLSPATH=/tmp/catalogs\n17 * * * * root /usr/bin/job\n",
  });
  const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
  assert.equal(status, 1);
  assert.match(stdout, /SYSTEMD_ENV_DANGEROUS/);
  assert.match(stdout, /CRON_ENV_DANGEROUS/);
  // Values are never printed, only names.
  assert.doesNotMatch(stdout, /\/tmp\/catalogs/);
});

test("check: receipt JSON, SARIF shape, policy expiry and baseline diff", (t) => {
  const { tmp, root, owners } = makeTree(t, {
    changelog: CHANGELOG_CVE,
    sudoers: 'Defaults env_keep += "OUTPUT_CHARSET"\n',
  });
  const receiptPath = path.join(tmp, "receipt.json");
  const sarifPath = path.join(tmp, "out.sarif");
  const first = run([
    "check", "--root", root, "--owners", owners,
    "--out", receiptPath, "--sarif", sarifPath, "--json",
  ]);
  assert.equal(first.status, 1);
  const receipt = JSON.parse(fs.readFileSync(receiptPath, "utf8"));
  assert.equal(receipt.verdict, "REVIEW");
  assert.equal(receipt.registryVersion, "2026-12-31.1");
  assert.ok(Array.isArray(receipt.patchEvidence.searched));
  assert.ok(receipt.patchEvidence.searched.length >= 5);
  const sarif = JSON.parse(fs.readFileSync(sarifPath, "utf8"));
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "atsecure");
  assert.ok(sarif.runs[0].results.some((r) => r.ruleId === "SUDO_ENV_KEEP_DANGEROUS"));

  // Unexpired allowlist suppresses; the same entry expired does not.
  const policyPath = path.join(tmp, "policy.json");
  const entry = {
    code: "SUDO_ENV_KEEP_DANGEROUS",
    path: "etc/sudoers.d/keep",
    owner: "platform-team",
    rationale: "test fixture",
    expiry: "2999-01-01",
  };
  fs.writeFileSync(policyPath, JSON.stringify({ allowlist: [entry] }));
  const suppressed = run(["check", "--root", root, "--owners", owners, "--policy", policyPath]);
  assert.equal(suppressed.status, 0);
  assert.match(suppressed.stdout, /suppressed by policy: 1/);

  entry.expiry = "2000-01-01";
  fs.writeFileSync(policyPath, JSON.stringify({ allowlist: [entry] }));
  const expired = run(["check", "--root", root, "--owners", owners, "--policy", policyPath]);
  assert.equal(expired.status, 1);
  assert.match(expired.stdout, /POLICY_ALLOWLIST_EXPIRED/);

  // Baseline diff against the first receipt: nothing new.
  const diff = run(["check", "--root", root, "--owners", owners, "--baseline", receiptPath]);
  assert.match(diff.stdout, /baseline diff: 0 new, 0 resolved/);
});

test("inventory: JSON carries classification evidence", (t) => {
  const { root, owners } = makeTree(t, { changelog: CHANGELOG_NO_CVE });
  const { status, stdout } = run(["inventory", "--root", root, "--owners", owners, "--json"]);
  assert.equal(status, 0);
  const inv = JSON.parse(stdout);
  assert.equal(inv.libc.kind, "glibc");
  assert.equal(inv.libc.version, "2.36");
  assert.equal(inv.setuidBinaries.length, 1);
  assert.equal(inv.setuidBinaries[0].path, "usr/bin/su");
  assert.equal(inv.locale.present, true);
});

test("explain and playbook carry sources, checked date and caveats", () => {
  const cve = run(["explain", "cve"]);
  assert.equal(cve.status, 0);
  assert.match(cve.stdout, /GLIBC-SA-2026-0033/);
  assert.match(cve.stdout, /Checked 2026-12-31/);
  assert.match(cve.stdout, /No exploitation in the\s+wild was reported/);
  const limits = run(["explain", "limits"]);
  assert.match(limits.stdout, /not proof of exploitability/);
  const playbook = run(["playbook"]);
  assert.match(playbook.stdout, /Patch glibc through your distribution/);
});

test("init writes policy and workflow, refuses to overwrite", (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "atsecure-init-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const first = run(["init", "--dir", tmp]);
  assert.equal(first.status, 0);
  assert.ok(fs.existsSync(path.join(tmp, "atsecure-policy.json")));
  const workflow = fs.readFileSync(path.join(tmp, ".github/workflows/atsecure.yml"), "utf8");
  assert.match(workflow, /permissions:\n  contents: read/);
  assert.match(workflow, /techdevfun\/atsecure@v0\.1\.0/);
  const second = run(["init", "--dir", tmp]);
  assert.notEqual(second.status, 0);
});

test("preflight catches a planted non-ASCII string (negative probe)", (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "atsecure-preflight-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  // Planted probe assembled from code points so this test file itself
  // stays clean under the same preflight.
  const probe = "xin ch" + String.fromCodePoint(0xe0) + "o";
  fs.writeFileSync(path.join(tmp, "probe.md"), probe + "\n");
  const result = spawnSync(
    process.execPath,
    [path.join(repoRoot, "scripts", "preflight.js"), tmp],
    { encoding: "utf8" },
  );
  assert.equal(result.status, 1);
  assert.match(result.stderr, /non-ASCII/);
});

test("mcp: handshake, tools list and a check call", async (t) => {
  // The patched example tree has no setuid fixture, so the verdict is
  // CLEAR regardless of the test runner uid.
  const root = path.join(repoRoot, "examples", "patched");
  const child = spawn(process.execPath, [cli, "mcp"], { stdio: ["pipe", "pipe", "pipe"] });
  t.after(() => child.kill());
  const responses = [];
  child.stdout.setEncoding("utf8");
  const done = new Promise((resolve) => {
    let buffer = "";
    child.stdout.on("data", (chunk) => {
      buffer += chunk;
      const lines = buffer.split("\n").filter(Boolean);
      if (lines.length >= 3) resolve(lines.map((line) => JSON.parse(line)));
    });
  });
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n");
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n");
  child.stdin.write(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "check", arguments: { root } },
    }) + "\n",
  );
  const lines = await done;
  responses.push(...lines);
  assert.equal(responses[0].result.serverInfo.name, "atsecure");
  const toolNames = responses[1].result.tools.map((tool) => tool.name);
  assert.deepEqual(toolNames, ["inventory", "check", "explain"]);
  const callResult = JSON.parse(responses[2].result.content[0].text);
  assert.equal(callResult.verdict, "CLEAR");
  child.stdin.end();
});
