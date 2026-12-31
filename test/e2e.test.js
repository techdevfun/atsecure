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

function makeTree(t, { changelog, sudoers, systemd, cron, files, dpkg } = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "atsecure-e2e-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const root = path.join(tmp, "rootfs");
  write(root, "etc/os-release", 'PRETTY_NAME="Debian GNU/Linux 12"\nID=debian\nVERSION_ID="12"\n');
  write(
    root,
    "var/lib/dpkg/status",
    dpkg ?? "Package: libc6\nVersion: 2.36-9+deb12u7\nStatus: install ok installed\n\n",
  );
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
  for (const [rel, content] of Object.entries(files ?? {})) {
    if (content === null) {
      fs.mkdirSync(path.join(root, rel), { recursive: true });
    } else {
      write(root, rel, content);
    }
  }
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

// --- gap-fill regression tests: council round 1 false-CLEAR probes ---
// Each test locks the verdict and exit code for one probe the
// independent council found wrong. Patched trees must not verdict
// CLEAR when the environment surface carries a dangerous variable
// through a standard config shape.

test("check: scoped sudoers Defaults env_keep is REVIEW, never silent CLEAR", (t) => {
  for (const line of [
    'Defaults:root env_keep += "OUTPUT_CHARSET"',
    'Defaults!/usr/bin/su env_keep += "OUTPUT_CHARSET"',
    'Defaults@buildhost env_keep += "OUTPUT_CHARSET"',
    'Defaults>root env_keep += "OUTPUT_CHARSET"',
  ]) {
    const { root, owners } = makeTree(t, {
      changelog: CHANGELOG_CVE,
      sudoers: line + "\n",
    });
    const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
    assert.equal(status, 1, line);
    assert.match(stdout, /verdict: REVIEW/, line);
    assert.match(stdout, /SUDO_ENV_KEEP_DANGEROUS .* OUTPUT_CHARSET/, line);
  }
});

test("check: sudoers line continuation and SETENV tag are REVIEW", (t) => {
  const cont = makeTree(t, {
    changelog: CHANGELOG_CVE,
    sudoers: 'Defaults env_keep += "OUTPUT_CHARSET \\\n  LD_PRELOAD"\n',
  });
  const contRun = run(["check", "--root", cont.root, "--owners", cont.owners]);
  assert.equal(contRun.status, 1);
  assert.match(contRun.stdout, /SUDO_ENV_KEEP_DANGEROUS .* OUTPUT_CHARSET/);
  assert.match(contRun.stdout, /SUDO_ENV_KEEP_DANGEROUS .* LD_PRELOAD/);

  const setenv = makeTree(t, {
    changelog: CHANGELOG_CVE,
    files: { "etc/sudoers": "alice ALL=(root) SETENV: /usr/bin/su\n" },
  });
  const setenvRun = run(["check", "--root", setenv.root, "--owners", setenv.owners]);
  assert.equal(setenvRun.status, 1);
  assert.match(setenvRun.stdout, /SUDO_SETENV_TAG/);
});

test("check: env_delete does not cancel env_keep/env_check, env_reset off once", (t) => {
  // Council round 2 HIGH: env_delete is only a blacklist when
  // env_reset is off; with env_reset on or defaulted it must not
  // turn a kept dangerous variable into a silent CLEAR, whatever
  // the order, scope or file layout.
  const cases = [
    {
      sudoers:
        'Defaults env_keep += "OUTPUT_CHARSET"\nDefaults env_delete += "OUTPUT_CHARSET"\n',
    },
    {
      sudoers:
        'Defaults env_reset\nDefaults env_keep += "OUTPUT_CHARSET"\n' +
        'Defaults env_delete += "OUTPUT_CHARSET"\n',
    },
    {
      sudoers:
        'Defaults env_check += "OUTPUT_CHARSET"\nDefaults env_delete += "OUTPUT_CHARSET"\n',
    },
    {
      sudoers:
        'Defaults env_keep += "OUTPUT_CHARSET"\n' +
        'Defaults:alice env_delete += "OUTPUT_CHARSET"\n',
    },
    {
      files: {
        "etc/sudoers":
          'Defaults env_delete += "OUTPUT_CHARSET"\n@includedir /etc/sudoers.d\n',
        "etc/sudoers.d/zz": 'Defaults env_keep += "OUTPUT_CHARSET"\n',
      },
    },
  ];
  for (const fixture of cases) {
    const { root, owners } = makeTree(t, { changelog: CHANGELOG_CVE, ...fixture });
    const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
    assert.equal(status, 1, JSON.stringify(fixture));
    assert.match(stdout, /verdict: REVIEW/);
    assert.match(stdout, /SUDO_ENV_KEEP_DANGEROUS .* OUTPUT_CHARSET/);
  }

  const resetOff = makeTree(t, {
    changelog: CHANGELOG_CVE,
    sudoers: "Defaults !env_reset\n",
  });
  const resetRun = run(["check", "--root", resetOff.root, "--owners", resetOff.owners]);
  assert.equal(resetRun.status, 1);
  assert.equal(resetRun.stdout.match(/SUDO_ENV_RESET_OFF/g).length, 1);
});

test("check: wildcard and value-pattern env_keep tokens are REVIEW, never dropped", (t) => {
  for (const [line, variable] of [
    ['Defaults env_keep += "LC_*"', "LC_\\*"],
    ['Defaults env_keep += "OUTPUT_*"', "OUTPUT_\\*"],
    ['Defaults env_keep += "OUTPUT_CHARSET=UTF-8"', "OUTPUT_CHARSET"],
  ]) {
    const { root, owners } = makeTree(t, {
      changelog: CHANGELOG_CVE,
      sudoers: line + "\n",
    });
    const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
    assert.equal(status, 1, line);
    assert.match(stdout, /verdict: REVIEW/, line);
    assert.match(stdout, new RegExp(`SUDO_ENV_KEEP_DANGEROUS .* ${variable}`), line);
    assert.doesNotMatch(stdout, /no environment Defaults found/, line);
    const inv = run(["inventory", "--root", root, "--owners", owners, "--json"]);
    assert.equal(inv.status, 0, line);
    assert.doesNotMatch(inv.stdout, /no environment Defaults found/, line);
  }
  // An unknown token shape is a parse issue REVIEW, not a silent drop.
  const unknown = makeTree(t, {
    changelog: CHANGELOG_CVE,
    sudoers: 'Defaults env_keep += "NOT-A-VAR"\n',
  });
  const unknownRun = run(["check", "--root", unknown.root, "--owners", unknown.owners]);
  assert.equal(unknownRun.status, 1);
  assert.match(unknownRun.stdout, /PARSE_ERROR/);
});

test("check: scoped env list removal, include position, value-pattern identity", (t) => {
  // Council round 3 HIGH: a scoped "-=" or "=" only tightens its
  // user/host/command/runas scope in sudo, so it must not clear a
  // variable kept for everyone else; an included file applies at
  // the @includedir position, not after the including file; and
  // removing a value-pattern entry must not remove the plain name.
  // Every case below is REVIEW exit 1, never a silent CLEAR.
  const keep = 'Defaults env_keep += "OUTPUT_CHARSET"\n';
  const reviewCases = [
    { files: { "etc/sudoers": keep + 'Defaults:alice env_keep -= "OUTPUT_CHARSET"\n' } },
    { files: { "etc/sudoers": keep + 'Defaults@myhost env_keep -= "OUTPUT_CHARSET"\n' } },
    { files: { "etc/sudoers": keep + 'Defaults!/usr/bin/su env_keep -= "OUTPUT_CHARSET"\n' } },
    { files: { "etc/sudoers": keep + 'Defaults>root env_keep -= "OUTPUT_CHARSET"\n' } },
    { files: { "etc/sudoers": keep + 'Defaults:alice env_keep = "FOO"\n' } },
    {
      files: {
        "etc/sudoers":
          'Defaults env_check += "OUTPUT_CHARSET"\n' +
          'Defaults:alice env_check -= "OUTPUT_CHARSET"\n',
      },
    },
    {
      files: {
        "etc/sudoers": keep + "@includedir /etc/sudoers.d\n",
        "etc/sudoers.d/zz": 'Defaults:alice env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
    {
      files: {
        "etc/sudoers": keep + "@includedir /etc/sudoers.d\n" + keep,
        "etc/sudoers.d/a": 'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
    { files: { "etc/sudoers": keep + 'Defaults env_keep -= "OUTPUT_CHARSET=UTF-8"\n' } },
    {
      // No @includedir directive: sudo never reads the drop-in, so
      // its removal must not clear the main file's kept variable.
      files: {
        "etc/sudoers": keep,
        "etc/sudoers.d/a": 'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
  ];
  for (const fixture of reviewCases) {
    const { root, owners } = makeTree(t, { changelog: CHANGELOG_CVE, ...fixture });
    const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
    assert.equal(status, 1, JSON.stringify(fixture));
    assert.match(stdout, /verdict: REVIEW/, JSON.stringify(fixture));
    assert.match(stdout, /SUDO_ENV_KEEP_DANGEROUS .* OUTPUT_CHARSET/);
  }

  // The unscoped forms still remove and replace for everyone, an
  // include removal with no later re-keep clears, and removing the
  // exact value-pattern entry clears: no false REVIEW either.
  const clearCases = [
    { files: { "etc/sudoers": keep + 'Defaults env_keep -= "OUTPUT_CHARSET"\n' } },
    { files: { "etc/sudoers": keep + 'Defaults env_keep = "FOO"\n' } },
    {
      files: {
        "etc/sudoers": keep + "@includedir /etc/sudoers.d\n",
        "etc/sudoers.d/a": 'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
    {
      files: {
        "etc/sudoers":
          'Defaults env_keep += "OUTPUT_CHARSET=UTF-8"\n' +
          'Defaults env_keep -= "OUTPUT_CHARSET=UTF-8"\n',
      },
    },
  ];
  for (const fixture of clearCases) {
    const { root, owners } = makeTree(t, { changelog: CHANGELOG_CVE, ...fixture });
    const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
    assert.equal(status, 0, JSON.stringify(fixture));
    assert.match(stdout, /verdict: CLEAR/, JSON.stringify(fixture));
  }

  // A scoped !env_reset later re-enabled in the same file is
  // REVIEW for the occurrence itself, with no false parse error.
  const reset = makeTree(t, {
    changelog: CHANGELOG_CVE,
    files: { "etc/sudoers": "Defaults:alice !env_reset\nDefaults env_reset\n" },
  });
  const resetRun = run(["check", "--root", reset.root, "--owners", reset.owners]);
  assert.equal(resetRun.status, 1);
  assert.match(resetRun.stdout, /verdict: REVIEW/);
  assert.match(resetRun.stdout, /SUDO_ENV_RESET_OFF/);
  assert.doesNotMatch(resetRun.stdout, /PARSE_ERROR/);
});

test("check: @includedir name rule, removals in skipped files never clear", (t) => {
  // Council round 4 HIGH: sudo skips files in an @includedir
  // listing whose name contains "." or ends in "~" (sudoers(5)),
  // so a removal or replacement in such a file tightens nothing
  // in sudo and must not clear a variable kept for everyone. The
  // file is still audited conservatively for kept variables, the
  // same direction as an unincluded drop-in. Every case below is
  // REVIEW exit 1, never a silent CLEAR.
  const keep = 'Defaults env_keep += "OUTPUT_CHARSET"\n';
  const check = 'Defaults env_check += "OUTPUT_CHARSET"\n';
  const includedir = keep + "@includedir /etc/sudoers.d\n";
  const reviewCases = [
    // The four council probes: .bak, .conf, dotfile, trailing ~.
    { files: { "etc/sudoers": includedir, "etc/sudoers.d/zz.bak": 'Defaults env_keep -= "OUTPUT_CHARSET"\n' } },
    { files: { "etc/sudoers": includedir, "etc/sudoers.d/10-hardening.conf": 'Defaults env_keep -= "OUTPUT_CHARSET"\n' } },
    { files: { "etc/sudoers": includedir, "etc/sudoers.d/.hidden": 'Defaults env_keep -= "OUTPUT_CHARSET"\n' } },
    { files: { "etc/sudoers": includedir, "etc/sudoers.d/remove~": 'Defaults env_keep -= "OUTPUT_CHARSET"\n' } },
    // Replacement "=" in a skipped file, env_keep and env_check.
    { files: { "etc/sudoers": includedir, "etc/sudoers.d/10-hardening.conf": 'Defaults env_keep = "FOO"\n' } },
    {
      files: {
        "etc/sudoers": check + "@includedir /etc/sudoers.d\n",
        "etc/sudoers.d/zz.bak": 'Defaults env_check -= "OUTPUT_CHARSET"\n',
      },
    },
    {
      files: {
        "etc/sudoers": check + "@includedir /etc/sudoers.d\n",
        "etc/sudoers.d/remove~": 'Defaults env_check = "FOO"\n',
      },
    },
    // Any included directory, not only etc/sudoers.d, and the
    // legacy #includedir spelling.
    {
      files: {
        "etc/sudoers": keep + "@includedir /etc/extra.d\n",
        "etc/extra.d/zz.bak": 'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
    {
      files: {
        "etc/sudoers": keep + "#includedir /etc/sudoers.d\n",
        "etc/sudoers.d/zz.bak": 'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
    // Kept variables in a skipped-name file are still audited
    // conservatively: keep in a dotfile or .bak file is REVIEW.
    {
      files: {
        "etc/sudoers": "@includedir /etc/sudoers.d\n",
        "etc/sudoers.d/.hidden": keep,
      },
    },
    {
      files: {
        "etc/sudoers": "@includedir /etc/sudoers.d\n",
        "etc/sudoers.d/zz.bak": keep,
      },
    },
  ];
  for (const fixture of reviewCases) {
    const { root, owners } = makeTree(t, { changelog: CHANGELOG_CVE, ...fixture });
    const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
    assert.equal(status, 1, JSON.stringify(fixture));
    assert.match(stdout, /verdict: REVIEW/, JSON.stringify(fixture));
    assert.match(stdout, /SUDO_ENV_KEEP_DANGEROUS .* OUTPUT_CHARSET/, JSON.stringify(fixture));
  }

  // Counter-cases stay CLEAR: a valid listing name (no dot, no
  // trailing ~) removes and replaces for everyone; the rule is on
  // the file name, not the directory path; and a file named
  // explicitly by @include is read by sudo even with a dot in its
  // name (sudoers(5) example: @include /etc/sudoers.local), so
  // its removal clears too. No false REVIEW either.
  const clearCases = [
    {
      files: {
        "etc/sudoers": includedir,
        "etc/sudoers.d/zz_remove": 'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
    {
      files: {
        "etc/sudoers": includedir,
        "etc/sudoers.d/a": 'Defaults env_keep = "FOO"\n',
      },
    },
    {
      files: {
        "etc/sudoers": check + "@includedir /etc/sudoers.d\n",
        "etc/sudoers.d/a": 'Defaults env_check -= "OUTPUT_CHARSET"\n',
      },
    },
    {
      files: {
        "etc/sudoers": keep + "@includedir /etc/sudoers.extra.d\n",
        "etc/sudoers.extra.d/a": 'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
    {
      files: {
        "etc/sudoers": keep + "@include /etc/sudoers.local\n",
        "etc/sudoers.local": 'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
    {
      files: {
        "etc/sudoers": keep + "@include /etc/sudoers.d/zz.bak\n",
        "etc/sudoers.d/zz.bak": 'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
  ];
  for (const fixture of clearCases) {
    const { root, owners } = makeTree(t, { changelog: CHANGELOG_CVE, ...fixture });
    const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
    assert.equal(status, 0, JSON.stringify(fixture));
    assert.match(stdout, /verdict: CLEAR/, JSON.stringify(fixture));
  }
});

test("check: command Defaults second pass, unscoped removal never clears", (t) => {
  // Council round 5 HIGH: sudo applies generic, host, user and
  // runas Defaults in file order first, then command Defaults
  // (Defaults!/usr/bin/su) in a second pass once the command is
  // known (sudoers(5)). A command-scoped env_keep/env_check entry
  // therefore survives an unscoped "-=" or "=" wherever it appears
  // in the file or include order. Every case below is REVIEW
  // exit 1, never a silent CLEAR.
  const cmdKeep = 'Defaults!/usr/bin/su env_keep += "OUTPUT_CHARSET"\n';
  const reviewCases = [
    // The council probes: unscoped removal, empty replacement,
    // env_check, and a second dangerous variable kept only for
    // the command while both are removed generically.
    { files: { "etc/sudoers": cmdKeep + 'Defaults env_keep -= "OUTPUT_CHARSET"\n' } },
    { files: { "etc/sudoers": cmdKeep + 'Defaults env_keep = ""\n' } },
    { files: { "etc/sudoers": cmdKeep + 'Defaults env_keep = "FOO"\n' } },
    {
      files: {
        "etc/sudoers":
          'Defaults!/usr/bin/su env_check += "OUTPUT_CHARSET"\n' +
          'Defaults env_check -= "OUTPUT_CHARSET"\n',
      },
    },
    {
      files: {
        "etc/sudoers":
          'Defaults!/usr/bin/su env_check += "OUTPUT_CHARSET"\n' +
          'Defaults env_check = ""\n',
      },
    },
    {
      files: {
        "etc/sudoers":
          'Defaults env_keep += "OUTPUT_CHARSET"\n' +
          'Defaults!/usr/bin/su env_keep += "LD_PRELOAD"\n' +
          'Defaults env_keep -= "OUTPUT_CHARSET LD_PRELOAD"\n',
      },
      variable: "LD_PRELOAD",
    },
    // Entries of a command-scoped "=" are second-pass entries too.
    {
      files: {
        "etc/sudoers":
          'Defaults!/usr/bin/su env_keep = "OUTPUT_CHARSET"\n' +
          'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
    // The same entry kept generically and for a command, in
    // either order, survives the generic removal.
    {
      files: {
        "etc/sudoers":
          'Defaults env_keep += "OUTPUT_CHARSET"\n' + cmdKeep +
          'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
    {
      files: {
        "etc/sudoers":
          cmdKeep + 'Defaults env_keep += "OUTPUT_CHARSET"\n' +
          'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
    // Command keep in an includedir file with a valid name, the
    // unscoped removal in the main file after the directive, or
    // in a lexically later includedir file.
    {
      files: {
        "etc/sudoers":
          "@includedir /etc/sudoers.d\n" +
          'Defaults env_keep -= "OUTPUT_CHARSET"\n',
        "etc/sudoers.d/a_keep": cmdKeep,
      },
    },
    {
      files: {
        "etc/sudoers": "@includedir /etc/sudoers.d\n",
        "etc/sudoers.d/a_keep": cmdKeep,
        "etc/sudoers.d/b_remove": 'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
    // Command keep reached through an explicit @include, removal
    // in the main file after the directive.
    {
      files: {
        "etc/sudoers":
          "@include /etc/sudoers.local\n" +
          'Defaults env_keep -= "OUTPUT_CHARSET"\n',
        "etc/sudoers.local": cmdKeep,
      },
    },
    // Removal before the command keep, and a command keep whose
    // only removal sits in a file sudo skips by name.
    {
      files: {
        "etc/sudoers": 'Defaults env_keep -= "OUTPUT_CHARSET"\n' + cmdKeep,
      },
    },
    {
      files: {
        "etc/sudoers": cmdKeep + "@includedir /etc/sudoers.d\n",
        "etc/sudoers.d/zz.bak": 'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
  ];
  for (const fixture of reviewCases) {
    const { root, owners } = makeTree(t, { changelog: CHANGELOG_CVE, ...fixture });
    const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
    assert.equal(status, 1, JSON.stringify(fixture));
    assert.match(stdout, /verdict: REVIEW/, JSON.stringify(fixture));
    assert.match(
      stdout,
      new RegExp(`SUDO_ENV_KEEP_DANGEROUS .* ${fixture.variable ?? "OUTPUT_CHARSET"}`),
      JSON.stringify(fixture),
    );
  }

  // Counter-cases stay CLEAR: user, host and runas keeps are
  // first-pass in sudo, applied in file order, so an unscoped
  // removal or replacement after them really clears; a generic
  // keep removed unscoped clears; a valid includedir name and an
  // explicitly @include-d dotted file remove normally; and a
  // command keep in a file sudo skips by name was never applied
  // by sudo in any pass, so a later removal in a file sudo does
  // read clears it like any keep from such a file. No false
  // REVIEW either.
  const clearCases = [
    { files: { "etc/sudoers": 'Defaults:alice env_keep += "OUTPUT_CHARSET"\nDefaults env_keep -= "OUTPUT_CHARSET"\n' } },
    { files: { "etc/sudoers": 'Defaults@myhost env_keep += "OUTPUT_CHARSET"\nDefaults env_keep -= "OUTPUT_CHARSET"\n' } },
    { files: { "etc/sudoers": 'Defaults>root env_keep += "OUTPUT_CHARSET"\nDefaults env_keep -= "OUTPUT_CHARSET"\n' } },
    { files: { "etc/sudoers": 'Defaults:alice env_keep += "OUTPUT_CHARSET"\nDefaults env_keep = ""\n' } },
    { files: { "etc/sudoers": 'Defaults env_keep += "OUTPUT_CHARSET"\nDefaults env_keep -= "OUTPUT_CHARSET"\n' } },
    {
      files: {
        "etc/sudoers":
          'Defaults env_keep += "OUTPUT_CHARSET"\n' +
          "@includedir /etc/sudoers.d\n",
        "etc/sudoers.d/zz_remove": 'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
    {
      files: {
        "etc/sudoers":
          'Defaults env_keep += "OUTPUT_CHARSET"\n' +
          "@include /etc/sudoers.local\n",
        "etc/sudoers.local": 'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
    {
      files: {
        "etc/sudoers": "@includedir /etc/sudoers.d\n",
        "etc/sudoers.d/a.bak": cmdKeep,
        "etc/sudoers.d/z_remove": 'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      },
    },
  ];
  for (const fixture of clearCases) {
    const { root, owners } = makeTree(t, { changelog: CHANGELOG_CVE, ...fixture });
    const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
    assert.equal(status, 0, JSON.stringify(fixture));
    assert.match(stdout, /verdict: CLEAR/, JSON.stringify(fixture));
  }
});

test("check: dpkg/library glibc version conflict is REVIEW, not silent CLEAR", (t) => {
  const { root, owners } = makeTree(t, {
    changelog: CHANGELOG_CVE,
    dpkg: "Package: libc6\nVersion: 2.45-1\nStatus: install ok installed\n\n",
    files: { "usr/lib/x86_64-linux-gnu/libc-2.36.so": "synthetic fixture\n" },
  });
  const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
  assert.equal(status, 1);
  assert.match(stdout, /verdict: REVIEW/);
  assert.match(stdout, /GLIBC_VERSION_CONFLICT/);
  assert.match(stdout, /glibc 2\.36/);
  assert.match(stdout, /glibc 2\.45/);
});

test("check: changelog negation in an unrelated bullet does not block CLEAR", (t) => {
  const { root, owners } = makeTree(t, {
    changelog:
      "glibc (2.36-9+deb12u8)\n\n  * Fix CVE-2026-136270.\n" +
      "  * Reverted an unrelated documentation change.\n",
  });
  const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
  assert.equal(status, 0);
  assert.match(stdout, /verdict: CLEAR/);
});

test("check: systemd drop-in Environment is REVIEW with the drop-in path", (t) => {
  const { root, owners } = makeTree(t, {
    changelog: CHANGELOG_CVE,
    systemd: "[Service]\nExecStart=/usr/bin/app\n",
    files: {
      "etc/systemd/system/app.service.d/10-env.conf":
        "[Service]\nEnvironment=LD_PRELOAD=/tmp/secret.so\n",
    },
  });
  const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
  assert.equal(status, 1);
  assert.match(stdout, /SYSTEMD_ENV_DANGEROUS etc\/systemd\/system\/app\.service\.d\/10-env\.conf LD_PRELOAD/);
  assert.doesNotMatch(stdout, /secret\.so/);
});

test("check: systemd EnvironmentFile contents are read, names only", (t) => {
  const { root, owners } = makeTree(t, {
    changelog: CHANGELOG_CVE,
    systemd: "[Service]\nEnvironmentFile=/etc/app.env\nExecStart=/usr/bin/app\n",
    files: { "etc/app.env": "LD_PRELOAD=/tmp/secret.so\nOUTPUT_CHARSET=UTF-7\n" },
  });
  const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
  assert.equal(status, 1);
  assert.match(stdout, /SYSTEMD_ENV_DANGEROUS etc\/app\.env LD_PRELOAD/);
  assert.match(stdout, /SYSTEMD_ENV_DANGEROUS etc\/app\.env OUTPUT_CHARSET/);
  assert.doesNotMatch(stdout, /secret\.so/);
  assert.doesNotMatch(stdout, /UTF-7/);
});

test("check: missing or unreadable EnvironmentFile is REVIEW, optional missing is not", (t) => {
  const missing = makeTree(t, {
    changelog: CHANGELOG_CVE,
    systemd: "[Service]\nEnvironmentFile=/etc/app.env\nExecStart=/usr/bin/app\n",
  });
  const missingRun = run(["check", "--root", missing.root, "--owners", missing.owners]);
  assert.equal(missingRun.status, 1);
  assert.match(missingRun.stdout, /CONFIG_UNREADABLE etc\/app\.env/);

  const optional = makeTree(t, {
    changelog: CHANGELOG_CVE,
    systemd: "[Service]\nEnvironmentFile=-/etc/app.env\nExecStart=/usr/bin/app\n",
  });
  const optionalRun = run(["check", "--root", optional.root, "--owners", optional.owners]);
  assert.equal(optionalRun.status, 0);
  assert.match(optionalRun.stdout, /verdict: CLEAR/);

  const unreadable = makeTree(t, {
    changelog: CHANGELOG_CVE,
    systemd: "[Service]\nEnvironmentFile=/etc/app.env\nExecStart=/usr/bin/app\n",
    files: { "etc/app.env": null },
  });
  const unreadableRun = run(["check", "--root", unreadable.root, "--owners", unreadable.owners]);
  assert.equal(unreadableRun.status, 1);
  assert.match(unreadableRun.stdout, /CONFIG_UNREADABLE etc\/app\.env/);
});

test("check: config that exists but cannot be read is REVIEW, never silent CLEAR", (t) => {
  // A directory where a config file belongs is the portable proxy
  // for an unreadable file (chmod 600 root-owned, read as non-root).
  const sudoersDir = makeTree(t, {
    changelog: CHANGELOG_CVE,
    files: { "etc/sudoers.d/keep": null },
  });
  const sudoersRun = run(["check", "--root", sudoersDir.root, "--owners", sudoersDir.owners]);
  assert.equal(sudoersRun.status, 1);
  assert.match(sudoersRun.stdout, /CONFIG_UNREADABLE etc\/sudoers\.d\/keep/);

  const unitDir = makeTree(t, {
    changelog: CHANGELOG_CVE,
    files: { "etc/systemd/system/app.service": null },
  });
  const unitRun = run(["check", "--root", unitDir.root, "--owners", unitDir.owners]);
  assert.equal(unitRun.status, 1);
  assert.match(unitRun.stdout, /CONFIG_UNREADABLE etc\/systemd\/system\/app\.service/);
});

test("check: empty changelog blocks EXPOSED, alone and with a corrupt .gz", (t) => {
  const emptyOnly = makeTree(t, { changelog: "" });
  const emptyRun = run(["check", "--root", emptyOnly.root, "--owners", emptyOnly.owners]);
  assert.equal(emptyRun.status, 1);
  assert.match(emptyRun.stdout, /verdict: REVIEW/);
  assert.match(emptyRun.stdout, /CHANGELOG_EMPTY/);

  const emptyAndCorrupt = makeTree(t, {
    changelog: "",
    files: { "usr/share/doc/libc6/changelog.Debian.gz": "not gzip data" },
  });
  const bothRun = run([
    "check", "--root", emptyAndCorrupt.root, "--owners", emptyAndCorrupt.owners,
  ]);
  assert.equal(bothRun.status, 1);
  assert.match(bothRun.stdout, /verdict: REVIEW/);
  assert.doesNotMatch(bothRun.stdout, /GLIBC_EXPOSED/);
});

test("check: corrupt .gz beside a searched changelog blocks EXPOSED", (t) => {
  const { root, owners } = makeTree(t, {
    changelog: CHANGELOG_NO_CVE,
    files: { "usr/share/doc/libc6/changelog.Debian.gz": "not gzip data" },
  });
  const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
  assert.equal(status, 1);
  assert.match(stdout, /verdict: REVIEW/);
  assert.match(stdout, /CHANGELOG_UNREADABLE/);
  assert.doesNotMatch(stdout, /GLIBC_EXPOSED/);
});

test("check: NOT fixed / reverted changelog mention is REVIEW, never CLEAR", (t) => {
  const { root, owners } = makeTree(t, {
    changelog:
      "glibc (2.36-9+deb12u8)\n\n  * CVE-2026-136270 NOT fixed in this release, reverted.\n",
  });
  const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
  assert.equal(status, 1);
  assert.match(stdout, /verdict: REVIEW/);
  assert.match(stdout, /GLIBC_PATCH_MENTION_NEGATED/);
});

test("check: dpkg deinstall stanza does not count as installed glibc", (t) => {
  const { root, owners } = makeTree(t, {
    changelog: CHANGELOG_NO_CVE,
    dpkg: "Package: libc6\nVersion: 2.36-9+deb12u7\nStatus: deinstall ok config-files\n\n",
  });
  const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
  assert.equal(status, 1);
  assert.match(stdout, /verdict: REVIEW/);
  assert.doesNotMatch(stdout, /GLIBC_EXPOSED/);
  assert.match(stdout, /not installed \(Status: deinstall ok config-files\)/);
});

test("check: glibc below the affected range is an explicit finding, not silent", (t) => {
  const { root, owners } = makeTree(t, {
    changelog: CHANGELOG_NO_CVE,
    dpkg: "Package: libc6\nVersion: 2.1-1\nStatus: install ok installed\n\n",
  });
  const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
  assert.equal(status, 0);
  assert.match(stdout, /verdict: CLEAR/);
  assert.match(stdout, /GLIBC_BELOW_AFFECTED_RANGE/);
});

test("check: musl name-only empty loader file is REVIEW, package evidence is CLEAR", (t) => {
  const weak = makeTree(t, {
    dpkg: "Package: bash\nVersion: 5.2.15-2\nStatus: install ok installed\n\n",
    files: { "lib/ld-musl-x86_64.so.1": "" },
  });
  const weakRun = run(["check", "--root", weak.root, "--owners", weak.owners]);
  assert.equal(weakRun.status, 1);
  assert.match(weakRun.stdout, /MUSL_EVIDENCE_WEAK/);

  const strong = makeTree(t, {
    dpkg: "Package: bash\nVersion: 5.2.15-2\nStatus: install ok installed\n\n",
    files: {
      "lib/apk/db/installed": "P:musl\nV:1.2.5-r0\n\n",
      "lib/ld-musl-x86_64.so.1": "synthetic musl loader placeholder\n",
    },
  });
  const strongRun = run(["check", "--root", strong.root, "--owners", strong.owners]);
  assert.equal(strongRun.status, 0);
  assert.match(strongRun.stdout, /NOT_GLIBC/);
});

test("check: policy cannot suppress a critical EXPOSED finding", (t) => {
  const { tmp, root, owners } = makeTree(t, { changelog: CHANGELOG_NO_CVE });
  const policyPath = path.join(tmp, "policy.json");
  fs.writeFileSync(
    policyPath,
    JSON.stringify({
      allowlist: [
        {
          code: "GLIBC_EXPOSED_CVE_2026_136270",
          owner: "platform-team",
          rationale: "attempted suppression fixture",
          expiry: "2999-01-01",
        },
      ],
    }),
  );
  const { status, stdout } = run([
    "check", "--root", root, "--owners", owners, "--policy", policyPath,
  ]);
  assert.equal(status, 2);
  assert.match(stdout, /verdict: EXPOSED/);
  assert.match(stdout, /POLICY_CRITICAL_NOT_SUPPRESSIBLE/);
});

test("check: policy entry without owner or rationale suppresses nothing", (t) => {
  const { tmp, root, owners } = makeTree(t, {
    changelog: CHANGELOG_CVE,
    sudoers: 'Defaults env_keep += "OUTPUT_CHARSET"\n',
  });
  const policyPath = path.join(tmp, "policy.json");
  fs.writeFileSync(
    policyPath,
    JSON.stringify({
      allowlist: [{ code: "SUDO_ENV_KEEP_DANGEROUS", expiry: "2999-01-01" }],
    }),
  );
  const { status, stdout } = run([
    "check", "--root", root, "--owners", owners, "--policy", policyPath,
  ]);
  assert.equal(status, 1);
  assert.match(stdout, /verdict: REVIEW/);
  assert.match(stdout, /POLICY_ENTRY_INCOMPLETE/);
});

test("check: non-root service drop-in does not flag, root drop-in does", (t) => {
  const { root, owners } = makeTree(t, {
    changelog: CHANGELOG_CVE,
    systemd: "[Service]\nUser=alice\nExecStart=/usr/bin/app\n",
    files: {
      "etc/systemd/system/app.service.d/10-env.conf":
        "[Service]\nEnvironment=LD_PRELOAD=/tmp/x.so\n",
    },
  });
  const { status, stdout } = run(["check", "--root", root, "--owners", owners]);
  assert.equal(status, 0);
  assert.match(stdout, /verdict: CLEAR/);
});

test("check: sudoers include target and PAM envfile reference are audited", (t) => {
  const included = makeTree(t, {
    changelog: CHANGELOG_CVE,
    files: {
      "etc/sudoers": "@include /etc/sudoers.local\n",
      "etc/sudoers.local": 'Defaults env_keep += "OUTPUT_CHARSET"\n',
    },
  });
  const includedRun = run(["check", "--root", included.root, "--owners", included.owners]);
  assert.equal(includedRun.status, 1);
  assert.match(includedRun.stdout, /SUDO_ENV_KEEP_DANGEROUS etc\/sudoers\.local OUTPUT_CHARSET/);

  const pam = makeTree(t, {
    changelog: CHANGELOG_CVE,
    files: {
      "etc/pam.d/sshd": "auth required pam_env.so envfile=/etc/pam-env-extra\n",
      "etc/pam-env-extra": "LD_PRELOAD=/tmp/secret.so\n",
    },
  });
  const pamRun = run(["check", "--root", pam.root, "--owners", pam.owners]);
  assert.equal(pamRun.status, 1);
  assert.match(pamRun.stdout, /PAM_ENV_DANGEROUS etc\/pam-env-extra LD_PRELOAD/);
  assert.doesNotMatch(pamRun.stdout, /secret\.so/);
});

test("check: unreadable directory in the setuid walk is REVIEW", (t) => {
  if (typeof process.getuid === "function" && process.getuid() === 0) {
    t.skip("running as root: permission bits do not block the walk");
    return;
  }
  const { root, owners } = makeTree(t, {
    changelog: CHANGELOG_CVE,
    files: { "opt/hidden/placeholder": "x\n" },
  });
  const hidden = path.join(root, "opt", "hidden");
  fs.chmodSync(hidden, 0o000);
  let result;
  try {
    result = run(["check", "--root", root, "--owners", owners]);
  } finally {
    // Restore permissions synchronously: the makeTree cleanup hook
    // runs before any later-registered hook and cannot remove a
    // mode-000 directory tree as a non-root user.
    fs.chmodSync(hidden, 0o755);
  }
  assert.equal(result.status, 1);
  assert.match(result.stdout, /WALK_UNREADABLE_PATHS/);
});
