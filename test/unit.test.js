// Unit tests for every parser, the registry and version logic.
// Fixtures below are synthetic but format-faithful; none is recorded
// from a real distribution.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  compareVersions,
  glibcVersionFromLibcName,
  glibcVersionFromPackageVersion,
  inAffectedRange,
  parseCronEnv,
  parseDpkgStatus,
  parseEnvironmentFile,
  parseOsRelease,
  parsePamEnv,
  parseSudoers,
  parseSystemdUnit,
  searchChangelog,
} from "../dist/parsers.js";
import { isDangerousVariable, lookupVariable, REGISTRY } from "../dist/registry.js";

test("os-release: quoted values and identity fields", () => {
  const parsed = parseOsRelease(
    'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n# comment\n',
  );
  assert.equal(parsed.id, "debian");
  assert.equal(parsed.versionId, "12");
  assert.equal(parsed.prettyName, "Debian GNU/Linux 12 (bookworm)");
  assert.equal(parsed.issues.length, 0);
});

test("os-release: malformed line is an issue, not a skip", () => {
  const parsed = parseOsRelease("ID=debian\nthis is not an assignment\n");
  assert.equal(parsed.issues.length, 1);
  assert.equal(parsed.issues[0].line, 2);
});

test("dpkg status: packages parsed, continuations ignored", () => {
  const parsed = parseDpkgStatus(
    "Package: libc6\nVersion: 2.36-9+deb12u7\nStatus: install ok installed\nDescription: GNU C Library\n continuation line\n\nPackage: bash\nVersion: 5.2.15-2\nStatus: hold ok installed\n",
  );
  assert.equal(parsed.packages.get("libc6"), "2.36-9+deb12u7");
  assert.equal(parsed.packages.get("bash"), "5.2.15-2");
  assert.equal(parsed.issues.length, 0);
});

test("dpkg status: stanza missing Version is an issue", () => {
  const parsed = parseDpkgStatus("Package: libc6\nStatus: install ok installed\nArchitecture: amd64\n");
  assert.equal(parsed.packages.size, 0);
  assert.equal(parsed.issues.length, 1);
});

test("glibc version from package versions", () => {
  assert.equal(glibcVersionFromPackageVersion("2.36-9+deb12u7"), "2.36");
  assert.equal(glibcVersionFromPackageVersion("2.39-0ubuntu8.3"), "2.39");
  assert.equal(glibcVersionFromPackageVersion("2.40-1"), "2.40");
  assert.equal(glibcVersionFromPackageVersion("not-a-version"), undefined);
});

test("glibc version from libc file names", () => {
  assert.equal(glibcVersionFromLibcName("libc-2.36.so"), "2.36");
  assert.equal(glibcVersionFromLibcName("libc.so.6"), undefined);
  assert.equal(glibcVersionFromLibcName("libm-2.36.so"), undefined);
});

test("version compare and affected-range boundaries 2.2 / 2.44 / 2.45", () => {
  assert.equal(compareVersions("2.44", "2.45"), -1);
  assert.equal(compareVersions("2.45", "2.45"), 0);
  assert.equal(compareVersions("2.9", "2.10"), -1);
  assert.equal(inAffectedRange("2.1"), false);
  assert.equal(inAffectedRange("2.2"), true);
  assert.equal(inAffectedRange("2.36"), true);
  assert.equal(inAffectedRange("2.44"), true);
  assert.equal(inAffectedRange("2.45"), false);
  assert.equal(inAffectedRange("2.46"), false);
});

test("changelog search finds CVE and advisory terms with line numbers", () => {
  const hit = searchChangelog("glibc (2.36-9+deb12u8)\n\n  * Fix CVE-2026-136270.\n");
  assert.equal(hit.found, true);
  assert.deepEqual(hit.matchedTerms, ["CVE-2026-136270"]);
  assert.deepEqual(hit.matchedLines, [3]);
  const advisory = searchChangelog("  * GLIBC-SA-2026-0033 backport.\n");
  assert.equal(advisory.found, true);
  const miss = searchChangelog("  * Unrelated fix.\n");
  assert.equal(miss.found, false);
});

test("sudoers: env_keep append, env_reset off, quoted lists", () => {
  const parsed = parseSudoers(
    'Defaults env_keep += "OUTPUT_CHARSET LD_PRELOAD"\nDefaults !env_reset\nDefaults env_delete = "IFS"\n',
  );
  assert.deepEqual(parsed.envKeep, ["OUTPUT_CHARSET", "LD_PRELOAD"]);
  assert.equal(parsed.envReset, false);
  assert.deepEqual(parsed.envDelete, ["IFS"]);
  assert.equal(parsed.issues.length, 0);
});

test("sudoers: env_keep removal and replacement", () => {
  const parsed = parseSudoers(
    'Defaults env_keep = "A B"\nDefaults env_keep -= "B"\nDefaults env_keep += "C"\n',
  );
  assert.deepEqual(parsed.envKeep, ["A", "C"]);
});

test("sudoers: unparseable env entry is an issue", () => {
  const parsed = parseSudoers("Defaults env_keep ???\n");
  assert.equal(parsed.issues.length, 1);
});

test("systemd unit: root service environment names only", () => {
  const parsed = parseSystemdUnit(
    "[Unit]\nDescription=x\n\n[Service]\nUser=root\nEnvironment=LD_PRELOAD=/tmp/x.so OTHER=1\nEnvironmentFile=-/etc/default/app\nExecStart=/usr/bin/app\n",
  );
  assert.equal(parsed.user, "root");
  assert.deepEqual(parsed.environmentNames, ["LD_PRELOAD", "OTHER"]);
  assert.deepEqual(parsed.environmentFiles, [{ path: "/etc/default/app", optional: true }]);
});

test("systemd unit: malformed line is an issue", () => {
  const parsed = parseSystemdUnit("[Service]\nEnvironment LD_PRELOAD\n");
  assert.equal(parsed.issues.length, 1);
});

test("cron env: assignments recorded by name, schedule lines ignored", () => {
  const parsed = parseCronEnv(
    "SHELL=/bin/sh\nOUTPUT_CHARSET=UTF-7\n17 * * * * root /usr/bin/job\n",
  );
  assert.deepEqual(parsed.names, ["SHELL", "OUTPUT_CHARSET"]);
  assert.equal(parsed.issues.length, 0);
});

test("pam env: both shapes recorded by name", () => {
  const parsed = parsePamEnv("LANG DEFAULT=en_US.UTF-8\nLD_PRELOAD=/tmp/x.so\n");
  assert.deepEqual(parsed.names, ["LANG", "LD_PRELOAD"]);
  const bad = parsePamEnv("???\n");
  assert.equal(bad.issues.length, 1);
});

test("registry: OUTPUT_CHARSET is the not-stripped CVE case", () => {
  const entry = lookupVariable("OUTPUT_CHARSET");
  assert.ok(entry);
  assert.equal(entry.sanitized, "not-stripped-in-affected-glibc");
  assert.match(entry.source, /GLIBC-SA-2026-0033/);
});

test("registry: loader and catalog variables are stripped in AT_SECURE", () => {
  for (const name of ["LD_PRELOAD", "LD_LIBRARY_PATH", "GCONV_PATH", "NLSPATH", "LOCPATH"]) {
    assert.equal(lookupVariable(name)?.sanitized, "stripped-in-at-secure", name);
  }
});

test("registry: unknown sanitization stays unknown, never guessed", () => {
  assert.equal(lookupVariable("LANG")?.sanitized, "unknown");
  assert.equal(lookupVariable("TZ")?.sanitized, "unknown");
});

test("registry: prefix families LD_, LC_, MALLOC_ are dangerous", () => {
  assert.equal(isDangerousVariable("LD_SOMETHING_NEW"), true);
  assert.equal(isDangerousVariable("LC_TIME"), true);
  assert.equal(isDangerousVariable("MALLOC_ARENA_MAX"), true);
  assert.equal(isDangerousVariable("PATH"), false);
  assert.equal(isDangerousVariable("HOME"), false);
});

test("registry: every entry carries provenance", () => {
  assert.ok(REGISTRY.length >= 25);
  for (const entry of REGISTRY) {
    assert.ok(entry.why.length > 10, entry.name);
    assert.ok(entry.source.length > 5, entry.name);
  }
});

// --- gap-fill regression tests: council round 1 false-CLEAR probes ---

test("dpkg status: removed package stanza is not installed evidence", () => {
  const parsed = parseDpkgStatus(
    "Package: libc6\nVersion: 2.36-9+deb12u7\nStatus: deinstall ok config-files\n\n" +
      "Package: musl\nVersion: 1.2.5-1\nStatus: purge ok not-installed\n",
  );
  assert.equal(parsed.packages.has("libc6"), false);
  assert.equal(parsed.packages.has("musl"), false);
  assert.equal(parsed.notInstalled.length, 2);
  assert.equal(parsed.notInstalled[0].status, "deinstall ok config-files");
  assert.equal(parsed.issues.length, 0);
});

test("dpkg status: missing Status is ambiguous, never silent", () => {
  const parsed = parseDpkgStatus("Package: libc6\nVersion: 2.36-9+deb12u7\n");
  assert.equal(parsed.packages.get("libc6"), "2.36-9+deb12u7");
  assert.equal(parsed.issues.length, 1);
  assert.match(parsed.issues[0].message, /no Status field/);
});

test("changelog search: NOT fixed / reverted mention is not patch evidence", () => {
  const negated = searchChangelog(
    "glibc (2.36-9+deb12u8)\n\n  * CVE-2026-136270 NOT fixed in this release, reverted.\n",
  );
  assert.equal(negated.found, false);
  assert.deepEqual(negated.negatedTerms, ["CVE-2026-136270"]);
  const wrapped = searchChangelog("  * CVE-2026-136270:\n    still vulnerable, fix pending.\n");
  assert.equal(wrapped.found, false);
  assert.equal(wrapped.negatedTerms.length, 1);
  const fixed = searchChangelog("  * Fix CVE-2026-136270 (GLIBC-SA-2026-0033).\n");
  assert.equal(fixed.found, true);
  assert.equal(fixed.negatedTerms.length, 0);
  // Negation in an unrelated bullet does not negate a fix mention;
  // negation inside the mention's own bullet still does.
  const unrelated = searchChangelog(
    "  * Fix CVE-2026-136270.\n  * Reverted an unrelated documentation change.\n",
  );
  assert.equal(unrelated.found, true);
  assert.equal(unrelated.negatedTerms.length, 0);
  const sameBullet = searchChangelog(
    "  * Reverted the earlier change; CVE-2026-136270 is\n    still vulnerable.\n",
  );
  assert.equal(sameBullet.found, false);
  assert.equal(sameBullet.negatedTerms.length, 1);
});

test("sudoers: scoped Defaults (user, host, command, runas) are parsed", () => {
  for (const line of [
    'Defaults:root env_keep += "OUTPUT_CHARSET"',
    'Defaults@buildhost env_keep += "OUTPUT_CHARSET"',
    'Defaults!/usr/bin/su env_keep += "OUTPUT_CHARSET"',
    'Defaults>root env_keep += "OUTPUT_CHARSET"',
    'Defaults!/usr/bin/su, /bin/mount env_keep += "OUTPUT_CHARSET"',
    'Defaults:alice, bob env_keep += "OUTPUT_CHARSET"',
  ]) {
    const parsed = parseSudoers(line + "\n");
    assert.deepEqual(parsed.effectiveEnvKeep, ["OUTPUT_CHARSET"], line);
    assert.equal(parsed.issues.length, 0, line);
  }
});

test("sudoers: line continuation inside env_keep keeps both variables", () => {
  const parsed = parseSudoers(
    'Defaults env_keep += "OUTPUT_CHARSET \\\n  LD_PRELOAD"\n',
  );
  assert.deepEqual(parsed.effectiveEnvKeep, ["OUTPUT_CHARSET", "LD_PRELOAD"]);
  assert.equal(parsed.issues.length, 0);
});

test("sudoers: SETENV tag and Defaults setenv are recorded, NOSETENV is not", () => {
  const parsed = parseSudoers(
    "alice ALL=(root) SETENV: /usr/bin/su\nbob ALL=(root) NOSETENV: /usr/bin/su\n",
  );
  assert.equal(parsed.setenvTags.length, 1);
  assert.match(parsed.setenvTags[0], /alice/);
  const flag = parseSudoers("Defaults setenv\n");
  assert.equal(flag.setenvDefault, true);
});

test("sudoers: env_delete does not cancel env_keep or env_check", () => {
  // sudoers(5): with env_reset on (the default), env_keep/env_check
  // decide inheritance; env_delete is only a blacklist when
  // env_reset is off. Order and scope do not change that.
  for (const text of [
    'Defaults env_keep += "OUTPUT_CHARSET LD_PRELOAD"\n' +
      'Defaults env_delete += "OUTPUT_CHARSET"\n' +
      'Defaults env_check += "GCONV_PATH"\n',
    'Defaults env_reset\nDefaults env_keep += "OUTPUT_CHARSET"\n' +
      'Defaults env_delete += "OUTPUT_CHARSET"\n',
    'Defaults env_delete += "OUTPUT_CHARSET"\n' +
      'Defaults env_keep += "OUTPUT_CHARSET"\n',
    'Defaults env_keep += "OUTPUT_CHARSET"\n' +
      'Defaults:alice env_delete += "OUTPUT_CHARSET"\n',
  ]) {
    const parsed = parseSudoers(text);
    assert.ok(parsed.effectiveEnvKeep.includes("OUTPUT_CHARSET"), text);
    assert.equal(parsed.issues.length, 0, text);
  }
  const check = parseSudoers(
    'Defaults env_check += "OUTPUT_CHARSET"\n' +
      'Defaults env_delete += "OUTPUT_CHARSET"\n',
  );
  assert.deepEqual(check.envCheck, ["OUTPUT_CHARSET"]);
});

test("sudoers: wildcard and value-pattern tokens are kept, unknown tokens are issues", () => {
  const parsed = parseSudoers(
    'Defaults env_keep += "LC_*"\n' +
      'Defaults env_keep += "OUTPUT_*"\n' +
      'Defaults env_keep += "OUTPUT_CHARSET=UTF-8"\n' +
      'Defaults env_delete += "LD_*"\n',
  );
  assert.deepEqual(parsed.effectiveEnvKeep, ["LC_*", "OUTPUT_*", "OUTPUT_CHARSET"]);
  assert.deepEqual(parsed.envDelete, ["LD_*"]);
  assert.equal(parsed.issues.length, 0);
  const unknown = parseSudoers('Defaults env_keep += "NOT-A-VAR"\n');
  assert.deepEqual(unknown.effectiveEnvKeep, []);
  assert.equal(unknown.issues.length, 1);
  assert.match(unknown.issues[0].message, /unparseable sudoers environment variable token/);
});

test("registry: wildcard patterns match dangerous variables and families", () => {
  assert.equal(lookupVariable("LC_*").family, "locale selection");
  assert.match(lookupVariable("OUTPUT_*").why, /OUTPUT_CHARSET/);
  assert.equal(lookupVariable("LD_*").family, "dynamic loader");
  assert.equal(lookupVariable("MALLOC_*").family, "allocator");
  assert.equal(lookupVariable("FOO_*"), undefined);
  assert.equal(isDangerousVariable("LC_ALL"), true);
});

test("sudoers: include directives are recorded for the core to follow", () => {
  const parsed = parseSudoers("@includedir /etc/sudoers.d\n#include /etc/sudoers.local\n");
  assert.deepEqual(parsed.includes, [
    { path: "/etc/sudoers.d", directory: true },
    { path: "/etc/sudoers.local", directory: false },
  ]);
});

test("sudoers: scoped removal or replacement never clears the global list", () => {
  // A scoped "-=" or "=" only tightens its user/host/command/runas
  // scope in sudo; the variable stays kept for everyone else, so
  // the audited list must keep it. An unscoped "-=" or "=" removes
  // or replaces generic entries (command-scoped entries are the
  // exception, covered by the second-pass test below).
  for (const scope of [":alice", "@myhost", "!/usr/bin/su", ">root"]) {
    for (const op of ["-=", "="]) {
      const parsed = parseSudoers(
        'Defaults env_keep += "OUTPUT_CHARSET"\n' +
          `Defaults${scope} env_keep ${op} "${op === "=" ? "FOO" : "OUTPUT_CHARSET"}"\n`,
      );
      assert.ok(
        parsed.effectiveEnvKeep.includes("OUTPUT_CHARSET"),
        `${scope} ${op}`,
      );
      assert.equal(parsed.envOps[1].scoped, true, `${scope} ${op}`);
      assert.equal(parsed.issues.length, 0, `${scope} ${op}`);
    }
  }
  const check = parseSudoers(
    'Defaults env_check += "OUTPUT_CHARSET"\n' +
      'Defaults:alice env_check -= "OUTPUT_CHARSET"\n',
  );
  assert.deepEqual(check.envCheck, ["OUTPUT_CHARSET"]);
  // Unscoped removal and replacement still work exactly as sudo
  // applies them to everyone.
  const removed = parseSudoers(
    'Defaults env_keep += "OUTPUT_CHARSET"\nDefaults env_keep -= "OUTPUT_CHARSET"\n',
  );
  assert.deepEqual(removed.effectiveEnvKeep, []);
  const replaced = parseSudoers(
    'Defaults env_keep += "OUTPUT_CHARSET"\nDefaults env_keep = "FOO"\n',
  );
  assert.deepEqual(replaced.effectiveEnvKeep, ["FOO"]);
  // A scoped replacement still records its own entries as kept.
  const scopedSet = parseSudoers('Defaults:alice env_keep = "OUTPUT_CHARSET"\n');
  assert.deepEqual(scopedSet.effectiveEnvKeep, ["OUTPUT_CHARSET"]);
});

test("sudoers: command Defaults second pass survives unscoped removal", () => {
  // sudo applies generic, host, user and runas Defaults in file
  // order first, then command Defaults (Defaults!/path) in a
  // second pass once the command is known (sudoers(5)). An entry
  // added by a command line is therefore still kept for that
  // command even when an unscoped "-=" or "=" later in the file
  // removes or replaces the generic list. The other scopes have
  // no second pass, so an unscoped removal after them clears.
  const cmdKeep = 'Defaults!/usr/bin/su env_keep += "OUTPUT_CHARSET"\n';
  for (const tail of [
    'Defaults env_keep -= "OUTPUT_CHARSET"\n',
    'Defaults env_keep = ""\n',
    'Defaults env_keep = "FOO"\n',
  ]) {
    const parsed = parseSudoers(cmdKeep + tail);
    assert.ok(parsed.effectiveEnvKeep.includes("OUTPUT_CHARSET"), tail);
    assert.equal(parsed.envOps[0].commandScoped, true, tail);
    assert.equal(parsed.envOps[1].commandScoped, false, tail);
    assert.equal(parsed.issues.length, 0, tail);
  }
  // Entries of a command-scoped "=" are second-pass entries too,
  // and env_check behaves the same as env_keep.
  const cmdSet = parseSudoers(
    'Defaults!/usr/bin/su env_keep = "OUTPUT_CHARSET"\n' +
      'Defaults env_keep -= "OUTPUT_CHARSET"\n',
  );
  assert.deepEqual(cmdSet.effectiveEnvKeep, ["OUTPUT_CHARSET"]);
  const cmdCheck = parseSudoers(
    'Defaults!/usr/bin/su env_check += "OUTPUT_CHARSET"\n' +
      'Defaults env_check -= "OUTPUT_CHARSET"\n',
  );
  assert.deepEqual(cmdCheck.envCheck, ["OUTPUT_CHARSET"]);
  // The same entry kept generically and for a command is still
  // kept for the command after the generic copy is removed, in
  // either file order.
  for (const text of [
    'Defaults env_keep += "OUTPUT_CHARSET"\n' + cmdKeep +
      'Defaults env_keep -= "OUTPUT_CHARSET"\n',
    cmdKeep + 'Defaults env_keep += "OUTPUT_CHARSET"\n' +
      'Defaults env_keep -= "OUTPUT_CHARSET"\n',
  ]) {
    assert.deepEqual(parseSudoers(text).effectiveEnvKeep, ["OUTPUT_CHARSET"], text);
  }
  // Counter-cases: user, host and runas keeps are first-pass, so
  // an unscoped removal or replacement after them clears, exactly
  // as sudo applies them in file order.
  for (const scope of [":alice", "@myhost", ">root"]) {
    for (const tail of [
      'Defaults env_keep -= "OUTPUT_CHARSET"\n',
      'Defaults env_keep = ""\n',
    ]) {
      const parsed = parseSudoers(
        `Defaults${scope} env_keep += "OUTPUT_CHARSET"\n` + tail,
      );
      assert.deepEqual(parsed.effectiveEnvKeep, [], `${scope} ${tail}`);
      assert.equal(parsed.envOps[0].commandScoped, false, scope);
    }
  }
});

test("sudoers: include position and value-pattern entry identity", () => {
  // Events keep file order so the core can apply an included file
  // at the directive's position, not after the whole file.
  const ordered = parseSudoers(
    'Defaults env_keep += "OUTPUT_CHARSET"\n@includedir /etc/sudoers.d\n' +
      'Defaults env_keep += "LD_PRELOAD"\n',
  );
  assert.deepEqual(
    ordered.events.map((event) => event.type),
    ["op", "include", "op"],
  );
  // A value-pattern entry is a distinct list entry from the plain
  // name: removing one shape does not remove the other, and a
  // different value does not remove the entry either. Removing the
  // exact same value-pattern entry does.
  const plainKept = parseSudoers(
    'Defaults env_keep += "OUTPUT_CHARSET"\n' +
      'Defaults env_keep -= "OUTPUT_CHARSET=UTF-8"\n',
  );
  assert.deepEqual(plainKept.effectiveEnvKeep, ["OUTPUT_CHARSET"]);
  const valueKept = parseSudoers(
    'Defaults env_keep += "OUTPUT_CHARSET=UTF-8"\n' +
      'Defaults env_keep -= "OUTPUT_CHARSET"\n',
  );
  assert.deepEqual(valueKept.effectiveEnvKeep, ["OUTPUT_CHARSET"]);
  const otherValue = parseSudoers(
    'Defaults env_keep += "OUTPUT_CHARSET=UTF-8"\n' +
      'Defaults env_keep -= "OUTPUT_CHARSET=ISO-8859-1"\n',
  );
  assert.deepEqual(otherValue.effectiveEnvKeep, ["OUTPUT_CHARSET"]);
  const sameValue = parseSudoers(
    'Defaults env_keep += "OUTPUT_CHARSET=UTF-8"\n' +
      'Defaults env_keep -= "OUTPUT_CHARSET=UTF-8"\n',
  );
  assert.deepEqual(sameValue.effectiveEnvKeep, []);
});

test("sudoers: flag toggles are accounted and every !env_reset is recorded", () => {
  // Toggling a flag back is valid input, not a parse error; and a
  // !env_reset occurrence, scoped or not, stays recorded even when
  // a later env_reset re-enables it, because for that scope the
  // caller environment was inherited by default.
  const scoped = parseSudoers("Defaults:alice !env_reset\nDefaults env_reset\n");
  assert.equal(scoped.envReset, true);
  assert.equal(scoped.envResetOffSeen, true);
  assert.equal(scoped.issues.length, 0);
  const toggled = parseSudoers(
    "Defaults env_reset\nDefaults !env_reset\nDefaults env_reset\n",
  );
  assert.equal(toggled.envResetOffSeen, true);
  assert.equal(toggled.issues.length, 0);
  const setenv = parseSudoers("Defaults setenv\nDefaults !setenv\n");
  assert.equal(setenv.setenvDefault, true);
  assert.equal(setenv.issues.length, 0);
  const plain = parseSudoers("Defaults !setenv\nDefaults env_reset\n");
  assert.equal(plain.envResetOffSeen, false);
  assert.equal(plain.setenvDefault, false);
  assert.equal(plain.issues.length, 0);
});

test("systemd unit: Environment reset, PassEnvironment, optional EnvironmentFile", () => {
  const parsed = parseSystemdUnit(
    "[Service]\nEnvironment=LD_PRELOAD=/tmp/x.so\nEnvironment=\n" +
      "Environment=GCONV_PATH=/tmp/y\nPassEnvironment=OUTPUT_CHARSET OTHER\n" +
      "EnvironmentFile=/etc/app.env\nEnvironmentFile=-/etc/maybe.env\n",
  );
  assert.equal(parsed.environmentReset, true);
  assert.deepEqual(parsed.environmentNames, ["GCONV_PATH"]);
  assert.deepEqual(parsed.passEnvironmentNames, ["OUTPUT_CHARSET", "OTHER"]);
  assert.deepEqual(parsed.environmentFiles, [
    { path: "/etc/app.env", optional: false },
    { path: "/etc/maybe.env", optional: true },
  ]);
});

test("environment file: names only, comments, export prefix, continuation", () => {
  const parsed = parseEnvironmentFile(
    "# comment\nLD_PRELOAD=/tmp/secret.so\nexport OUTPUT_CHARSET=UTF-7\n" +
      "LONG=value \\\n  continued\nBROKEN LINE\n",
  );
  assert.deepEqual(parsed.names, ["LD_PRELOAD", "OUTPUT_CHARSET", "LONG"]);
  assert.equal(parsed.issues.length, 1);
});
