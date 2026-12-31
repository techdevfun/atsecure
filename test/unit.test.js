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
    "Package: libc6\nVersion: 2.36-9+deb12u7\nDescription: GNU C Library\n continuation line\n\nPackage: bash\nVersion: 5.2.15-2\n",
  );
  assert.equal(parsed.packages.get("libc6"), "2.36-9+deb12u7");
  assert.equal(parsed.packages.get("bash"), "5.2.15-2");
  assert.equal(parsed.issues.length, 0);
});

test("dpkg status: stanza missing Version is an issue", () => {
  const parsed = parseDpkgStatus("Package: libc6\nArchitecture: amd64\n");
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
  assert.deepEqual(parsed.environmentFiles, ["/etc/default/app"]);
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
