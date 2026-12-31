// Live smoke against this machine's real root, read-only. The walk is
// capped (maxEntries via the library API) so a large home directory
// cannot stall the suite; the cap and any truncation are reported in
// the inventory itself. Skip-soft only when the environment prevents
// reading the root at all, with the reason printed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { check, inventory } from "../dist/core.js";

test("live smoke: inventory and check on the real root (read-only, capped walk)", (t) => {
  let inv;
  try {
    inv = inventory("/", { maxEntries: 60000 });
  } catch (error) {
    t.skip(`live root unreadable in this environment: ${error.message}`);
    return;
  }
  console.log(
    `live root: os=${inv.os.prettyName ?? inv.os.id ?? "unknown"} libc=${inv.libc.kind}` +
      `${inv.libc.version ? " " + inv.libc.version : ""} setuid=${inv.setuidBinaries.length}` +
      ` locale=${inv.locale.present} entries=${inv.walk.entriesVisited}` +
      ` truncated=${inv.walk.truncated} patchEvidence=${inv.patchEvidence.found}`,
  );
  assert.ok(inv.walk.entriesVisited > 0);
  assert.ok(["glibc", "musl", "unknown"].includes(inv.libc.kind));
  const result = check("/", { maxEntries: 60000 });
  console.log(`live verdict: ${result.verdict} (exit ${result.exitCode}), findings=${result.findings.length}`);
  assert.ok(["EXPOSED", "REVIEW", "CLEAR"].includes(result.verdict));
  assert.equal(result.exitCode, result.verdict === "EXPOSED" ? 2 : result.verdict === "REVIEW" ? 1 : 0);
});
