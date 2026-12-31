// atsecure core: inventory a root filesystem tree, judge patch evidence
// for CVE-2026-136270, and audit the privileged surface (setuid/setgid
// binaries plus environment inheritance) that makes the bug reachable.
//
// Defensive evidence tool. It never runs setuid binaries, never sets
// OUTPUT_CHARSET or any other dangerous variable, never executes
// scanned code, and works fully offline. Environment values are never
// recorded, only variable names.
//
// Evidence discipline: a configuration file that exists but cannot be
// read, a directory the walk cannot enter, an empty or unreadable
// changelog, and a changelog mention that says the fix is not in are
// all REVIEW findings. Nothing this tool cannot judge is ever a
// silent CLEAR, and EXPOSED is claimed only on complete evidence.
import * as fs from "node:fs";
import * as path from "node:path";
import * as zlib from "node:zlib";
import { compareVersions, glibcVersionFromLibcName, glibcVersionFromPackageVersion, inAffectedRange, parseCronEnv, parseDpkgStatus, parseEnvironmentFile, parseOsRelease, parsePamEnv, parseSudoers, parseSystemdUnit, searchChangelog, } from "./parsers.js";
import { lookupVariable, REGISTRY_VERSION } from "./registry.js";
export const VERSION = "0.1.0";
export { REGISTRY_VERSION };
const SKIP_TOP_DIRS = new Set(["proc", "sys", "dev"]);
const DEFAULT_MAX_ENTRIES = 250000;
const MAX_UNREADABLE_WALK_PATHS = 500;
function rel(root, abs) {
    const r = path.relative(root, abs);
    return r === "" ? "." : r.split(path.sep).join("/");
}
function exists(abs) {
    try {
        fs.lstatSync(abs);
        return true;
    }
    catch {
        return false;
    }
}
function recordUnreadable(inv, candidate, what) {
    if (!inv.unreadable.some((u) => u.path === candidate && u.what === what)) {
        inv.unreadable.push({ path: candidate, what });
    }
}
// Resolve a path inside the root, following symlinks with rootfs
// semantics: an absolute symlink target is interpreted inside the
// root, never on the host. Returns the absolute path to read, the
// string "dev-null" for a symlink to /dev/null (a masked unit or an
// intentionally empty config), or undefined when the path is absent,
// dangling, or escapes the root.
function resolveInRoot(root, relPath) {
    let queue = relPath.split("/").filter((part) => part !== "" && part !== ".");
    const resolved = [];
    for (let hops = 0; hops < 64; hops++) {
        if (queue.length === 0) {
            return resolved.length === 0 ? root : path.join(root, ...resolved);
        }
        const part = queue.shift();
        if (part === "..") {
            if (resolved.length === 0)
                return undefined;
            resolved.pop();
            continue;
        }
        const candidate = path.join(root, ...resolved, part);
        let stat;
        try {
            stat = fs.lstatSync(candidate);
        }
        catch {
            return undefined;
        }
        if (stat.isSymbolicLink()) {
            let target;
            try {
                target = fs.readlinkSync(candidate);
            }
            catch {
                return undefined;
            }
            if (target === "/dev/null" && queue.length === 0)
                return "dev-null";
            if (path.isAbsolute(target)) {
                resolved.length = 0;
                queue = [...target.split("/").filter((p) => p !== "" && p !== "."), ...queue];
            }
            else {
                queue = [...target.split("/"), ...queue];
            }
            continue;
        }
        resolved.push(part);
    }
    return undefined;
}
// Read a configuration file inside the root. Absent files return
// undefined quietly (most candidates are optional); a file that
// exists but cannot be read or resolved is recorded as unreadable
// and becomes a REVIEW finding in check(), never a silent skip.
function readConfigBytes(root, inv, candidate, what, record = true) {
    if (!exists(path.join(root, candidate)))
        return undefined;
    const resolved = resolveInRoot(root, candidate);
    if (resolved === "dev-null")
        return Buffer.alloc(0);
    if (resolved === undefined) {
        if (record)
            recordUnreadable(inv, candidate, what);
        return undefined;
    }
    try {
        return fs.readFileSync(resolved);
    }
    catch {
        if (record)
            recordUnreadable(inv, candidate, what);
        return undefined;
    }
}
function readConfigText(root, inv, candidate, what) {
    const bytes = readConfigBytes(root, inv, candidate, what);
    return bytes === undefined ? undefined : bytes.toString("utf8");
}
// List a directory inside the root with the same discipline: absent
// is quiet, present but unlistable is recorded unreadable.
function listDirInRoot(root, inv, candidate, what) {
    if (!exists(path.join(root, candidate)))
        return [];
    const resolved = resolveInRoot(root, candidate);
    if (resolved === undefined || resolved === "dev-null") {
        recordUnreadable(inv, candidate, what);
        return [];
    }
    try {
        return fs.readdirSync(resolved).sort();
    }
    catch {
        recordUnreadable(inv, candidate, what);
        return [];
    }
}
// --- inventory pieces -------------------------------------------------
function inventoryOs(root, inv) {
    for (const candidate of ["etc/os-release", "usr/lib/os-release"]) {
        const text = readConfigText(root, inv, candidate, "os-release file");
        if (text === undefined)
            continue;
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
function inventoryLibc(root, inv) {
    const evidence = [];
    let glibcVersion;
    let muslPackage = false;
    let muslFile = false;
    let muslNameOnly = false;
    // Every distinct glibc version named by any evidence source, so a
    // package/file disagreement is reported instead of one source
    // silently winning.
    const versionSources = new Map();
    const noteVersion = (version, source) => {
        const list = versionSources.get(version) ?? [];
        if (!list.includes(source))
            list.push(source);
        versionSources.set(version, list);
    };
    // dpkg package evidence. Only installed packages count; a stanza
    // left by a removed package is named as ignored, not used.
    const dpkgText = readConfigText(root, inv, "var/lib/dpkg/status", "dpkg status file");
    if (dpkgText !== undefined) {
        const parsed = parseDpkgStatus(dpkgText);
        if (parsed.issues.length > 0) {
            inv.parseIssues.push({ path: "var/lib/dpkg/status", issues: parsed.issues });
        }
        for (const removed of parsed.notInstalled) {
            if (removed.name === "libc6" || removed.name === "musl") {
                evidence.push(`dpkg package ${removed.name} version ${removed.version ?? "unknown"} is not installed ` +
                    `(Status: ${removed.status}); ignored as libc evidence`);
            }
        }
        const libc6 = parsed.packages.get("libc6");
        if (libc6) {
            const version = glibcVersionFromPackageVersion(libc6);
            evidence.push(`dpkg package libc6 version ${libc6} (var/lib/dpkg/status)`);
            if (version) {
                glibcVersion = version;
                noteVersion(version, `dpkg package libc6 version ${libc6}`);
            }
        }
        if (parsed.packages.has("musl")) {
            muslPackage = true;
            evidence.push(`dpkg package musl version ${parsed.packages.get("musl")}`);
        }
    }
    // apk package evidence (Alpine and friends).
    const apkText = readConfigText(root, inv, "lib/apk/db/installed", "apk package database");
    if (apkText !== undefined) {
        const blocks = apkText.split(/\n\s*\n/);
        if (blocks.some((block) => /^P:musl$/m.test(block))) {
            muslPackage = true;
            evidence.push("apk package musl present (lib/apk/db/installed)");
        }
    }
    // Library file evidence: libc.so.6 symlink target, libc-X.Y.so
    // names, musl loader names. A musl loader name backed by an empty
    // or dangling file is name-only evidence and does not prove musl.
    for (const dir of LIB_DIRS) {
        for (const name of listDirInRoot(root, inv, dir, "library directory")) {
            if (name.startsWith("libc.musl") || name.startsWith("ld-musl")) {
                const resolved = resolveInRoot(root, `${dir}/${name}`);
                let size = 0;
                if (resolved !== undefined && resolved !== "dev-null") {
                    try {
                        size = fs.statSync(resolved).size;
                    }
                    catch {
                        size = 0;
                    }
                }
                if (size > 0) {
                    muslFile = true;
                    evidence.push(`musl library ${dir}/${name}`);
                }
                else {
                    muslNameOnly = true;
                    evidence.push(`musl library name ${dir}/${name} (empty or dangling file, name-only evidence)`);
                }
            }
            const version = glibcVersionFromLibcName(name);
            if (version) {
                evidence.push(`glibc library file ${dir}/${name}`);
                noteVersion(version, `library file ${dir}/${name}`);
                if (!glibcVersion)
                    glibcVersion = version;
            }
            if (name === "libc.so.6") {
                let target = "";
                try {
                    target = fs.readlinkSync(path.join(root, dir, name));
                }
                catch {
                    target = "";
                }
                evidence.push(target
                    ? `glibc soname ${dir}/libc.so.6 -> ${target}`
                    : `glibc soname ${dir}/libc.so.6`);
                const targetVersion = glibcVersionFromLibcName(path.basename(target));
                if (targetVersion) {
                    noteVersion(targetVersion, `soname ${dir}/libc.so.6 -> ${target}`);
                    if (!glibcVersion)
                        glibcVersion = targetVersion;
                }
            }
        }
    }
    const versionConflict = versionSources.size > 1
        ? [...versionSources]
            .sort(([a], [b]) => compareVersions(a, b))
            .map(([version, sources]) => `glibc ${version}: ${sources.join(", ")}`)
        : undefined;
    if (glibcVersion || evidence.some((line) => line.startsWith("glibc "))) {
        inv.libc = { kind: "glibc", version: glibcVersion, evidence, versionConflict };
    }
    else if (muslPackage || muslFile || muslNameOnly) {
        inv.libc = {
            kind: "musl",
            evidence,
            weakEvidence: !(muslPackage || muslFile),
        };
    }
    else {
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
function inventoryPatchEvidence(root, inv) {
    const searched = [];
    let found = false;
    let negated = false;
    for (const candidate of CHANGELOG_CANDIDATES) {
        if (!exists(path.join(root, candidate))) {
            searched.push({ path: candidate, status: "absent", matchedTerms: [], negatedTerms: [] });
            continue;
        }
        // Changelog unreadability has its own finding code, so the
        // generic unreadable record is suppressed here.
        const raw = readConfigBytes(root, inv, candidate, "package changelog", false);
        let text;
        if (raw !== undefined) {
            const gzipped = candidate.endsWith(".gz") || (raw.length >= 2 && raw[0] === 0x1f && raw[1] === 0x8b);
            try {
                text = gzipped ? zlib.gunzipSync(raw).toString("utf8") : raw.toString("utf8");
            }
            catch {
                text = undefined;
            }
        }
        if (text === undefined) {
            searched.push({
                path: candidate,
                status: "unreadable",
                matchedTerms: [],
                negatedTerms: [],
            });
            continue;
        }
        if (text.trim() === "") {
            // An empty changelog proves nothing in either direction.
            searched.push({ path: candidate, status: "empty", matchedTerms: [], negatedTerms: [] });
            continue;
        }
        const result = searchChangelog(text);
        searched.push({
            path: candidate,
            status: "searched",
            matchedTerms: result.matchedTerms,
            negatedTerms: result.negatedTerms,
        });
        if (result.found)
            found = true;
        if (result.negatedTerms.length > 0)
            negated = true;
    }
    inv.patchEvidence = { found, negated, searched };
}
function inventoryLocale(root, inv) {
    const evidence = [];
    if (exists(path.join(root, "usr/lib/locale/locale-archive"))) {
        evidence.push("locale archive present (usr/lib/locale/locale-archive)");
    }
    const localeDirs = listDirInRoot(root, inv, "usr/lib/locale", "locale directory").filter((name) => name !== "locale-archive");
    if (localeDirs.length > 0) {
        evidence.push(`${localeDirs.length} locale directories under usr/lib/locale`);
    }
    const shareLocale = listDirInRoot(root, inv, "usr/share/locale", "locale directory");
    if (shareLocale.length > 0) {
        evidence.push(`${shareLocale.length} translation directories under usr/share/locale`);
    }
    inv.locale = { present: evidence.length > 0, evidence };
}
function inventorySetuid(root, inv, maxEntries, owners = {}) {
    const binaries = [];
    const skipped = [];
    const unreadablePaths = [];
    let visited = 0;
    let truncated = false;
    const stack = [root];
    while (stack.length > 0) {
        const dir = stack.pop();
        let entries;
        try {
            entries = fs.readdirSync(dir, { withFileTypes: true });
        }
        catch {
            // A directory the walk cannot enter may hide setuid binaries;
            // that is a finding, not a silent skip.
            if (unreadablePaths.length < MAX_UNREADABLE_WALK_PATHS) {
                unreadablePaths.push(rel(root, dir));
            }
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
            if (entry.isSymbolicLink())
                continue; // never follow symlinks
            if (entry.isDirectory()) {
                stack.push(abs);
                continue;
            }
            if (!entry.isFile())
                continue;
            let stat;
            try {
                stat = fs.lstatSync(abs);
            }
            catch {
                if (unreadablePaths.length < MAX_UNREADABLE_WALK_PATHS) {
                    unreadablePaths.push(relPath);
                }
                continue;
            }
            const mode = stat.mode;
            const setuid = (mode & 0o4000) !== 0;
            const setgid = (mode & 0o2000) !== 0;
            if (!setuid && !setgid)
                continue;
            let parentWorldWritable = false;
            try {
                parentWorldWritable = (fs.statSync(dir).mode & 0o002) !== 0;
            }
            catch {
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
    unreadablePaths.sort();
    inv.setuidBinaries = binaries;
    inv.walk = { entriesVisited: visited, truncated, skippedDirs: skipped, unreadablePaths };
}
// --- environment inheritance surface ----------------------------------
function inventorySudoers(root, inv) {
    const keepHeld = new Map();
    const checkHeld = new Map();
    // Raised while applying files sudo would not read at all: a
    // sudoers.d drop-in no include directive reached, and a file in
    // an @includedir listing whose name contains a "." or ends in
    // "~" (sudo skips such names in a directory listing to avoid
    // package-manager and editor temporary/backup files; see
    // sudoers(5), "Including other files from within sudoers"). The
    // skip rule is about the directory listing only: a file named
    // explicitly by @include is read by sudo even when its name
    // contains a dot (the man page example is @include
    // /etc/sudoers.local), so explicit includes are not raised. A
    // depth counter, not a flag, so a file sudo skips that itself
    // contains an include directive keeps everything reached only
    // through it conservative too, and returning to a file sudo
    // does read restores normal removals. Kept variables in such
    // files are still audited conservatively, but their removals
    // and replacements must not clear entries from files sudo does
    // read: a removal in a file sudo never opens cannot tighten
    // anything.
    let conservativeDepth = 0;
    // Files reached through a directory listing under a name sudo
    // skips, for the inventory note below.
    const skippedNameFiles = new Set();
    const sudoSkipsListingName = (name) => name.includes(".") || name.endsWith("~");
    const applyOp = (op, candidate) => {
        if (op.kind === "delete") {
            // Recorded in the per-file detail below, never removes a
            // kept or checked variable (see above).
            return;
        }
        const held = op.kind === "keep" ? keepHeld : checkHeld;
        const scoped = op.scoped || conservativeDepth > 0;
        if (op.op === "-") {
            // A scoped removal (Defaults:alice env_keep -= ...) only
            // tightens that one user/host/command/runas scope in sudo;
            // the variable stays kept for everyone else, so it removes
            // nothing from the audited list. An unscoped removal removes
            // entries of the same identity, except command-scoped ones:
            // sudo adds those in the second pass, after every generic
            // removal has already run, whatever the file order.
            if (scoped)
                return;
            for (const entry of op.entries) {
                if (!held.get(entry.identity)?.commandScoped) {
                    held.delete(entry.identity);
                }
            }
            return;
        }
        // A scoped replacement likewise only replaces the list for its
        // scope: its entries count as kept, but entries kept for other
        // scopes stay. An unscoped "=" replaces the generic list, but
        // command-scoped entries survive it for the same second-pass
        // reason: the replacement ran in the first pass.
        if (op.op === "=" && !scoped) {
            for (const [identity, entry] of [...held]) {
                if (!entry.commandScoped)
                    held.delete(identity);
            }
        }
        const commandScoped = op.commandScoped && conservativeDepth === 0;
        for (const entry of op.entries) {
            const existing = held.get(entry.identity);
            if (!existing) {
                held.set(entry.identity, {
                    name: entry.name,
                    origin: candidate,
                    commandScoped,
                });
            }
            else if (commandScoped && !existing.commandScoped) {
                // The command line is why this entry now survives generic
                // removals, so attribute it to that file.
                existing.commandScoped = true;
                existing.origin = candidate;
            }
        }
    };
    // Files are applied in sudo's order: an included file takes
    // effect at the position of its @include/@includedir line inside
    // the including file, not after the whole including file. A file
    // included again at a second position is applied again there,
    // the way sudo re-reads it; a file that includes itself, directly
    // or through a chain, is a cycle sudo would reject, so it is a
    // parse issue (REVIEW), never a silent skip or a hang.
    const parsedFiles = [];
    const parseCache = new Map();
    const enteredFiles = new Set();
    const reportedProblems = new Set();
    let expansions = 0;
    const MAX_EXPANSIONS = 1000;
    const loadFile = (candidate, required) => {
        if (parseCache.has(candidate))
            return parseCache.get(candidate);
        let parsed;
        if (!exists(path.join(root, candidate))) {
            if (required) {
                recordUnreadable(inv, candidate, "sudoers file (included but missing)");
            }
        }
        else {
            const text = readConfigText(root, inv, candidate, "sudoers file");
            if (text !== undefined) {
                parsed = parseSudoers(text);
                if (parsed.issues.length > 0) {
                    inv.parseIssues.push({ path: candidate, issues: parsed.issues });
                }
                parsedFiles.push({ candidate, parsed });
            }
        }
        parseCache.set(candidate, parsed);
        return parsed;
    };
    const reportProblem = (key, candidate, message) => {
        if (reportedProblems.has(key))
            return;
        reportedProblems.add(key);
        inv.parseIssues.push({ path: candidate, issues: [{ line: 0, message }] });
    };
    const processFile = (candidate, required, stack) => {
        const normalized = path.posix.normalize(candidate);
        if (stack.includes(normalized)) {
            reportProblem(`cycle:${normalized}`, normalized, `sudoers include cycle reaches ${normalized} again; the effective environment list cannot be judged from this tree`);
            return;
        }
        expansions++;
        if (expansions > MAX_EXPANSIONS) {
            reportProblem("expansion-limit", normalized, "sudoers include expansion limit reached; the effective environment list cannot be judged from this tree");
            return;
        }
        enteredFiles.add(normalized);
        const parsed = loadFile(normalized, required);
        if (parsed === undefined)
            return;
        stack.push(normalized);
        for (const event of parsed.events) {
            if (event.type === "op")
                applyOp(event.op, normalized);
            else
                expandInclude(event.include, normalized, stack);
        }
        stack.pop();
    };
    // Follow one include directive inside the root, at its position.
    // An include that points outside the root or at a missing file
    // is unreadable surface, not a silent skip.
    const expandInclude = (include, fromCandidate, stack) => {
        const target = include.path;
        if (/[*?[]/.test(target)) {
            const dirPart = path.posix.dirname(target.replace(/^\//, ""));
            const basePattern = path.posix.basename(target);
            const regex = new RegExp("^" +
                basePattern
                    .split("")
                    .map((ch) => ch === "*" ? ".*" : ch === "?" ? "." : ch.replace(/[.+^${}()|\\]/g, "\\$&"))
                    .join("") +
                "$");
            const matches = listDirInRoot(root, inv, dirPart, "sudoers include directory").filter((name) => regex.test(name));
            if (matches.length === 0) {
                reportProblem(`nomatch:${fromCandidate}:${target}`, fromCandidate, `sudoers include pattern matches nothing in the root: ${target}`);
            }
            for (const name of matches) {
                // A pattern match is a directory listing too, so the
                // @includedir name rule applies to it the same way.
                if (sudoSkipsListingName(name)) {
                    skippedNameFiles.add(path.posix.normalize(`${dirPart}/${name}`));
                    conservativeDepth++;
                    processFile(`${dirPart}/${name}`, true, stack);
                    conservativeDepth--;
                }
                else {
                    processFile(`${dirPart}/${name}`, true, stack);
                }
            }
            return;
        }
        const relTarget = target.startsWith("/")
            ? path.posix.normalize(target.slice(1))
            : path.posix.normalize(path.posix.join(path.posix.dirname(fromCandidate), target));
        if (relTarget.startsWith("../") || relTarget === "..") {
            recordUnreadable(inv, fromCandidate, `sudoers include outside the root: ${target}`);
            return;
        }
        if (include.directory) {
            if (!exists(path.join(root, relTarget))) {
                recordUnreadable(inv, relTarget, "sudoers included directory (missing)");
                return;
            }
            for (const name of listDirInRoot(root, inv, relTarget, "sudoers included directory")) {
                // sudo reads an @includedir directory in lexical order
                // but skips names containing "." or ending in "~". Such a
                // file is still audited for kept variables, but its
                // removals and replacements never clear entries, because
                // sudo never opens it (see conservativeDepth above). The
                // rule is on the file name in the listing, not on the
                // directory path: @includedir /etc/sudoers.extra.d still
                // reads a file named "a" inside it.
                if (sudoSkipsListingName(name)) {
                    skippedNameFiles.add(path.posix.normalize(`${relTarget}/${name}`));
                    conservativeDepth++;
                    processFile(`${relTarget}/${name}`, true, stack);
                    conservativeDepth--;
                }
                else {
                    processFile(`${relTarget}/${name}`, true, stack);
                }
            }
        }
        else {
            processFile(relTarget, true, stack);
        }
    };
    processFile("etc/sudoers", false, []);
    // sudoers.d files the main file never included are still audited
    // after it: distribution trees carry the directive, but a tree
    // without one must not hide a kept variable in a drop-in. Files
    // reached through an include were already applied at the
    // directive's position and are not applied again here. Because
    // sudo would not read an unincluded drop-in at all, its removals
    // and replacements are conservative: they never clear entries
    // from files sudo does read.
    for (const name of listDirInRoot(root, inv, "etc/sudoers.d", "sudoers.d directory")) {
        const candidate = `etc/sudoers.d/${name}`;
        if (!enteredFiles.has(candidate)) {
            conservativeDepth++;
            processFile(candidate, true, []);
            conservativeDepth--;
        }
    }
    const keepNames = new Set([...keepHeld.values()].map((held) => held.name));
    for (const { candidate, parsed } of parsedFiles) {
        const keepVars = [
            ...new Set([...keepHeld.values()]
                .filter((held) => held.origin === candidate)
                .map((held) => held.name)),
        ];
        const checkVars = [
            ...new Set([...checkHeld.values()]
                .filter((held) => held.origin === candidate && !keepNames.has(held.name))
                .map((held) => held.name)),
        ];
        const detailParts = [];
        if (parsed.envResetOffSeen) {
            // Any !env_reset occurrence counts, scoped or not, even when
            // a later env_reset re-enables it in the same file.
            detailParts.push(parsed.envReset === true
                ? "env_reset off (!env_reset present, later re-enabled in this file)"
                : "env_reset off (!env_reset present)");
        }
        else if (parsed.envReset !== null) {
            detailParts.push(`env_reset ${parsed.envReset ? "on" : "off"}`);
        }
        if (keepVars.length > 0)
            detailParts.push(`env_keep: ${keepVars.join(", ")}`);
        if (checkVars.length > 0)
            detailParts.push(`env_check: ${checkVars.join(", ")}`);
        if (parsed.envDelete.length > 0) {
            detailParts.push(`env_delete: ${parsed.envDelete.join(", ")}`);
        }
        if (parsed.setenvTags.length > 0) {
            detailParts.push(`SETENV tag: ${parsed.setenvTags.join(" | ")}`);
        }
        if (parsed.setenvDefault)
            detailParts.push("Defaults setenv");
        if (skippedNameFiles.has(candidate)) {
            detailParts.push("name skipped by sudo in an @includedir listing (contains '.' or ends '~'); " +
                "kept variables audited conservatively, removals from that listing do not clear entries");
        }
        if (detailParts.length === 0 && (parsed.envOps.length > 0 || parsed.issues.length > 0)) {
            // Environment Defaults exist in this file (for example a
            // wildcard or value-pattern token, a scoped removal, or a
            // token error) even though no kept variable is attributed to
            // it; say so instead of claiming there were none.
            detailParts.push("environment Defaults present; no kept variables recorded from this file");
        }
        if (detailParts.length === 0 && parsed.includes.length > 0) {
            detailParts.push("include directive followed; no environment Defaults in this file");
        }
        inv.envSurface.push({
            kind: "sudoers",
            path: candidate,
            detail: detailParts.join("; ") || "no environment Defaults found",
            variables: [...keepVars, ...checkVars],
            envResetOff: parsed.envResetOffSeen,
            setenv: parsed.setenvTags.length > 0 || parsed.setenvDefault,
        });
    }
}
const SYSTEMD_DIRS = [
    "lib/systemd/system",
    "usr/lib/systemd/system",
    "run/systemd/system",
    "etc/systemd/system",
];
function inventorySystemd(root, inv) {
    // Collect base units and drop-ins. Drop-ins live in
    // <unit>.service.d/*.conf next to the unit directories, plus the
    // generic service.d/*.conf that applies to every service.
    const bases = new Map();
    const dropIns = new Map();
    const readUnit = (candidate) => {
        const text = readConfigText(root, inv, candidate, "systemd unit file");
        if (text === undefined)
            return undefined;
        const parsed = parseSystemdUnit(text);
        if (parsed.issues.length > 0) {
            inv.parseIssues.push({ path: candidate, issues: parsed.issues });
        }
        return parsed;
    };
    SYSTEMD_DIRS.forEach((dir, dirIndex) => {
        for (const name of listDirInRoot(root, inv, dir, "systemd unit directory")) {
            if (name.endsWith(".service")) {
                const candidate = `${dir}/${name}`;
                const parsed = readUnit(candidate);
                if (!parsed)
                    continue;
                const list = bases.get(name) ?? [];
                list.push({ candidate, dirIndex, parsed });
                bases.set(name, list);
            }
            else if (name.endsWith(".service.d") || name === "service.d") {
                const unitName = name === "service.d" ? "service.d (all services)" : name.slice(0, -2);
                const dropDir = `${dir}/${name}`;
                for (const confName of listDirInRoot(root, inv, dropDir, "systemd drop-in directory")) {
                    if (!confName.endsWith(".conf"))
                        continue;
                    const candidate = `${dropDir}/${confName}`;
                    const parsed = readUnit(candidate);
                    if (!parsed)
                        continue;
                    const byConf = dropIns.get(unitName) ?? new Map();
                    const existing = byConf.get(confName);
                    // Same drop-in filename in a higher-precedence directory
                    // shadows the lower one; etc wins over usr/lib wins over lib.
                    if (!existing || dirIndex > existing.dirIndex) {
                        byConf.set(confName, { candidate, dirIndex, parsed });
                    }
                    dropIns.set(unitName, byConf);
                }
            }
        }
    });
    const unitNames = new Set([...bases.keys(), ...dropIns.keys()]);
    // EnvironmentFiles referenced by root units, deduplicated by path.
    const envFileRefs = new Map();
    for (const unitName of [...unitNames].sort()) {
        const baseList = (bases.get(unitName) ?? []).sort((a, b) => a.dirIndex - b.dirIndex);
        // Only the highest-precedence base unit is in effect.
        const base = baseList[baseList.length - 1];
        const unitDropIns = [...(dropIns.get(unitName)?.entries() ?? [])]
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([, file]) => file);
        const filesInOrder = [
            ...(base ? [{ file: base, dropIn: false }] : []),
            ...unitDropIns.map((file) => ({ file, dropIn: true })),
        ];
        if (filesInOrder.length === 0)
            continue;
        // Effective user: last User= in precedence order wins.
        let effectiveUser;
        let dynamicUser = false;
        for (const { file } of filesInOrder) {
            if (file.parsed.user !== undefined)
                effectiveUser = file.parsed.user;
            if (file.parsed.dynamicUser !== undefined)
                dynamicUser = file.parsed.dynamicUser;
        }
        const isRootService = effectiveUser === undefined ||
            effectiveUser === "root" ||
            effectiveUser === "0" ||
            effectiveUser.includes("%");
        if (!isRootService || (dynamicUser && effectiveUser !== "root" && effectiveUser !== "0")) {
            continue;
        }
        // Merge environment names and files with reset semantics.
        const varOrigin = new Map();
        let envFiles = [];
        for (const { file } of filesInOrder) {
            if (file.parsed.environmentReset) {
                for (const [name, origin] of [...varOrigin]) {
                    if (origin !== file.candidate)
                        varOrigin.delete(name);
                }
                // Names set in the same file after the reset are in
                // environmentNames; clear everything, then re-add below.
                varOrigin.clear();
            }
            for (const name of file.parsed.environmentNames) {
                if (!varOrigin.has(name))
                    varOrigin.set(name, file.candidate);
            }
            // A PassEnvironment reset is conservative to ignore here: names
            // passed by an earlier file still verdict REVIEW rather than
            // risking a silent CLEAR.
            for (const name of file.parsed.passEnvironmentNames) {
                if (!varOrigin.has(name))
                    varOrigin.set(name, file.candidate);
            }
            if (file.parsed.environmentFilesReset)
                envFiles = [];
            for (const envFile of file.parsed.environmentFiles) {
                envFiles.push({ ...envFile, fromFile: file.candidate });
            }
        }
        for (const { file, dropIn } of filesInOrder) {
            const vars = [...varOrigin]
                .filter(([, origin]) => origin === file.candidate)
                .map(([name]) => name);
            const fileEnvFiles = envFiles.filter((ef) => ef.fromFile === file.candidate);
            if (vars.length === 0 && fileEnvFiles.length === 0)
                continue;
            inv.envSurface.push({
                kind: "systemd",
                path: file.candidate,
                detail: `${dropIn ? `drop-in for ${unitName}; ` : ""}` +
                    `User=${effectiveUser ?? "(default root)"}; Environment names: ${vars.join(", ") || "none"}` +
                    (fileEnvFiles.length > 0
                        ? `; EnvironmentFile: ${fileEnvFiles
                            .map((ef) => `${ef.optional ? "-" : ""}${ef.path}`)
                            .join(", ")}`
                        : ""),
                variables: vars,
            });
        }
        for (const envFile of envFiles) {
            const ref = envFileRefs.get(envFile.path) ?? {
                units: new Set(),
                required: false,
                fromFiles: new Set(),
            };
            ref.units.add(unitName);
            ref.fromFiles.add(envFile.fromFile);
            if (!envFile.optional)
                ref.required = true;
            envFileRefs.set(envFile.path, ref);
        }
    }
    // Read the contents of every referenced EnvironmentFile inside the
    // root: variable names only, never values. A missing required file,
    // an unreadable file, a relative path or a specifier path cannot be
    // judged and is a finding, not a silent skip.
    for (const [envPath, ref] of [...envFileRefs].sort(([a], [b]) => a.localeCompare(b))) {
        const fromFile = [...ref.fromFiles].sort()[0];
        if (envPath.includes("%") || !envPath.startsWith("/")) {
            inv.parseIssues.push({
                path: fromFile,
                issues: [
                    {
                        line: 0,
                        message: `EnvironmentFile path cannot be resolved inside the root ` +
                            `(relative or specifier path): ${envPath}`,
                    },
                ],
            });
            continue;
        }
        const candidate = path.posix.normalize(envPath.slice(1));
        if (candidate.startsWith("../") || candidate === "..") {
            inv.parseIssues.push({
                path: fromFile,
                issues: [
                    { line: 0, message: `EnvironmentFile path escapes the root: ${envPath}` },
                ],
            });
            continue;
        }
        if (!exists(path.join(root, candidate))) {
            if (ref.required) {
                recordUnreadable(inv, candidate, `systemd EnvironmentFile for ${[...ref.units].sort().join(", ")} (missing)`);
            }
            continue;
        }
        const text = readConfigText(root, inv, candidate, "systemd EnvironmentFile");
        if (text === undefined)
            continue;
        const parsed = parseEnvironmentFile(text);
        if (parsed.issues.length > 0) {
            inv.parseIssues.push({ path: candidate, issues: parsed.issues });
        }
        inv.envSurface.push({
            kind: "systemd",
            path: candidate,
            detail: `EnvironmentFile for ${[...ref.units].sort().join(", ")}: ` +
                `environment names: ${parsed.names.join(", ") || "none"}`,
            variables: [...parsed.names],
        });
    }
}
function inventoryCronAndPam(root, inv) {
    const cronFiles = [
        "etc/crontab",
        ...listDirInRoot(root, inv, "etc/cron.d", "cron directory").map((name) => `etc/cron.d/${name}`),
        ...listDirInRoot(root, inv, "var/spool/cron/crontabs", "cron spool directory").map((name) => `var/spool/cron/crontabs/${name}`),
        ...listDirInRoot(root, inv, "var/spool/cron", "cron spool directory")
            .filter((name) => name !== "crontabs" && name !== "atjobs" && name !== "atspool")
            .map((name) => `var/spool/cron/${name}`),
    ];
    for (const candidate of cronFiles) {
        if (!exists(path.join(root, candidate)))
            continue;
        // A directory where a cron file belongs is unreadable surface:
        // readConfigText records it instead of skipping silently.
        const resolved = resolveInRoot(root, candidate);
        if (resolved !== undefined && resolved !== "dev-null") {
            try {
                if (fs.statSync(resolved).isDirectory()) {
                    recordUnreadable(inv, candidate, "cron file");
                    continue;
                }
            }
            catch {
                recordUnreadable(inv, candidate, "cron file");
                continue;
            }
        }
        const text = readConfigText(root, inv, candidate, "cron file");
        if (text === undefined)
            continue;
        const parsed = parseCronEnv(text);
        if (parsed.issues.length > 0) {
            inv.parseIssues.push({ path: candidate, issues: parsed.issues });
        }
        if (parsed.names.length === 0)
            continue;
        inv.envSurface.push({
            kind: "cron",
            path: candidate,
            detail: `environment assignments: ${parsed.names.join(", ")}`,
            variables: [...parsed.names],
        });
    }
    // PAM environment files, including files referenced from pam.d
    // pam_env.so lines (envfile= / conffile=).
    const pamCandidates = new Set(["etc/security/pam_env.conf", "etc/environment"]);
    for (const name of listDirInRoot(root, inv, "etc/pam.d", "PAM configuration directory")) {
        const candidate = `etc/pam.d/${name}`;
        if (!exists(path.join(root, candidate)))
            continue;
        const text = readConfigText(root, inv, candidate, "PAM configuration file");
        if (text === undefined)
            continue;
        for (const line of text.split(/\r?\n/)) {
            if (!line.includes("pam_env.so"))
                continue;
            for (const match of line.matchAll(/\b(?:envfile|conffile)=(\S+)/g)) {
                const target = match[1];
                if (target.startsWith("/")) {
                    const relTarget = path.posix.normalize(target.slice(1));
                    if (!relTarget.startsWith("../"))
                        pamCandidates.add(relTarget);
                    else
                        recordUnreadable(inv, candidate, `PAM environment file outside the root: ${target}`);
                }
                else {
                    inv.parseIssues.push({
                        path: candidate,
                        issues: [
                            {
                                line: 0,
                                message: `PAM environment file path is not absolute and cannot be resolved inside the root: ${target}`,
                            },
                        ],
                    });
                }
            }
        }
    }
    for (const candidate of [...pamCandidates].sort()) {
        const referenced = candidate !== "etc/security/pam_env.conf" && candidate !== "etc/environment";
        if (!exists(path.join(root, candidate))) {
            if (referenced) {
                recordUnreadable(inv, candidate, "PAM environment file (referenced but missing)");
            }
            continue;
        }
        const text = readConfigText(root, inv, candidate, "PAM environment file");
        if (text === undefined)
            continue;
        const parsed = parsePamEnv(text);
        if (parsed.issues.length > 0) {
            inv.parseIssues.push({ path: candidate, issues: parsed.issues });
        }
        if (parsed.names.length === 0)
            continue;
        inv.envSurface.push({
            kind: "pam",
            path: candidate,
            detail: `environment names: ${parsed.names.join(", ")}`,
            variables: [...parsed.names],
        });
    }
}
function inventoryEnvSurface(root, inv) {
    inventorySudoers(root, inv);
    inventorySystemd(root, inv);
    inventoryCronAndPam(root, inv);
}
export function inventory(rootInput, options = {}) {
    const root = path.resolve(rootInput);
    let stat;
    try {
        stat = fs.statSync(root);
    }
    catch {
        throw new Error(`root does not exist: ${rootInput}`);
    }
    if (!stat.isDirectory())
        throw new Error(`root is not a directory: ${rootInput}`);
    const inv = {
        root,
        os: {},
        libc: { kind: "unknown", evidence: [] },
        patchEvidence: { found: false, negated: false, searched: [] },
        locale: { present: false, evidence: [] },
        setuidBinaries: [],
        walk: { entriesVisited: 0, truncated: false, skippedDirs: [], unreadablePaths: [] },
        envSurface: [],
        parseIssues: [],
        unreadable: [],
    };
    inventoryOs(root, inv);
    inventoryLibc(root, inv);
    inventoryPatchEvidence(root, inv);
    inventoryLocale(root, inv);
    inventorySetuid(root, inv, options.maxEntries ?? DEFAULT_MAX_ENTRIES, options.owners);
    inventoryEnvSurface(root, inv);
    return inv;
}
export function parsePolicy(text) {
    const parsed = JSON.parse(text);
    const list = Array.isArray(parsed.allowlist) ? parsed.allowlist : [];
    return { allowlist: list };
}
function policyMatches(entry, finding) {
    if (entry.code && entry.code !== finding.code)
        return false;
    if (entry.path && entry.path !== finding.path)
        return false;
    if (!entry.code && !entry.path && !entry.id)
        return false;
    if (entry.id && entry.id !== finding.code && entry.id !== finding.path)
        return false;
    return true;
}
function findingKey(finding) {
    return [finding.code, finding.path ?? "", finding.variable ?? ""].join("|");
}
export function check(rootInput, options = {}) {
    const inv = inventory(rootInput, { maxEntries: options.maxEntries, owners: options.owners });
    const findings = [];
    const now = options.now ?? new Date();
    const rootSetuid = inv.setuidBinaries.filter((b) => b.setuid && b.ownerUid === 0);
    const changelogSearched = inv.patchEvidence.searched.filter((s) => s.status === "searched");
    const changelogUnreadable = inv.patchEvidence.searched.filter((s) => s.status === "unreadable");
    const changelogEmpty = inv.patchEvidence.searched.filter((s) => s.status === "empty");
    const changelogNegated = inv.patchEvidence.searched.filter((s) => s.negatedTerms.length > 0);
    // EXPOSED needs complete changelog evidence: at least one
    // non-empty changelog actually searched, and no empty, unreadable
    // or negated-mention changelog anywhere in the candidate set.
    const changelogComplete = changelogSearched.length > 0 &&
        changelogUnreadable.length === 0 &&
        changelogEmpty.length === 0 &&
        changelogNegated.length === 0;
    // glibc patch state: the evidence discipline is the product.
    if (inv.libc.kind === "glibc") {
        if (!inv.libc.version) {
            findings.push({
                code: "GLIBC_VERSION_UNKNOWN",
                severity: "review",
                message: "glibc is present but its version could not be determined, so patch state for CVE-2026-136270 is unknown.",
                evidence: inv.libc.evidence,
            });
        }
        else if (inAffectedRange(inv.libc.version)) {
            if (inv.patchEvidence.found && changelogNegated.length === 0) {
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
            }
            else if (!changelogComplete) {
                findings.push({
                    code: "GLIBC_PATCH_STATE_UNKNOWN",
                    severity: "review",
                    message: `glibc ${inv.libc.version} is in the affected range 2.2-2.44, but changelog evidence is incomplete (searched non-empty: ${changelogSearched.length}, empty: ${changelogEmpty.length}, unreadable: ${changelogUnreadable.length}, negated mentions: ${changelogNegated.length}), so patch state is unknown (not proven exposed, not proven patched).`,
                    evidence: [
                        ...inv.libc.evidence,
                        `searched: ${inv.patchEvidence.searched.map((s) => `${s.path} (${s.status})`).join(", ")}`,
                        ...changelogNegated.map((s) => `${s.path} mentions ${s.negatedTerms.join(", ")} in a not-fixed context`),
                    ],
                });
            }
            else if (inv.libc.versionConflict) {
                // Conflicting version evidence blocks EXPOSED too: the
                // claim needs one coherent version story.
                findings.push({
                    code: "GLIBC_PATCH_STATE_UNKNOWN",
                    severity: "review",
                    message: `glibc version evidence conflicts (${inv.libc.versionConflict.join("; ")}), so patch state is unknown (not proven exposed, not proven patched).`,
                    evidence: inv.libc.evidence,
                });
            }
            else if (rootSetuid.length > 0 && inv.locale.present) {
                findings.push({
                    code: "GLIBC_EXPOSED_CVE_2026_136270",
                    severity: "critical",
                    message: "All preconditions are present: affected glibc without patch evidence, a root-owned setuid binary, and locale/translation data.",
                    evidence: [
                        `glibc ${inv.libc.version} in affected range 2.2-2.44`,
                        ...inv.libc.evidence,
                        `no CVE-2026-136270 / GLIBC-SA-2026-0033 mention in searched changelogs: ${changelogSearched.map((s) => s.path).join(", ")}`,
                        `root-owned setuid binaries: ${rootSetuid.map((b) => b.path).join(", ")}`,
                        ...inv.locale.evidence,
                    ],
                });
            }
            else {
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
        }
        else if (compareVersions(inv.libc.version, "2.45") >= 0) {
            findings.push({
                code: "GLIBC_FIXED_VERSION",
                severity: "info",
                message: `glibc ${inv.libc.version} is at or past the upstream fix version 2.45.`,
                evidence: inv.libc.evidence,
            });
        }
        else {
            // Below the affected range is a stated finding, never a
            // silent CLEAR with zero findings.
            findings.push({
                code: "GLIBC_BELOW_AFFECTED_RANGE",
                severity: "info",
                message: `glibc ${inv.libc.version} is below the CVE-2026-136270 affected range 2.2-2.44, so this CVE does not apply. Other issues in a glibc this old are outside what atsecure assesses.`,
                evidence: inv.libc.evidence,
            });
        }
    }
    else if (inv.libc.kind === "musl") {
        if (inv.libc.weakEvidence) {
            findings.push({
                code: "MUSL_EVIDENCE_WEAK",
                severity: "review",
                message: "The only musl evidence is an empty or dangling loader file name. A file name alone does not prove this tree runs musl, so libc patch state is unknown.",
                evidence: inv.libc.evidence,
            });
        }
        else {
            findings.push({
                code: "NOT_GLIBC",
                severity: "info",
                message: "musl libc detected; CVE-2026-136270 is a glibc issue and does not apply.",
                evidence: inv.libc.evidence,
            });
        }
    }
    else {
        findings.push({
            code: "GLIBC_VERSION_UNKNOWN",
            severity: "review",
            message: "No glibc or musl evidence was found in this tree, so libc patch state is unknown. Absence of setuid binaries alone is not CLEAR.",
            evidence: inv.libc.evidence.length > 0 ? inv.libc.evidence : ["no libc evidence found"],
        });
    }
    if (inv.libc.kind === "glibc") {
        if (inv.libc.versionConflict) {
            findings.push({
                code: "GLIBC_VERSION_CONFLICT",
                severity: "review",
                message: "glibc version evidence conflicts between sources, so no single version can be trusted for the patch-state verdict until the tree is made consistent.",
                evidence: inv.libc.versionConflict,
            });
        }
        if (changelogUnreadable.length > 0) {
            findings.push({
                code: "CHANGELOG_UNREADABLE",
                severity: "review",
                message: "A package changelog exists but could not be read, so patch evidence is incomplete.",
                evidence: changelogUnreadable.map((s) => s.path),
            });
        }
        if (changelogEmpty.length > 0) {
            findings.push({
                code: "CHANGELOG_EMPTY",
                severity: "review",
                message: "A package changelog exists but is empty, so it carries no patch evidence in either direction.",
                evidence: changelogEmpty.map((s) => s.path),
            });
        }
        if (changelogNegated.length > 0) {
            findings.push({
                code: "GLIBC_PATCH_MENTION_NEGATED",
                severity: "review",
                message: "A package changelog mentions the CVE in a not-fixed context (for example NOT fixed or reverted), so the mention is not patch evidence and patch state is ambiguous.",
                evidence: changelogNegated.map((s) => `${s.path} mentions ${s.negatedTerms.join(", ")} in a not-fixed context`),
            });
        }
    }
    // Environment inheritance surface.
    for (const item of inv.envSurface) {
        if (item.kind === "sudoers" && item.envResetOff) {
            findings.push({
                code: "SUDO_ENV_RESET_OFF",
                severity: "review",
                message: "sudoers disables env_reset, so the caller environment is inherited by privileged commands by default.",
                path: item.path,
                evidence: [item.detail],
            });
        }
        if (item.kind === "sudoers" && item.setenv) {
            findings.push({
                code: "SUDO_SETENV_TAG",
                severity: "review",
                message: "sudoers grants SETENV, so the caller can set environment variables for the privileged command.",
                path: item.path,
                evidence: [item.detail],
            });
        }
        for (const variable of item.variables) {
            const entry = lookupVariable(variable);
            if (!entry)
                continue;
            const code = item.kind === "sudoers"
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
    // Unparseable and unreadable inputs are findings.
    for (const issueGroup of inv.parseIssues) {
        findings.push({
            code: "PARSE_ERROR",
            severity: "review",
            message: `Could not fully parse ${issueGroup.path}; its environment inheritance cannot be judged from this tree.`,
            path: issueGroup.path,
            evidence: issueGroup.issues.map((i) => `line ${i.line}: ${i.message}`),
        });
    }
    for (const unreadable of inv.unreadable) {
        findings.push({
            code: "CONFIG_UNREADABLE",
            severity: "review",
            message: `${unreadable.what} exists in the tree but could not be read or resolved inside the root, so what it configures cannot be judged from this tree.`,
            path: unreadable.path,
            evidence: [`${unreadable.what}: ${unreadable.path}`],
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
    if (inv.walk.unreadablePaths.length > 0) {
        findings.push({
            code: "WALK_UNREADABLE_PATHS",
            severity: "review",
            message: `The setuid walk could not enter or stat ${inv.walk.unreadablePaths.length} path(s); setuid binaries may be hidden there, so the inventory may be incomplete.`,
            evidence: inv.walk.unreadablePaths.slice(0, 50),
        });
    }
    // Dedupe identical findings (same code, path, variable, message).
    const seen = new Set();
    const deduped = findings.filter((finding) => {
        const key = `${findingKey(finding)}|${finding.message}`;
        if (seen.has(key))
            return false;
        seen.add(key);
        return true;
    });
    // Policy allowlist with expiry. Policy can suppress REVIEW
    // findings only: a critical EXPOSED finding can never be
    // allowlisted away, and an entry without owner, rationale and a
    // valid expiry suppresses nothing.
    const suppressed = [];
    let active = deduped;
    if (options.policy) {
        const policyFindings = [];
        const entryState = options.policy.allowlist.map((entry) => {
            const expiry = entry.expiry ? new Date(entry.expiry) : undefined;
            const expiryValid = expiry !== undefined &&
                !Number.isNaN(expiry.getTime()) &&
                expiry.getTime() >= now.getTime();
            const complete = typeof entry.owner === "string" &&
                entry.owner.trim() !== "" &&
                typeof entry.rationale === "string" &&
                entry.rationale.trim() !== "";
            return { entry, expiryValid, complete, usable: expiryValid && complete };
        });
        for (const { entry, expiryValid, complete } of entryState) {
            const label = entry.code ?? entry.id ?? entry.path ?? "unnamed";
            if (!expiryValid) {
                policyFindings.push({
                    code: "POLICY_ALLOWLIST_EXPIRED",
                    severity: "review",
                    message: `Policy allowlist entry (${label}, owner ${entry.owner ?? "unknown"}) has expired or has no valid expiry, so it no longer suppresses anything.`,
                    path: entry.path,
                    evidence: [
                        `expiry: ${entry.expiry ?? "(missing)"}`,
                        `rationale: ${entry.rationale ?? "(missing)"}`,
                    ],
                });
            }
            else if (!complete) {
                policyFindings.push({
                    code: "POLICY_ENTRY_INCOMPLETE",
                    severity: "review",
                    message: `Policy allowlist entry (${label}) has no owner or no rationale, so it suppresses nothing.`,
                    path: entry.path,
                    evidence: [
                        `owner: ${entry.owner ?? "(missing)"}`,
                        `rationale: ${entry.rationale ?? "(missing)"}`,
                        `expiry: ${entry.expiry ?? "(missing)"}`,
                    ],
                });
            }
        }
        active = deduped.filter((finding) => {
            const match = entryState.find(({ entry, usable }) => usable && policyMatches(entry, finding));
            if (!match)
                return true;
            if (finding.severity === "critical") {
                policyFindings.push({
                    code: "POLICY_CRITICAL_NOT_SUPPRESSIBLE",
                    severity: "review",
                    message: `Policy allowlist entry (${match.entry.code ?? match.entry.id ?? match.entry.path ?? "unnamed"}) matches critical finding ${finding.code}, but policy cannot suppress a critical EXPOSED finding.`,
                    path: finding.path,
                    evidence: [
                        `critical finding kept: ${finding.code}`,
                        `policy owner: ${match.entry.owner ?? "unknown"}`,
                    ],
                });
                return true;
            }
            if (finding.severity === "info")
                return true;
            suppressed.push(finding);
            return false;
        });
        active = [...active, ...policyFindings];
    }
    const hasCritical = active.some((f) => f.severity === "critical");
    const hasReview = active.some((f) => f.severity === "review");
    const verdict = hasCritical ? "EXPOSED" : hasReview ? "REVIEW" : "CLEAR";
    const exitCode = verdict === "EXPOSED" ? 2 : verdict === "REVIEW" ? 1 : 0;
    let baselineDiff;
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
export function receipt(result, now = new Date()) {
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
            unreadable: inv.unreadable,
        },
        patchEvidence: inv.patchEvidence,
        baselineDiff: result.baselineDiff,
    };
}
export function sarif(result) {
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
