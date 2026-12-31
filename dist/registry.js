// Dangerous environment variable registry.
//
// Provenance: the core list follows the glibc UNSECURE_ENVVARS family in
// sysdeps/generic/unsecvars.h - the variables the dynamic loader removes
// for AT_SECURE (setuid/setgid/file-capability) programs. Checked
// 2026-12-31 against the glibc advisory GLIBC-SA-2026-0033 coverage and
// the unsecvars.h contents quoted in public sources (see README
// "Sources"). OUTPUT_CHARSET is the CVE-2026-136270 case: it was missing
// from that list from glibc 2.2 through 2.44 and is added by the fix in
// glibc 2.45 plus distribution backports.
//
// Sanitization status is stated only where a source supports it.
// "unknown" means exactly that; this tool never guesses.
export const REGISTRY_VERSION = "2026-12-31.1";
const UNSECVARS = "glibc sysdeps/generic/unsecvars.h (UNSECURE_ENVVARS)";
const ADVISORY = "GLIBC-SA-2026-0033 / CVE-2026-136270, checked 2026-12-31";
function stripped(name, family, why) {
    return { name, family, why, sanitized: "stripped-in-at-secure", source: UNSECVARS };
}
export const REGISTRY = [
    {
        name: "OUTPUT_CHARSET",
        family: "gettext translation",
        why: "Chooses the output charset for translated messages inside privileged programs; the CVE-2026-136270 variable.",
        sanitized: "not-stripped-in-affected-glibc",
        source: ADVISORY,
    },
    stripped("LD_PRELOAD", "dynamic loader", "Loads attacker-chosen shared libraries into the process."),
    stripped("LD_LIBRARY_PATH", "dynamic loader", "Redirects shared library lookup to attacker-chosen directories."),
    stripped("LD_AUDIT", "dynamic loader", "Loads audit libraries that observe and can alter loader behavior."),
    stripped("LD_DEBUG", "dynamic loader", "Enables loader debug output paths inside privileged programs."),
    stripped("LD_DEBUG_OUTPUT", "dynamic loader", "Redirects loader debug output to a chosen file."),
    stripped("LD_DYNAMIC_WEAK", "dynamic loader", "Changes symbol resolution semantics for weak symbols."),
    stripped("LD_ORIGIN_PATH", "dynamic loader", "Changes $ORIGIN expansion for library paths."),
    stripped("LD_POINTER_GUARD", "dynamic loader", "Weakens pointer guarding in the loader."),
    stripped("LD_PROFILE", "dynamic loader", "Enables loader profiling into a chosen output."),
    stripped("LD_SHOW_AUXV", "dynamic loader", "Discloses auxiliary vector contents at startup."),
    stripped("LD_USE_LOAD_BIAS", "dynamic loader", "Changes load address bias behavior."),
    stripped("GCONV_PATH", "iconv conversion", "Points iconv at attacker-chosen conversion modules."),
    stripped("GETCONF_DIR", "configuration lookup", "Redirects getconf configuration lookup."),
    stripped("HOSTALIASES", "name resolution", "Supplies host alias definitions to resolver code."),
    stripped("LOCALDOMAIN", "name resolution", "Changes the resolver search domain."),
    stripped("LOCPATH", "locale data", "Points locale lookup at attacker-chosen locale data."),
    stripped("MALLOC_CHECK_", "allocator", "Changes allocator consistency checking behavior."),
    stripped("MALLOC_TRACE", "allocator", "Redirects allocator tracing to a chosen file."),
    stripped("NIS_PATH", "name service", "Changes NIS lookup paths."),
    stripped("NLSPATH", "message catalogs", "Points message catalog lookup at attacker-chosen catalogs."),
    stripped("RESOLV_HOST_CONF", "name resolution", "Redirects resolver host configuration."),
    stripped("RES_OPTIONS", "name resolution", "Changes resolver options."),
    stripped("TMPDIR", "temporary files", "Redirects temporary file creation."),
    stripped("TZDIR", "time zone data", "Points time zone lookup at attacker-chosen data."),
    {
        name: "GLIBC_TUNABLES",
        family: "glibc tunables",
        why: "Tunes allocator and loader behavior inside privileged programs.",
        sanitized: "stripped-in-at-secure",
        source: "glibc SECURITY.md trusted-inputs note, checked 2026-12-31",
    },
    {
        name: "LANG",
        family: "locale selection",
        why: "Selects the locale, and with it translation catalogs, for privileged programs.",
        sanitized: "unknown",
        source: "locale environment family; not confirmed in UNSECURE_ENVVARS, checked 2026-12-31",
    },
    {
        name: "LANGUAGE",
        family: "locale selection",
        why: "Overrides translation language priority for privileged programs.",
        sanitized: "unknown",
        source: "locale environment family; not confirmed in UNSECURE_ENVVARS, checked 2026-12-31",
    },
    {
        name: "TZ",
        family: "time zone selection",
        why: "Selects time zone data parsing inside privileged programs.",
        sanitized: "unknown",
        source: "time zone environment; TZDIR is stripped, TZ status not confirmed, checked 2026-12-31",
    },
];
// Prefix families: any variable in these families is treated as
// dangerous even when the exact name is not listed above, because the
// family is consumed by the loader, the locale system or the allocator.
const PREFIX_FAMILIES = [
    { prefix: "LD_", family: "dynamic loader", why: "Dynamic loader control variable family." },
    { prefix: "LC_", family: "locale selection", why: "Locale category override family." },
    { prefix: "MALLOC_", family: "allocator", why: "Allocator control variable family." },
];
// sudoers lists can carry wildcard patterns ("LC_*", "OUTPUT_*").
// A pattern is dangerous when it can match a registry variable or
// any name in a dangerous prefix family: "OUTPUT_*" matches
// OUTPUT_CHARSET, "LC_*" matches the whole LC_ family.
function patternToRegExp(pattern) {
    const source = pattern
        .split("")
        .map((ch) => ch === "*"
        ? ".*"
        : ch === "?"
            ? "."
            : ch.replace(/[.+^${}()|[\]\\]/g, "\\$&"))
        .join("");
    return new RegExp(`^${source}$`);
}
// Can this wildcard pattern match some name that starts with the
// given prefix? Breadth-first over (pattern index, prefix position);
// once the prefix is consumed, remaining literal characters only
// need to be valid name characters and "*" can absorb the rest.
function patternCanMatchPrefix(pattern, prefix) {
    const seen = new Set();
    const queue = [[0, 0]];
    while (queue.length > 0) {
        const [i, pos] = queue.shift();
        const key = `${i}:${pos}`;
        if (seen.has(key))
            continue;
        seen.add(key);
        if (i === pattern.length) {
            if (pos === prefix.length)
                return true;
            continue;
        }
        const ch = pattern[i];
        if (ch === "*") {
            queue.push([i + 1, pos]);
            if (pos < prefix.length)
                queue.push([i, pos + 1]);
            else
                queue.push([i + 1, pos]);
        }
        else if (ch === "?") {
            queue.push([i + 1, Math.min(pos + 1, prefix.length)]);
        }
        else if (pos < prefix.length) {
            if (prefix[pos] === ch)
                queue.push([i + 1, pos + 1]);
        }
        else if (/[A-Z0-9_]/.test(ch)) {
            queue.push([i + 1, pos]);
        }
    }
    return false;
}
export function lookupVariable(name) {
    const upper = name.toUpperCase();
    if (upper.includes("*") || upper.includes("?")) {
        const regex = patternToRegExp(upper);
        const matched = REGISTRY.find((entry) => regex.test(entry.name));
        if (matched) {
            return {
                name: upper,
                family: matched.family,
                why: `Wildcard pattern can match ${matched.name}. ${matched.why}`,
                sanitized: matched.sanitized,
                source: matched.source,
            };
        }
        for (const fam of PREFIX_FAMILIES) {
            if (patternCanMatchPrefix(upper, fam.prefix)) {
                return {
                    name: upper,
                    family: fam.family,
                    why: `Wildcard pattern can match the ${fam.prefix}* family. ${fam.why}`,
                    sanitized: "unknown",
                    source: `prefix family ${fam.prefix}* in registry ${REGISTRY_VERSION}`,
                };
            }
        }
        return undefined;
    }
    const exact = REGISTRY.find((entry) => entry.name === upper);
    if (exact)
        return exact;
    for (const fam of PREFIX_FAMILIES) {
        if (upper.startsWith(fam.prefix)) {
            return {
                name: upper,
                family: fam.family,
                why: fam.why,
                sanitized: "unknown",
                source: `prefix family ${fam.prefix}* in registry ${REGISTRY_VERSION}`,
            };
        }
    }
    return undefined;
}
export function isDangerousVariable(name) {
    return lookupVariable(name) !== undefined;
}
