// Stdio MCP server: inventory, check and explain are read-only and
// offline. No tool returns environment values, only variable names.
import * as readline from "node:readline";
import { check, inventory, receipt, VERSION } from "./core.js";
import { explain } from "./explain.js";
const TOOLS = [
    {
        name: "inventory",
        description: "Inventory a root filesystem tree: OS identity, glibc or musl evidence, patch-evidence search locations, locale presence, setuid/setgid binaries, and environment inheritance surface (sudoers, systemd, cron, PAM). Offline, read-only, variable names only.",
        inputSchema: {
            type: "object",
            properties: {
                root: { type: "string", description: "Root filesystem tree to inventory" },
            },
            required: ["root"],
        },
    },
    {
        name: "check",
        description: "Judge CVE-2026-136270 patch evidence and privileged-surface hygiene for a root filesystem tree. Returns EXPOSED, REVIEW or CLEAR with findings and a receipt. Offline, read-only.",
        inputSchema: {
            type: "object",
            properties: {
                root: { type: "string", description: "Root filesystem tree to check" },
            },
            required: ["root"],
        },
    },
    {
        name: "explain",
        description: "Background with sources and caveats: the CVE-2026-136270 advisory record, why environment inheritance matters, or the honest limits.",
        inputSchema: {
            type: "object",
            properties: {
                topic: { type: "string", enum: ["cve", "env", "limits"] },
            },
        },
    },
];
function str(args, key) {
    const value = args[key];
    return typeof value === "string" && value ? value : undefined;
}
export function callTool(name, args) {
    if (name === "inventory") {
        const root = str(args, "root");
        if (!root)
            throw new Error("inventory requires a root argument");
        return inventory(root);
    }
    if (name === "check") {
        const root = str(args, "root");
        if (!root)
            throw new Error("check requires a root argument");
        return receipt(check(root));
    }
    if (name === "explain") {
        const topic = (str(args, "topic") ?? "cve");
        if (!["cve", "env", "limits"].includes(topic)) {
            throw new Error(`unknown explain topic: ${topic}`);
        }
        return { topic, text: explain(topic) };
    }
    throw new Error(`unknown tool: ${name}`);
}
export function handleRequest(request) {
    const { id, method, params } = request;
    if (method === "initialize") {
        return {
            jsonrpc: "2.0",
            id,
            result: {
                protocolVersion: "2024-11-05",
                capabilities: { tools: {} },
                serverInfo: { name: "atsecure", version: VERSION },
            },
        };
    }
    if (method === "notifications/initialized")
        return undefined;
    if (method === "tools/list") {
        return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
    }
    if (method === "tools/call") {
        const name = typeof params?.name === "string" ? params.name : "";
        const args = params?.arguments && typeof params.arguments === "object"
            ? params.arguments
            : {};
        try {
            const result = callTool(name, args);
            return {
                jsonrpc: "2.0",
                id,
                result: {
                    content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
                    isError: false,
                },
            };
        }
        catch (error) {
            return {
                jsonrpc: "2.0",
                id,
                result: {
                    content: [
                        { type: "text", text: error instanceof Error ? error.message : String(error) },
                    ],
                    isError: true,
                },
            };
        }
    }
    if (id === undefined || id === null)
        return undefined;
    return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `method not found: ${method ?? ""}` },
    };
}
export function serveMcp() {
    const rl = readline.createInterface({ input: process.stdin });
    rl.on("line", (line) => {
        const trimmed = line.trim();
        if (!trimmed)
            return;
        let request;
        try {
            request = JSON.parse(trimmed);
        }
        catch {
            process.stdout.write(JSON.stringify({
                jsonrpc: "2.0",
                id: null,
                error: { code: -32700, message: "parse error" },
            }) + "\n");
            return;
        }
        const response = handleRequest(request);
        if (response)
            process.stdout.write(JSON.stringify(response) + "\n");
    });
}
