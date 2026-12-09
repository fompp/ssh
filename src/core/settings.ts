import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { BUILTIN_ALLOW, BUILTIN_DENY } from "./classify";

export const defaultRulesPath = (): string => path.join(os.homedir(), ".omp", "agent", "ssh.json");

export interface Rules {
	allow: string[];
	deny: string[];
	warning?: string;
}

function stringArray(v: unknown): v is string[] {
	return Array.isArray(v) && v.every(x => typeof x === "string");
}

/** Moves the pre-rename `pi-ssh.json` next to `file` to `file`; returns a warning when that failed. */
export async function migrateLegacyRules(file: string): Promise<string | null> {
	const legacy = path.join(path.dirname(file), "pi-ssh.json");
	try {
		await fs.access(file);
		return null;
	} catch {}
	try {
		await fs.access(legacy);
	} catch {
		return null;
	}
	try {
		await fs.rename(legacy, file);
		return null;
	} catch (e) {
		return `ssh.json: could not migrate ${legacy} (${e instanceof Error ? e.message : String(e)}) — rename it manually`;
	}
}

/** Built-in rules merged with the user's `ssh.json` (migrating a legacy `pi-ssh.json` first). Invalid user files are ignored with a warning. */
export async function loadRules(file: string): Promise<Rules> {
	const migration = await migrateLegacyRules(file);
	const rules = await readRules(file);
	if (migration) rules.warning = rules.warning ? `${rules.warning}; ${migration}` : migration;
	return rules;
}

async function readRules(file: string): Promise<Rules> {
	const builtin: Rules = { allow: [...BUILTIN_ALLOW], deny: [...BUILTIN_DENY] };
	let text: string;
	try {
		text = await fs.readFile(file, "utf8");
	} catch (e) {
		if (e instanceof Error && "code" in e && e.code === "ENOENT") return builtin;
		return { ...builtin, warning: `ssh.json ignored: ${e instanceof Error ? e.message : String(e)}` };
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch (e) {
		return { ...builtin, warning: `ssh.json ignored: invalid JSON (${e instanceof Error ? e.message : String(e)})` };
	}
	if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
		return { ...builtin, warning: "ssh.json ignored: top level must be an object" };
	}
	const allow = "allow" in parsed ? parsed.allow : [];
	const deny = "deny" in parsed ? parsed.deny : [];
	if (!stringArray(allow) || !stringArray(deny)) {
		return { ...builtin, warning: "ssh.json ignored: allow and deny must be arrays of strings" };
	}
	return {
		allow: [...new Set([...builtin.allow, ...allow])],
		deny: [...new Set([...builtin.deny, ...deny])],
	};
}
