import { expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { loadRules } from "../src/core/settings";

test("loadRules migrates a legacy pi-ssh.json to ssh.json", async () => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ssh-settings-"));
	try {
		fs.writeFileSync(path.join(dir, "pi-ssh.json"), JSON.stringify({ allow: ["^uptime$"] }));
		const rules = await loadRules(path.join(dir, "ssh.json"));
		expect(rules.allow).toContain("^uptime$");
		expect(rules.warning).toBeUndefined();
		expect(fs.existsSync(path.join(dir, "ssh.json"))).toBe(true);
		expect(fs.existsSync(path.join(dir, "pi-ssh.json"))).toBe(false);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
});
