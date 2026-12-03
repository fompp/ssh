import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { utils } from "ssh2";
import { ConnectionPool, type Prompter, SUDO_PROMPT } from "../src/core/connections";
import type { HostSpec } from "../src/core/hosts";
import { hostField, keyInfo } from "../src/core/known-hosts";
import { planTransfer, runTransfer } from "../src/core/transfer";
import type { ExtensionAPI, ExtensionContext } from "@oh-my-pi/pi-coding-agent";
import { TransferTracker } from "../src/core/progress";
import type { Runtime } from "../src/runtime";
import { registerExecTool } from "../src/tools/exec";
import { registerTransferTool } from "../src/tools/transfer";
import { startTestServer, type TestServer } from "./helpers/server";

let tmp: string;
let serverRoot: string;
let knownHosts: string;
let keyFile: string;
let server: TestServer;
let spec: HostSpec;
const pools: ConnectionPool[] = [];

function makePool(file = knownHosts): ConnectionPool {
	const pool = new ConnectionPool({
		knownHostsPath: file,
		agentPath: undefined,
		resolveHost: input => {
			throw new Error(`unexpected resolve ${input}`);
		},
	});
	pools.push(pool);
	return pool;
}

function prompter(over: Partial<Prompter> = {}): Prompter & { hostKeyCalls: number } {
	const p = {
		hostKeyCalls: 0,
		async confirmHostKey() {
			p.hostKeyCalls++;
			return true;
		},
		async askSecret() {
			return undefined;
		},
		...over,
	};
	return p;
}

beforeAll(async () => {
	tmp = await fs.mkdtemp(path.join(os.tmpdir(), "pi-ssh-it-"));
	serverRoot = path.join(tmp, "server");
	await fs.mkdir(serverRoot);
	knownHosts = path.join(tmp, "known_hosts");
	const clientKey = utils.generateKeyPairSync("ed25519");
	keyFile = path.join(tmp, "id_ed25519");
	await fs.writeFile(keyFile, clientKey.private, { mode: 0o600 });
	server = await startTestServer({ root: serverRoot, clientPublicKey: clientKey.public, password: "pw" });
	spec = { id: "test", hostName: "127.0.0.1", user: "u", port: server.port, identityFiles: [keyFile] };
});

afterAll(async () => {
	for (const p of pools) p.closeAll();
	await server.close();
	await fs.rm(tmp, { recursive: true, force: true });
});

describe("host key trust", () => {
	test("first connect prompts and persists; later connects do not prompt", async () => {
		const first = prompter();
		const pool = makePool();
		const conn = await pool.get(spec, first);
		expect(first.hostKeyCalls).toBe(1);
		const text = await fs.readFile(knownHosts, "utf8");
		expect(text).toContain(`${hostField("127.0.0.1", server.port)} ssh-ed25519 ${server.hostPublicBlob.toString("base64")}`);
		conn.close();

		const second = prompter();
		const again = await makePool().get(spec, second);
		expect(second.hostKeyCalls).toBe(0);
		again.close();
	});

	test("changed key is refused without prompting", async () => {
		const file = path.join(tmp, "known_hosts_tampered");
		const other = utils.parseKey(utils.generateKeyPairSync("ed25519").public);
		if (other instanceof Error) throw other;
		const blob = (Array.isArray(other) ? other[0] : other).getPublicSSH();
		await fs.writeFile(file, `${hostField("127.0.0.1", server.port)} ssh-ed25519 ${blob.toString("base64")}\n`);
		const p = prompter();
		const err = await makePool(file).get(spec, p).then(
			() => undefined,
			(e: Error) => e,
		);
		expect(err?.message).toContain("Host key for");
		expect(err?.message).toContain("changed");
		expect(err?.message).toContain(keyInfo(server.hostPublicBlob).fingerprint);
		expect(p.hostKeyCalls).toBe(0);
	});

	test("declining the prompt refuses and saves nothing", async () => {
		const file = path.join(tmp, "known_hosts_declined");
		const err = await makePool(file)
			.get(spec, prompter({ confirmHostKey: async () => false }))
			.then(
				() => undefined,
				(e: Error) => e,
			);
		expect(err?.message).toBe("Host key not trusted by user.");
		expect(await fs.stat(file).catch(() => undefined)).toBeUndefined();
	});
});

describe("authentication", () => {
	const passwordSpec = (): HostSpec => ({ ...spec, id: "pw", identityFiles: [] });

	test("password via masked prompt", async () => {
		const asked: string[] = [];
		const conn = await makePool().get(
			passwordSpec(),
			prompter({
				askSecret: async title => {
					asked.push(title);
					return "pw";
				},
			}),
		);
		expect(asked).toEqual([`Password for u@127.0.0.1`]);
		conn.close();
	});

	test("cancelled prompt fails authentication", async () => {
		const err = await makePool()
			.get(passwordSpec(), prompter())
			.then(
				() => undefined,
				(e: Error) => e,
			);
		expect(err?.message).toContain("Authentication failed for pw");
	});

	test("wrong password is retried then fails", async () => {
		let n = 0;
		const err = await makePool()
			.get(
				passwordSpec(),
				prompter({
					askSecret: async () => {
						n++;
						return "nope";
					},
				}),
			)
			.then(
				() => undefined,
				(e: Error) => e,
			);
		expect(err?.message).toContain("Authentication failed");
		expect(n).toBe(3);
	});
});

describe("connection", () => {
	test("concurrent get returns one Connection", async () => {
		const pool = makePool();
		const p = prompter();
		const [a, b] = await Promise.all([pool.get(spec, p), pool.get(spec, p)]);
		expect(a).toBe(b);
		expect(p.hostKeyCalls).toBe(0);
		expect(pool.list()).toHaveLength(1);
		let changes = 0;
		pool.onChange(() => changes++);
		pool.close("test");
		await new Promise(r => a.client.once("close", r));
		expect(pool.list()).toHaveLength(0);
		expect(changes).toBe(1);
	});

	test("exec results, stderr, and timeout", async () => {
		const conn = await makePool().get(spec, prompter());
		const ok = await conn.exec("echo hi", { timeoutMs: 5000 });
		expect(ok).toMatchObject({ stdout: "hi\n", stderr: "", code: 0, timedOut: false });
		const fail = await conn.exec("fail", { timeoutMs: 5000 });
		expect(fail).toMatchObject({ stderr: "boom", code: 3, timedOut: false });
		const mixed = await conn.exec("mixed", { timeoutMs: 5000 });
		expect(mixed).toMatchObject({ stdout: "a\nc\n", stderr: "b\n", output: "a\nb\nc\n" });
		const slow = await conn.exec("sleep", { timeoutMs: 500 });
		expect(slow).toMatchObject({ code: null, timedOut: true });
		const controller = new AbortController();
		// Real timer on purpose: the abort must land while the server-side command is genuinely running.
		setTimeout(() => controller.abort(), 100);
		const aborted = await conn.exec("sleep", { timeoutMs: 5000, signal: controller.signal });
		expect(aborted).toMatchObject({ code: null, signal: "ABORTED", timedOut: false });
		conn.close();
	});
});

describe("sudo", () => {
	const cmd = `sudo -S -p '${SUDO_PROMPT}' -- sh -c id`;

	test("right password runs the command", async () => {
		const conn = await makePool().get(spec, prompter());
		const r = await conn.exec(cmd, { timeoutMs: 5000, sudoPassword: async () => "pw" });
		expect(r).toMatchObject({ stdout: "root\n", stderr: "", output: "root\n", code: 0 });
		conn.close();
	});

	test("wrong password is denied after one prompt", async () => {
		const conn = await makePool().get(spec, prompter());
		let calls = 0;
		const r = await conn.exec(cmd, {
			timeoutMs: 5000,
			sudoPassword: async () => {
				calls++;
				return "bad";
			},
		});
		expect(r).toMatchObject({ code: null, signal: "SUDO_DENIED", stderr: "Sorry, try again.\n", output: "Sorry, try again.\n" });
		expect(calls).toBe(1);
		conn.close();
	});

	test("sudo-rs wrapped prompt leaves no residue", async () => {
		const rs = `sudo-rs -S -p '${SUDO_PROMPT}' -- sh -c id`;
		const conn = await makePool().get(spec, prompter());
		const ok = await conn.exec(rs, { timeoutMs: 5000, sudoPassword: async () => "pw" });
		expect(ok).toMatchObject({ stdout: "root\n", stderr: "", output: "root\n", code: 0 });
		conn.close();
		const conn2 = await makePool().get(spec, prompter());
		const bad = await conn2.exec(rs, { timeoutMs: 5000, sudoPassword: async () => "bad" });
		expect(bad).toMatchObject({ signal: "SUDO_DENIED", stderr: "Sorry, try again.\n", output: "Sorry, try again.\n" });
		conn2.close();
	});

	test("cancelled prompt", async () => {
		const conn = await makePool().get(spec, prompter());
		const r = await conn.exec(cmd, { timeoutMs: 5000, sudoPassword: async () => undefined });
		expect(r).toMatchObject({ signal: "SUDO_CANCELLED" });
		conn.close();
	});

	test("no prompt means the password is never requested", async () => {
		const conn = await makePool().get(spec, prompter());
		let calls = 0;
		const r = await conn.exec("echo hi", {
			timeoutMs: 5000,
			sudoPassword: async () => {
				calls++;
				return "pw";
			},
		});
		expect(r.stdout).toBe("hi\n");
		expect(calls).toBe(0);
		conn.close();
	});
});

describe("transfer", () => {
	test("recursive upload and download round trip", async () => {
		const conn = await makePool().get(spec, prompter());
		const src = path.join(tmp, "src");
		await fs.mkdir(path.join(src, "sub", "deep"), { recursive: true });
		await fs.writeFile(path.join(src, "a.txt"), "alpha");
		await fs.writeFile(path.join(src, "sub", "b.bin"), Buffer.alloc(100_000, 7));
		await fs.writeFile(path.join(src, "sub", "deep", "empty.txt"), "");
		let symlinked = true;
		await fs.symlink(path.join(src, "a.txt"), path.join(src, "link.txt")).catch(() => {
			symlinked = false;
		});

		await fs.mkdir(path.join(serverRoot, "dest"));
		const up = await planTransfer(conn, "upload", src, "/dest", tmp);
		expect(up.remoteRoot).toBe("/dest/src");
		expect(up.files.map(f => f.remote).sort()).toEqual(["/dest/src/a.txt", "/dest/src/sub/b.bin", "/dest/src/sub/deep/empty.txt"]);
		expect(up.dirs).toEqual(["/dest/src", "/dest/src/sub", "/dest/src/sub/deep"]);
		expect(up.totalBytes).toBe(100_005);
		expect(up.files.some(f => f.exists)).toBe(false);
		if (symlinked) expect(up.skipped).toEqual([path.join(src, "link.txt")]);

		const progress: number[] = [];
		const result = await runTransfer(conn, up, p => progress.push(p.doneBytes));
		expect(result).toMatchObject({ filesDone: 3, bytes: 100_005 });
		expect(progress.at(-1)).toBe(100_005);
		expect(await fs.readFile(path.join(serverRoot, "dest", "src", "a.txt"), "utf8")).toBe("alpha");

		const again = await planTransfer(conn, "upload", src, "/dest", tmp);
		expect(again.files.every(f => f.exists)).toBe(true);

		const down = await planTransfer(conn, "download", "back", "/dest/src", tmp);
		expect(down.localRoot).toBe(path.join(tmp, "back"));
		await runTransfer(conn, down, () => {});
		expect(Buffer.compare(await fs.readFile(path.join(tmp, "back", "sub", "b.bin")), Buffer.alloc(100_000, 7))).toBe(0);
		expect(await fs.readFile(path.join(tmp, "back", "a.txt"), "utf8")).toBe("alpha");
		expect(await fs.readFile(path.join(tmp, "back", "sub", "deep", "empty.txt"), "utf8")).toBe("");
		conn.close();
	});

	test("missing source and abort", async () => {
		const conn = await makePool().get(spec, prompter());
		await expect(planTransfer(conn, "download", "x", "/nope", tmp)).rejects.toThrow("Source not found: /nope");
		const plan = await planTransfer(conn, "upload", path.join(tmp, "src", "a.txt"), "/single.txt", tmp);
		const controller = new AbortController();
		controller.abort();
		await expect(runTransfer(conn, plan, () => {}, controller.signal)).rejects.toThrow("Transfer aborted");
		conn.close();
	});
});

describe("agent SSH authorization", () => {
	type Request = {
		review: { toolName: string; input: Record<string, unknown>; requiredReason?: string };
		ctx: ExtensionContext;
		toolCallId: string;
		signal?: AbortSignal;
		claim: (decide: () => Promise<unknown>) => void;
	};
	type Tool = {
		name: string;
		execute: (id: string, args: Record<string, unknown>, signal: AbortSignal | undefined, update: undefined, ctx: ExtensionContext) => Promise<{ details: Record<string, unknown> }>;
	};

	async function harness(listener?: (request: Request) => void, hasUI = true) {
		const tools = new Map<string, Tool>();
		const schema: { [key: string]: unknown } & (() => unknown) = new Proxy(() => schema, { get: () => schema, apply: () => schema });
		const requests: Request[] = [];
		let dialogs = 0;
		const events = {
			emit(channel: string, request: Request) {
				if (channel === "pi-verdict:ssh-authorize:v1") {
					requests.push(request);
					listener?.(request);
				}
			},
		};
		const pi = { zod: schema, events, registerTool: (tool: Tool) => tools.set(tool.name, tool) } as unknown as ExtensionAPI;
		const rt: Runtime = {
			pool: makePool(),
			grants: new Set(),
			sudoPasswords: new Map(),
			tracker: new TransferTracker(),
			rulesPath: path.join(tmp, "no-rules.json"),
			knownHostsPath: knownHosts,
			sshConfigPath: "",
			configHosts: () => [],
			resolve: () => spec,
			prompter: () => prompter(),
			bind: () => {},
			dispose: () => {},
		};
		const ctx = {
			cwd: tmp,
			hasUI,
			ui: { custom: async () => { dialogs++; return "deny"; }, notify: () => {} },
		} as unknown as ExtensionContext;
		await registerExecTool(pi, rt);
		registerTransferTool(pi, rt);
		const exec = (command: string, signal?: AbortSignal, extra = {}) =>
			tools.get("ssh_exec")!.execute("exec-id", { host: "alias", command, ...extra }, signal, undefined, ctx);
		const transfer = (direction: "upload" | "download", localPath: string, remotePath: string, signal?: AbortSignal) =>
			tools.get("ssh_transfer")!.execute("transfer-id", { host: "alias", direction, localPath, remotePath }, signal, undefined, ctx);
		return { exec, transfer, requests, rt, ctx, dialogs: () => dialogs };
	}

	const allow = (request: Request) => request.claim(async () => ({ kind: "allow" }));
	const deny = (request: Request) => request.claim(async () => ({ kind: "deny", reason: "provider denied" }));

	test("provider overrides the native allowlist and receives the resolved command", async () => {
		const native = await harness();
		const nativeResult = await native.exec("ls", undefined, { timeoutSec: 1 });
		expect(nativeResult.details.approvedBy).toBe("allowlist");
		expect(native.dialogs()).toBe(0);

		const delegated = await harness(deny);
		const result = await delegated.exec("ls", undefined, { cwd: "/work", timeoutSec: 30, sudo: false, async: false });
		expect(result.details.error).toBe("provider denied");
		expect(delegated.dialogs()).toBe(0);
		expect(delegated.requests[0]).toMatchObject({
			toolCallId: "exec-id",
			ctx: delegated.ctx,
			review: {
				toolName: "ssh_exec",
				input: { host: "test", target: `u@127.0.0.1:${server.port}`, command: "ls", cwd: "/work", timeoutSec: 30, sudo: false, async: false },
			},
		});
	});

	test("allow executes once with provider provenance and sudo review is mandatory", async () => {
		const h = await harness(allow);
		const result = await h.exec("echo hi");
		expect(result.details).toMatchObject({ approvedBy: "pi-verdict", stdout: "hi\n", exitCode: 0 });
		expect(h.requests[0].review.input).toMatchObject({ timeoutSec: 120, sudo: false, async: false });
		const blocked = await harness(deny);
		await blocked.exec("echo hi", undefined, { sudo: true });
		expect(blocked.requests[0].review).toMatchObject({ requiredReason: "runs as root via sudo", input: { sudo: true } });
	});

	test("integration failures and cancellation fail closed without native approval", async () => {
		const cases: Array<(r: Request) => void> = [
			r => r.claim(async () => { throw new Error("broken"); }),
			r => r.claim(async () => ({ kind: "unexpected" })),
			r => { r.claim(async () => ({ kind: "allow" })); r.claim(async () => ({ kind: "allow" })); },
			() => { throw new Error("bus failure"); },
		];
		for (const listener of cases) {
			const h = await harness(listener);
			const result = await h.exec("echo hi");
			expect(result.details.error).toBe("SSH authorization integration failed.");
			expect(h.dialogs()).toBe(0);
		}
		const controller = new AbortController();
		const h = await harness(r => r.claim(async () => { controller.abort(); return { kind: "allow" }; }));
		const result = await h.exec("echo hi", controller.signal);
		expect(result.details.error).toBe("SSH authorization cancelled.");
		expect(h.dialogs()).toBe(0);
	});

	test("no claim retains native Host Grants, headless denial, and native denial", async () => {
		const granted = await harness();
		granted.rt.grants.add(spec.id);
		const result = await granted.exec("fail");
		expect(result.details).toMatchObject({ approvedBy: "host-grant", stderr: "boom" });
		expect(granted.dialogs()).toBe(0);
		const headless = await harness(undefined, false);
		expect((await headless.exec("fail")).details.error).toContain("no UI is available");
		const interactive = await harness();
		expect((await interactive.exec("fail")).details.error).toContain("User denied remote command");
		expect(interactive.dialogs()).toBe(1);
	});

	test("transfer decisions preserve data and review the actual plan", async () => {
		const source = path.join(tmp, "verdict-upload.txt");
		const destination = path.join(serverRoot, "verdict-upload.txt");
		await fs.writeFile(source, "new bytes");
		const h = await harness(deny);
		const rejected = await h.transfer("upload", source, "/verdict-upload.txt");
		expect(rejected.details.error).toBe("provider denied");
		expect(await fs.stat(destination).then(() => true, () => false)).toBe(false);
		expect(h.requests[0]).toMatchObject({
			toolCallId: "transfer-id",
			review: {
				toolName: "ssh_transfer",
				requiredReason: "Uploads always need approval.",
				input: { host: "test", target: `u@127.0.0.1:${server.port}`, direction: "upload", localPath: source, remotePath: "/verdict-upload.txt", files: 1, totalBytes: 9, existing: 0 },
			},
		});
		expect(h.dialogs()).toBe(0);

		await fs.writeFile(destination, "original");
		const overwrite = await h.transfer("upload", source, "/verdict-upload.txt");
		expect(overwrite.details.error).toBe("provider denied");
		expect(await fs.readFile(destination, "utf8")).toBe("original");
		expect(h.requests[1].review.input.existing).toBe(1);
		const approved = await harness(allow);
		const copied = await approved.transfer("upload", source, "/verdict-upload.txt");
		expect(copied.details).toMatchObject({ filesDone: 1, bytes: 9 });
		expect(await fs.readFile(destination, "utf8")).toBe("new bytes");
		expect(approved.rt.tracker.list()).toHaveLength(1);
	});

	test("routine downloads are delegated, and overwrite and outside reasons retain precedence", async () => {
		const remote = path.join(serverRoot, "verdict-download.txt");
		const local = path.join(tmp, "verdict-download.txt");
		await fs.writeFile(remote, "download");
		const h = await harness(deny);
		expect((await h.transfer("download", local, "/verdict-download.txt")).details.error).toBe("provider denied");
		expect(h.requests[0].review.requiredReason).toBeUndefined();
		expect(await fs.stat(local).then(() => true, () => false)).toBe(false);
		await fs.writeFile(local, "keep");
		await h.transfer("download", local, "/verdict-download.txt");
		expect(h.requests[1].review.requiredReason).toBe("1 local file(s) would be overwritten.");
		expect(await fs.readFile(local, "utf8")).toBe("keep");
		const outside = path.join(tmp, "..", `${path.basename(tmp)}-outside.txt`);
		await h.transfer("download", outside, "/verdict-download.txt");
		expect(h.requests[2].review.requiredReason).toBe("The download target is outside the working directory.");
		expect(h.dialogs()).toBe(0);
	});
});
