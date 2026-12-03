import type { ExtensionAPI, ExtensionContext } from "@oh-my-pi/pi-coding-agent";

export type SshReview =
	| { toolName: "ssh_exec"; input: { host: string; target: string; command: string; cwd?: string; sudo: boolean; async: boolean; timeoutSec: number }; requiredReason?: string }
	| { toolName: "ssh_transfer"; input: { host: string; target: string; direction: "upload" | "download"; localPath: string; remotePath: string; files: number; totalBytes: number; existing: number }; requiredReason?: string };

export type SshVerdict = { kind: "allow" } | { kind: "deny"; reason: string };

export async function requestSshVerdict(
	events: ExtensionAPI["events"] | undefined,
	review: SshReview,
	ctx: ExtensionContext,
	toolCallId: string,
	signal?: AbortSignal,
): Promise<SshVerdict | undefined> {
	const cancelled: SshVerdict = { kind: "deny", reason: "SSH authorization cancelled." };
	const failed: SshVerdict = { kind: "deny", reason: "SSH authorization integration failed." };
	if (signal?.aborted) return cancelled;
	let claims = 0;
	let decide: (() => Promise<SshVerdict>) | undefined;
	try {
		events?.emit("pi-verdict:ssh-authorize:v1", {
			review, ctx, toolCallId, signal,
			claim: (callback: () => Promise<SshVerdict>) => { claims++; decide = callback; },
		});
		if (signal?.aborted) return cancelled;
		if (claims === 0) return undefined;
		if (claims !== 1 || typeof decide !== "function") return failed;
		const answer: unknown = await decide();
		if (signal?.aborted) return cancelled;
		if (answer && typeof answer === "object" && "kind" in answer) {
			if (answer.kind === "allow") return { kind: "allow" };
			if (answer.kind === "deny" && "reason" in answer && typeof answer.reason === "string") return { kind: "deny", reason: answer.reason };
		}
		return failed;
	} catch {
		return signal?.aborted ? cancelled : failed;
	}
}
