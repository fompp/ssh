import { describe, expect, test } from "bun:test";
import type { ExecDetails } from "../src/core/output";
import { type RunState, runState } from "../src/ui/run-view";

const base: ExecDetails = {
	hostId: "h",
	command: "x",
	exitCode: 0,
	timedOut: false,
	durationMs: 5,
	stdout: "",
	stderr: "",
	output: "",
	truncated: false,
	approvedBy: "allowlist",
};

describe("runState", () => {
	const cases: [string, Partial<ExecDetails>, boolean, RunState][] = [
		["partial", {}, true, "running"],
		["background beats partial", { async: { state: "running", jobId: "j", type: "ssh" } }, true, "background"],
		["aborted", { signal: "ABORTED", exitCode: null }, false, "cancelled"],
		["timeout", { timedOut: true, exitCode: null }, false, "timed-out"],
		["non-zero exit", { exitCode: 2 }, false, "failed"],
		["output limit", { signal: "OUTPUT_LIMIT", exitCode: null }, false, "failed"],
		["success", { exitCode: 0 }, false, "done"],
		["completed job", { async: { state: "completed", jobId: "j", type: "ssh" }, exitCode: 0 }, false, "done"],
	];
	for (const [name, patch, partial, want] of cases) {
		test(name, () => expect(runState({ ...base, ...patch }, partial)).toBe(want));
	}
});
