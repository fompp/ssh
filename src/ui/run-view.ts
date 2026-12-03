/**
 * The `ssh_exec` card body, rebuilt from omp's bash run box (ui/tools/run.tsx, bash.tsx), which extensions cannot import:
 * input, interleaved output, then a foot with the state word, a clock and muted facts.
 */
import { nativeRendering, nativeSupports, type JSXNode } from "@oh-my-pi/pi-tui";
import type { ShellVizPresentation, TspSpan, TspTone } from "@oh-my-pi/pi-wire";
import type { ExecDetails } from "../core/output";
import { n } from "./nodes";

export type RunState = "running" | "background" | "done" | "failed" | "cancelled" | "timed-out";
const RUN_STATE: Record<RunState, { word: string; tone: TspTone }> = {
	running: { word: "Running", tone: "pending" },
	background: { word: "In background", tone: "pending" },
	done: { word: "Done", tone: "success" },
	failed: { word: "Failed", tone: "error" },
	cancelled: { word: "Cancelled", tone: "muted" },
	"timed-out": { word: "Timed out", tone: "warning" },
};
const INPUT_PREVIEW_LINES = 6;
const OUTPUT_PREVIEW_LINES = 10;

/** omp's shell-engine presentation of `script`; undefined when unavailable or switched off. */
export type PresentShell = (script: string, streaming: boolean) => ShellVizPresentation | undefined;

/** The foot state of a result. */
export function runState(d: ExecDetails, isPartial: boolean): RunState {
	if (d.async?.state === "running") return "background";
	if (isPartial) return "running";
	if (d.signal === "ABORTED" || d.async?.state === "cancelled") return "cancelled";
	if (d.timedOut) return "timed-out";
	if (d.signal !== undefined || d.exitCode !== 0) return "failed";
	return "done";
}

function runInput(command: string, cwd: string | undefined, present: PresentShell | undefined, streaming: boolean): JSXNode {
	const script = command || "…";
	// The shell node only has a painter under native (Tern) rendering.
	const presentation = present && nativeRendering() && nativeSupports("shell") ? present(script, streaming) : undefined;
	if (presentation) {
		return n(
			"shell",
			{
				role: "omp.tool.bash.command",
				presentation,
				lang: "bash",
				liveOrigin: false, // no execution trace to replay
				stream: streaming,
				cwd,
				preview: { lines: INPUT_PREVIEW_LINES },
			},
			undefined,
			"input",
		);
	}
	return n(
		"code",
		{
			role: "omp.tool.bash.command",
			lang: "bash",
			wrap: true,
			preview: { lines: INPUT_PREVIEW_LINES },
			text: (cwd ? `cd ${cwd} && ${script}` : script).trimEnd(),
		},
		undefined,
		"input",
	);
}

function runFoot(state: RunState, exitCode: number | null | undefined, elapsedMs: number | undefined, facts: readonly TspSpan[]): JSXNode {
	const { word, tone } =
		state === "failed" && typeof exitCode === "number" && exitCode !== 0
			? { word: `exit ${exitCode}`, tone: "error" as const }
			: RUN_STATE[state];
	const live = state === "running" || state === "background";
	const ms = elapsedMs === undefined ? undefined : Math.max(0, Math.round(elapsedMs));
	return n(
		"row",
		{ role: "omp.run.foot", gap: "sm", align: "center" },
		[
			n("text", { role: "omp.run.state", spans: [{ t: word }], tone }, undefined, "state"),
			...(ms !== undefined
				? [n("elapsed", { role: "omp.run.time", age: ms, format: "short", ...(live ? {} : { stopped: ms }) }, undefined, "time")]
				: []),
			...(facts.length > 0 ? [n("text", { role: "omp.run.facts", spans: facts, wrap: "word" }, undefined, "facts")] : []),
		],
		"foot",
	);
}

export function runCallView(
	command: string,
	cwd: string | undefined,
	o: { executionStarted?: boolean; argsComplete?: boolean; elapsedMs?: number },
	present?: PresentShell,
): JSXNode {
	return n(
		"col",
		{ role: "omp.run", gap: "none" },
		[
			runInput(command, cwd, present, o.argsComplete === false),
			...(o.executionStarted ? [runFoot("running", undefined, o.elapsedMs, [])] : []),
		],
		"run",
	);
}

export function runResultView(
	command: string,
	cwd: string | undefined,
	result: { details: ExecDetails | { error: string } },
	o: { expanded: boolean; isPartial: boolean },
	present?: PresentShell,
): JSXNode {
	const d = result.details;
	let state: RunState = "failed";
	let output: string;
	let exitCode: number | null | undefined;
	let elapsed: number | undefined;
	const facts: TspSpan[] = [];
	if ("hostId" in d) {
		state = runState(d, o.isPartial);
		output = d.output.trimEnd();
		exitCode = d.exitCode;
		elapsed = state === "background" ? undefined : d.durationMs;
		if (state === "background" && d.async) facts.push({ t: `Job ${d.async.jobId}`, s: "muted" });
		if (d.truncated) {
			if (facts.length > 0) facts.push({ t: " · ", s: "muted" });
			facts.push({ t: "output truncated", s: "warning" });
		}
	} else {
		output = d.error;
	}
	const tone = state === "failed" ? "error" : state === "timed-out" ? "warning" : undefined;
	return n(
		"col",
		{ role: "omp.run", gap: "none", ...(tone ? { tone } : {}) },
		[
			runInput(command, cwd, present, false),
			...(output
				? [
						n(
							"ansi",
							{ role: "omp.tool.bash.output", follow: true, text: output, ...(o.expanded ? {} : { preview: { lines: OUTPUT_PREVIEW_LINES } }) },
							undefined,
							"output",
						),
					]
				: []),
			runFoot(state, exitCode, elapsed, facts),
		],
		"run",
	);
}
