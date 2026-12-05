// Run calls (operations createRun, listRuns, getRun) and the typed cancel call. The server authorises
// everything. A 201 from createRun means QUEUED: nothing has executed.
import { call, isRecord, type ApiResult, type Requester } from './client';

export const RUN_STATES = [
	'queued',
	'running',
	'succeeded',
	'failed',
	'partial',
	'cancelled'
] as const;
export type RunState = (typeof RUN_STATES)[number];
export const HOST_RUN_STATES = [
	'queued',
	'running',
	'succeeded',
	'failed',
	'cancelled',
	'unknown',
	'blocked'
] as const;
export type HostRunState = (typeof HOST_RUN_STATES)[number];
export const STEP_STATES = [
	'pending',
	'signing',
	'ready',
	'running',
	'succeeded',
	'failed',
	'skipped',
	'cancelled',
	'unknown',
	'blocked'
] as const;
export type StepState = (typeof STEP_STATES)[number];
export const COMMAND_STATUSES = [
	'ready',
	'offered',
	'acked',
	'running',
	'succeeded',
	'failed',
	'rejected',
	'expired',
	'cancelled',
	'unknown'
] as const;
export type CommandStatus = (typeof COMMAND_STATUSES)[number];

export interface RunCommand {
	commandId: string;
	status: CommandStatus;
	keyId: string;
	expiresAt: string;
	/** Stable code of how the command ended (agent code, timeout, undelivered...). */
	reason?: string;
}

/** A typed output value: the contract declares string, integer or boolean. */
export type OutputValue = string | number | boolean;

/**
 * The agent's result of a step's command as the hub stored it. `outputs` has only members the action's contract
 * declares, with the declared type; an output the agent could not read is absent (never guessed).
 */
export interface StepResult {
	outcome: string;
	effect: string;
	code?: string;
	/** The gateway did not believe the result (a stable code); then `outputs` is empty. */
	rejected?: string;
	/** The agent's clock when it finished. */
	observedAt?: string;
	/** The hub's clock when it stored the result. */
	receivedAt: string;
	outputs: Record<string, OutputValue>;
	/** What the hub measured itself (never the agent): milliseconds from offering the command to its acknowledgement. */
	offerToAckMs?: number;
}

export interface RunStep {
	index: number;
	stepId: string;
	state: StepState;
	reason?: string;
	command?: RunCommand;
	result?: StepResult;
}

export interface RunHost {
	hostId: string;
	state: HostRunState;
	reason?: string;
	currentStep: number;
	stepCount: number;
	startedAt?: string;
	finishedAt?: string;
	steps: RunStep[];
}

export interface Run {
	id: string;
	planId: string;
	createdBy: string;
	state: RunState;
	createdAt: string;
	startedAt?: string;
	finishedAt?: string;
	/** When a cancel was requested. A request is not the end. */
	cancelRequestedAt?: string;
	/** Absent in list pages. */
	hostRuns?: RunHost[];
}

export interface RunPage {
	items: Run[];
	nextCursor?: string;
}

const str = (v: unknown): v is string => typeof v === 'string' && v !== '';
const int = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v);
const oneOf = <T extends string>(l: readonly T[], v: unknown): v is T =>
	typeof v === 'string' && (l as readonly string[]).includes(v);
const optStr = (v: unknown): boolean => v === undefined || typeof v === 'string';

export function toCommand(v: unknown): RunCommand | null {
	if (!isRecord(v) || !str(v.command_id) || !oneOf(COMMAND_STATUSES, v.status)) return null;
	if (typeof v.key_id !== 'string' || !str(v.expires_at)) return null;
	if (!optStr(v.reason)) return null;
	return {
		commandId: v.command_id,
		status: v.status,
		keyId: v.key_id,
		expiresAt: v.expires_at,
		...(typeof v.reason === 'string' && v.reason !== '' ? { reason: v.reason } : {})
	};
}

export function toResult(v: unknown): StepResult | null {
	if (!isRecord(v) || !str(v.outcome) || !str(v.effect) || !str(v.received_at)) return null;
	if (!optStr(v.code) || !optStr(v.rejected) || !optStr(v.observed_at)) return null;
	if (!isRecord(v.outputs)) return null;
	const outputs: Record<string, OutputValue> = {};
	for (const [k, x] of Object.entries(v.outputs)) {
		if (
			typeof x === 'string' ||
			typeof x === 'boolean' ||
			(typeof x === 'number' && Number.isInteger(x))
		)
			outputs[k] = x;
		else return null; // nested, null or fractional: not a typed output
	}
	let offerToAckMs: number | undefined;
	if (v.hub_measured !== undefined) {
		const m = v.hub_measured;
		if (!isRecord(m)) return null;
		if (m.offer_to_ack_ms !== undefined) {
			if (!int(m.offer_to_ack_ms) || m.offer_to_ack_ms < 0) return null;
			offerToAckMs = m.offer_to_ack_ms;
		}
	}
	return {
		outcome: v.outcome,
		effect: v.effect,
		receivedAt: v.received_at,
		outputs,
		...(typeof v.code === 'string' && v.code !== '' ? { code: v.code } : {}),
		...(typeof v.rejected === 'string' && v.rejected !== '' ? { rejected: v.rejected } : {}),
		...(typeof v.observed_at === 'string' ? { observedAt: v.observed_at } : {}),
		...(offerToAckMs !== undefined ? { offerToAckMs } : {})
	};
}

export function toStep(v: unknown): RunStep | null {
	if (!isRecord(v) || !int(v.index) || v.index < 0 || !str(v.step_id)) return null;
	if (!oneOf(STEP_STATES, v.state) || !optStr(v.reason)) return null;
	let command: RunCommand | undefined;
	if (v.command !== undefined) {
		const c = toCommand(v.command);
		if (!c) return null;
		command = c;
	}
	let result: StepResult | undefined;
	if (v.result !== undefined) {
		const r = toResult(v.result);
		if (!r) return null;
		result = r;
	}
	return {
		index: v.index,
		stepId: v.step_id,
		state: v.state,
		...(typeof v.reason === 'string' && v.reason !== '' ? { reason: v.reason } : {}),
		...(command ? { command } : {}),
		...(result ? { result } : {})
	};
}

export function toRunHost(v: unknown): RunHost | null {
	if (!isRecord(v) || !str(v.host_id) || !oneOf(HOST_RUN_STATES, v.state)) return null;
	if (!int(v.current_step) || !int(v.step_count) || !Array.isArray(v.steps)) return null;
	if (!optStr(v.reason) || !optStr(v.started_at) || !optStr(v.finished_at)) return null;
	const steps: RunStep[] = [];
	for (const s of v.steps) {
		const x = toStep(s);
		if (!x) return null;
		steps.push(x);
	}
	return {
		hostId: v.host_id,
		state: v.state,
		currentStep: v.current_step,
		stepCount: v.step_count,
		steps,
		...(typeof v.reason === 'string' && v.reason !== '' ? { reason: v.reason } : {}),
		...(typeof v.started_at === 'string' ? { startedAt: v.started_at } : {}),
		...(typeof v.finished_at === 'string' ? { finishedAt: v.finished_at } : {})
	};
}

export function toRun(v: unknown): Run | null {
	if (!isRecord(v) || !str(v.id) || !str(v.plan_id) || !str(v.created_by)) return null;
	if (!oneOf(RUN_STATES, v.state) || !str(v.created_at)) return null;
	if (!optStr(v.started_at) || !optStr(v.finished_at) || !optStr(v.cancel_requested_at))
		return null;
	let hostRuns: RunHost[] | undefined;
	if (v.host_runs !== undefined) {
		if (!Array.isArray(v.host_runs)) return null;
		hostRuns = [];
		for (const h of v.host_runs) {
			const x = toRunHost(h);
			if (!x) return null;
			hostRuns.push(x);
		}
	}
	return {
		id: v.id,
		planId: v.plan_id,
		createdBy: v.created_by,
		state: v.state,
		createdAt: v.created_at,
		...(typeof v.started_at === 'string' ? { startedAt: v.started_at } : {}),
		...(typeof v.finished_at === 'string' ? { finishedAt: v.finished_at } : {}),
		...(typeof v.cancel_requested_at === 'string'
			? { cancelRequestedAt: v.cancel_requested_at }
			: {}),
		...(hostRuns ? { hostRuns } : {})
	};
}

export function toRunPage(v: unknown): RunPage | null {
	if (!isRecord(v) || !Array.isArray(v.items)) return null;
	const items: Run[] = [];
	for (const it of v.items) {
		const r = toRun(it);
		if (!r) return null;
		items.push(r);
	}
	return {
		items,
		...(typeof v.next_cursor === 'string' && v.next_cursor !== ''
			? { nextCursor: v.next_cursor }
			: {})
	};
}

const enc = encodeURIComponent;

/**
 * The Idempotency-Key of the run of a plan. A plan starts at most one run, so the key is derived from the plan id: a retry
 * (double click, reload, another tab, a lost answer) always replays the same run and can never start a second one.
 */
export function runKey(planId: string): string {
	return `ui-${planId.toLowerCase()}`;
}

export function createRun(
	r: Requester,
	planId: string,
	key = runKey(planId)
): Promise<ApiResult<Run>> {
	return call(r, 'POST', `/api/v1/plans/${enc(planId)}/runs`, {
		body: {},
		headers: { 'Idempotency-Key': key },
		parse: toRun
	});
}

export function getRun(r: Requester, id: string): Promise<ApiResult<Run>> {
	return call(r, 'GET', `/api/v1/runs/${enc(id)}`, { parse: toRun });
}

export function listRuns(
	r: Requester,
	q: { state?: RunState; limit?: number; cursor?: string } = {}
): Promise<ApiResult<RunPage>> {
	const p = new URLSearchParams({ limit: String(q.limit ?? 50) });
	if (q.state) p.set('state', q.state);
	if (q.cursor) p.set('cursor', q.cursor);
	return call(r, 'GET', `/api/v1/runs?${p}`, { parse: toRunPage });
}

/**
 * Requests the cancel of a run (POST /api/v1/runs/{id}/cancel): 202 = recorded now, 200 = already requested or already
 * finished. A request is NOT the end: queued host runs end at once, commands the agent holds end when it reports.
 */
export function cancelRun(r: Requester, id: string): Promise<ApiResult<Run>> {
	return call(r, 'POST', `/api/v1/runs/${enc(id)}/cancel`, { body: {}, parse: toRun });
}

/** True once the run reached a final state (the only time a retry is offered). */
export const isFinishedRun = (s: RunState): boolean =>
	s === 'succeeded' || s === 'failed' || s === 'partial' || s === 'cancelled';

/** Host states a read-only retry runs again (the server decides again: finished, read-only, run.plan on every host). */
export const RETRYABLE_HOST_STATES: readonly HostRunState[] = ['failed', 'unknown', 'blocked'];

/**
 * Starts a NEW run of the hosts of a finished read-only run that did not succeed (POST /api/v1/runs/{id}/retry), with the
 * same task version and inputs. `key` is the Idempotency-Key; keep one per user decision so a double click cannot retry twice.
 */
export function retryRun(r: Requester, id: string, key: string): Promise<ApiResult<Run>> {
	return call(r, 'POST', `/api/v1/runs/${enc(id)}/retry`, {
		body: {},
		headers: { 'Idempotency-Key': key },
		parse: toRun
	});
}

/** The URL of the sanitized export of a run (a plain GET with the session cookie; the server sets Content-Disposition). */
export const exportPath = (id: string, format: 'csv' | 'json'): string =>
	`/api/v1/runs/${enc(id)}/export?format=${format}`;

/** True while a cancel can still change something: the run is not finished and no request exists yet. */
export const canRequestCancel = (r: Pick<Run, 'state' | 'cancelRequestedAt'>): boolean =>
	(r.state === 'queued' || r.state === 'running') && r.cancelRequestedAt === undefined;
