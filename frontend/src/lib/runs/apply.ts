// Applies live events to the run the screen shows. Pure and total: an event that does not fit (unknown host, stale id,
// an id lower than the newest applied) changes nothing. The API read stays the authority: the screen re-reads after a
// terminal state and compares (live.svelte.ts).
import {
	toRun,
	type HostRunState,
	type Run,
	type RunHost,
	type RunState,
	type RunStep,
	type StepState
} from '../api/runs';
import type { LiveEvent } from './stream';

export interface Applied {
	run: Run;
	/** Newest revision applied; events with a lower id are duplicates or late. */
	rev: number;
	changed: boolean;
}

const RUN: readonly string[] = ['queued', 'running', 'succeeded', 'failed', 'partial', 'cancelled'];
const HOST: readonly string[] = [
	'queued',
	'running',
	'succeeded',
	'failed',
	'cancelled',
	'unknown',
	'blocked'
];
const STEP: readonly string[] = [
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
];

export function applyEvent(run: Run | null, rev: number, e: LiveEvent): Applied | null {
	if (e.type === 'snapshot') {
		const r = toRun(e.raw);
		if (!r || r.hostRuns === undefined) return null;
		// A snapshot is a resync: it always replaces, even with an equal revision (a reconnect).
		if (e.id !== null && e.id < rev) return null;
		return { run: r, rev: e.id ?? rev, changed: true };
	}
	if (!run) return null;
	if (e.type === 'unknown' || e.type === 'closed' || e.type === 'end') return null;
	if (e.id !== null && e.id < rev) return { run, rev, changed: false };
	const nextRev = e.id ?? rev;
	if (e.type === 'run.status') {
		if (!RUN.includes(e.state)) return null;
		const next: Run = { ...run, state: e.state as RunState };
		setOpt(next, 'startedAt', e.startedAt);
		setOpt(next, 'finishedAt', e.finishedAt);
		setOpt(next, 'cancelRequestedAt', e.cancelRequestedAt);
		return { run: next, rev: nextRev, changed: true };
	}
	const hosts = run.hostRuns ?? [];
	const hi = hosts.findIndex((h) => h.hostId === e.hostId);
	if (e.type === 'host.status') {
		if (!HOST.includes(e.state)) return null;
		const old = hi >= 0 ? hosts[hi] : undefined;
		const h = {
			hostId: e.hostId,
			state: e.state as HostRunState,
			currentStep: e.currentStep,
			stepCount: e.stepCount,
			steps: old?.steps ?? []
		} as RunHost;
		setOpt(h, 'reason', e.reason);
		setOpt(h, 'startedAt', e.startedAt);
		setOpt(h, 'finishedAt', e.finishedAt);
		const list = hi >= 0 ? hosts.map((x, i) => (i === hi ? h : x)) : [...hosts, h];
		return { run: { ...run, hostRuns: list }, rev: nextRev, changed: true };
	}
	// step.status
	if (!STEP.includes(e.state) || hi < 0) return null;
	const host = hosts[hi] as NonNullable<(typeof hosts)[number]>;
	const step = {
		index: e.index,
		stepId: e.stepId,
		state: e.state as StepState
	} as RunStep;
	setOpt(step, 'reason', e.reason);
	if (e.command) (step as { command?: unknown }).command = e.command;
	const si = host.steps.findIndex((s) => s.index === e.index);
	const steps =
		si >= 0
			? host.steps.map((s, i) => (i === si ? step : s))
			: [...host.steps, step].sort((a, b) => a.index - b.index);
	const list = hosts.map((x, i) => (i === hi ? { ...host, steps } : x));
	return { run: { ...run, hostRuns: list }, rev: nextRev, changed: true };
}

function setOpt<T extends object>(o: T, k: string, v: string | undefined): void {
	const rec = o as Record<string, unknown>;
	if (v === undefined) delete rec[k];
	else rec[k] = v;
}

/** The polite announcement for a change between two views, or null (not every tick is announced). */
export function announcement(
	prev: Run | null,
	next: Run,
	label: (s: RunState) => string,
	hostLabel: (s: HostRunState) => string,
	name: (hostId: string) => string
): string | null {
	if (!prev) return null;
	const said: string[] = [];
	if (!prev.cancelRequestedAt && next.cancelRequestedAt)
		said.push('Zażądano anulowania uruchomienia.');
	if (prev.state !== next.state) said.push(`Uruchomienie: ${label(next.state)}.`);
	for (const h of next.hostRuns ?? []) {
		const o = prev.hostRuns?.find((x) => x.hostId === h.hostId);
		if (o && o.state !== h.state && !['queued', 'running'].includes(h.state)) {
			said.push(`Serwer ${name(h.hostId)}: ${hostLabel(h.state)}.`);
		}
	}
	return said.length > 0 ? said.join(' ') : null;
}
