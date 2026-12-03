import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { ApiFailure } from '../api/client';
import {
	COMMAND_STATUS_LABEL,
	HOST_STATE_LABEL,
	KNOWN_REASONS,
	reasonLabel,
	RUN_STATE_LABEL,
	runFailureMessage,
	STEP_STATE_LABEL
} from './messages';

const read = (p: string): string =>
	readFileSync(new URL(`../../../../${p}`, import.meta.url), 'utf8');
const f = (code: string, status: number): ApiFailure => ({
	ok: false,
	status,
	code,
	fieldErrors: []
});

function enumOf(yaml: string, name: string): string[] {
	const m = new RegExp(`^    ${name}:\\n(?:      .*\\n)*?      enum: \\[([^\\]]*)\\]`, 'm').exec(
		yaml
	);
	if (!m) throw new Error(`enum ${name} not found`);
	return (m[1] as string).split(',').map((x) => x.trim());
}

describe('drift against the contract and the Go codes', () => {
	const yaml = read('api/openapi/sakuraops.v1.yaml');
	it.each([
		['RunState', RUN_STATE_LABEL],
		['HostRunState', HOST_STATE_LABEL],
		['StepRunState', STEP_STATE_LABEL],
		['CommandStatus', COMMAND_STATUS_LABEL]
	] as const)('every %s has a label and no label is extra', (name, labels) => {
		expect(Object.keys(labels).sort()).toEqual(enumOf(yaml, name).sort());
	});

	it('every plan reason of the contract has wording', () => {
		const reasons = /PlanReason:\n\s+type: string\n\s+enum: \[([^\]]*)\]/.exec(yaml);
		const list = (reasons?.[1] ?? '')
			.split(',')
			.map((x) => x.trim())
			.filter(Boolean);
		expect(list.length).toBeGreaterThan(5);
		for (const r of list) expect(KNOWN_REASONS.has(r), r).toBe(true);
	});

	it('every code of the signer wire protocol has wording (direct or as signer_<code>)', () => {
		const go = read('internal/signerwire/wire.go');
		const codes = [...go.matchAll(/^\s*Code\w+\s*=\s*"([a-z_]+)"/gm)].map((m) => m[1] as string);
		expect(codes.length).toBeGreaterThan(10);
		for (const c of codes) {
			expect(KNOWN_REASONS.has(c) || KNOWN_REASONS.has(`signer_${c}`), c).toBe(true);
		}
	});

	// Reason codes of delivery, results, timeouts and cancel come from several packages: each source is read here.
	const codesOf = (path: string, re: RegExp): string[] =>
		[...read(path).matchAll(re)].map((m) => m[1] as string);
	const CONST = /^\s*(?:Code|Reason)\w*\s+(?:[A-Za-z]+\s+)?=\s*"([a-z_]+)"/gm;

	it.each([
		['internal/worker/decide.go'],
		['internal/gateway/server/resultcheck.go'],
		['internal/agent/core/types.go'],
		['internal/signing/errors.go']
	])('every reason code declared in %s has wording', (path) => {
		const codes = codesOf(path, CONST);
		expect(codes.length).toBeGreaterThan(0);
		for (const c of codes) expect(KNOWN_REASONS.has(c), `${path}: ${c}`).toBe(true);
	});

	it('literal reasons of the gateway and the worker have wording', () => {
		const lit = [
			...codesOf(
				'internal/gateway/server/resultcheck.go',
				/(?:sanitizeCode\([^,]+,|Reason:)\s*"([a-z_]+)"/g
			),
			...codesOf('internal/worker/decide.go', /(?:stepReason\s*=\s*)"([a-z_]+)"/g),
			...codesOf(
				'internal/worker/worker.go',
				/"((?:plan_stale|signer_[a-z_]+|command_expired_unstored))"/g
			)
		].filter((c) => !c.endsWith('_')); // prefixes ("signer_", "command_") are the families below
		expect(lit).toEqual(
			expect.arrayContaining(['timed_out', 'agent_reported_unknown', 'plan_stale'])
		);
		for (const c of lit) expect(KNOWN_REASONS.has(c), c).toBe(true);
	});

	it('the host_run_<state> and command_<status> families resolve', () => {
		for (const c of [
			'host_run_blocked',
			'host_run_failed',
			'host_run_cancelled',
			'host_run_unknown',
			'command_failed',
			'command_rejected',
			'command_expired'
		]) {
			expect(reasonLabel(c), c).not.toContain('nieznana');
		}
		// the prefixes the worker builds really exist in its sources
		expect(read('internal/worker/decide.go')).toContain('"command_" + status');
		expect(read('internal/worker/sqlstore/sqlstore.go')).toContain('"host_run_" + ');
	});
});

describe('reasonLabel', () => {
	it('explains known codes and never echoes server text for unknown ones', () => {
		expect(reasonLabel('host_state_changed')).toContain('stan serwera');
		expect(reasonLabel('signer_step_already_signed')).toContain('podpisany');
		expect(reasonLabel('<script>x</script>')).not.toContain('<');
		expect(reasonLabel('zzz')).toContain('nieznana');
	});
});

describe('runFailureMessage', () => {
	it.each([
		['plan_stale', 409, 'nowy plan'],
		['plan_already_run', 409, 'tylko raz'],
		['idempotency_conflict', 409, 'klucz'],
		['too_many_streams', 429, 'podglądów'],
		['forbidden', 403, 'run.plan']
	])('%s', (code, status, part) => {
		expect(runFailureMessage(f(code, status), 'run_create')).toContain(part);
	});
	it('a run start refused for a capability says so, with the action, and that nothing was created (424)', () => {
		const missing = runFailureMessage(
			{ ...f('capability_missing', 424), action: 'linux.facts@1' },
			'run_create'
		);
		expect(missing).toContain('linux.facts@1');
		expect(missing).toContain('Uruchomienie nie zostało utworzone');
		const unknown = runFailureMessage(f('capability_unknown', 424), 'run_create');
		expect(unknown).toContain('nie zgłosił jeszcze');
		expect(unknown).toContain('Uruchomienie nie zostało utworzone');
		// the plan form keeps its own wording
		expect(runFailureMessage(f('capability_unknown', 424), 'plan_create')).toContain(
			'Plan nie powstaje'
		);
	});
	it('wording for the execution-time reasons of a step, a host run and a command', () => {
		for (const c of ['capability_missing', 'capability_unknown']) {
			expect(KNOWN_REASONS.has(c), c).toBe(true);
			expect(reasonLabel(c)).toContain('polecenie nie zostało wysłane');
		}
	});
	it('simulator_disabled (423, issue #105) is its own message, for the plan form and the run start', () => {
		const plan = runFailureMessage(f('simulator_disabled', 423), 'plan_create');
		expect(plan).toContain('Symulator jest wyłączony');
		expect(plan).toContain('Nic nie zostało utworzone');
		const run = runFailureMessage(f('simulator_disabled', 423), 'run_create');
		expect(run).toContain('Symulator jest wyłączony');
		expect(run).toContain('plan zostaje');
		expect(KNOWN_REASONS.has('simulator_disabled')).toBe(true);
		expect(reasonLabel('simulator_disabled')).toContain('polecenie nie zostało wysłane');
	});
	it('falls back to the work of the context', () => {
		expect(runFailureMessage(f('weird', 500), 'run_create')).toContain('uruchomić planu');
		expect(runFailureMessage(f('x', 503), 'runs_list')).toContain('niedostępna');
	});
});
