import { readFileSync, readdirSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { toResult, toStep, type StepResult } from '../api/runs';
import {
	adapterText,
	ERROR_CODE_LABEL,
	errorCodeLabel,
	formatUptime,
	outputRows,
	REJECTED_LABEL,
	rejectedLabel
} from './results';

const read = (p: string): string =>
	readFileSync(new URL(`../../../../${p}`, import.meta.url), 'utf8');

const result = (outputs: StepResult['outputs'], more: Partial<StepResult> = {}): StepResult => ({
	outcome: 'succeeded',
	effect: 'none',
	receivedAt: '2026-03-04T05:06:08Z',
	outputs,
	...more
});

describe('drift against the Go sources', () => {
	it('every error code of the facts adapter has wording, and no wording is extra', () => {
		const dir = 'internal/agent/action/';
		const codes = new Set<string>();
		for (const f of readdirSync(new URL(`../../../../${dir}`, import.meta.url))) {
			if (!f.endsWith('.go') || f.endsWith('_test.go')) continue;
			for (const m of read(dir + f).matchAll(/^\s*Code\w+\s*=\s*"([a-z0-9_]+)"/gm))
				codes.add(m[1] as string);
		}
		expect(codes.size).toBeGreaterThan(15);
		expect([...codes].sort()).toEqual(Object.keys(ERROR_CODE_LABEL).sort());
	});
	it('every reason the gateway gives for refusing a result has wording', () => {
		const src = read('internal/gateway/server/resultcheck.go');
		const reasons = new Set<string>();
		for (const m of src.matchAll(/invalid\("([a-z_]+)"\)/g)) reasons.add(m[1] as string);
		const outputs = src.slice(src.indexOf('func checkOutputs'), src.indexOf('func marshalBounded'));
		for (const m of outputs.matchAll(/return "([a-z_]+)"/g)) reasons.add(m[1] as string);
		for (const r of reasons) expect(REJECTED_LABEL[r], r).toBeTruthy();
		expect(reasons.size).toBeGreaterThan(8);
	});
	it('unknown codes fail safe', () => {
		expect(errorCodeLabel('whatever')).toBe('odczyt niepełny');
		expect(rejectedLabel('whatever')).toBe('wynik odrzucony');
	});
});

describe('formatUptime', () => {
	it.each([
		[0, '0 s'],
		[59, '59 s'],
		[60, '1 min'],
		[3600, '1 h 0 min'],
		[93784, '1 d 2 h 3 min'],
		[86400, '1 d 0 h 0 min']
	])('%i seconds', (n, text) => expect(formatUptime(n)).toBe(text));
	it('never prints nonsense', () => {
		expect(formatUptime(-1)).toBe('—');
		expect(formatUptime(NaN)).toBe('—');
		expect(formatUptime(Infinity)).toBe('—');
	});
});

describe('outputRows', () => {
	it('orders the contract outputs, folds the adapter and the time into the meta line, and hides an empty error code', () => {
		const r = result({
			status: 'ok',
			error_code: '',
			changed: false,
			adapter_id: 'linux-common',
			adapter_version: '1',
			observed_at: '2026-03-04T05:06:07Z',
			boot_id: 'b',
			uptime_seconds: 90,
			arch: 'amd64',
			os_id: 'ol',
			zzz_new: 'x',
			aaa_new: 1
		});
		const rows = outputRows(r);
		expect(rows.map((x) => x.key)).toEqual([
			'os_id',
			'arch',
			'uptime_seconds',
			'boot_id',
			'status',
			'changed',
			'aaa_new',
			'zzz_new'
		]);
		expect(rows.find((x) => x.key === 'uptime_seconds')?.value).toBe('1 min');
		expect(rows.find((x) => x.key === 'status')?.value).toBe('pełny');
		expect(rows.find((x) => x.key === 'aaa_new')?.label).toBe('aaa_new');
		expect(adapterText(r)).toBe('linux-common 1');
	});
	it('says what is missing when a reading is partial', () => {
		const rows = outputRows(result({ status: 'partial', error_code: 'os_release_missing' }));
		expect(rows.find((x) => x.key === 'status')?.value).toBe('częściowy');
		expect(rows.find((x) => x.key === 'error_code')?.value).toContain('brak pliku os-release');
	});
	it('shows booleans in Polish and shows injection-looking text as plain text', () => {
		const rows = outputRows(result({ protocol_compatible: true, kernel: '$(rm -rf /)<b>' }));
		expect(rows.find((x) => x.key === 'protocol_compatible')?.value).toBe('tak');
		expect(rows.find((x) => x.key === 'kernel')?.value).toBe('$(rm -rf /)<b>');
	});
	it('has no adapter text when the agent gave none', () => {
		expect(adapterText(result({}))).toBeNull();
	});
});

describe('toResult / toStep', () => {
	const ok = {
		outcome: 'succeeded',
		effect: 'none',
		received_at: 't',
		outputs: { a: 'x', n: 3, b: true },
		hub_measured: { offer_to_ack_ms: 7 }
	};
	it('reads a typed result', () => {
		expect(toResult(ok)).toEqual({
			outcome: 'succeeded',
			effect: 'none',
			receivedAt: 't',
			outputs: { a: 'x', n: 3, b: true },
			offerToAckMs: 7
		});
	});
	it.each([
		['nested output', { ...ok, outputs: { a: { b: 1 } } }],
		['null output', { ...ok, outputs: { a: null } }],
		['fractional output', { ...ok, outputs: { a: 1.5 } }],
		['array output', { ...ok, outputs: { a: [1] } }],
		['no outputs object', { ...ok, outputs: undefined }],
		['no received_at', { ...ok, received_at: undefined }],
		['negative latency', { ...ok, hub_measured: { offer_to_ack_ms: -1 } }],
		['fractional latency', { ...ok, hub_measured: { offer_to_ack_ms: 1.5 } }],
		['hub_measured not an object', { ...ok, hub_measured: 3 }]
	])('refuses %s', (_n, v) => expect(toResult(v)).toBeNull());
	it('a step with a bad result is refused as a whole, one without a result is fine', () => {
		const step = { index: 0, step_id: 'main', state: 'succeeded' };
		expect(toStep(step)?.result).toBeUndefined();
		expect(toStep({ ...step, result: ok })?.result?.outputs['a']).toBe('x');
		expect(toStep({ ...step, result: { ...ok, outputs: 3 } })).toBeNull();
	});
});
