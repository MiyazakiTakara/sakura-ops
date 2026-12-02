import { describe, expect, it } from 'vitest';
import type { Host } from '../api/hosts';
import { canPlanAnywhere, hostChoices, parseRunState, timeLeft, usesSimulator } from './model';

const host = (alias: string, env: 'lab' | 'prod', state: Host['state']): Host => ({
	id: alias,
	alias,
	description: '',
	env,
	state,
	tags: [],
	groups: [],
	createdAt: '',
	updatedAt: ''
});
const sim = {
	steps: [{ id: 's', action: 'sakura.simulator.echo', version: 1, conditional: false }]
};
const real = { steps: [{ id: 's', action: 'linux.facts', version: 1, conditional: false }] };

describe('run model', () => {
	it('canPlanAnywhere reads global and group grants', () => {
		expect(canPlanAnywhere({ global: [], groups: [] })).toBe(false);
		expect(canPlanAnywhere({ global: ['run.plan'], groups: [] })).toBe(true);
		expect(
			canPlanAnywhere({
				global: [],
				groups: [{ groupId: 'g', permissions: ['run.plan'] }]
			} as never)
		).toBe(true);
	});
	it('only active hosts can be chosen and the simulator only on lab, each with the reason', () => {
		expect(usesSimulator(sim)).toBe(true);
		expect(usesSimulator(real)).toBe(false);
		const c = hostChoices(
			[
				host('a', 'lab', 'active'),
				host('b', 'prod', 'active'),
				host('c', 'lab', 'suspended'),
				host('d', 'lab', 'pending')
			],
			sim
		);
		expect(c.map((x) => x.disabled === undefined)).toEqual([true, false, false, false]);
		expect(c[1]?.disabled).toContain('lab');
		expect(c[2]?.disabled).toContain('wstrzymany');
		expect(hostChoices([host('b', 'prod', 'active')], real)[0]?.disabled).toBeUndefined();
	});
	it('parseRunState accepts only real states', () => {
		expect(parseRunState('running')).toBe('running');
		expect(parseRunState('nope')).toBeUndefined();
		expect(parseRunState(null)).toBeUndefined();
	});
	it('timeLeft', () => {
		const now = Date.parse('2026-03-04T05:00:00Z');
		expect(timeLeft('2026-03-04T05:00:30Z', now)).toBe('0 min 30 s');
		expect(timeLeft('2026-03-04T06:30:00Z', now)).toBe('1 h 30 min');
		expect(timeLeft('2026-03-04T04:59:00Z', now)).toBeNull();
	});
});
