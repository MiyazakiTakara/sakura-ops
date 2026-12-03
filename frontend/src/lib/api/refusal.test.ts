import { describe, expect, it } from 'vitest';
import type { Requester } from './client';
import { createPlan } from './plans';
import { runFailureMessage } from '../runs/messages';

const HOST = '33333333-3333-4333-8333-333333333333';

function answer(status: number, body: unknown): Requester {
	return {
		fetch: async () =>
			new Response(JSON.stringify(body), {
				status,
				headers: { 'Content-Type': 'application/json' }
			})
	};
}

const refusal = (extra: Record<string, unknown>) => ({
	code: 'capability_missing',
	message: 'The agent on this host does not support linux.facts@1.',
	request_id: 'r1',
	...extra
});
const body = { slug: 'linux-facts', version: 1, hostIds: [HOST], inputs: {} };

describe('plan refusals about one host and action (issue #97)', () => {
	it('keeps the host id and the action of a capability refusal and shows a real reason', async () => {
		const res = await createPlan(
			answer(424, refusal({ host_id: HOST, action: 'linux.facts@1' })),
			body
		);
		if (res.ok) throw new Error('refusal expected');
		expect(res).toMatchObject({
			status: 424,
			code: 'capability_missing',
			hostId: HOST,
			action: 'linux.facts@1'
		});
		const text = runFailureMessage(res, 'plan_create');
		expect(text).toContain('linux.facts@1');
		expect(text).toContain('nie obsługuje');
		expect(text).toContain('Nic nie zostało utworzone');
	});

	it('capability_unknown says the agent has not reported, not that it refuses', async () => {
		const res = await createPlan(
			answer(424, refusal({ code: 'capability_unknown', host_id: HOST, action: 'linux.facts@1' })),
			body
		);
		if (res.ok) throw new Error('refusal expected');
		const text = runFailureMessage(res, 'plan_create');
		expect(text).toContain('nie zgłosił jeszcze');
		expect(text).toContain('linux.facts@1');
	});

	it('an older refusal with a bare action id and a host id is still a real refusal', async () => {
		const res = await createPlan(
			answer(
				422,
				refusal({ code: 'action_unavailable', host_id: HOST, action: 'sakura.simulator.echo' })
			),
			body
		);
		if (res.ok) throw new Error('refusal expected');
		expect(res.code).toBe('action_unavailable');
		expect(res.action).toBe('sakura.simulator.echo');
	});

	it.each([
		['a host id that is not a UUID', { host_id: '<script>x</script>' }],
		['an action that is not an action reference', { action: 'linux.facts@1; DROP' }],
		['a non-string host id', { host_id: 7 }],
		['an unknown member', { surprise: 'x' }]
	])('%s makes the answer a generic failure, never shown raw', async (_n, extra) => {
		const res = await createPlan(answer(422, refusal(extra)), body);
		if (res.ok) throw new Error('refusal expected');
		expect(res.code).toBe('bad_response');
		expect(res.hostId).toBeUndefined();
		expect(res.action).toBeUndefined();
	});

	it('host_id and action are accepted only on a plan refusal (422, 424), not on any other error answer', async () => {
		for (const status of [400, 403, 404, 409, 500]) {
			const res = await createPlan(
				answer(status, refusal({ host_id: HOST, action: 'linux.facts@1' })),
				body
			);
			if (res.ok) throw new Error('failure expected');
			expect(res.code, String(status)).toBe('bad_response');
			expect(res.hostId).toBeUndefined();
			expect(res.action).toBeUndefined();
		}
	});

	it('simulator_disabled (423) keeps its action and shows a real reason, not a generic failure (issue #105)', async () => {
		const res = await createPlan(
			answer(
				423,
				refusal({
					code: 'simulator_disabled',
					message: 'The simulator is disabled on this server.',
					action: 'sakura.simulator.echo'
				})
			),
			body
		);
		if (res.ok) throw new Error('refusal expected');
		expect(res).toMatchObject({
			status: 423,
			code: 'simulator_disabled',
			action: 'sakura.simulator.echo'
		});
		const text = runFailureMessage(res, 'plan_create');
		expect(text).toContain('Symulator jest wyłączony');
		expect(text).toContain('Nic nie zostało utworzone');
	});

	it('without a host or action the message still reads', () => {
		const text = runFailureMessage(
			{ ok: false, status: 424, code: 'capability_missing', fieldErrors: [] },
			'plan_create'
		);
		expect(text).toContain('nie obsługuje');
	});
});
