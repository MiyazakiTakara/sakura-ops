import { describe, expect, it } from 'vitest';
import { toPlanCheck } from './plans';
import { reasonLabel } from '../runs/messages';

const check = (extra: Record<string, unknown> = {}) => ({
	plan_id: '11111111-1111-4111-8111-111111111111',
	plan_digest: 'sha256:' + 'a'.repeat(64),
	checked_at: '2026-12-03T00:00:00Z',
	ok: false,
	reason: 'action_unavailable',
	reasons: ['action_unavailable'],
	targets: [{ host_id: '33333333-3333-4333-8333-333333333333', ok: true, reasons: [] }],
	...extra
});

describe('toPlanCheck blocked_by (issue #105)', () => {
	it('keeps blocked_by simulator_disabled so the view can say the simulator is off', () => {
		const c = toPlanCheck(check({ blocked_by: 'simulator_disabled' }));
		expect(c?.blockedBy).toBe('simulator_disabled');
		expect(c?.reasons).toEqual(['action_unavailable']);
		expect(reasonLabel('simulator_disabled')).toContain('symulator jest wyłączony');
	});
	it('has no blockedBy without it, and refuses any other value as malformed', () => {
		expect(toPlanCheck(check())?.blockedBy).toBeUndefined();
		expect(toPlanCheck(check({ blocked_by: 'other' }))).toBeNull();
	});
});
