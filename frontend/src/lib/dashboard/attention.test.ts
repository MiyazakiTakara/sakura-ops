import { describe, expect, it } from 'vitest';
import type { AgentConnection, HostAgent } from '../api/agents';
import type { Enrollment } from '../api/enrollments';
import type { Host } from '../api/hosts';
import type { HostResources } from '../api/hostResources';
import type { Run } from '../api/runs';
import {
	computeAttention,
	reasonsByHost,
	type AttentionInput,
	type AttentionReason
} from './attention';
import { formatAbsolute, formatRelative } from './time';

const NOW = Date.parse('2026-12-04T12:00:00Z');
const iso = (offsetMs: number): string => new Date(NOW + offsetMs).toISOString();
const MIN = 60_000;
const H = 3_600_000;
const D = 24 * H;

const host = (id: string, over: Partial<Host> = {}): Host => ({
	id,
	alias: `h-${id}`,
	description: '',
	env: 'lab',
	state: 'active',
	tags: [],
	groups: [],
	createdAt: iso(-30 * D),
	updatedAt: iso(-D),
	...over
});

function agent(
	id: string,
	conn: AgentConnection | undefined,
	certs: Array<{ from: number; to: number; revoked?: boolean }> = [{ from: -D, to: 6 * D }]
): HostAgent {
	return {
		hostId: id,
		identities: [
			{
				agentId: `a-${id}`,
				hostId: id,
				state: 'active',
				createdAt: iso(-20 * D),
				certificates: certs.map((c, i) => ({
					issuerKeyId: 'sha256:x',
					serial: String(i),
					notBefore: iso(c.from),
					notAfter: iso(c.to),
					issuedAt: iso(c.from),
					...(c.revoked ? { revokedAt: iso(-1) } : {})
				})),
				...(conn ? { connection: conn } : {})
			}
		]
	};
}

const run = (id: string, state: Run['state'], finished: number): Run => ({
	id,
	planId: 'p',
	createdBy: 'u',
	state,
	createdAt: iso(finished - MIN),
	finishedAt: iso(finished)
});

const enr = (
	hostId: string,
	state: Enrollment['state'],
	over: Partial<Enrollment> = {}
): Enrollment => ({
	id: `e-${hostId}-${state}`,
	hostId,
	state,
	createdAt: iso(-H),
	expiresAt: iso(H),
	mismatches: 0,
	...over
});

function input(over: Partial<AttentionInput>): AttentionInput {
	return { hosts: [], agents: {}, enrollments: [], runs: [], now: NOW, ...over };
}
const reasons = (i: AttentionInput): AttentionReason[] => computeAttention(i).map((x) => x.reason);

describe('computeAttention', () => {
	it('is empty for healthy online hosts with a fresh certificate', () => {
		const h = host('1');
		expect(
			computeAttention(
				input({
					hosts: [h],
					agents: { '1': agent('1', { status: 'online', lastHeartbeatAt: iso(-10_000) }) }
				})
			)
		).toEqual([]);
	});

	it('reports an offline agent with its last heartbeat and a link to the card', () => {
		const [it] = computeAttention(
			input({
				hosts: [host('1')],
				agents: { '1': agent('1', { status: 'offline', lastHeartbeatAt: iso(-2 * H) }) }
			})
		);
		expect(it).toMatchObject({
			reason: 'offline',
			severity: 'warning',
			at: iso(-2 * H),
			href: '/servers/1'
		});
	});

	it('reports an agent that never connected using the identity creation time', () => {
		const [it] = computeAttention(
			input({ hosts: [host('1')], agents: { '1': agent('1', undefined) } })
		);
		expect(it).toMatchObject({ reason: 'offline', atLabel: 'Tożsamość utworzona' });
	});

	it('reports a frozen agent as critical', () => {
		const [it] = computeAttention(
			input({ hosts: [host('1')], agents: { '1': agent('1', { status: 'frozen' }) } })
		);
		expect(it).toMatchObject({ reason: 'frozen', severity: 'critical' });
	});

	it('warns when the renewal clearly did not happen and goes critical near expiry', () => {
		// 7 day certificate, 1 day left: below 25 percent
		const warn = computeAttention(
			input({
				hosts: [host('1')],
				agents: { '1': agent('1', { status: 'online' }, [{ from: -6 * D, to: D }]) }
			})
		);
		expect(warn.map((x) => [x.reason, x.severity])).toEqual([['cert_expiring', 'warning']]);
		const crit = computeAttention(
			input({
				hosts: [host('1')],
				agents: { '1': agent('1', { status: 'online' }, [{ from: -7 * D + H, to: 6 * H }]) }
			})
		);
		expect(crit.map((x) => [x.reason, x.severity])).toEqual([['cert_expiring', 'critical']]);
	});

	it('does not warn while a renewed certificate is fresh, even if an old one is about to expire', () => {
		const a = agent('1', { status: 'online' }, [
			{ from: -6 * D, to: D },
			{ from: -H, to: 7 * D - H }
		]);
		expect(computeAttention(input({ hosts: [host('1')], agents: { '1': a } }))).toEqual([]);
	});

	it('reports an expired certificate and a missing one', () => {
		expect(
			reasons(
				input({
					hosts: [host('1')],
					agents: { '1': agent('1', { status: 'online' }, [{ from: -9 * D, to: -2 * D }]) }
				})
			)
		).toEqual(['cert_expired']);
		expect(
			reasons(
				input({
					hosts: [host('1')],
					agents: {
						'1': agent('1', { status: 'online' }, [{ from: -D, to: 6 * D, revoked: true }])
					}
				})
			)
		).toEqual(['no_certificate']);
	});

	it('reports a recent gateway refusal that is newer than the last heartbeat, not an old one', () => {
		const fresh = agent('1', {
			status: 'offline',
			lastHeartbeatAt: iso(-3 * H),
			lastRejectReason: 'version_incompatible',
			lastRejectAt: iso(-H)
		});
		expect(reasons(input({ hosts: [host('1')], agents: { '1': fresh } }))).toContain(
			'agent_rejected'
		);
		const old = agent('1', {
			status: 'online',
			lastHeartbeatAt: iso(-MIN),
			lastRejectReason: 'version_incompatible',
			lastRejectAt: iso(-H)
		});
		expect(reasons(input({ hosts: [host('1')], agents: { '1': old } }))).toEqual([]);
	});

	it('reports an active host without an active identity', () => {
		const a = agent('1', undefined);
		a.identities[0]!.state = 'revoked';
		expect(reasons(input({ hosts: [host('1')], agents: { '1': a } }))).toEqual(['no_identity']);
	});

	it('says nothing about an agent that was not read', () => {
		expect(reasons(input({ hosts: [host('1')], agents: {} }))).toEqual([]);
	});

	it('reports suspended hosts and skips retired ones', () => {
		const out = computeAttention(
			input({
				hosts: [
					host('1', { state: 'suspended', stateReason: 'maintenance' }),
					host('2', { state: 'retired' })
				]
			})
		);
		expect(out.map((x) => x.reason)).toEqual(['suspended']);
		expect(out[0]).toMatchObject({ needs: 'enrollment.manage' });
	});

	it('reports pending hosts, folding in an open invite', () => {
		const h = host('1', { state: 'pending' });
		expect(reasons(input({ hosts: [h] }))).toEqual(['awaiting_agent']);
		expect(
			reasons(
				input({
					hosts: [h],
					enrollments: [enr('1', 'pending_verification', { claimedAt: iso(-MIN) })]
				})
			)
		).toEqual(['enrollment_waiting']);
		expect(reasons(input({ hosts: [h], enrollments: [enr('1', 'approved')] }))).toEqual([
			'enrollment_approved'
		]);
		// closed invites are history
		expect(reasons(input({ hosts: [h], enrollments: [enr('1', 'expired')] }))).toEqual([
			'awaiting_agent'
		]);
	});

	it('says plainly when the invites were not readable', () => {
		const [it] = computeAttention(
			input({ hosts: [host('1', { state: 'pending' })], enrollments: null })
		);
		expect(it?.detail).toContain('Nie odczytano zaproszeń');
	});

	it('reports failed and partial runs of the last 24 hours only', () => {
		const out = computeAttention(
			input({
				runs: [
					run('r1', 'failed', -H),
					run('r2', 'partial', -2 * H),
					run('r3', 'failed', -2 * D),
					run('r4', 'succeeded', -MIN)
				]
			})
		);
		expect(out.map((x) => x.href)).toEqual(['/runs/r1', '/runs/r2']);
	});

	it('orders critical before warning before info, newest first within one severity', () => {
		const out = computeAttention(
			input({
				hosts: [
					host('1', { state: 'pending' }),
					host('2', { state: 'suspended', updatedAt: iso(-2 * H) }),
					host('3', { state: 'suspended', updatedAt: iso(-H) }),
					host('4')
				],
				agents: { '4': agent('4', { status: 'frozen' }) }
			})
		);
		expect(out.map((x) => x.hostId)).toEqual(['4', '3', '2', '1']);
	});

	it('maps reasons to hosts for the list filter', () => {
		const m = reasonsByHost(
			computeAttention(
				input({ hosts: [host('1', { state: 'suspended' })], runs: [run('r1', 'failed', -MIN)] })
			)
		);
		expect([...m.keys()]).toEqual(['1']);
		expect(m.get('1')?.has('suspended')).toBe(true);
	});
});

describe('resources', () => {
	const online = (id: string) => agent(id, { status: 'online', lastHeartbeatAt: iso(-10_000) });
	const res = (over: Partial<Extract<HostResources, { collected: true }>>): HostResources => ({
		collected: true,
		hostId: '1',
		status: 'ok',
		observedAt: iso(-MIN),
		receivedAt: iso(-MIN),
		stale: false,
		staleAfterSeconds: 3600,
		diskMaxUsedPercent: 50,
		...over
	});
	const of = (r: HostResources | undefined) =>
		computeAttention(
			input({ hosts: [host('1')], agents: { '1': online('1') }, resources: { '1': r } })
		);

	it('is silent for a healthy reading, a missing one and one that was never collected', () => {
		expect(of(res({}))).toEqual([]);
		expect(of(undefined)).toEqual([]);
		expect(of({ collected: false, hostId: '1' })).toEqual([]);
		expect(of(res({ diskMaxUsedPercent: 89 }))).toEqual([]);
	});

	it('flags a nearly full disk with the mount and urgency from 95 percent', () => {
		const [w] = of(res({ diskMaxUsedPercent: 92, diskMaxUsedMount: '/var' }));
		expect(w).toMatchObject({ reason: 'disk_low', severity: 'warning', href: '/servers/1' });
		expect(w?.detail).toContain('92%');
		expect(w?.detail).toContain('/var');
		expect(of(res({ diskMaxUsedPercent: 96 }))[0]?.severity).toBe('critical');
	});

	it('reports a stale reading as stale and does not judge its values', () => {
		const out = of(res({ stale: true, diskMaxUsedPercent: 99 }));
		expect(out.map((x) => x.reason)).toEqual(['resources_stale']);
	});

	it('shows nothing for a host that is not active', () => {
		expect(
			reasons(
				input({
					hosts: [host('1', { state: 'suspended' })],
					resources: { '1': res({ diskMaxUsedPercent: 99 }) }
				})
			)
		).toEqual(['suspended']);
	});
});

describe('time', () => {
	it('renders relative text in Polish for past and future', () => {
		expect(formatRelative(iso(-10_000), NOW)).toBe('przed chwilą');
		expect(formatRelative(iso(-5 * MIN), NOW)).toBe('5 min temu');
		expect(formatRelative(iso(-3 * H), NOW)).toBe('3 godz. temu');
		expect(formatRelative(iso(3 * D), NOW)).toBe('za 3 dni');
		expect(formatRelative(iso(D), NOW)).toBe('za 1 dzień');
	});
	it('never invents a date', () => {
		expect(formatRelative('not a date', NOW)).toBeNull();
		expect(formatAbsolute('')).toBeNull();
		expect(formatAbsolute(iso(0))).toMatch(/2026/);
	});
});
