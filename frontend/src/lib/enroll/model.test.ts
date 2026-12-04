import { describe, expect, it } from 'vitest';
import type { Enrollment, EnrollmentConfig, HostAgentState } from '../api/enrollments';
import type { Host } from '../api/hosts';
import {
	buildCommands,
	checkFingerprint,
	deriveView,
	HOST_PATHS,
	isLive,
	pollDelay,
	shellWord,
	stageIndex,
	viewKey
} from './model';

const HID = '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c';
const EID = '9c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f';
const KEY = {
	keyId: 'ed25519:' + 'a'.repeat(32),
	publicKey: '07'.repeat(32)
};

const host = (state: Host['state'] = 'pending'): Host => ({
	id: HID,
	alias: 'lab-web-01',
	description: '',
	env: 'lab',
	state,
	tags: [],
	groups: [],
	createdAt: '2026-01-01T00:00:00Z',
	updatedAt: '2026-01-01T00:00:00Z'
});
const invite = (state: Enrollment['state'], more: Partial<Enrollment> = {}): Enrollment => ({
	id: EID,
	hostId: HID,
	state,
	createdAt: '2026-01-01T00:00:00Z',
	expiresAt: '2026-01-01T00:15:00Z',
	mismatches: 0,
	...more
});
const cfg = (more: Partial<EnrollmentConfig> = {}): EnrollmentConfig => ({
	controllerUrl: 'https://enroll.example.test:9444',
	gatewayAddress: 'gw.example.test:8443',
	gatewayServerName: 'gw.example.test',
	trustKeys: [KEY],
	minVersion: '0.2.0',
	commandReady: true,
	missing: [],
	...more
});

describe('deriveView: one stage per server state', () => {
	it('no host: the first step', () => {
		expect(deriveView({ host: null, invite: null, agent: null })).toEqual({ stage: 'host' });
	});
	it('a pending host with no invite: the invite step, nothing ended', () => {
		expect(deriveView({ host: host(), invite: null, agent: null })).toEqual({ stage: 'invite' });
	});
	it('issued invite: the command step (waiting for the claim)', () => {
		const v = deriveView({ host: host(), invite: invite('issued'), agent: null });
		expect(v.stage).toBe('command');
		expect(isLive(v)).toBe(true);
	});
	it('claimed and pending_verification: the approval step', () => {
		for (const s of ['claimed', 'pending_verification'] as const) {
			const v = deriveView({ host: host(), invite: invite(s), agent: null });
			expect(v.stage).toBe('approve');
			expect(isLive(v)).toBe(true);
		}
	});
	it('approved: waiting for the agent, not yet active', () => {
		const v = deriveView({ host: host(), invite: invite('approved'), agent: null });
		expect(v).toMatchObject({ stage: 'activate', active: false, online: false });
		expect(isLive(v)).toBe(true);
	});
	it('active and online: done, no more polling; offline keeps polling', () => {
		const on: HostAgentState = { hostId: HID, hasIdentity: true, status: 'online' };
		const off: HostAgentState = { hostId: HID, hasIdentity: true, status: 'offline' };
		const a = deriveView({ host: host('active'), invite: invite('active'), agent: on });
		expect(a).toMatchObject({ stage: 'activate', active: true, online: true });
		expect(isLive(a)).toBe(false);
		const b = deriveView({ host: host('active'), invite: invite('active'), agent: off });
		expect(b).toMatchObject({ active: true, online: false });
		expect(isLive(b)).toBe(true);
	});
	it('active host with a revoked agent identity: invite again, never "active"', () => {
		const revoked: HostAgentState = {
			hostId: HID,
			hasIdentity: true,
			identityState: 'revoked'
		};
		const v = deriveView({ host: host('active'), invite: invite('active'), agent: revoked });
		expect(v).toEqual({ stage: 'invite', ended: { kind: 'deenrolled' } });
		expect(isLive(v)).toBe(false);
		// an invite of the new attempt that is still in flight is shown as that, not as the old success
		expect(
			deriveView({ host: host('active'), invite: invite('issued'), agent: revoked }).stage
		).toBe('command');
		expect(
			deriveView({ host: host('active'), invite: invite('approved'), agent: revoked })
		).toMatchObject({ stage: 'activate', active: false, online: false });
		// and an active identity is the normal active host
		expect(
			deriveView({
				host: host('active'),
				invite: invite('active'),
				agent: { hostId: HID, hasIdentity: true, identityState: 'active', status: 'online' }
			})
		).toMatchObject({ stage: 'activate', active: true, online: true });
	});
	it('a suspended host is blocked, never shown as active', () => {
		const on: HostAgentState = {
			hostId: HID,
			hasIdentity: true,
			identityState: 'active',
			status: 'online'
		};
		const revoked: HostAgentState = { hostId: HID, hasIdentity: true, identityState: 'revoked' };
		const blocked = { stage: 'blocked', why: 'suspended' };
		expect(deriveView({ host: host('suspended'), invite: invite('active'), agent: on })).toEqual(
			blocked
		);
		expect(deriveView({ host: host('suspended'), invite: invite('active'), agent: null })).toEqual(
			blocked
		);
		expect(
			deriveView({ host: host('suspended'), invite: invite('revoked'), agent: revoked })
		).toEqual(blocked);
		expect(deriveView({ host: host('suspended'), invite: null, agent: revoked })).toEqual(blocked);
	});
	it('the script is called by an absolute root-owned path', () => {
		expect(HOST_PATHS.script).toBe('/root/sakuraops/sakuraops-enroll.sh');
	});
	it('expired: before a claim and after one are told apart', () => {
		expect(deriveView({ host: host(), invite: invite('expired'), agent: null })).toEqual({
			stage: 'invite',
			ended: { kind: 'expired', claimed: false }
		});
		expect(
			deriveView({
				host: host(),
				invite: invite('expired', { attempt: { id: EID, expiresAt: '2026-01-01T00:45:00Z' } }),
				agent: null
			})
		).toMatchObject({ ended: { kind: 'expired', claimed: true } });
	});
	it('rejected and revoked go back to the invite step with the reason', () => {
		expect(deriveView({ host: host(), invite: invite('rejected'), agent: null })).toMatchObject({
			stage: 'invite',
			ended: { kind: 'rejected' }
		});
		expect(
			deriveView({
				host: host(),
				invite: invite('revoked', { closedReason: 'registered_in_error' }),
				agent: null
			})
		).toMatchObject({ ended: { kind: 'revoked', reason: 'registered_in_error' } });
	});
	it('retired and suspended hosts cannot proceed', () => {
		expect(deriveView({ host: host('retired'), invite: null, agent: null })).toEqual({
			stage: 'blocked',
			why: 'retired'
		});
		expect(deriveView({ host: host('suspended'), invite: null, agent: null })).toEqual({
			stage: 'blocked',
			why: 'suspended'
		});
	});
	it('an active host with no invite at all (registered another way) is shown as active, not offered an invite', () => {
		expect(deriveView({ host: host('active'), invite: null, agent: null })).toMatchObject({
			stage: 'activate',
			active: true
		});
	});
	it('stage index follows the stepper', () => {
		expect(stageIndex({ stage: 'host' })).toBe(0);
		expect(stageIndex({ stage: 'blocked', why: 'retired' })).toBe(1);
		expect(stageIndex(deriveView({ host: host(), invite: invite('issued'), agent: null }))).toBe(2);
		expect(
			stageIndex(deriveView({ host: host(), invite: invite('pending_verification'), agent: null }))
		).toBe(3);
	});
	it('viewKey changes with the mismatch count so a poll can announce it', () => {
		const a = viewKey(
			deriveView({ host: host(), invite: invite('pending_verification'), agent: null })
		);
		const b = viewKey(
			deriveView({
				host: host(),
				invite: invite('pending_verification', { mismatches: 1 }),
				agent: null
			})
		);
		expect(a).not.toBe(b);
	});
});

describe('pollDelay: backoff', () => {
	it('2 s, 3, 5, 8, 13, then 15 s for ever', () => {
		expect([0, 1, 2, 3, 4, 5, 6, 50].map(pollDelay)).toEqual([
			2000, 3000, 5000, 8000, 13000, 15000, 15000, 15000
		]);
	});
	it('tolerates nonsense', () => {
		expect(pollDelay(-3)).toBe(2000);
		expect(pollDelay(Number.NaN)).toBe(2000);
	});
});

describe('checkFingerprint', () => {
	const hex = 'ab'.repeat(32);
	const groups = hex.match(/.{4}/g)!.join(' ');
	it('accepts what the agent prints and common variants', () => {
		expect(checkFingerprint(`SHA256:${groups}`).ok).toBe(true);
		expect(checkFingerprint(hex).ok).toBe(true);
		expect(checkFingerprint(hex.toUpperCase()).ok).toBe(true);
		expect(checkFingerprint(`sha256:${hex.match(/.{2}/g)!.join(':')}`).ok).toBe(true);
	});
	it('sends exactly what was typed (the server normalises)', () => {
		const c = checkFingerprint(`  SHA256:${groups}  `);
		expect(c).toEqual({ ok: true, value: `SHA256:${groups}` });
	});
	it('refuses empty, short, long and non-hex input before it can count as a mismatch', () => {
		expect(checkFingerprint('   ')).toMatchObject({ ok: false, code: 'empty' });
		expect(checkFingerprint(hex.slice(1))).toMatchObject({ ok: false, code: 'shape' });
		expect(checkFingerprint(hex + 'a')).toMatchObject({ ok: false, code: 'shape' });
		expect(checkFingerprint('g'.repeat(64))).toMatchObject({ ok: false, code: 'shape' });
		expect(checkFingerprint('<script>alert(1)</script>')).toMatchObject({ ok: false });
	});
});

describe('buildCommands', () => {
	it('builds --check first and the install with every server value, without the token', () => {
		const c = buildCommands(
			cfg({ releaseKeyId: 'rel-ed25519:' + 'c'.repeat(32), verifierSha256: 'd'.repeat(64) }),
			HID,
			EID
		);
		expect(c.missing).toEqual([]);
		expect(c.check).toContain(' --check');
		expect(c.check).not.toContain('--host-id');
		expect(c.install).not.toBeNull();
		const i = c.install as string;
		expect(i).toContain(`--host-id ${HID}`);
		expect(i).toContain(`--trust-key ${KEY.keyId}=${KEY.publicKey}`);
		expect(i).toContain(`--invite-id ${EID}`);
		expect(i).toContain('--controller https://enroll.example.test:9444');
		expect(i).toContain('--gateway-address gw.example.test:8443');
		expect(i).toContain('--gateway-server-name gw.example.test');
		expect(i).toContain(`--verifier-sha256 ${'d'.repeat(64)}`);
		expect(i).toContain(`--release-key-id rel-ed25519:${'c'.repeat(32)}`);
		expect(i).toContain(`--controller-ca ${HOST_PATHS.controllerCa}`);
		expect(i).not.toMatch(/enr_/);
		expect(i).not.toContain('--token');
		expect(c.notes).toEqual([]);
	});
	it('without a release key or verifier pin says so and invents neither', () => {
		const c = buildCommands(cfg(), HID, EID);
		expect(c.install).not.toContain('--release-key-id');
		expect(c.install).not.toContain('--verifier-sha256');
		expect(c.notes).toHaveLength(2);
		expect(c.notes.join(' ')).toContain('identyfikatora klucza wydania');
	});
	it('an incomplete configuration yields NO command, and names what is missing', () => {
		const c = buildCommands(
			cfg({ controllerUrl: undefined, trustKeys: [], gatewayAddress: undefined }),
			HID,
			EID
		);
		expect(c.install).toBeNull();
		expect(c.check).toBeNull();
		expect(c.missing).toEqual(['controller_url', 'trust_keys', 'gateway_address']);
	});
	it('the check line needs less than the install line', () => {
		const c = buildCommands(cfg({ trustKeys: [], gatewayAddress: undefined }), HID, EID);
		expect(c.check).not.toBeNull();
		expect(c.install).toBeNull();
		expect(c.missingForCheck).toEqual([]);
	});
	it('a value that fails the installer pattern is treated as missing, never put in a command', () => {
		for (const bad of [
			{ controllerUrl: 'http://enroll.example.test' },
			{ controllerUrl: 'https://a.example.test;reboot' },
			{ gatewayServerName: "x';id;'" },
			{ gatewayAddress: 'gw example:1' },
			{ minVersion: 'latest' },
			{ trustKeys: [{ keyId: 'ed25519:xyz', publicKey: '07'.repeat(32) }] },
			{ trustKeys: [{ keyId: KEY.keyId, publicKey: 'zz' }] }
		]) {
			const c = buildCommands(cfg(bad), HID, EID);
			expect(c.install).toBeNull();
			expect(c.missing.length).toBeGreaterThan(0);
		}
	});
	it('refuses a host or invite id of the wrong shape', () => {
		expect(buildCommands(cfg(), 'not-a-uuid', EID).install).toBeNull();
		expect(buildCommands(cfg(), HID, 'a b').missing).toContain('invite');
	});
	it('quotes what a shell would glob (IPv6 brackets) and nothing else', () => {
		expect(shellWord('gw.example.test:8443')).toBe('gw.example.test:8443');
		expect(shellWord('[2001:db8::1]:8443')).toBe("'[2001:db8::1]:8443'");
		const c = buildCommands(cfg({ gatewayAddress: '[2001:db8::1]:8443' }), HID, EID);
		expect(c.install).toContain("--gateway-address '[2001:db8::1]:8443'");
		expect(() => shellWord("a'b")).toThrow();
	});
	it('continues lines with a backslash so the block pastes as one command', () => {
		const i = buildCommands(cfg(), HID, EID).install as string;
		expect(
			i
				.split('\n')
				.slice(0, -1)
				.every((l) => l.endsWith(' \\'))
		).toBe(true);
		expect(i.startsWith('sudo sh /root/sakuraops/sakuraops-enroll.sh \\\n  --release-dir')).toBe(
			true
		);
	});
});
