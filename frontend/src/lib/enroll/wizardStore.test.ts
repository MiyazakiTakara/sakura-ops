import { describe, expect, it } from 'vitest';
import { Reauth } from '../account/reauth.svelte';
import type { Requester } from '../api/client';
import { WizardStore } from './wizardStore.svelte';

const HID = '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c';
const EID = '9c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f';
const AID = '11111111-2222-4333-8444-555555555555';
const TOKEN = 'enr_' + 'Z'.repeat(43);
const FP = 'ab'.repeat(32);

interface Hub {
	hostState: string;
	invite: Record<string, unknown> | null;
	agent: Record<string, unknown>;
	config: { status: number; body: unknown };
	failReads: boolean;
	hostStatus: number;
	/** What the next approve answers (shifted off); empty: success. */
	approveFail: { status: number; code: string; onFail?: () => void }[];
	calls: string[];
	reauthOnce: boolean;
}

const host = (h: Hub) => ({
	id: HID,
	alias: 'lab-web-01',
	description: '',
	env: 'lab',
	state: h.hostState,
	tags: [],
	groups: [],
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-01T00:00:00Z'
});
const inv = (state: string, more: Record<string, unknown> = {}) => ({
	id: EID,
	host_id: HID,
	state,
	created_at: '2026-01-01T00:00:00Z',
	created_by: AID,
	expires_at: '2026-01-01T00:15:00Z',
	mismatches: 0,
	...more
});
const json = (status: number, body: unknown) =>
	new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const err = (status: number, code: string) =>
	json(status, { code, message: 'm', request_id: 'rq' });

function newHub(over: Partial<Hub> = {}, existing?: Hub): { hub: Hub; r: Requester } {
	const hub: Hub = existing ?? {
		hostState: 'pending',
		invite: null,
		agent: { host_id: HID, identities: [] },
		config: { status: 200, body: { command_ready: true, missing: [] } },
		failReads: false,
		hostStatus: 200,
		approveFail: [],
		calls: [],
		reauthOnce: false,
		...over
	};
	const r: Requester = {
		fetch: async (path, init) => {
			const method = init?.method ?? 'GET';
			hub.calls.push(`${method} ${path}`);
			if (path === '/api/v1/enrollment-config') return json(hub.config.status, hub.config.body);
			if (hub.failReads && method === 'GET') return err(503, 'unavailable');
			if (path === `/api/v1/hosts/${HID}`) {
				return hub.hostStatus === 200 ? json(200, host(hub)) : err(hub.hostStatus, 'not_found');
			}
			if (path.startsWith('/api/v1/enrollments?host_id=')) {
				return json(200, { items: hub.invite ? [hub.invite] : [] });
			}
			if (path === `/api/v1/hosts/${HID}/agent`) return json(200, hub.agent);
			if (method === 'POST' && path === '/api/v1/enrollments') {
				if (hub.reauthOnce) {
					hub.reauthOnce = false;
					return err(403, 'reauth_required');
				}
				if (hub.invite && ['issued', 'pending_verification'].includes(hub.invite.state as string))
					return err(409, 'invite_exists');
				hub.invite = inv('issued');
				return json(201, { enrollment: hub.invite, token: TOKEN });
			}
			if (path === '/api/v1/auth/reauth') return json(200, {});
			if (path.endsWith('/approve')) {
				const f = hub.approveFail.shift();
				if (f) {
					f.onFail?.();
					return err(f.status, f.code);
				}
				hub.invite = inv('approved', {
					attempt: { id: AID, expires_at: '2026-01-01T00:45:00Z', key_fingerprint: 'sha256:' + FP }
				});
				return json(200, hub.invite);
			}
			if (path.endsWith('/revoke')) {
				hub.invite = inv('revoked', { closed_at: 'x', closed_reason: 'registered_in_error' });
				return json(200, hub.invite);
			}
			return err(404, 'not_found');
		}
	};
	return { hub, r };
}

function timers() {
	const pending: { fn: () => void; ms: number; id: number }[] = [];
	let n = 0;
	return {
		pending,
		setTimer: (fn: () => void, ms: number) => {
			const t = { fn, ms, id: ++n };
			pending.push(t);
			return t.id;
		},
		clearTimer: (id: unknown) => {
			const i = pending.findIndex((t) => t.id === id);
			if (i >= 0) pending.splice(i, 1);
		},
		/** Fires the one scheduled timer. */
		async fire() {
			const t = pending.shift();
			t?.fn();
			await new Promise((res) => setTimeout(res, 0));
		}
	};
}

function make(over: Partial<Hub> = {}) {
	const { hub, r } = newHub(over);
	const tm = timers();
	const reauth = new Reauth(r);
	const clock = { t: Date.parse('2026-01-01T00:00:00Z') };
	const store = new WizardStore(r, reauth, {
		setTimer: tm.setTimer,
		clearTimer: tm.clearTimer,
		visible: () => true,
		now: () => clock.t
	});
	return { hub, r, tm, store, reauth, clock };
}

describe('resuming from server state (a reload starts from init)', () => {
	it('no host in the address: the first step, nothing requested', async () => {
		const { store, hub } = make();
		await store.init(null);
		expect(store.view.stage).toBe('host');
		expect(hub.calls).toEqual([]);
	});
	it('each server state resumes at its own stage', async () => {
		const cases: [string, Record<string, unknown> | null, string, string?][] = [
			['pending', null, 'invite'],
			['pending', inv('issued'), 'command'],
			['pending', inv('pending_verification'), 'approve'],
			['pending', inv('approved'), 'activate'],
			['active', inv('active'), 'activate'],
			['pending', inv('expired'), 'invite']
		];
		for (const [state, invite, stage] of cases) {
			const { store } = make({ hostState: state, invite });
			await store.init(HID);
			expect(store.view.stage, `${state} ${invite?.state}`).toBe(stage);
			store.stop();
		}
	});
	it('the token is gone after a reload: an open invite resumes at the command step without it', async () => {
		const { store, hub } = make();
		await store.init(HID);
		await store.issueInvite(900);
		expect(store.issued?.token).toBe(TOKEN);
		store.stop();
		// A reload: a fresh store on the same hub, nothing but the hub's state.
		const again = newHub({}, hub);
		const second = new WizardStore(again.r, new Reauth(again.r), {
			setTimer: () => 0,
			clearTimer: () => {},
			visible: () => true
		});
		await second.init(HID);
		expect(second.view.stage).toBe('command');
		expect(second.issued).toBeNull();
		expect(JSON.stringify(second)).not.toContain(TOKEN);
		second.stop();
	});
	it('a missing or hidden host is notfound, with one wording for both', async () => {
		const { store } = make({ hostStatus: 404 });
		await store.init(HID);
		expect(store.load).toBe('notfound');
		expect(store.loadProblem?.message).toMatch(/nie ma do niego dostępu/);
	});
	it('a failing first read is an error, not an empty wizard', async () => {
		const { store } = make({ failReads: true });
		await store.init(HID);
		expect(store.load).toBe('error');
		expect(store.host).toBeNull();
		expect(store.loadProblem?.code).toBe('unavailable');
	});
});

describe('a de-enrolled host (active host, revoked agent identity)', () => {
	const revoked = {
		host_id: HID,
		identities: [{ identity: { state: 'revoked' }, certificates: [] }]
	};
	it('is offered a new invite instead of being shown as active', async () => {
		const { store } = make({ hostState: 'active', invite: inv('active'), agent: revoked });
		await store.init(HID);
		expect(store.view).toEqual({ stage: 'invite', ended: { kind: 'deenrolled' } });
		store.stop();
	});
	it('a live identity next to a revoked one still counts as active', async () => {
		const both = {
			host_id: HID,
			identities: [
				{ identity: { state: 'revoked' }, certificates: [] },
				{
					identity: { state: 'active' },
					certificates: [],
					connection: { status: 'online', epoch: 1 }
				}
			]
		};
		const { store } = make({ hostState: 'active', invite: inv('active'), agent: both });
		await store.init(HID);
		expect(store.view).toMatchObject({ stage: 'activate', active: true, online: true });
		store.stop();
	});
	it('the new invite goes through the normal stages, not back to the ended note', async () => {
		const { store, hub } = make({ hostState: 'active', invite: inv('active'), agent: revoked });
		await store.init(HID);
		hub.invite = null;
		await store.issueInvite(900);
		store.dismissToken();
		expect(store.view.stage).toBe('command');
		store.stop();
	});
});

describe('issuing the invite: the token is shown once', () => {
	it('stays on the invite step with the token until the operator dismisses it, then forgets it', async () => {
		const { store } = make();
		await store.init(HID);
		await store.issueInvite(900);
		expect(store.showingToken).toBe(true);
		expect(store.view.stage).toBe('invite');
		expect(store.issued).toMatchObject({ token: TOKEN, enrollmentId: EID });
		store.dismissToken();
		expect(store.issued).toBeNull();
		expect(store.showingToken).toBe(false);
		expect(store.view.stage).toBe('command');
	});
	it('asks for the password once and repeats the request', async () => {
		const { store, hub, reauth } = make({ reauthOnce: true });
		await store.init(HID);
		const p = store.issueInvite(900);
		await new Promise((res) => setTimeout(res, 0));
		expect(reauth.open).toBe(true);
		expect(hub.calls.filter((c) => c === 'POST /api/v1/enrollments')).toHaveLength(1);
		expect(await reauth.submit('correct horse battery')).toBe(true);
		await p;
		expect(hub.calls.filter((c) => c === 'POST /api/v1/enrollments')).toHaveLength(2);
		expect(store.issued?.token).toBe(TOKEN);
	});
	it('cancelling the password prompt issues nothing and shows no error', async () => {
		const { store, reauth } = make({ reauthOnce: true });
		await store.init(HID);
		const p = store.issueInvite(900);
		await new Promise((res) => setTimeout(res, 0));
		reauth.cancel();
		await p;
		expect(store.issued).toBeNull();
		expect(store.actionProblem).toBeNull();
		expect(store.view.stage).toBe('invite');
	});
	it('drops the token when the hub reports the invite is no longer open for a claim', async () => {
		const { store, hub } = make();
		await store.init(HID);
		await store.issueInvite(900);
		expect(store.issued).not.toBeNull();
		hub.invite = inv('pending_verification', {
			attempt: { id: AID, expires_at: '2026-01-01T00:45:00Z' }
		});
		await store.refresh();
		expect(store.issued).toBeNull();
		expect(store.view.stage).toBe('approve');
	});
	it('an invite that already exists is explained as the lost-token case and the state is refreshed', async () => {
		const { store, hub } = make({ invite: inv('issued') });
		await store.init(HID);
		// Force the stale view: pretend the host has no invite yet, then ask for one.
		store.invite = null;
		await store.issueInvite(900);
		expect(store.actionProblem?.code).toBe('invite_exists');
		expect(store.actionProblem?.message).toMatch(/pokazano tylko raz/);
		expect(hub.calls.some((c) => c.startsWith('GET /api/v1/enrollments?host_id='))).toBe(true);
		expect(store.view.stage).toBe('command');
	});
	it('revoking the invite whose token was lost goes back to issuing a new one', async () => {
		const { store } = make({ invite: inv('issued') });
		await store.init(HID);
		expect(await store.revoke()).toBe(true);
		expect(store.view).toMatchObject({ stage: 'invite', ended: { kind: 'revoked' } });
	});
});

describe('approval and the mismatch counter', () => {
	it('three wrong fingerprints: the hub counts, the third rejects, and the wizard shows it', async () => {
		const { store, hub } = make({ invite: inv('pending_verification') });
		await store.init(HID);
		const wrong = (n: number, status: number, code: string, next: Record<string, unknown>) => ({
			status,
			code,
			onFail: () => void (hub.invite = next && inv(next.state as string, { mismatches: n }))
		});
		hub.approveFail.push(
			wrong(1, 422, 'fingerprint_mismatch', { state: 'pending_verification' }),
			wrong(2, 422, 'fingerprint_mismatch', { state: 'pending_verification' }),
			{
				status: 409,
				code: 'enrollment_rejected',
				onFail: () =>
					void (hub.invite = inv('rejected', {
						mismatches: 3,
						closed_at: 'x',
						closed_reason: 'fingerprint_mismatch'
					}))
			}
		);
		expect(await store.approve('x'.repeat(64))).toBe(false);
		expect(store.invite?.mismatches).toBe(1);
		expect(store.actionProblem?.code).toBe('fingerprint_mismatch');
		expect(store.actionProblem?.message).toMatch(/1 z 3/);
		expect(store.view.stage).toBe('approve');
		expect(await store.approve('y'.repeat(64))).toBe(false);
		expect(store.actionProblem?.message).toMatch(/2 z 3/);
		expect(await store.approve('z'.repeat(64))).toBe(false);
		expect(store.actionProblem?.code).toBe('enrollment_rejected');
		expect(store.view).toMatchObject({ stage: 'invite', ended: { kind: 'rejected' } });
	});
	it('a match approves, moves on to activation and records the fingerprint from the hub', async () => {
		const { store } = make({ invite: inv('pending_verification') });
		await store.init(HID);
		expect(await store.approve(FP)).toBe(true);
		expect(store.view).toMatchObject({ stage: 'activate', active: false });
		expect(store.invite?.attempt?.keyFingerprint).toBe('sha256:' + FP);
		expect(store.announcement).toMatch(/Odcisk zgodny/);
	});
	it('an expired attempt is explained and the state is read again', async () => {
		const { store, hub } = make({ invite: inv('pending_verification') });
		await store.init(HID);
		hub.approveFail.push({
			status: 409,
			code: 'enrollment_expired',
			onFail: () =>
				void (hub.invite = inv('expired', {
					attempt: { id: AID, expires_at: 'x' },
					closed_at: 'x',
					closed_reason: 'expired'
				}))
		});
		expect(await store.approve(FP)).toBe(false);
		expect(store.actionProblem?.message).toMatch(/wygasło/);
		expect(store.view).toMatchObject({
			stage: 'invite',
			ended: { kind: 'expired', claimed: true }
		});
	});
	it("a forbidden approval is the hub's refusal, shown as such", async () => {
		const { store, hub } = make({ invite: inv('pending_verification') });
		await store.init(HID);
		hub.approveFail.push({ status: 403, code: 'forbidden' });
		expect(await store.approve(FP)).toBe(false);
		expect(store.actionProblem?.message).toMatch(/Brak uprawnień/);
		expect(store.view.stage).toBe('approve');
	});
});

describe('polling', () => {
	it('polls while live with the backoff 2, 3, 5 s and resets to 2 s on a change', async () => {
		const { store, hub, tm } = make({ invite: inv('issued') });
		await store.init(HID);
		expect(tm.pending.map((t) => t.ms)).toEqual([2000]);
		await tm.fire();
		expect(tm.pending.map((t) => t.ms)).toEqual([3000]);
		await tm.fire();
		expect(tm.pending.map((t) => t.ms)).toEqual([5000]);
		// The host claims: the next poll sees a change, announces it, and goes back to the fastest delay.
		hub.invite = inv('pending_verification', {
			attempt: { id: AID, source_addr: '192.0.2.7', expires_at: '2026-01-01T00:45:00Z' }
		});
		await tm.fire();
		expect(store.view.stage).toBe('approve');
		expect(store.announcement).toMatch(/192\.0\.2\.7/);
		expect(tm.pending.map((t) => t.ms)).toEqual([2000]);
		store.stop();
	});
	it('stops polling when the wizard reaches a state nobody moves on its own', async () => {
		const { store, hub, tm } = make({ invite: inv('approved') });
		await store.init(HID);
		hub.hostState = 'active';
		hub.invite = inv('active');
		hub.agent = {
			host_id: HID,
			identities: [{ identity: {}, certificates: [], connection: { status: 'online', epoch: 1 } }]
		};
		await tm.fire();
		expect(store.view).toMatchObject({ stage: 'activate', active: true, online: true });
		expect(store.announcement).toMatch(/Agent jest połączony/);
		const before = hub.calls.length;
		await tm.fire();
		expect(hub.calls.length).toBe(before); // the timer fired but nothing is live: no request
		store.stop();
	});
	it('a failing poll keeps the last data, marks it stale and keeps trying', async () => {
		const { store, hub, tm } = make({ invite: inv('issued') });
		await store.init(HID);
		hub.failReads = true;
		await tm.fire();
		expect(store.stale).toBe(true);
		expect(store.view.stage).toBe('command');
		expect(store.loadProblem?.message).toMatch(/ostatnie dane/);
		expect(tm.pending).toHaveLength(1);
		hub.failReads = false;
		await tm.fire();
		expect(store.stale).toBe(false);
		store.stop();
	});
	it('does not request while the page is hidden', async () => {
		const { hub, r } = newHub({ invite: inv('issued') });
		const tm = timers();
		let visible = true;
		const store = new WizardStore(r, new Reauth(r), {
			setTimer: tm.setTimer,
			clearTimer: tm.clearTimer,
			visible: () => visible
		});
		await store.init(HID);
		const before = hub.calls.length;
		visible = false;
		await tm.fire();
		expect(hub.calls.length).toBe(before);
		visible = true;
		store.wake();
		await new Promise((res) => setTimeout(res, 0));
		expect(hub.calls.length).toBeGreaterThan(before);
		store.stop();
	});
	it('an expiry the hub reports is announced for a screen reader', async () => {
		const { store, hub, tm } = make({ invite: inv('issued') });
		await store.init(HID);
		hub.invite = inv('expired', { closed_at: 'x', closed_reason: 'expired' });
		await tm.fire();
		expect(store.view).toMatchObject({
			stage: 'invite',
			ended: { kind: 'expired', claimed: false }
		});
		expect(store.announcement).toMatch(/wygasło, zanim serwer go użył/);
		store.stop();
	});
});

describe('the token on screen', () => {
	it('is polled: a claim noticed by the next tick drops it', async () => {
		const { store, hub, tm } = make();
		await store.init(HID);
		await store.issueInvite(900);
		expect(store.issued).not.toBeNull();
		expect(tm.pending).toHaveLength(1); // the poll loop runs while the token is shown
		hub.invite = inv('pending_verification', {
			attempt: { id: AID, expires_at: '2026-01-01T00:45:00Z' }
		});
		await tm.fire();
		expect(store.issued).toBeNull();
		expect(store.view.stage).toBe('approve');
		store.stop();
	});
	it('is dropped at its expiry even when the hub is unreachable, and the clock moves', async () => {
		const { store, hub, tm, clock } = make();
		await store.init(HID);
		await store.issueInvite(900);
		const t0 = store.now;
		hub.failReads = true;
		clock.t = Date.parse('2026-01-01T00:10:00Z');
		await tm.fire();
		expect(store.now).toBeGreaterThan(t0);
		expect(store.issued).not.toBeNull(); // not yet expired
		clock.t = Date.parse('2026-01-01T00:15:01Z');
		await tm.fire();
		expect(store.issued).toBeNull();
		expect(JSON.stringify(store)).not.toContain(TOKEN);
		store.stop();
	});
	it('leaves no timer behind after stop', async () => {
		const { store, tm } = make();
		await store.init(HID);
		await store.issueInvite(900);
		store.stop();
		expect(tm.pending).toHaveLength(0);
	});
});

describe('mutations invalidate polls already in flight', () => {
	it('a poll that started before a revoke cannot bring the revoked invite back', async () => {
		const { hub, r } = newHub({ invite: inv('issued') });
		const tm = timers();
		let release: () => void = () => {};
		let hold = false;
		const gated: Requester = {
			fetch: async (path, init) => {
				const method = init?.method ?? 'GET';
				if (hold && method === 'GET' && path.startsWith('/api/v1/enrollments?host_id=')) {
					const stale = await r.fetch(path, init); // the hub's answer from BEFORE the revoke
					await new Promise<void>((res) => (release = res));
					return stale;
				}
				return r.fetch(path, init);
			}
		};
		const store = new WizardStore(gated, new Reauth(gated), {
			setTimer: tm.setTimer,
			clearTimer: tm.clearTimer,
			visible: () => true,
			now: () => Date.parse('2026-01-01T00:00:00Z')
		});
		await store.init(HID);
		hold = true;
		const poll = store.refresh();
		await new Promise((res) => setTimeout(res, 0));
		hold = false;
		expect(await store.revoke()).toBe(true);
		release();
		await poll;
		expect(hub.invite?.state).toBe('revoked');
		expect(store.invite?.state).toBe('revoked');
		expect(store.view.stage).toBe('invite');
		store.stop();
	});
	it('a poll in flight during issuing cannot erase the token', async () => {
		const { hub, r } = newHub({});
		const tm = timers();
		let release: () => void = () => {};
		let hold = false;
		const gated: Requester = {
			fetch: async (path, init) => {
				const method = init?.method ?? 'GET';
				if (hold && method === 'GET' && path.startsWith('/api/v1/enrollments?host_id=')) {
					const stale = await r.fetch(path, init); // no invite yet
					await new Promise<void>((res) => (release = res));
					return stale;
				}
				return r.fetch(path, init);
			}
		};
		const store = new WizardStore(gated, new Reauth(gated), {
			setTimer: tm.setTimer,
			clearTimer: tm.clearTimer,
			visible: () => true,
			now: () => Date.parse('2026-01-01T00:00:00Z')
		});
		await store.init(HID);
		hold = true;
		const poll = store.refresh();
		await new Promise((res) => setTimeout(res, 0));
		hold = false;
		await store.issueInvite(900);
		release();
		await poll;
		expect(hub.invite?.state).toBe('issued');
		expect(store.invite?.state).toBe('issued');
		expect(store.issued?.token).toBe(TOKEN);
		store.stop();
	});
});

describe('a poll that starts while a mutation request is held', () => {
	/** A requester whose mutation (POST) is held until released, and whose invite listing answers can be held too. */
	function gatedHub(over: Partial<Hub>) {
		const { hub, r } = newHub(over);
		const gate = {
			holdPost: false,
			holdList: false,
			releasePost: () => {},
			releaseList: () => {}
		};
		const gated: Requester = {
			fetch: async (path, init) => {
				const method = init?.method ?? 'GET';
				if (gate.holdPost && method === 'POST' && !path.includes('reauth')) {
					await new Promise<void>((res) => (gate.releasePost = res));
				}
				if (gate.holdList && method === 'GET' && path.startsWith('/api/v1/enrollments?host_id=')) {
					const answer = await r.fetch(path, init); // what the hub said while the mutation was still pending
					await new Promise<void>((res) => (gate.releaseList = res));
					return answer;
				}
				return r.fetch(path, init);
			}
		};
		const tm = timers();
		const store = new WizardStore(gated, new Reauth(gated), {
			setTimer: tm.setTimer,
			clearTimer: tm.clearTimer,
			visible: () => true,
			now: () => Date.parse('2026-01-01T00:00:00Z')
		});
		return { hub, store, gate };
	}
	const settle = () => new Promise((res) => setTimeout(res, 0));

	it('revoke: an answer from before the revoke, arriving after it, is dropped', async () => {
		const { hub, store, gate } = gatedHub({ invite: inv('issued') });
		await store.init(HID);
		gate.holdPost = true;
		const revoking = store.revoke();
		await settle();
		gate.holdPost = false;
		gate.holdList = true;
		const poll = store.refresh(); // starts while the revoke request is out; reads the invite as still issued
		await settle();
		gate.releasePost();
		expect(await revoking).toBe(true);
		gate.holdList = false;
		gate.releaseList();
		await poll;
		expect(hub.invite?.state).toBe('revoked');
		expect(store.invite?.state).toBe('revoked');
		expect(store.view.stage).toBe('invite');
		store.stop();
	});
	it('issue: an answer from before the invite existed, arriving after it, cannot erase the token', async () => {
		const { store, gate } = gatedHub({});
		await store.init(HID);
		gate.holdPost = true;
		const issuing = store.issueInvite(900);
		await settle();
		gate.holdPost = false;
		gate.holdList = true;
		const poll = store.refresh(); // starts while the create request is out: no invite yet
		await settle();
		gate.releasePost();
		await issuing;
		gate.holdList = false;
		gate.releaseList();
		await poll;
		expect(store.issued?.token).toBe(TOKEN);
		expect(store.invite?.state).toBe('issued');
		store.stop();
	});
});

describe('configuration', () => {
	it("keeps the hub's refusal apart from an outage", async () => {
		const a = make({
			config: { status: 403, body: { code: 'forbidden', message: 'm', request_id: 'r' } }
		});
		await a.store.loadConfig();
		expect(a.store.config.kind).toBe('forbidden');
		const b = make({
			config: { status: 503, body: { code: 'unavailable', message: 'm', request_id: 'r' } }
		});
		await b.store.loadConfig();
		expect(b.store.config).toEqual({ kind: 'error', code: 'unavailable' });
		const c = make({ config: { status: 200, body: { nope: true } } });
		await c.store.loadConfig();
		expect(c.store.config).toEqual({ kind: 'error', code: 'bad_response' });
	});
});
