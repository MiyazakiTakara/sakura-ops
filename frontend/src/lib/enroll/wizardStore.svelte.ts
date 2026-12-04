// State of the "Dodaj serwer" wizard (NEXT-026). Everything shown is read from the hub; the only thing held here is the freshly issued
// invite token (in memory, until the operator leaves that step) and bookkeeping for polling. A reload starts from `init(hostId)` and
// derives the stage from the host, its newest invite and its agent (model.ts), never from local or session storage.
import type { Reauth } from '../account/reauth.svelte';
import {
	approveEnrollment,
	createEnrollment,
	getEnrollmentConfig,
	getHostAgent,
	listHostEnrollments,
	revokeEnrollment,
	type Enrollment,
	type EnrollmentConfig,
	type HostAgentState
} from '../api/enrollments';
import type { ApiFailure, Requester } from '../api/client';
import { getHost, type Host } from '../api/hosts';
import {
	approveMessage,
	endedMessage,
	inviteMessage,
	loadMessage,
	revokeMessage
} from './messages';
import { deriveView, isLive, pollDelay, viewKey, type View } from './model';

export type LoadState = 'idle' | 'loading' | 'ok' | 'notfound' | 'forbidden' | 'error';
export type ConfigState =
	| { kind: 'loading' }
	| { kind: 'ok'; config: EnrollmentConfig }
	| { kind: 'forbidden' }
	| { kind: 'error'; code: string };

export interface Problem {
	message: string;
	code?: string;
	requestId?: string;
}

const problem = (message: string, f?: ApiFailure): Problem => ({
	message,
	...(f ? { code: f.code, ...(f.requestId ? { requestId: f.requestId } : {}) } : {})
});

/** The invite token and the moment it was shown. It lives in this object only and is dropped by `dismissToken`. */
export interface IssuedToken {
	token: string;
	enrollmentId: string;
	expiresAt: string;
}

export interface WizardEnv {
	/** Defaults to the browser's timers; tests inject their own. */
	setTimer?: (fn: () => void, ms: number) => unknown;
	clearTimer?: (h: unknown) => void;
	visible?: () => boolean;
	/** Milliseconds since the epoch; defaults to Date.now. Tests inject their own clock. */
	now?: () => number;
}

export class WizardStore {
	host = $state<Host | null>(null);
	invite = $state<Enrollment | null>(null);
	agent = $state<HostAgentState | null>(null);
	load = $state<LoadState>('idle');
	loadProblem = $state<Problem | null>(null);
	config = $state<ConfigState>({ kind: 'loading' });
	issued = $state<IssuedToken | null>(null);

	busy = $state<null | 'invite' | 'approve' | 'revoke' | 'refresh'>(null);
	actionProblem = $state<Problem | null>(null);
	/** What a screen reader hears when the hub moves the enrollment on (a polite live region). */
	announcement = $state('');
	/** Incremented when a step the operator took should move keyboard focus to the new step's heading. */
	focusTick = $state(0);
	/** Set while the last poll failed: the data shown is the last one the hub gave. */
	stale = $state(false);
	/** A reactive clock (ms), moved on every tick of the poll loop, so a countdown on screen follows time instead of freezing. */
	now = $state(Date.now());

	readonly view: View = $derived(
		this.issued && this.invite?.id === this.issued.enrollmentId && this.invite.state === 'issued'
			? { stage: 'invite' }
			: deriveView({ host: this.host, invite: this.invite, agent: this.agent })
	);
	/** True while the token of the invite just issued is on screen: stage 2 stays until the operator says it was copied. */
	readonly showingToken = $derived(this.issued !== null && this.view.stage === 'invite');

	#r: Requester;
	#reauth: Reauth;
	#env: Required<WizardEnv>;
	#gen = 0;
	#timer: unknown = null;
	#unchanged = 0;
	#lastKey = '';
	#running = false;

	constructor(r: Requester, reauth: Reauth, env: WizardEnv = {}) {
		this.#r = r;
		this.#reauth = reauth;
		this.#env = {
			setTimer: env.setTimer ?? ((fn, ms) => setTimeout(fn, ms)),
			clearTimer: env.clearTimer ?? ((h) => clearTimeout(h as ReturnType<typeof setTimeout>)),
			visible: env.visible ?? (() => typeof document === 'undefined' || !document.hidden),
			now: env.now ?? (() => Date.now())
		};
		this.now = this.#env.now();
	}

	// ---- loading --------------------------------------------------------------------------------------------------------

	async loadConfig(): Promise<void> {
		this.config = { kind: 'loading' };
		const r = await getEnrollmentConfig(this.#r);
		if (r.ok) this.config = { kind: 'ok', config: r.data };
		else if (r.status === 403) this.config = { kind: 'forbidden' };
		else this.config = { kind: 'error', code: r.code };
	}

	/** Starts (or resumes) at a host id from the address, or at the first step when there is none. */
	async init(hostId: string | null): Promise<void> {
		this.stop();
		this.#pendingHostId = hostId;
		this.issued = null;
		this.invite = null;
		this.agent = null;
		this.host = null;
		this.actionProblem = null;
		this.loadProblem = null;
		this.#lastKey = '';
		if (!hostId) {
			this.load = 'ok';
			this.announcement = '';
			return;
		}
		this.load = 'loading';
		await this.refresh(true);
		this.start();
	}

	/** Reads host, newest invite and agent from the hub. `first` shows failures as a load error; later ones only mark the data stale. */
	async refresh(first = false): Promise<void> {
		const hostId = this.host?.id ?? this.#pendingHostId;
		if (!hostId) return;
		const mine = ++this.#gen;
		const h = await getHost(this.#r, hostId);
		if (mine !== this.#gen) return;
		if (!h.ok) return this.#failedRead(h, first);
		const l = await listHostEnrollments(this.#r, hostId);
		if (mine !== this.#gen) return;
		if (!l.ok) return this.#failedRead(l, first);
		const newest = l.data[0] ?? null;
		let agent: HostAgentState | null = this.agent;
		if (h.data.state === 'active' || newest?.state === 'approved' || newest?.state === 'active') {
			const a = await getHostAgent(this.#r, hostId);
			if (mine !== this.#gen) return;
			if (!a.ok) return this.#failedRead(a, first);
			agent = a.data;
		}
		this.host = h.data;
		this.invite = newest;
		// The token is useless once its invite is no longer open for a claim (the host used it, or it ended): do not keep holding it.
		if (this.issued && (newest?.id !== this.issued.enrollmentId || newest.state !== 'issued')) {
			this.issued = null;
		}
		this.agent = agent;
		this.load = 'ok';
		this.loadProblem = null;
		this.stale = false;
		this.#noteChange();
	}

	#pendingHostId: string | null = null;

	#failedRead(f: ApiFailure, first: boolean): void {
		if (first || this.host === null) {
			this.load = f.status === 404 ? 'notfound' : f.status === 403 ? 'forbidden' : 'error';
			this.loadProblem = problem(loadMessage(f), f);
			return;
		}
		// A later poll failed: keep what the hub last said, label it stale and keep trying.
		this.stale = true;
		this.loadProblem = problem(
			'Nie udało się odświeżyć stanu. Widzisz ostatnie dane, które podał hub; próbuję dalej.',
			f
		);
	}

	/** The hub's state moved: say so to a screen reader, and restart the polling from its fastest delay. */
	#noteChange(): void {
		const key = viewKey(this.view);
		if (key === this.#lastKey) {
			this.#unchanged++;
			return;
		}
		const first = this.#lastKey === '';
		this.#lastKey = key;
		this.#unchanged = 0;
		if (!first) this.announcement = this.#describe();
	}

	/** Records the current view as the baseline without announcing it. */
	#noteChangeSilent(): void {
		this.#lastKey = viewKey(this.view);
		this.#unchanged = 0;
	}

	#describe(): string {
		const v = this.view;
		switch (v.stage) {
			case 'approve':
				return `Serwer zgłosił się${v.invite.attempt?.sourceAddr ? ` z adresu ${v.invite.attempt.sourceAddr}` : ''}. Wpisz odcisk klucza odczytany z konsoli serwera.${v.invite.mismatches > 0 ? ` Błędne próby: ${v.invite.mismatches} z 3.` : ''}`;
			case 'activate':
				return v.active
					? v.online
						? 'Agent jest połączony. Serwer jest aktywny.'
						: 'Serwer jest aktywny, agent jest teraz rozłączony.'
					: 'Klucz zatwierdzony. Czekam na połączenie agenta.';
			case 'invite':
				return v.ended ? endedMessage(v.ended) : 'Zaproszenie nie jest już otwarte.';
			case 'command':
				return 'Zaproszenie wystawione. Czekam na zgłoszenie serwera.';
			case 'blocked':
				return 'Serwer nie może być teraz rejestrowany.';
			default:
				return '';
		}
	}

	// ---- polling --------------------------------------------------------------------------------------------------------

	/** Polls while the stage changes without the operator (invite waiting for a claim, claim waiting for approval, approval waiting for the agent). */
	start(): void {
		if (this.#running) return;
		this.#running = true;
		this.#schedule();
	}

	stop(): void {
		this.#running = false;
		if (this.#timer !== null) this.#env.clearTimer(this.#timer);
		this.#timer = null;
		this.#gen++; // an answer in flight is dropped
	}

	/** Back in the foreground: look at once instead of waiting out the delay. */
	wake(): void {
		if (!this.#running || !this.#env.visible()) return;
		if (this.#timer !== null) this.#env.clearTimer(this.#timer);
		this.#timer = null;
		this.#unchanged = 0;
		void this.#tick();
	}

	#schedule(): void {
		if (!this.#running) return;
		if (this.#timer !== null) this.#env.clearTimer(this.#timer);
		this.#timer = this.#env.setTimer(() => void this.#tick(), pollDelay(this.#unchanged));
	}

	#expireToken(): void {
		this.issued = null;
		this.announcement = 'Zaproszenie wygasło, token został usunięty z ekranu.';
		this.#gen++;
		this.#lastKey = '';
		this.#noteChangeSilent();
	}

	async #tick(): Promise<void> {
		this.#timer = null;
		if (!this.#running) return;
		this.now = this.#env.now();
		// The token on screen is dropped at the moment its invite expires, whether or not the hub has been asked since.
		if (this.issued && Date.parse(this.issued.expiresAt) <= this.now) this.#expireToken();
		// While the token is shown the invite is polled too (a claim, expiry or revocation elsewhere must drop it).
		const watching = this.issued !== null;
		if (this.#env.visible() && this.host && (watching || isLive(this.view))) await this.refresh();
		this.#schedule();
	}

	// ---- actions --------------------------------------------------------------------------------------------------------

	/** The host was created by the first step (the form owns the request); continue with it. */
	adopt(h: Host): void {
		this.#pendingHostId = h.id;
		this.host = h;
		this.invite = null;
		this.agent = null;
		this.load = 'ok';
		this.#lastKey = '';
		this.#noteChange();
		this.focusTick++;
		this.start();
	}

	async issueInvite(ttlSeconds: number): Promise<void> {
		if (!this.host || this.busy) return;
		this.busy = 'invite';
		this.actionProblem = null;
		const hostId = this.host.id;
		this.#gen++; // a poll already in flight must not overwrite what this action is about to record
		try {
			const r = await this.#reauth.run(() => createEnrollment(this.#r, hostId, ttlSeconds));
			this.#gen++; // ... nor one that started while the request was out
			if (r.ok) {
				this.invite = r.data.enrollment;
				this.issued = {
					token: r.data.token,
					enrollmentId: r.data.enrollment.id,
					expiresAt: r.data.enrollment.expiresAt
				};
				this.announcement =
					'Zaproszenie wystawione. Token jest pokazany tylko teraz; skopiuj go i przekaż na serwer.';
				this.#lastKey = viewKey(this.view);
				this.#unchanged = 0;
				this.focusTick++;
				return;
			}
			if (r.status === 401 || r.code === 'cancelled') return;
			this.actionProblem = problem(inviteMessage(r), r);
			if (['invite_exists', 'identity_exists', 'invalid_state', 'host_retired'].includes(r.code))
				await this.refresh();
		} finally {
			this.busy = null;
		}
	}

	/** The operator has the token: forget it (the hub cannot show it again) and move on to the command. */
	dismissToken(): void {
		this.issued = null;
		this.announcement = '';
		this.#lastKey = viewKey(this.view);
		this.#unchanged = 0;
		this.focusTick++;
	}

	/** Returns true when the approval went through. */
	async approve(fingerprint: string): Promise<boolean> {
		const inv = this.invite;
		if (!inv || this.busy) return false;
		this.busy = 'approve';
		this.actionProblem = null;
		this.#gen++;
		try {
			const r = await this.#reauth.run(() => approveEnrollment(this.#r, inv.id, fingerprint));
			this.#gen++;
			if (r.ok) {
				this.invite = r.data;
				this.#lastKey = '';
				this.#noteChange();
				this.announcement = 'Odcisk zgodny. Klucz zatwierdzony; czekam na połączenie agenta.';
				this.focusTick++;
				void this.refresh();
				return true;
			}
			if (r.status === 401 || r.code === 'cancelled') return false;
			// The hub's own counter is the truth: read it back instead of counting here.
			await this.refresh();
			this.actionProblem = problem(approveMessage(r, this.invite?.mismatches), r);
			return false;
		} finally {
			this.busy = null;
		}
	}

	/** Revokes the open invite (also the way out of an invite whose token was lost). */
	async revoke(): Promise<boolean> {
		const inv = this.invite;
		if (!inv || this.busy) return false;
		this.busy = 'revoke';
		this.actionProblem = null;
		this.#gen++;
		try {
			const r = await this.#reauth.run(() =>
				revokeEnrollment(this.#r, inv.id, 'registered_in_error')
			);
			this.#gen++;
			if (r.ok) {
				this.invite = r.data;
				this.issued = null;
				this.#lastKey = '';
				this.#noteChange();
				this.announcement = 'Zaproszenie unieważnione.';
				this.focusTick++;
				return true;
			}
			if (r.status === 401 || r.code === 'cancelled') return false;
			this.actionProblem = problem(revokeMessage(r), r);
			if (r.code === 'invalid_state') await this.refresh();
			return false;
		} finally {
			this.busy = null;
		}
	}

	/** Moves keyboard focus to the heading of the stage on show (after a navigation the shell has just moved it to the page). */
	requestFocus(): void {
		this.focusTick++;
	}

	/** A result for the page to show next to a plain refresh. */
	async manualRefresh(): Promise<void> {
		if (this.busy) return;
		this.busy = 'refresh';
		try {
			await this.refresh(this.host === null);
		} finally {
			this.busy = null;
		}
	}

	/** Used by tests and by the page to resume at an id before the first load finished. */
	setPendingHost(id: string): void {
		this.#pendingHostId = id;
	}
}
