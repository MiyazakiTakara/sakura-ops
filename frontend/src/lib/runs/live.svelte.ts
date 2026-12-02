// The live view of one run: an authoritative GET, then the event stream, with reconnect and back-off, and a polling
// fallback while the stream is down. The stream only moves the view forward; a terminal state is always confirmed by
// a fresh GET, so the screen can never show a final state that differs from the API.
import type { Requester } from '../api/client';
import { LOADING, reduceResource, type ResourceState } from '../api/resource';
import { getRun, type Run } from '../api/runs';
import { toCallResult } from '../hosts/adapt';
import { announcement, applyEvent, needsResult } from './apply';
import { HOST_STATE_LABEL, isTerminalRun, RUN_STATE_LABEL } from './messages';
import { readRunStream, type LiveEvent } from './stream';

export type Link = 'connecting' | 'live' | 'reconnecting' | 'polling' | 'ended' | 'stopped';

export interface LiveOptions {
	/** Wait (replaced in tests). */
	sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
	random?: () => number;
	/** Display name of a host for announcements. */
	hostName?: (id: string) => string;
}

export function backoffMs(fails: number, random: () => number = Math.random): number {
	const base = Math.min(30_000, 1000 * 2 ** Math.max(0, fails - 1));
	return Math.round(base * (0.75 + random() * 0.5));
}

function realSleep(ms: number, signal: AbortSignal): Promise<void> {
	return new Promise((resolve) => {
		const t = setTimeout(resolve, ms);
		signal.addEventListener(
			'abort',
			() => {
				clearTimeout(t);
				resolve();
			},
			{ once: true }
		);
	});
}

export class LiveRun {
	state = $state<ResourceState<Run>>(LOADING);
	link = $state<Link>('connecting');
	/** The latest polite announcement for a live region (state changes only, never every tick). */
	said = $state<string | null>(null);

	#r: Requester;
	#id: string;
	#opts: LiveOptions;
	#rev = 0;
	#ctl: AbortController | null = null;
	#verified = false;
	#resultRead = false;
	#saidAt = 0;

	constructor(r: Requester, id: string, opts: LiveOptions = {}) {
		this.#r = r;
		this.#id = id;
		this.#opts = opts;
	}

	get run(): Run | null {
		const s = this.state;
		return s.kind === 'ok' || s.kind === 'stale' ? s.data : null;
	}

	start(): void {
		if (this.#ctl) return;
		this.#ctl = new AbortController();
		void this.#loop(this.#ctl.signal);
	}

	stop(): void {
		this.#ctl?.abort();
		this.#ctl = null;
		if (this.link !== 'ended') this.link = 'stopped';
	}

	/** Re-reads the run now (the "Odśwież" button). */
	async refresh(): Promise<void> {
		await this.#load();
	}

	async #load(): Promise<void> {
		const res = await getRun(this.#r, this.#id);
		const before = this.run;
		this.state = reduceResource(this.state, toCallResult(res), Date.now());
		const after = this.run;
		if (before && after) this.#say(before, after);
		if (after && isTerminalRun(after.state)) this.#verified = true;
	}

	#say(prev: Run, next: Run): void {
		const m = announcement(
			prev,
			next,
			(s) => RUN_STATE_LABEL[s],
			(s) => HOST_STATE_LABEL[s],
			this.#opts.hostName ?? ((id) => id.slice(0, 8))
		);
		if (!m) return;
		// Changes that arrive together (a stream event, then the confirming read) are said together, not one over the other.
		const now = Date.now();
		this.said =
			this.said && now - this.#saidAt < 1500 && !this.said.includes(m) ? `${this.said} ${m}` : m;
		this.#saidAt = now;
	}

	#event(e: LiveEvent): void {
		const prev = this.run;
		const a = applyEvent(prev, this.#rev, e);
		if (!a) return;
		this.#rev = a.rev;
		if (!a.changed) return;
		const s = this.state;
		this.state = { kind: 'ok', data: a.run, at: Date.now() };
		void s;
		if (prev) this.#say(prev, a.run);
		// A step ended: its result (outputs) exists on the server now, events do not carry it. One read, coalesced.
		if (needsResult(a.run, e) && !this.#resultRead) {
			this.#resultRead = true;
			void this.#load().finally(() => (this.#resultRead = false));
		}
		if (isTerminalRun(a.run.state) && !this.#verified) {
			this.#verified = true;
			void this.#load();
		}
	}

	async #loop(signal: AbortSignal): Promise<void> {
		const sleep = this.#opts.sleep ?? realSleep;
		const random = this.#opts.random ?? Math.random;
		await this.#load();
		if (signal.aborted) return;
		let fails = 0;
		for (;;) {
			const run = this.run;
			if (run && isTerminalRun(run.state) && this.#verified) {
				this.link = 'ended';
				return;
			}
			if (
				this.state.kind === 'forbidden' ||
				(this.state.kind === 'refused' && this.state.status === 404)
			) {
				this.link = 'stopped';
				return;
			}
			this.link = fails === 0 ? 'connecting' : fails >= 2 ? 'polling' : 'reconnecting';
			const end = await readRunStream(
				this.#r,
				this.#id,
				(e) => {
					if (e.type === 'snapshot') {
						fails = 0;
						this.link = 'live';
					}
					this.#event(e);
				},
				signal
			);
			if (signal.aborted || end.kind === 'aborted') return;
			let wait = 0;
			switch (end.kind) {
				case 'ended':
					await this.#load();
					this.link = 'ended';
					return;
				case 'closed':
					if (end.reason === 'lifetime') {
						fails = 0;
						continue;
					}
					if (end.reason === 'unavailable') {
						fails++;
						wait = backoffMs(fails, random);
						break;
					}
					// session_ended, not_visible, forbidden: the next read says what is true (401, 404).
					await this.#load();
					this.link = 'stopped';
					return;
				case 'http':
					if (end.status === 401) {
						this.link = 'stopped';
						await this.#load();
						return;
					}
					if (end.status === 404 || end.status === 403) {
						await this.#load();
						this.link = 'stopped';
						return;
					}
					fails++;
					wait =
						end.status === 429 && end.retryAfterSec
							? end.retryAfterSec * 1000
							: backoffMs(fails, random);
					break;
				case 'dropped':
					fails++;
					wait = backoffMs(fails, random);
					break;
			}
			this.link = fails >= 2 ? 'polling' : 'reconnecting';
			// While the stream is down the page keeps itself fresh by polling the API.
			await this.#load();
			await sleep(wait, signal);
			if (signal.aborted) return;
		}
	}
}
