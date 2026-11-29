// Debounced server-side validation of the editor text. At most one request is in flight: a newer
// text cancels the pending timer AND aborts the request that is running, so a slow answer for old
// text can never replace the result for the current text (the generation check is a second line
// of defence for a response that lands after its abort). Pure logic, no framework: the editor
// page feeds it text and renders `state`.
import type { ApiResult } from '../api/client';
import type { TaskFormat, Validation } from '../api/tasks';

export type ValidationState =
	| { kind: 'idle' }
	| { kind: 'checking' }
	| { kind: 'done'; result: Validation; at: number }
	| { kind: 'failed'; status: number; code: string };

export type ValidateFn = (
	format: TaskFormat,
	source: string,
	signal: AbortSignal
) => Promise<ApiResult<Validation>>;

export const DEBOUNCE_MS = 600;

export class Validator {
	#run: ValidateFn;
	#onState: (s: ValidationState) => void;
	#delay: number;
	#timer: ReturnType<typeof setTimeout> | undefined;
	#abort: AbortController | null = null;
	#gen = 0;
	#inFlight = 0;
	#last: Promise<unknown> = Promise.resolve();
	/** Highest number of simultaneous requests seen (tests assert it stays at 1). */
	maxInFlight = 0;

	constructor(run: ValidateFn, onState: (s: ValidationState) => void, delay = DEBOUNCE_MS) {
		this.#run = run;
		this.#onState = onState;
		this.#delay = delay;
	}

	/** Schedules a check of this text after the debounce; supersedes everything earlier. */
	schedule(format: TaskFormat, source: string): void {
		this.#cancel();
		const gen = ++this.#gen;
		if (source.trim() === '') {
			this.#onState({ kind: 'idle' });
			return;
		}
		this.#onState({ kind: 'checking' });
		this.#timer = setTimeout(() => void this.#start(gen, format, source), this.#delay);
	}

	/** Checks now, without waiting for the debounce (Ctrl+Enter, before publish). */
	now(format: TaskFormat, source: string): Promise<void> {
		this.#cancel();
		const gen = ++this.#gen;
		if (source.trim() === '') {
			this.#onState({ kind: 'idle' });
			return Promise.resolve();
		}
		this.#onState({ kind: 'checking' });
		return this.#start(gen, format, source);
	}

	/** Stops everything (the editor is closing). */
	dispose(): void {
		this.#gen++;
		this.#cancel();
	}

	#cancel(): void {
		clearTimeout(this.#timer);
		this.#timer = undefined;
		this.#abort?.abort();
		this.#abort = null;
	}

	async #start(gen: number, format: TaskFormat, source: string): Promise<void> {
		// The request of the superseded text was aborted; wait until it has really ended, so two
		// requests are never in flight together.
		await this.#last;
		if (gen !== this.#gen) return;
		const ac = new AbortController();
		this.#abort = ac;
		this.#inFlight++;
		this.maxInFlight = Math.max(this.maxInFlight, this.#inFlight);
		const running = this.#run(format, source, ac.signal);
		this.#last = running.then(
			() => undefined,
			() => undefined
		);
		let res: ApiResult<Validation>;
		try {
			res = await running;
		} finally {
			this.#inFlight--;
		}
		if (gen !== this.#gen || ac.signal.aborted) return; // superseded: say nothing
		if (this.#abort === ac) this.#abort = null;
		this.#onState(
			res.ok
				? { kind: 'done', result: res.data, at: Date.now() }
				: { kind: 'failed', status: res.status, code: res.code }
		);
	}
}
