// The password confirmation flow of administrative actions and token creation.
//
// An action is run once. When the server answers 403 reauth_required, ONE prompt asks for the
// password, POST /auth/reauth confirms it, and the very same action is repeated once. The password
// lives only in the dialog's input and the request body; it is not kept here.
import { reauth } from '../api/account';
import { failure, type ApiResult, type Requester } from '../api/client';
import { failureMessage } from './messages';

export class Reauth {
	open = $state(false);
	pending = $state(false);
	error = $state<string | null>(null);

	#r: Requester;
	#waiting: ((confirmed: boolean) => void) | null = null;

	constructor(r: Requester) {
		this.#r = r;
	}

	/** Runs `action`; confirms the password first when the server asks for it. */
	async run<T>(action: () => Promise<ApiResult<T>>): Promise<ApiResult<T>> {
		const first = await action();
		if (first.ok || first.code !== 'reauth_required') return first;
		if (!(await this.#ask())) return failure('cancelled');
		return action();
	}

	#ask(): Promise<boolean> {
		if (this.#waiting) return Promise.resolve(false); // one prompt at a time
		this.error = null;
		this.open = true;
		return new Promise((resolve) => (this.#waiting = resolve));
	}

	#settle(confirmed: boolean): void {
		const w = this.#waiting;
		this.#waiting = null;
		this.open = false;
		this.pending = false;
		w?.(confirmed);
	}

	/** Submit from the dialog. Resolves true when the prompt is finished (confirmed). */
	async submit(password: string): Promise<boolean> {
		if (!this.open || this.pending) return false;
		if (password === '') {
			this.error = 'Podaj hasło.';
			return false;
		}
		this.pending = true;
		this.error = null;
		const res = await reauth(this.#r, password);
		this.pending = false;
		if (res.ok) {
			this.#settle(true);
			return true;
		}
		if (res.status === 401) {
			this.#settle(false); // the session is gone; AuthStore already moved to the login view
			return false;
		}
		this.error = failureMessage(res, 'reauth');
		return false;
	}

	cancel(): void {
		if (this.open) this.#settle(false);
	}
}
