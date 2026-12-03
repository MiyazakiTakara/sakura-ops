// One call helper for the account and administration screens. It goes through the shared
// AuthStore client (CSRF header, 401 handling) and turns every outcome into a typed result, so
// the screens never look at raw responses and never show a server message verbatim.
import { parseRetryAfter } from './auth';
import { parseApiError, type FieldError } from './errors';

/** What the helper needs from AuthStore (the real one or a test double). */
export interface Requester {
	fetch(path: string, init?: RequestInit): Promise<Response>;
}

/** One validation issue of a task source (422 invalid_task and POST /tasks/validate). */
export interface TaskIssue {
	code: string;
	/** RFC 6901 JSON pointer; empty for the document root. */
	path: string;
	line?: number;
	column?: number;
	message: string;
}

export interface ApiFailure {
	ok: false;
	/** HTTP status; 0 for a network failure or an answer that does not match the contract. */
	status: number;
	/** The server's stable error code, or `unreachable` / `bad_response` / `cancelled`. */
	code: string;
	requestId?: string;
	fieldErrors: FieldError[];
	retryAfterSec?: number;
	/** Validation issues of a 422 `invalid_task` answer. */
	issues?: TaskIssue[];
	/** Of a 422 plan refusal that is about one host: its id (well-formed, else absent). */
	hostId?: string;
	/** Of a 422 plan refusal that is about one action: an action id, with `@<version>` for a capability refusal (well-formed, else absent). */
	action?: string;
}

export type ApiResult<T> =
	| {
			ok: true;
			status: number;
			data: T;
			/** The response's ETag header, when the endpoint sends one (hosts: the If-Match value). */
			etag?: string;
	  }
	| ApiFailure;

export const CALL_TIMEOUT_MS = 20_000;

export function failure(code: string, status = 0): ApiFailure {
	return { ok: false, status, code, fieldErrors: [] };
}

function isRecord(v: unknown): v is Record<string, unknown> {
	return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export { isRecord };

export interface CallOptions<T> {
	body?: unknown;
	/** Extra request headers (e.g. If-Match). Never used for CSRF; the auth store adds that. */
	headers?: Record<string, string>;
	/** Cancels the request (a newer one replaced it): the result is `cancelled`, never an error. */
	signal?: AbortSignal;
	/** Narrows the success body; return null when it does not match the contract. */
	parse?: (v: unknown) => T | null;
}

export async function call<T = undefined>(
	r: Requester,
	method: string,
	path: string,
	opts: CallOptions<T> = {}
): Promise<ApiResult<T>> {
	const headers: Record<string, string> = { Accept: 'application/json', ...opts.headers };
	const init: RequestInit = {
		method,
		headers,
		cache: 'no-store',
		signal: opts.signal
			? AbortSignal.any([opts.signal, AbortSignal.timeout(CALL_TIMEOUT_MS)])
			: AbortSignal.timeout(CALL_TIMEOUT_MS)
	};
	if (opts.body !== undefined) {
		headers['Content-Type'] = 'application/json';
		init.body = JSON.stringify(opts.body);
	}
	let res: Response;
	try {
		res = await r.fetch(path, init);
	} catch {
		return opts.signal?.aborted ? failure('cancelled') : failure('unreachable');
	}
	if (res.ok) {
		if (!opts.parse) return { ok: true, status: res.status, data: undefined as T };
		let parsed: T | null = null;
		try {
			parsed = opts.parse(await res.json());
		} catch {
			parsed = null;
		}
		return parsed === null
			? failure('bad_response', res.status)
			: {
					ok: true,
					status: res.status,
					data: parsed,
					...(res.headers.get('ETag') ? { etag: res.headers.get('ETag') as string } : {})
				};
	}
	const { err, issues, hostId, action } = await readFailure(res);
	const retry = parseRetryAfter(res.headers.get('Retry-After'));
	return {
		ok: false,
		status: res.status,
		code: err?.code ?? 'bad_response',
		requestId: err?.request_id || undefined,
		fieldErrors: err?.field_errors ?? [],
		...(retry === null ? {} : { retryAfterSec: retry }),
		...(issues ? { issues } : {}),
		...(hostId ? { hostId } : {}),
		...(action ? { action } : {})
	};
}

function toIssue(v: unknown): TaskIssue | null {
	if (!isRecord(v) || typeof v.code !== 'string' || typeof v.path !== 'string') return null;
	if (typeof v.message !== 'string') return null;
	const num = (x: unknown): number | undefined =>
		typeof x === 'number' && Number.isInteger(x) && x >= 1 ? x : undefined;
	const line = num(v.line);
	const column = num(v.column);
	return {
		code: v.code,
		path: v.path,
		message: v.message,
		...(line === undefined ? {} : { line }),
		...(column === undefined ? {} : { column })
	};
}

/** Issues of a validation answer; null when the value is not a list of well-formed issues. */
export function toIssues(v: unknown): TaskIssue[] | null {
	if (!Array.isArray(v)) return null;
	const out: TaskIssue[] = [];
	for (const it of v) {
		const i = toIssue(it);
		if (!i) return null;
		out.push(i);
	}
	return out;
}

const HOST_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ACTION_REF_RE = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+(@[1-9][0-9]{0,8})?$/;

/**
 * The error envelope, plus what a 422 adds to it: the `issues` list of the task endpoints and, only for the plan
 * refusals (status 422, 423 simulator_disabled and 424), the `host_id` and `action` about one host. Extra members are validated and removed
 * before the strict envelope check, so a malformed one makes the whole answer a generic failure (never shown raw);
 * on any other status they stay unknown members and fail the strict check as before.
 */
async function readFailure(res: Response): Promise<{
	err: ReturnType<typeof parseApiError>;
	issues?: TaskIssue[];
	hostId?: string;
	action?: string;
}> {
	let body: unknown;
	try {
		body = await res.json();
	} catch {
		return { err: null };
	}
	if (!isRecord(body)) return { err: parseApiError(body) };
	const planRefusal = res.status === 422 || res.status === 423 || res.status === 424;
	const { issues, ...withExtra } = body;
	const { host_id: hostId, action, ...plain } = withExtra;
	const rest = planRefusal ? plain : withExtra;
	if (
		planRefusal &&
		hostId !== undefined &&
		!(typeof hostId === 'string' && HOST_ID_RE.test(hostId))
	) {
		return { err: null };
	}
	if (
		planRefusal &&
		action !== undefined &&
		!(typeof action === 'string' && ACTION_REF_RE.test(action))
	) {
		return { err: null };
	}
	const extra = planRefusal
		? {
				...(typeof hostId === 'string' ? { hostId } : {}),
				...(typeof action === 'string' ? { action } : {})
			}
		: {};
	if ('issues' in body) {
		const parsed = toIssues(issues);
		return parsed ? { err: parseApiError(rest), issues: parsed, ...extra } : { err: null };
	}
	return { err: parseApiError(rest), ...extra };
}
