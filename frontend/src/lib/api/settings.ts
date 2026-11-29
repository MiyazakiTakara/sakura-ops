// Typed calls for the instance settings, the service status and the password confirmation
// (operations getSettings, patchSettings, getServiceStatus and reauth in
// api/openapi/sakuraops.v1.yaml). Every response is narrowed at runtime; a body that does not
// match the contract is treated as "unreachable", never displayed.
import { parseRetryAfter } from './auth';
import { readApiError, type FieldError } from './errors';
import type { components } from './schema';
import { getJson, type CallResult, type Fetcher } from './system';

export type InstanceSettings = components['schemas']['InstanceSettings'];
export type ServiceStatus = components['schemas']['ServiceStatus'];
export type PatchSettingsRequest = components['schemas']['PatchSettingsRequest'];

export const SETTINGS_PATH = '/api/v1/settings';
export const STATUS_PATH = '/api/v1/status';
export const REAUTH_PATH = '/api/v1/auth/reauth';

const WRITE_TIMEOUT_MS = 20_000;

function isRecord(v: unknown): v is Record<string, unknown> {
	return typeof v === 'object' && v !== null && !Array.isArray(v);
}
function onlyKeys(v: Record<string, unknown>, allowed: readonly string[]): boolean {
	return Object.keys(v).every((k) => allowed.includes(k));
}
function isTime(v: unknown): v is string {
	return typeof v === 'string' && !Number.isNaN(Date.parse(v));
}

export function isInstanceSettings(v: unknown): v is InstanceSettings {
	return (
		isRecord(v) &&
		onlyKeys(v, ['instance_name', 'timezone', 'public_url', 'revision', 'updated_at']) &&
		typeof v.instance_name === 'string' &&
		v.instance_name.length > 0 &&
		typeof v.timezone === 'string' &&
		v.timezone.length > 0 &&
		typeof v.public_url === 'string' &&
		typeof v.revision === 'number' &&
		Number.isInteger(v.revision) &&
		v.revision >= 1 &&
		isTime(v.updated_at)
	);
}

const DB_STATES = ['ready', 'not_configured', 'unavailable', 'schema_outdated', 'schema_ahead'];

export function isServiceStatus(v: unknown): v is ServiceStatus {
	if (!isRecord(v) || !onlyKeys(v, ['time', 'hub', 'database', 'auth']) || !isTime(v.time)) {
		return false;
	}
	const { hub, database, auth } = v;
	if (!isRecord(hub) || !onlyKeys(hub, ['version', 'commit', 'modified', 'go_version']))
		return false;
	if (typeof hub.version !== 'string' || hub.version === '') return false;
	for (const k of ['commit', 'go_version'] as const) {
		if (hub[k] !== undefined && typeof hub[k] !== 'string') return false;
	}
	if (hub.modified !== undefined && typeof hub.modified !== 'boolean') return false;
	if (!isRecord(database) || !onlyKeys(database, ['status', 'schema_version'])) return false;
	if (typeof database.status !== 'string' || !DB_STATES.includes(database.status)) return false;
	if (
		database.schema_version !== undefined &&
		!(typeof database.schema_version === 'number' && Number.isInteger(database.schema_version))
	) {
		return false;
	}
	return isRecord(auth) && onlyKeys(auth, ['configured']) && typeof auth.configured === 'boolean';
}

/** Both reads go through the shared authenticated client (AuthStore.fetch), never raw fetch. */
export function getSettings(fetcher: Fetcher): Promise<CallResult<InstanceSettings>> {
	return getJson(SETTINGS_PATH, isInstanceSettings, fetcher);
}

export function getServiceStatus(fetcher: Fetcher): Promise<CallResult<ServiceStatus>> {
	return getJson(STATUS_PATH, isServiceStatus, fetcher);
}

export type PatchResult =
	| { kind: 'ok'; settings: InstanceSettings }
	/** 403 reauth_required: confirm the password, then repeat. Nothing was written. */
	| { kind: 'reauth_required' }
	/** 409 settings_conflict: someone else changed the settings. Nothing was written. */
	| { kind: 'conflict' }
	/** 422: the server rejected the values. */
	| { kind: 'invalid'; fieldErrors: FieldError[]; requestId?: string }
	/** Any other 403 (forbidden, csrf_invalid, origin_forbidden). */
	| { kind: 'forbidden'; code: string; requestId?: string }
	/** 401: the session is gone (the shared client already moved the app to signed-out). */
	| { kind: 'signed_out' }
	| { kind: 'failed'; status?: number; code?: string; requestId?: string };

export async function patchSettings(
	fetcher: Fetcher,
	body: PatchSettingsRequest
): Promise<PatchResult> {
	let res: Response;
	try {
		res = await fetcher(SETTINGS_PATH, {
			method: 'PATCH',
			headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
			body: JSON.stringify(body),
			cache: 'no-store',
			signal: AbortSignal.timeout(WRITE_TIMEOUT_MS)
		});
	} catch {
		return { kind: 'failed' };
	}
	if (res.ok) {
		try {
			const v: unknown = await res.json();
			return isInstanceSettings(v)
				? { kind: 'ok', settings: v }
				: { kind: 'failed', status: res.status };
		} catch {
			return { kind: 'failed', status: res.status };
		}
	}
	if (res.status === 401) return { kind: 'signed_out' };
	const err = await readApiError(res);
	const requestId = err?.request_id || undefined;
	if (res.status === 403 && err?.code === 'reauth_required') return { kind: 'reauth_required' };
	if (res.status === 403) return { kind: 'forbidden', code: err?.code ?? 'forbidden', requestId };
	if (res.status === 409 && err?.code === 'settings_conflict') return { kind: 'conflict' };
	if (res.status === 422 && err?.field_errors) {
		return { kind: 'invalid', fieldErrors: err.field_errors, requestId };
	}
	return { kind: 'failed', status: res.status, code: err?.code, requestId };
}

export type ReauthResult =
	| { kind: 'ok' }
	| { kind: 'wrong_password' }
	| { kind: 'throttled'; retryAfterSec?: number }
	| { kind: 'signed_out' }
	| { kind: 'failed'; requestId?: string };

/** Confirms the password of the signed-in user on the current session (CSRF added by the client). */
export async function postReauth(fetcher: Fetcher, password: string): Promise<ReauthResult> {
	let res: Response;
	try {
		res = await fetcher(REAUTH_PATH, {
			method: 'POST',
			headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
			body: JSON.stringify({ password }),
			cache: 'no-store',
			signal: AbortSignal.timeout(WRITE_TIMEOUT_MS)
		});
	} catch {
		return { kind: 'failed' };
	}
	if (res.ok) return { kind: 'ok' };
	if (res.status === 401) return { kind: 'signed_out' };
	const retry = parseRetryAfter(res.headers.get('Retry-After'));
	const err = await readApiError(res);
	if (res.status === 403 && err?.code === 'reauth_failed') return { kind: 'wrong_password' };
	if (res.status === 429)
		return { kind: 'throttled', ...(retry === null ? {} : { retryAfterSec: retry }) };
	return { kind: 'failed', requestId: err?.request_id || undefined };
}
