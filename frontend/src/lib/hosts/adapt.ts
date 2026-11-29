// Bridges the typed call helper (ApiResult) to the page-state rules in api/resource.ts, so the host
// screens use the same loading/ok/stale/forbidden/refused/unreachable states as the other pages.
import type { ApiResult } from '../api/client';
import type { CallResult } from '../api/system';

export function toCallResult<T>(r: ApiResult<T>): CallResult<T> {
	if (r.ok) return { ok: true, data: r.data };
	if (r.code === 'unreachable' || r.code === 'bad_response' || r.code === 'cancelled') {
		return { ok: false, kind: 'unreachable', ...(r.status ? { status: r.status } : {}) };
	}
	return {
		ok: false,
		kind: 'api',
		status: r.status,
		error: { code: r.code, message: '', request_id: r.requestId ?? '' }
	};
}
