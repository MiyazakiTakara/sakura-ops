// Own-account calls: password change, password confirmation and the user's API tokens
// (operations changePassword, reauth, listTokens, createToken, revokeToken).
import { toSessionInfo, type SessionInfo } from './auth';
import { call, isRecord, type ApiResult, type Requester } from './client';

export const PASSWORD_PATH = '/api/v1/auth/password';
export const REAUTH_PATH = '/api/v1/auth/reauth';
export const TOKENS_PATH = '/api/v1/tokens';

export interface TokenMeta {
	id: string;
	name: string;
	permissions: string[];
	createdAt: string;
	expiresAt: string;
	lastUsedAt?: string;
	revokedAt?: string;
}

export interface CreatedToken {
	/** The raw token. Shown once; never keep it beyond the dialog that displays it. */
	token: string;
	metadata: TokenMeta;
}

export function toTokenMeta(v: unknown): TokenMeta | null {
	if (!isRecord(v)) return null;
	const { id, name, created_at, expires_at, last_used_at, revoked_at } = v;
	if (typeof id !== 'string' || typeof name !== 'string') return null;
	if (typeof created_at !== 'string' || typeof expires_at !== 'string') return null;
	if (!Array.isArray(v.permissions)) return null;
	return {
		id,
		name,
		permissions: v.permissions.filter((p): p is string => typeof p === 'string'),
		createdAt: created_at,
		expiresAt: expires_at,
		...(typeof last_used_at === 'string' ? { lastUsedAt: last_used_at } : {}),
		...(typeof revoked_at === 'string' ? { revokedAt: revoked_at } : {})
	};
}

export function toTokenList(v: unknown): TokenMeta[] | null {
	if (!isRecord(v) || !Array.isArray(v.items)) return null;
	const out: TokenMeta[] = [];
	for (const it of v.items) {
		const m = toTokenMeta(it);
		if (!m) return null;
		out.push(m);
	}
	return out;
}

export function toCreatedToken(v: unknown): CreatedToken | null {
	if (!isRecord(v) || typeof v.token !== 'string' || v.token === '') return null;
	const metadata = toTokenMeta(v.metadata);
	return metadata ? { token: v.token, metadata } : null;
}

/** On success the response is the NEW session: the caller must adopt it (new CSRF token). */
export function changePassword(
	r: Requester,
	currentPassword: string,
	newPassword: string
): Promise<ApiResult<SessionInfo>> {
	return call(r, 'POST', PASSWORD_PATH, {
		body: { current_password: currentPassword, new_password: newPassword },
		parse: toSessionInfo
	});
}

export function reauth(r: Requester, password: string): Promise<ApiResult<undefined>> {
	return call(r, 'POST', REAUTH_PATH, { body: { password } });
}

export function listTokens(r: Requester): Promise<ApiResult<TokenMeta[]>> {
	return call(r, 'GET', TOKENS_PATH, { parse: toTokenList });
}

export function createToken(
	r: Requester,
	input: { name: string; permissions: string[]; expiresInDays: number }
): Promise<ApiResult<CreatedToken>> {
	return call(r, 'POST', TOKENS_PATH, {
		body: {
			name: input.name,
			permissions: input.permissions,
			expires_in_days: input.expiresInDays
		},
		parse: toCreatedToken
	});
}

export function revokeToken(r: Requester, id: string): Promise<ApiResult<undefined>> {
	return call(r, 'DELETE', `${TOKENS_PATH}/${encodeURIComponent(id)}`);
}
