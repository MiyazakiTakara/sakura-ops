// User, role and group administration calls (operations listUsers, createUser, updateUser,
// resetUserPassword, unlockUser, listGrants, grantRole, revokeGrant, listGroups). The server
// authorises every one of them; nothing here decides what is allowed.
import { call, isRecord, type ApiResult, type Requester } from './client';

export interface UserRow {
	id: string;
	username: string;
	disabled: boolean;
	mustChangePassword: boolean;
	createdAt: string;
}

export interface UserPage {
	items: UserRow[];
	nextCursor?: string;
}

export interface Grant {
	id: string;
	role: string;
	effect: 'allow' | 'deny';
	/** Empty for a global grant. */
	groupId: string;
}

export interface Group {
	id: string;
	name: string;
}

export function toUser(v: unknown): UserRow | null {
	if (!isRecord(v)) return null;
	const { id, username, disabled, created_at } = v;
	if (typeof id !== 'string' || typeof username !== 'string' || typeof disabled !== 'boolean')
		return null;
	if (typeof created_at !== 'string') return null;
	return {
		id,
		username,
		disabled,
		mustChangePassword: v.must_change_password === true,
		createdAt: created_at
	};
}

export function toUserPage(v: unknown): UserPage | null {
	if (!isRecord(v) || !Array.isArray(v.items)) return null;
	const items: UserRow[] = [];
	for (const it of v.items) {
		const u = toUser(it);
		if (!u) return null;
		items.push(u);
	}
	return {
		items,
		...(typeof v.next_cursor === 'string' && v.next_cursor !== ''
			? { nextCursor: v.next_cursor }
			: {})
	};
}

export function toGrant(v: unknown): Grant | null {
	if (!isRecord(v) || typeof v.id !== 'string' || typeof v.role !== 'string') return null;
	if (v.effect !== 'allow' && v.effect !== 'deny') return null;
	if (!isRecord(v.scope)) return null;
	if (v.scope.type === 'global') return { id: v.id, role: v.role, effect: v.effect, groupId: '' };
	if (v.scope.type === 'group' && typeof v.scope.group_id === 'string') {
		return { id: v.id, role: v.role, effect: v.effect, groupId: v.scope.group_id };
	}
	return null;
}

export function toGrantList(v: unknown): Grant[] | null {
	if (!isRecord(v) || !Array.isArray(v.items)) return null;
	const out: Grant[] = [];
	for (const it of v.items) {
		const g = toGrant(it);
		if (!g) return null;
		out.push(g);
	}
	return out;
}

export function toGroupPage(v: unknown): Group[] | null {
	if (!isRecord(v) || !Array.isArray(v.items)) return null;
	const out: Group[] = [];
	for (const it of v.items) {
		if (!isRecord(it) || typeof it.id !== 'string' || typeof it.name !== 'string') return null;
		out.push({ id: it.id, name: it.name });
	}
	return out;
}

const enc = encodeURIComponent;

export function listUsers(r: Requester, cursor?: string, limit = 25): Promise<ApiResult<UserPage>> {
	const q = new URLSearchParams({ limit: String(limit) });
	if (cursor) q.set('cursor', cursor);
	return call(r, 'GET', `/api/v1/users?${q}`, { parse: toUserPage });
}

export function createUser(
	r: Requester,
	input: { username: string; password: string; mustChangePassword: boolean }
): Promise<ApiResult<UserRow>> {
	return call(r, 'POST', '/api/v1/users', {
		body: {
			username: input.username,
			password: input.password,
			must_change_password: input.mustChangePassword
		},
		parse: toUser
	});
}

export function setDisabled(
	r: Requester,
	id: string,
	disabled: boolean
): Promise<ApiResult<UserRow>> {
	return call(r, 'PATCH', `/api/v1/users/${enc(id)}`, { body: { disabled }, parse: toUser });
}

export function resetPassword(
	r: Requester,
	id: string,
	input: { newPassword: string; mustChangePassword: boolean }
): Promise<ApiResult<UserRow>> {
	return call(r, 'POST', `/api/v1/users/${enc(id)}/password`, {
		body: { new_password: input.newPassword, must_change_password: input.mustChangePassword },
		parse: toUser
	});
}

export function unlockUser(r: Requester, id: string): Promise<ApiResult<undefined>> {
	return call(r, 'POST', `/api/v1/users/${enc(id)}/unlock`);
}

export function listGrants(r: Requester, id: string): Promise<ApiResult<Grant[]>> {
	return call(r, 'GET', `/api/v1/users/${enc(id)}/grants`, { parse: toGrantList });
}

export function grantRole(
	r: Requester,
	id: string,
	input: { role: string; effect: 'allow' | 'deny'; groupId: string }
): Promise<ApiResult<Grant>> {
	const scope = input.groupId ? { type: 'group', group_id: input.groupId } : { type: 'global' };
	return call(r, 'POST', `/api/v1/users/${enc(id)}/grants`, {
		body: { role: input.role, effect: input.effect, scope },
		parse: toGrant
	});
}

export function revokeGrant(
	r: Requester,
	userId: string,
	grantId: string
): Promise<ApiResult<undefined>> {
	return call(r, 'DELETE', `/api/v1/users/${enc(userId)}/grants/${enc(grantId)}`);
}

export function listGroups(r: Requester): Promise<ApiResult<Group[]>> {
	return call(r, 'GET', '/api/v1/groups?limit=200', { parse: toGroupPage });
}
