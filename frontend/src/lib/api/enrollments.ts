// Enrollment calls of the "Dodaj serwer" wizard (operations getEnrollmentConfig, listEnrollments, getEnrollment, createEnrollment,
// approveEnrollment, revokeEnrollment, getHostAgent). The server authorises and decides everything; the narrowing here only makes
// sure a body that does not match the contract is never rendered. The claimed key's fingerprint is never returned before approval
// (that is the point of the independent channel) and the token only in the create answer.
import { call, isRecord, type ApiResult, type Requester } from './client';

export const ENROLLMENT_STATES = [
	'issued',
	'claimed',
	'pending_verification',
	'approved',
	'active',
	'expired',
	'revoked',
	'rejected'
] as const;
export type EnrollmentState = (typeof ENROLLMENT_STATES)[number];

export const MISSING_VALUES = [
	'controller_url',
	'gateway_address',
	'gateway_server_name',
	'trust_keys',
	'min_version'
] as const;
export type MissingValue = (typeof MISSING_VALUES)[number];

export interface Attempt {
	id: string;
	sourceAddr?: string;
	expiresAt: string;
	/** Present only after approval, as a record. */
	keyFingerprint?: string;
	certificateSerial?: string;
}

export interface Enrollment {
	id: string;
	hostId: string;
	state: EnrollmentState;
	createdAt: string;
	expiresAt: string;
	claimedAt?: string;
	approvedAt?: string;
	activatedAt?: string;
	closedAt?: string;
	closedReason?: string;
	agentId?: string;
	mismatches: number;
	attempt?: Attempt;
}

export interface TrustKey {
	keyId: string;
	publicKey: string;
}

export interface EnrollmentConfig {
	controllerUrl?: string;
	controllerCaSha256?: string;
	gatewayAddress?: string;
	gatewayServerName?: string;
	gatewayCaSha256?: string;
	trustKeys: TrustKey[];
	releaseKeyId?: string;
	verifierSha256?: string;
	minVersion?: string;
	commandReady: boolean;
	missing: MissingValue[];
}

export type AgentStatus = 'online' | 'offline' | 'frozen';

export interface HostAgentState {
	hostId: string;
	/** The newest identity's gateway status; absent when no identity exists or the agent never reached the gateway. */
	status?: AgentStatus;
	agentVersion?: string;
	connectedAt?: string;
	hasIdentity: boolean;
	/** State of the identity the fields above describe: the ACTIVE one when there is one, otherwise the newest (then revoked). */
	identityState?: 'active' | 'revoked';
}

const str = (v: unknown): v is string => typeof v === 'string' && v !== '';
const opt = (v: unknown): string | undefined => (str(v) ? v : undefined);
const isState = (v: unknown): v is EnrollmentState =>
	typeof v === 'string' && (ENROLLMENT_STATES as readonly string[]).includes(v);

function toAttempt(v: unknown): Attempt | null | undefined {
	if (v === undefined) return undefined;
	if (!isRecord(v) || !str(v.id) || !str(v.expires_at)) return null;
	return {
		id: v.id,
		expiresAt: v.expires_at,
		...(opt(v.source_addr) ? { sourceAddr: opt(v.source_addr) } : {}),
		...(opt(v.key_fingerprint) ? { keyFingerprint: opt(v.key_fingerprint) } : {}),
		...(opt(v.certificate_serial) ? { certificateSerial: opt(v.certificate_serial) } : {})
	};
}

export function toEnrollment(v: unknown): Enrollment | null {
	if (!isRecord(v)) return null;
	if (!str(v.id) || !str(v.host_id) || !isState(v.state)) return null;
	if (!str(v.created_at) || !str(v.expires_at)) return null;
	const m = v.mismatches;
	if (typeof m !== 'number' || !Number.isInteger(m) || m < 0 || m > 3) return null;
	const attempt = toAttempt(v.attempt);
	if (attempt === null) return null;
	return {
		id: v.id,
		hostId: v.host_id,
		state: v.state,
		createdAt: v.created_at,
		expiresAt: v.expires_at,
		mismatches: m,
		...(opt(v.claimed_at) ? { claimedAt: opt(v.claimed_at) } : {}),
		...(opt(v.approved_at) ? { approvedAt: opt(v.approved_at) } : {}),
		...(opt(v.activated_at) ? { activatedAt: opt(v.activated_at) } : {}),
		...(opt(v.closed_at) ? { closedAt: opt(v.closed_at) } : {}),
		...(opt(v.closed_reason) ? { closedReason: opt(v.closed_reason) } : {}),
		...(opt(v.agent_id) ? { agentId: opt(v.agent_id) } : {}),
		...(attempt ? { attempt } : {})
	};
}

export function toEnrollmentPage(v: unknown): Enrollment[] | null {
	if (!isRecord(v) || !Array.isArray(v.items)) return null;
	const out: Enrollment[] = [];
	for (const it of v.items) {
		const e = toEnrollment(it);
		if (!e) return null;
		out.push(e);
	}
	return out;
}

const TOKEN = /^enr_[A-Za-z0-9_-]{43}$/;

export function toCreated(v: unknown): { enrollment: Enrollment; token: string } | null {
	if (!isRecord(v) || typeof v.token !== 'string' || !TOKEN.test(v.token)) return null;
	const e = toEnrollment(v.enrollment);
	return e ? { enrollment: e, token: v.token } : null;
}

export function toConfig(v: unknown): EnrollmentConfig | null {
	if (!isRecord(v) || typeof v.command_ready !== 'boolean' || !Array.isArray(v.missing))
		return null;
	const missing: MissingValue[] = [];
	for (const m of v.missing) {
		if (typeof m !== 'string' || !(MISSING_VALUES as readonly string[]).includes(m)) return null;
		missing.push(m as MissingValue);
	}
	const keys: TrustKey[] = [];
	if (v.trust_keys !== undefined) {
		if (!Array.isArray(v.trust_keys)) return null;
		for (const k of v.trust_keys) {
			if (!isRecord(k) || !str(k.key_id) || !str(k.public_key)) return null;
			keys.push({ keyId: k.key_id, publicKey: k.public_key });
		}
	}
	return {
		trustKeys: keys,
		commandReady: v.command_ready,
		missing,
		...(opt(v.controller_url) ? { controllerUrl: opt(v.controller_url) } : {}),
		...(opt(v.controller_ca_sha256) ? { controllerCaSha256: opt(v.controller_ca_sha256) } : {}),
		...(opt(v.gateway_address) ? { gatewayAddress: opt(v.gateway_address) } : {}),
		...(opt(v.gateway_server_name) ? { gatewayServerName: opt(v.gateway_server_name) } : {}),
		...(opt(v.gateway_ca_sha256) ? { gatewayCaSha256: opt(v.gateway_ca_sha256) } : {}),
		...(opt(v.release_key_id) ? { releaseKeyId: opt(v.release_key_id) } : {}),
		...(opt(v.verifier_sha256) ? { verifierSha256: opt(v.verifier_sha256) } : {}),
		...(opt(v.min_version) ? { minVersion: opt(v.min_version) } : {})
	};
}

export function toHostAgent(v: unknown): HostAgentState | null {
	if (!isRecord(v) || !str(v.host_id) || !Array.isArray(v.identities)) return null;
	// The active identity wins over the newest one: a revoked identity (de-enrolled agent) must not hide a live one, nor pass for one.
	const stateOf = (x: unknown): 'active' | 'revoked' | undefined => {
		if (!isRecord(x) || !isRecord(x.identity)) return undefined;
		const st = x.identity.state;
		return st === 'active' || st === 'revoked' ? st : undefined;
	};
	const chosen = v.identities.find((x) => stateOf(x) === 'active') ?? v.identities[0];
	if (chosen === undefined) return { hostId: v.host_id, hasIdentity: false };
	if (!isRecord(chosen)) return null;
	const identityState = stateOf(chosen);
	const base = {
		hostId: v.host_id,
		hasIdentity: true,
		...(identityState ? { identityState } : {})
	};
	const conn = chosen.connection;
	if (conn === undefined) return base;
	if (!isRecord(conn)) return null;
	const s = conn.status;
	if (s !== 'online' && s !== 'offline' && s !== 'frozen') return null;
	return {
		...base,
		status: s,
		...(opt(conn.agent_version) ? { agentVersion: opt(conn.agent_version) } : {}),
		...(opt(conn.connected_at) ? { connectedAt: opt(conn.connected_at) } : {})
	};
}

const enc = encodeURIComponent;

export function getEnrollmentConfig(r: Requester): Promise<ApiResult<EnrollmentConfig>> {
	return call(r, 'GET', '/api/v1/enrollment-config', { parse: toConfig });
}

/** Newest first. */
export function listHostEnrollments(
	r: Requester,
	hostId: string
): Promise<ApiResult<Enrollment[]>> {
	return call(r, 'GET', `/api/v1/enrollments?host_id=${enc(hostId)}&limit=5`, {
		parse: toEnrollmentPage
	});
}

/** The newest invites of every host the caller may read (needs enrollment.manage; the server answers 403 otherwise). */
export function listRecentEnrollments(r: Requester, limit = 100): Promise<ApiResult<Enrollment[]>> {
	return call(r, 'GET', `/api/v1/enrollments?limit=${limit}`, { parse: toEnrollmentPage });
}

export function getEnrollment(r: Requester, id: string): Promise<ApiResult<Enrollment>> {
	return call(r, 'GET', `/api/v1/enrollments/${enc(id)}`, { parse: toEnrollment });
}

export function createEnrollment(
	r: Requester,
	hostId: string,
	ttlSeconds: number
): Promise<ApiResult<{ enrollment: Enrollment; token: string }>> {
	return call(r, 'POST', '/api/v1/enrollments', {
		body: { host_id: hostId, ttl_seconds: ttlSeconds },
		parse: toCreated
	});
}

export function approveEnrollment(
	r: Requester,
	id: string,
	fingerprint: string
): Promise<ApiResult<Enrollment>> {
	return call(r, 'POST', `/api/v1/enrollments/${enc(id)}/approve`, {
		body: { fingerprint },
		parse: toEnrollment
	});
}

export function revokeEnrollment(
	r: Requester,
	id: string,
	reason: string
): Promise<ApiResult<Enrollment>> {
	return call(r, 'POST', `/api/v1/enrollments/${enc(id)}/revoke`, {
		body: { reason },
		parse: toEnrollment
	});
}

export function getHostAgent(r: Requester, hostId: string): Promise<ApiResult<HostAgentState>> {
	return call(r, 'GET', `/api/v1/hosts/${enc(hostId)}/agent`, { parse: toHostAgent });
}
