// Agent identity calls (operations getHostAgent, revokeAgent, revokeAgentCertificate). The server authorises and validates everything
// (enrollment.manage globally, a fresh password confirmation, the host readable by the caller); the narrowing here only makes sure a
// body that does not match the contract is never rendered. Nothing here can issue or renew a certificate: that is the agent's own
// renewal over its mTLS session and the enrollment of a new key.
import { call, isRecord, type ApiResult, type Requester } from './client';

export const AGENT_REVOKE_REASONS = [
	'key_compromise',
	'host_compromise',
	'decommissioned',
	'replaced',
	'registered_in_error',
	'other'
] as const;
export type AgentRevokeReason = (typeof AGENT_REVOKE_REASONS)[number];

export interface AgentCertificate {
	issuerKeyId: string;
	serial: string;
	notBefore: string;
	notAfter: string;
	issuedAt: string;
	revokedAt?: string;
	revokedReason?: AgentRevokeReason;
}

export interface AgentConnection {
	status: 'online' | 'offline' | 'frozen';
	lastHeartbeatAt?: string;
	lastCloseReason?: string;
	/** Why the gateway last refused this agent's Hello, and when (renewal and certificate failures show up here). */
	lastRejectReason?: string;
	lastRejectAt?: string;
}

export interface AgentIdentity {
	agentId: string;
	hostId: string;
	state: 'active' | 'revoked';
	createdAt: string;
	revokedAt?: string;
	revokedReason?: AgentRevokeReason;
	certificates: AgentCertificate[];
	connection?: AgentConnection;
}

export interface HostAgent {
	hostId: string;
	/** Newest first. At most one is active. */
	identities: AgentIdentity[];
}

export interface RevokeResult {
	certificatesRevoked: number;
}

const oneOf = <T extends string>(list: readonly T[], v: unknown): v is T =>
	typeof v === 'string' && (list as readonly string[]).includes(v);
const str = (v: unknown): v is string => typeof v === 'string' && v !== '';

function toCertificate(v: unknown): AgentCertificate | null {
	if (!isRecord(v)) return null;
	const { issuer_key_id, serial, not_before, not_after, issued_at, revoked_at, revoked_reason } = v;
	if (
		!str(issuer_key_id) ||
		!str(serial) ||
		!str(not_before) ||
		!str(not_after) ||
		!str(issued_at)
	) {
		return null;
	}
	if (revoked_at !== undefined && revoked_at !== null && typeof revoked_at !== 'string')
		return null;
	if (
		revoked_reason !== undefined &&
		revoked_reason !== null &&
		!oneOf(AGENT_REVOKE_REASONS, revoked_reason)
	) {
		return null;
	}
	return {
		issuerKeyId: issuer_key_id,
		serial,
		notBefore: not_before,
		notAfter: not_after,
		issuedAt: issued_at,
		...(typeof revoked_at === 'string' ? { revokedAt: revoked_at } : {}),
		...(typeof revoked_reason === 'string' ? { revokedReason: revoked_reason } : {})
	};
}

function toConnection(v: unknown): AgentConnection | undefined {
	if (!isRecord(v) || !oneOf(['online', 'offline', 'frozen'] as const, v.status)) return undefined;
	return {
		status: v.status,
		...(typeof v.last_heartbeat_at === 'string' ? { lastHeartbeatAt: v.last_heartbeat_at } : {}),
		...(typeof v.last_close_reason === 'string' ? { lastCloseReason: v.last_close_reason } : {}),
		...(typeof v.last_reject_reason === 'string' ? { lastRejectReason: v.last_reject_reason } : {}),
		...(typeof v.last_reject_at === 'string' ? { lastRejectAt: v.last_reject_at } : {})
	};
}

function toIdentity(v: unknown): AgentIdentity | null {
	if (!isRecord(v) || !isRecord(v.identity) || !Array.isArray(v.certificates)) return null;
	const i = v.identity;
	if (!str(i.agent_id) || !str(i.host_id) || !oneOf(['active', 'revoked'] as const, i.state))
		return null;
	if (!str(i.created_at)) return null;
	const certs: AgentCertificate[] = [];
	for (const c of v.certificates) {
		const cert = toCertificate(c);
		if (!cert) return null;
		certs.push(cert);
	}
	const reason = oneOf(AGENT_REVOKE_REASONS, i.revoked_reason) ? i.revoked_reason : undefined;
	const connection = toConnection(v.connection);
	return {
		agentId: i.agent_id,
		hostId: i.host_id,
		state: i.state,
		createdAt: i.created_at,
		certificates: certs,
		...(typeof i.revoked_at === 'string' ? { revokedAt: i.revoked_at } : {}),
		...(reason ? { revokedReason: reason } : {}),
		...(connection ? { connection } : {})
	};
}

export function toHostAgent(v: unknown): HostAgent | null {
	if (!isRecord(v) || !str(v.host_id) || !Array.isArray(v.identities)) return null;
	const identities: AgentIdentity[] = [];
	for (const x of v.identities) {
		const i = toIdentity(x);
		if (!i) return null;
		identities.push(i);
	}
	return { hostId: v.host_id, identities };
}

const toRevoke = (v: unknown): RevokeResult | null =>
	isRecord(v) && typeof v.certificates_revoked === 'number' && v.certificates_revoked >= 0
		? { certificatesRevoked: v.certificates_revoked }
		: null;

const enc = encodeURIComponent;

export function getHostAgent(r: Requester, hostId: string): Promise<ApiResult<HostAgent>> {
	return call(r, 'GET', `/api/v1/hosts/${enc(hostId)}/agent`, { parse: toHostAgent });
}

/** De-enrol: the identity ends and every certificate of it is revoked. The host stays; a new invite re-enrols it with a new key. */
export function revokeAgent(
	r: Requester,
	agentId: string,
	reason: AgentRevokeReason
): Promise<ApiResult<RevokeResult>> {
	return call(r, 'POST', `/api/v1/agents/${enc(agentId)}/revoke`, {
		body: { reason },
		parse: toRevoke
	});
}

/** Revoke one certificate and the renewals made from it; the identity stays active. */
export function revokeAgentCertificate(
	r: Requester,
	agentId: string,
	serial: string,
	reason: AgentRevokeReason
): Promise<ApiResult<RevokeResult>> {
	return call(r, 'POST', `/api/v1/agents/${enc(agentId)}/certificates/${enc(serial)}/revoke`, {
		body: { reason },
		parse: toRevoke
	});
}
