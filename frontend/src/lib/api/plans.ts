// Plan calls (operations listPlans, createPlan, getPlan, checkPlan, cancelPlan). The server
// authorises and validates everything; the narrowing here only makes sure a body that does not
// match the contract is never rendered. A plan runs nothing: a run is a separate, explicit step.
import { call, isRecord, toIssues, type ApiResult, type Requester, type TaskIssue } from './client';

export const PLAN_STATUSES = ['ready', 'expired', 'cancelled'] as const;
export type PlanStatus = (typeof PLAN_STATUSES)[number];

export interface PlanTarget {
	hostId: string;
	env: 'lab' | 'prod';
	state: string;
	policyRev: number;
}

export interface Plan {
	id: string;
	status: PlanStatus;
	task: { id: string; version: number; digest: string };
	risk: string;
	inputs: Record<string, unknown>;
	createdBy: string;
	createdAt: string;
	expiresAt: string;
	cancelledAt?: string;
	digest: string;
	targets: PlanTarget[];
}

export interface PlanPage {
	items: Plan[];
	nextCursor?: string;
}

export interface PlanCheck {
	planId: string;
	planDigest: string;
	checkedAt: string;
	ok: boolean;
	reasons: string[];
	/** The operator switched the simulator off (issue #105): the reasons then hold action_unavailable, this says why. */
	blockedBy?: 'simulator_disabled';
	targets: Array<{ hostId: string; ok: boolean; reasons: string[] }>;
}

const str = (v: unknown): v is string => typeof v === 'string' && v !== '';
const int = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v);
const strs = (v: unknown): v is string[] =>
	Array.isArray(v) && v.every((x) => typeof x === 'string');

function toTarget(v: unknown): PlanTarget | null {
	if (!isRecord(v) || !str(v.host_id) || !str(v.state) || !int(v.policy_rev)) return null;
	if (v.env !== 'lab' && v.env !== 'prod') return null;
	return { hostId: v.host_id, env: v.env, state: v.state, policyRev: v.policy_rev };
}

export function toPlan(v: unknown): Plan | null {
	if (!isRecord(v) || !str(v.id) || !str(v.digest) || !str(v.risk)) return null;
	if (!(PLAN_STATUSES as readonly unknown[]).includes(v.status)) return null;
	if (!str(v.created_by) || !str(v.created_at) || !str(v.expires_at)) return null;
	if (!isRecord(v.task) || !str(v.task.id) || !int(v.task.version) || !str(v.task.digest))
		return null;
	if (!isRecord(v.inputs) || !Array.isArray(v.targets)) return null;
	const targets: PlanTarget[] = [];
	for (const t of v.targets) {
		const x = toTarget(t);
		if (!x) return null;
		targets.push(x);
	}
	return {
		id: v.id,
		status: v.status as PlanStatus,
		task: { id: v.task.id, version: v.task.version, digest: v.task.digest },
		risk: v.risk,
		inputs: v.inputs,
		createdBy: v.created_by,
		createdAt: v.created_at,
		expiresAt: v.expires_at,
		digest: v.digest,
		targets,
		...(typeof v.cancelled_at === 'string' ? { cancelledAt: v.cancelled_at } : {})
	};
}

export function toPlanPage(v: unknown): PlanPage | null {
	if (!isRecord(v) || !Array.isArray(v.items)) return null;
	const items: Plan[] = [];
	for (const it of v.items) {
		const p = toPlan(it);
		if (!p) return null;
		items.push(p);
	}
	return {
		items,
		...(typeof v.next_cursor === 'string' && v.next_cursor !== ''
			? { nextCursor: v.next_cursor }
			: {})
	};
}

export function toPlanCheck(v: unknown): PlanCheck | null {
	if (!isRecord(v) || !str(v.plan_id) || !str(v.plan_digest) || !str(v.checked_at)) return null;
	if (typeof v.ok !== 'boolean' || !strs(v.reasons) || !Array.isArray(v.targets)) return null;
	const targets: PlanCheck['targets'] = [];
	for (const t of v.targets) {
		if (!isRecord(t) || !str(t.host_id) || typeof t.ok !== 'boolean' || !strs(t.reasons))
			return null;
		targets.push({ hostId: t.host_id, ok: t.ok, reasons: t.reasons });
	}
	// blocked_by is only ever the simulator switch; anything else is a malformed answer.
	if (v.blocked_by !== undefined && v.blocked_by !== 'simulator_disabled') return null;
	return {
		planId: v.plan_id,
		planDigest: v.plan_digest,
		checkedAt: v.checked_at,
		ok: v.ok,
		reasons: v.reasons,
		...(v.blocked_by === 'simulator_disabled' ? { blockedBy: 'simulator_disabled' as const } : {}),
		targets
	};
}

const enc = encodeURIComponent;

export interface NewPlan {
	slug: string;
	version: number;
	hostIds: string[];
	inputs: Record<string, unknown>;
	ttlSeconds?: number;
}

export function createPlan(r: Requester, p: NewPlan): Promise<ApiResult<Plan>> {
	return call(r, 'POST', '/api/v1/plans', {
		body: {
			task_slug: p.slug,
			task_version: p.version,
			inputs: p.inputs,
			targets: { host_ids: p.hostIds },
			...(p.ttlSeconds === undefined ? {} : { ttl_seconds: p.ttlSeconds })
		},
		parse: toPlan
	});
}

export function getPlan(r: Requester, id: string): Promise<ApiResult<Plan>> {
	return call(r, 'GET', `/api/v1/plans/${enc(id)}`, { parse: toPlan });
}

export function listPlans(r: Requester, limit = 50, cursor?: string): Promise<ApiResult<PlanPage>> {
	const p = new URLSearchParams({ limit: String(limit) });
	if (cursor) p.set('cursor', cursor);
	return call(r, 'GET', `/api/v1/plans?${p}`, { parse: toPlanPage });
}

export function checkPlan(r: Requester, id: string): Promise<ApiResult<PlanCheck>> {
	return call(r, 'GET', `/api/v1/plans/${enc(id)}/check`, { parse: toPlanCheck });
}

export function cancelPlan(r: Requester, id: string): Promise<ApiResult<Plan>> {
	return call(r, 'POST', `/api/v1/plans/${enc(id)}/cancel`, { parse: toPlan });
}

export type { TaskIssue };
export { toIssues };
