// Task catalog, drafts and publishing calls (NEXT-014b operations listTasks, getTask,
// getTaskVersion, validateTask, listTaskDrafts, importTaskDraft, getTaskDraft, replaceTaskDraft,
// deleteTaskDraft, publishTaskDraft, copyTaskVersion, retireTask). The server authorises and
// validates everything; the narrowing here only makes sure a body that does not match the contract
// is never rendered. Nothing here runs a task: `availability` is a catalog fact.
import { call, isRecord, toIssues, type ApiResult, type Requester, type TaskIssue } from './client';

export type { TaskIssue };

export const TASK_RISKS = ['D0', 'D1', 'Z1', 'Z2'] as const;
export type TaskRisk = (typeof TASK_RISKS)[number];
export const TASK_SOURCES = ['builtin', 'custom'] as const;
export type TaskSource = (typeof TASK_SOURCES)[number];
export type TaskFormat = 'yaml' | 'json';
export const INPUT_TYPES = ['string', 'integer', 'boolean', 'string_list'] as const;
export type InputType = (typeof INPUT_TYPES)[number];

/** The source limit of the server (docs/dev/tasks.md), in bytes. */
export const MAX_SOURCE_BYTES = 65536;

export interface Availability {
	runnable: boolean;
	reason?: 'adapter_not_accepted';
	/** Present with the reason when the operator switched the simulator off (hub default, issue #105): not a missing adapter. */
	blocked_by?: 'simulator_disabled';
}

export type InputValue = string | number | boolean | string[];

export interface TaskInput {
	name: string;
	type: InputType;
	label: string;
	required: boolean;
	default?: InputValue;
	enum?: Array<string | number | boolean>;
}

export interface TaskStep {
	id: string;
	action: string;
	version: number;
	conditional: boolean;
}

export interface TaskDefinition {
	id: string;
	version: number;
	name: string;
	description?: string;
	digest: string;
	risk: TaskRisk;
	capabilities: string[];
	availability: Availability;
	inputs: TaskInput[];
	steps: TaskStep[];
	document: Record<string, unknown>;
}

export interface CatalogItem {
	slug: string;
	source: TaskSource;
	name: string;
	latestVersion: number;
	digest: string;
	risk: TaskRisk;
	availability: Availability;
	retired: boolean;
	publishedAt: string;
}

export interface CatalogPage {
	items: CatalogItem[];
	nextCursor?: string;
}

export interface VersionSummary {
	version: number;
	name: string;
	digest: string;
	risk: TaskRisk;
	capabilities: string[];
	availability: Availability;
	publishedAt: string;
}

export interface Task {
	slug: string;
	source: TaskSource;
	retired: boolean;
	retiredAt?: string;
	createdAt: string;
	versions: VersionSummary[];
}

export interface TaskVersion {
	slug: string;
	source: TaskSource;
	retired: boolean;
	publishedAt: string;
	definition: TaskDefinition;
}

export interface Validation {
	ok: boolean;
	issues: TaskIssue[];
	definition?: TaskDefinition;
}

export interface DraftSummary {
	id: string;
	format: TaskFormat;
	revision: number;
	slug: string;
	version: number;
	name: string;
	digest: string;
	createdAt: string;
	updatedAt: string;
}

export interface Draft extends DraftSummary {
	source: string;
	published: boolean;
	validation: Validation;
}

export interface CatalogQuery {
	limit?: number;
	cursor?: string;
	source?: TaskSource;
	risk?: TaskRisk;
	q?: string;
	includeRetired?: boolean;
}

function oneOf<T extends string>(list: readonly T[], v: unknown): v is T {
	return typeof v === 'string' && (list as readonly string[]).includes(v);
}
const str = (v: unknown): v is string => typeof v === 'string';
const int = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v !== '';

function toAvailability(v: unknown): Availability | null {
	if (!isRecord(v) || typeof v.runnable !== 'boolean') return null;
	if (v.reason !== undefined && v.reason !== 'adapter_not_accepted') return null;
	// A task that is not runnable always says why; "runnable" never carries a reason.
	if (!v.runnable && v.reason === undefined) return null;
	// blocked_by is only ever the simulator switch, only on a task that is not runnable; anything else is a malformed answer.
	if (v.blocked_by !== undefined && (v.blocked_by !== 'simulator_disabled' || v.runnable))
		return null;
	return {
		runnable: v.runnable,
		...(v.reason === undefined ? {} : { reason: v.reason as 'adapter_not_accepted' }),
		...(v.blocked_by === undefined ? {} : { blocked_by: 'simulator_disabled' as const })
	};
}

function isValue(v: unknown): v is InputValue {
	return str(v) || typeof v === 'boolean' || int(v) || (Array.isArray(v) && v.every((x) => str(x)));
}

function toInput(v: unknown): TaskInput | null {
	if (!isRecord(v)) return null;
	if (!nonEmpty(v.name) || !oneOf(INPUT_TYPES, v.type) || !str(v.label)) return null;
	if (typeof v.required !== 'boolean') return null;
	if (v.default !== undefined && !isValue(v.default)) return null;
	let en: TaskInput['enum'];
	if (v.enum !== undefined) {
		if (!Array.isArray(v.enum)) return null;
		if (!v.enum.every((x) => str(x) || int(x) || typeof x === 'boolean')) return null;
		en = v.enum as Array<string | number | boolean>;
	}
	return {
		name: v.name,
		type: v.type,
		label: v.label,
		required: v.required,
		...(v.default === undefined ? {} : { default: v.default }),
		...(en === undefined ? {} : { enum: en })
	};
}

function toStep(v: unknown): TaskStep | null {
	if (!isRecord(v)) return null;
	if (!nonEmpty(v.id) || !nonEmpty(v.action) || !int(v.version)) return null;
	if (typeof v.conditional !== 'boolean') return null;
	return { id: v.id, action: v.action, version: v.version, conditional: v.conditional };
}

function list<T>(v: unknown, f: (x: unknown) => T | null): T[] | null {
	if (!Array.isArray(v)) return null;
	const out: T[] = [];
	for (const it of v) {
		const x = f(it);
		if (x === null) return null;
		out.push(x);
	}
	return out;
}

const DIGEST = /^sha256:[0-9a-f]{64}$/;

export function toDefinition(v: unknown): TaskDefinition | null {
	if (!isRecord(v)) return null;
	if (!nonEmpty(v.id) || !int(v.version) || !str(v.name)) return null;
	if (!str(v.digest) || !DIGEST.test(v.digest) || !oneOf(TASK_RISKS, v.risk)) return null;
	if (!Array.isArray(v.capabilities) || !v.capabilities.every(str)) return null;
	const availability = toAvailability(v.availability);
	const inputs = list(v.inputs, toInput);
	const steps = list(v.steps, toStep);
	if (!availability || !inputs || !steps || !isRecord(v.document)) return null;
	if (v.description !== undefined && !str(v.description)) return null;
	return {
		id: v.id,
		version: v.version,
		name: v.name,
		digest: v.digest,
		risk: v.risk,
		capabilities: v.capabilities as string[],
		availability,
		inputs,
		steps,
		document: v.document,
		...(v.description === undefined ? {} : { description: v.description })
	};
}

export function toCatalogItem(v: unknown): CatalogItem | null {
	if (!isRecord(v)) return null;
	if (!nonEmpty(v.slug) || !oneOf(TASK_SOURCES, v.source) || !str(v.name)) return null;
	if (!int(v.latest_version) || !nonEmpty(v.digest) || !oneOf(TASK_RISKS, v.risk)) return null;
	const availability = toAvailability(v.availability);
	if (!availability || typeof v.retired !== 'boolean' || !str(v.published_at)) return null;
	return {
		slug: v.slug,
		source: v.source,
		name: v.name,
		latestVersion: v.latest_version,
		digest: v.digest,
		risk: v.risk,
		availability,
		retired: v.retired,
		publishedAt: v.published_at
	};
}

export function toCatalogPage(v: unknown): CatalogPage | null {
	if (!isRecord(v)) return null;
	const items = list(v.items, toCatalogItem);
	if (!items) return null;
	return {
		items,
		...(typeof v.next_cursor === 'string' && v.next_cursor !== ''
			? { nextCursor: v.next_cursor }
			: {})
	};
}

function toVersionSummary(v: unknown): VersionSummary | null {
	if (!isRecord(v)) return null;
	if (!int(v.version) || !str(v.name) || !nonEmpty(v.digest) || !oneOf(TASK_RISKS, v.risk)) {
		return null;
	}
	if (!Array.isArray(v.capabilities) || !v.capabilities.every(str)) return null;
	const availability = toAvailability(v.availability);
	if (!availability || !str(v.published_at)) return null;
	return {
		version: v.version,
		name: v.name,
		digest: v.digest,
		risk: v.risk,
		capabilities: v.capabilities as string[],
		availability,
		publishedAt: v.published_at
	};
}

export function toTask(v: unknown): Task | null {
	if (!isRecord(v)) return null;
	if (!nonEmpty(v.slug) || !oneOf(TASK_SOURCES, v.source) || typeof v.retired !== 'boolean') {
		return null;
	}
	if (!str(v.created_at)) return null;
	if (v.retired_at !== undefined && !str(v.retired_at)) return null;
	const versions = list(v.versions, toVersionSummary);
	if (!versions) return null;
	return {
		slug: v.slug,
		source: v.source,
		retired: v.retired,
		createdAt: v.created_at,
		versions,
		...(v.retired_at === undefined ? {} : { retiredAt: v.retired_at as string })
	};
}

export function toTaskVersion(v: unknown): TaskVersion | null {
	if (!isRecord(v)) return null;
	if (!nonEmpty(v.slug) || !oneOf(TASK_SOURCES, v.source) || typeof v.retired !== 'boolean') {
		return null;
	}
	if (!str(v.published_at)) return null;
	const definition = toDefinition(v.definition);
	if (!definition) return null;
	return {
		slug: v.slug,
		source: v.source,
		retired: v.retired,
		publishedAt: v.published_at,
		definition
	};
}

export function toValidation(v: unknown): Validation | null {
	if (!isRecord(v) || typeof v.ok !== 'boolean') return null;
	const issues = toIssues(v.issues);
	if (!issues) return null;
	if (v.definition === undefined) return { ok: v.ok, issues };
	const definition = toDefinition(v.definition);
	return definition ? { ok: v.ok, issues, definition } : null;
}

function toDraftSummary(v: unknown): DraftSummary | null {
	if (!isRecord(v)) return null;
	if (!nonEmpty(v.id) || !oneOf(['yaml', 'json'] as const, v.format) || !int(v.revision)) {
		return null;
	}
	if (!str(v.slug) || !int(v.version) || !str(v.name) || !str(v.digest)) return null;
	if (!str(v.created_at) || !str(v.updated_at)) return null;
	return {
		id: v.id,
		format: v.format,
		revision: v.revision,
		slug: v.slug,
		version: v.version,
		name: v.name,
		digest: v.digest,
		createdAt: v.created_at,
		updatedAt: v.updated_at
	};
}

export function toDraft(v: unknown): Draft | null {
	const s = toDraftSummary(v);
	if (!s || !isRecord(v)) return null;
	if (!str(v.source) || typeof v.published !== 'boolean') return null;
	const validation = toValidation(v.validation);
	return validation ? { ...s, source: v.source, published: v.published, validation } : null;
}

export function toDraftList(v: unknown): DraftSummary[] | null {
	return isRecord(v) ? list(v.items, toDraftSummary) : null;
}

const enc = encodeURIComponent;

export function listTasks(r: Requester, q: CatalogQuery = {}): Promise<ApiResult<CatalogPage>> {
	const p = new URLSearchParams({ limit: String(q.limit ?? 50) });
	if (q.cursor) p.set('cursor', q.cursor);
	if (q.source) p.set('source', q.source);
	if (q.risk) p.set('risk', q.risk);
	if (q.q) p.set('q', q.q);
	if (q.includeRetired) p.set('include_retired', 'true');
	return call(r, 'GET', `/api/v1/tasks?${p}`, { parse: toCatalogPage });
}

export function getTask(r: Requester, slug: string): Promise<ApiResult<Task>> {
	return call(r, 'GET', `/api/v1/tasks/${enc(slug)}`, { parse: toTask });
}

export function getTaskVersion(
	r: Requester,
	slug: string,
	version: number
): Promise<ApiResult<TaskVersion>> {
	return call(r, 'GET', `/api/v1/tasks/${enc(slug)}/versions/${version}`, {
		parse: toTaskVersion
	});
}

export function validateTask(
	r: Requester,
	format: TaskFormat,
	source: string,
	signal?: AbortSignal
): Promise<ApiResult<Validation>> {
	return call(r, 'POST', '/api/v1/tasks/validate', {
		body: { format, source },
		parse: toValidation,
		...(signal ? { signal } : {})
	});
}

export function listDrafts(r: Requester): Promise<ApiResult<DraftSummary[]>> {
	return call(r, 'GET', '/api/v1/task-drafts', { parse: toDraftList });
}

export function createDraft(
	r: Requester,
	format: TaskFormat,
	source: string
): Promise<ApiResult<Draft>> {
	return call(r, 'POST', '/api/v1/task-drafts', { body: { format, source }, parse: toDraft });
}

export function getDraft(r: Requester, id: string): Promise<ApiResult<Draft>> {
	return call(r, 'GET', `/api/v1/task-drafts/${enc(id)}`, { parse: toDraft });
}

export function replaceDraft(
	r: Requester,
	id: string,
	etag: string,
	format: TaskFormat,
	source: string
): Promise<ApiResult<Draft>> {
	return call(r, 'PUT', `/api/v1/task-drafts/${enc(id)}`, {
		body: { format, source },
		headers: { 'If-Match': etag },
		parse: toDraft
	});
}

export function deleteDraft(r: Requester, id: string): Promise<ApiResult<undefined>> {
	return call(r, 'DELETE', `/api/v1/task-drafts/${enc(id)}`);
}

export function publishDraft(
	r: Requester,
	id: string,
	etag: string
): Promise<ApiResult<TaskVersion>> {
	return call(r, 'POST', `/api/v1/task-drafts/${enc(id)}/publish`, {
		headers: { 'If-Match': etag },
		parse: toTaskVersion
	});
}

export function copyVersion(
	r: Requester,
	slug: string,
	version: number,
	newSlug: string
): Promise<ApiResult<Draft>> {
	return call(r, 'POST', `/api/v1/tasks/${enc(slug)}/versions/${version}/copy`, {
		body: { slug: newSlug },
		parse: toDraft
	});
}

export function retireTask(r: Requester, slug: string): Promise<ApiResult<Task>> {
	return call(r, 'POST', `/api/v1/tasks/${enc(slug)}/retire`, { parse: toTask });
}
