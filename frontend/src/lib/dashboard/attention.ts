// "Wymaga uwagi": what needs an operator, derived ONLY from what the hub returned for this
// caller (hosts, agent identities and connections, enrollment invites, runs). Nothing is guessed:
// a source that was not readable produces no items and is reported as a source state by the
// store. The server authorises every read; this module never decides visibility.
//
// Resources (NEXT-030, merged) are a source: the last stored observation of an active host. A reading that was never collected
// produces no item (nothing is invented); an old reading is reported as old and its values are not judged.
import type { HostAgent } from '../api/agents';
import type { Enrollment } from '../api/enrollments';
import type { Host } from '../api/hosts';
import type { HostResources } from '../api/hostResources';
import type { Run } from '../api/runs';

export const ATTENTION_REASONS = [
	'frozen',
	'offline',
	'cert_expired',
	'cert_expiring',
	'no_certificate',
	'no_identity',
	'agent_rejected',
	'enrollment_waiting',
	'enrollment_approved',
	'awaiting_agent',
	'suspended',
	'disk_low',
	'resources_stale',
	'run_failed'
] as const;
export type AttentionReason = (typeof ATTENTION_REASONS)[number];

/** Reasons that belong to one host, so the host list can filter by them. */
export const HOST_REASONS_FOR_FILTER: readonly AttentionReason[] = ATTENTION_REASONS.filter(
	(r) => r !== 'run_failed'
);

export const REASON_LABEL: Record<AttentionReason, string> = {
	frozen: 'Agent zablokowany (duplikat połączenia)',
	offline: 'Brak połączenia z agentem',
	cert_expired: 'Certyfikat agenta wygasł',
	cert_expiring: 'Certyfikat agenta niedługo wygaśnie',
	no_certificate: 'Brak ważnego certyfikatu agenta',
	no_identity: 'Brak aktywnej tożsamości agenta',
	agent_rejected: 'Bramka odrzuciła agenta',
	enrollment_waiting: 'Zaproszenie czeka na zatwierdzenie',
	enrollment_approved: 'Zatwierdzone, agent jeszcze się nie połączył',
	awaiting_agent: 'Serwer czeka na agenta',
	suspended: 'Serwer wstrzymany',
	disk_low: 'Dysk prawie pełny',
	resources_stale: 'Odczyt zasobów jest nieaktualny',
	run_failed: 'Uruchomienie zakończone błędem'
};

export type Severity = 'critical' | 'warning' | 'info';
const RANK: Record<Severity, number> = { critical: 0, warning: 1, info: 2 };

export interface AttentionItem {
	id: string;
	reason: AttentionReason;
	severity: Severity;
	hostId?: string;
	hostAlias?: string;
	/** Short statement of fact; the label of the reason. */
	title: string;
	/** Fact read from the response, never an interpretation of the host's health. */
	detail?: string;
	/** The instant the statement refers to (a heartbeat, an expiry, a failure). */
	at?: string;
	/** What `at` is, for the sentence "<atLabel>: <time>". */
	atLabel?: string;
	href: string;
	linkLabel: string;
	/** Permission the link's target needs; the link is hidden without it (the server still decides). */
	needs?: string;
}

export interface AttentionInput {
	hosts: readonly Host[];
	/** Agent record per host id; a host missing here was not read (see the store's agent source). */
	agents: Readonly<Record<string, HostAgent | undefined>>;
	/** Resource observation per host id; a host missing here was not read or has no observation. Optional: absent means no source. */
	resources?: Readonly<Record<string, HostResources | undefined>>;
	/** Null: the invites could not be read (no permission or an error). */
	enrollments: readonly Enrollment[] | null;
	/** Null: the runs could not be read. */
	runs: readonly Run[] | null;
	now: number;
}

/** Remaining validity under which the half-life renewal has plainly not happened (docs/dev/cert-lifecycle.md: renewal from half of the life). */
export const CERT_WARN_FRACTION = 0.25;
export const CERT_CRITICAL_FRACTION = 0.1;
/** Disk use (percent of the fullest mount) from which the dashboard asks for attention, and from which it is urgent. */
export const DISK_WARN_PERCENT = 90;
export const DISK_CRITICAL_PERCENT = 95;
/** Failed runs older than this are history, not attention. */
export const RUN_WINDOW_MS = 24 * 3600 * 1000;
/** A gateway refusal older than the last heartbeat is history; a refusal within this window of "now" is shown. */
const REJECT_WINDOW_MS = 24 * 3600 * 1000;

const hostLink = (h: Host): string => `/servers/${encodeURIComponent(h.id)}`;
const ms = (iso: string | undefined): number => (iso === undefined ? NaN : Date.parse(iso));

function agentItems(h: Host, a: HostAgent | undefined, now: number): AttentionItem[] {
	const base = {
		hostId: h.id,
		hostAlias: h.alias,
		href: hostLink(h),
		linkLabel: 'Karta serwera'
	};
	if (!a) return [];
	const active = a.identities.find((i) => i.state === 'active');
	if (!active) {
		return [
			{
				...base,
				id: `${h.id}:no_identity`,
				reason: 'no_identity',
				severity: 'warning',
				title: REASON_LABEL.no_identity,
				detail:
					a.identities.length > 0
						? 'Ostatnia tożsamość agenta została unieważniona.'
						: 'Serwer nie ma żadnej tożsamości agenta.',
				...(a.identities[0]?.revokedAt
					? { at: a.identities[0].revokedAt, atLabel: 'Unieważniona' }
					: {})
			}
		];
	}
	const out: AttentionItem[] = [];
	const c = active.connection;
	if (c?.status === 'frozen') {
		out.push({
			...base,
			id: `${h.id}:frozen`,
			reason: 'frozen',
			severity: 'critical',
			title: REASON_LABEL.frozen,
			detail:
				'Nowe zadania nie są wysyłane, dopóki operator nie odblokuje agenta na karcie serwera.',
			...(c.lastHeartbeatAt ? { at: c.lastHeartbeatAt, atLabel: 'Ostatni heartbeat' } : {})
		});
	} else if (!c) {
		out.push({
			...base,
			id: `${h.id}:offline`,
			reason: 'offline',
			severity: 'warning',
			title: REASON_LABEL.offline,
			detail: 'Agent nigdy nie połączył się z bramką.',
			at: active.createdAt,
			atLabel: 'Tożsamość utworzona'
		});
	} else if (c.status === 'offline') {
		out.push({
			...base,
			id: `${h.id}:offline`,
			reason: 'offline',
			severity: 'warning',
			title: REASON_LABEL.offline,
			detail: c.lastCloseReason
				? `Powód zamknięcia ostatniego połączenia: ${c.lastCloseReason}.`
				: 'Brak otwartego połączenia. Brak heartbeatu nie dowodzi, że serwer jest wyłączony.',
			...(c.lastHeartbeatAt
				? { at: c.lastHeartbeatAt, atLabel: 'Ostatni heartbeat' }
				: { at: active.createdAt, atLabel: 'Tożsamość utworzona' })
		});
	}
	if (c?.lastRejectReason && c.lastRejectAt) {
		const rejected = ms(c.lastRejectAt);
		const beat = ms(c.lastHeartbeatAt);
		if (
			now - rejected < REJECT_WINDOW_MS &&
			(Number.isNaN(beat) || rejected > beat) &&
			c.status !== 'online'
		) {
			out.push({
				...base,
				id: `${h.id}:agent_rejected`,
				reason: 'agent_rejected',
				severity: 'warning',
				title: REASON_LABEL.agent_rejected,
				detail: `Powód: ${c.lastRejectReason}.`,
				at: c.lastRejectAt,
				atLabel: 'Odrzucono'
			});
		}
	}
	out.push(...certItems(h, active.certificates, now, base));
	return out;
}

function resourceItems(h: Host, r: HostResources | undefined): AttentionItem[] {
	if (!r || !r.collected) return [];
	const base = { hostId: h.id, hostAlias: h.alias, href: hostLink(h), linkLabel: 'Karta serwera' };
	if (r.stale) {
		return [
			{
				...base,
				id: `${h.id}:resources_stale`,
				reason: 'resources_stale',
				severity: 'info',
				title: REASON_LABEL.resources_stale,
				detail:
					'Wartości z ostatniego odczytu nie są oceniane; uruchom zadanie linux-resources, aby je odświeżyć.',
				at: r.receivedAt,
				atLabel: 'Ostatni odczyt'
			}
		];
	}
	const used = r.diskMaxUsedPercent;
	if (used === undefined || used < DISK_WARN_PERCENT) return [];
	return [
		{
			...base,
			id: `${h.id}:disk_low`,
			reason: 'disk_low',
			severity: used >= DISK_CRITICAL_PERCENT ? 'critical' : 'warning',
			title: REASON_LABEL.disk_low,
			detail: `Zajęte ${used}%${r.diskMaxUsedMount ? ` (${r.diskMaxUsedMount})` : ''} według ostatniego odczytu.`,
			at: r.receivedAt,
			atLabel: 'Odczytano'
		}
	];
}

function certItems(
	h: Host,
	certs: HostAgent['identities'][number]['certificates'],
	now: number,
	base: { hostId: string; hostAlias: string; href: string; linkLabel: string }
): AttentionItem[] {
	const live = certs.filter((c) => !c.revokedAt && !Number.isNaN(ms(c.notAfter)));
	const valid = live.filter((c) => ms(c.notAfter) > now);
	if (valid.length === 0) {
		const last = [...live].sort((x, y) => ms(y.notAfter) - ms(x.notAfter))[0];
		return [
			{
				...base,
				id: `${h.id}:${last ? 'cert_expired' : 'no_certificate'}`,
				reason: last ? 'cert_expired' : 'no_certificate',
				severity: 'critical',
				title: last ? REASON_LABEL.cert_expired : REASON_LABEL.no_certificate,
				detail: last
					? 'Agent nie połączy się, dopóki nie dostanie nowego certyfikatu (nowe zaproszenie).'
					: 'Wszystkie certyfikaty tej tożsamości są unieważnione albo jej nie wydano.',
				...(last ? { at: last.notAfter, atLabel: 'Wygasł' } : {})
			}
		];
	}
	const best = valid.reduce((x, y) => (ms(y.notAfter) > ms(x.notAfter) ? y : x));
	const life = ms(best.notAfter) - ms(best.notBefore);
	const left = ms(best.notAfter) - now;
	if (life > 0 && left < life * CERT_WARN_FRACTION) {
		return [
			{
				...base,
				id: `${h.id}:cert_expiring`,
				reason: 'cert_expiring',
				severity: left < life * CERT_CRITICAL_FRACTION ? 'critical' : 'warning',
				title: REASON_LABEL.cert_expiring,
				detail:
					'Odnowienie powinno nastąpić od połowy okresu ważności; nie nastąpiło, więc agent jest nieosiągalny albo odnowienie jest odrzucane.',
				at: best.notAfter,
				atLabel: 'Wygasa'
			}
		];
	}
	return [];
}

function hostItems(
	h: Host,
	input: AttentionInput,
	openInvite: Map<string, Enrollment>
): AttentionItem[] {
	if (h.state === 'retired') return [];
	const link = {
		hostId: h.id,
		hostAlias: h.alias,
		href: hostLink(h),
		linkLabel: 'Karta serwera'
	};
	if (h.state === 'suspended') {
		return [
			{
				...link,
				id: `${h.id}:suspended`,
				reason: 'suspended',
				severity: 'warning',
				title: REASON_LABEL.suspended,
				detail: h.stateReason ? `Powód: ${h.stateReason}.` : undefined,
				at: h.updatedAt,
				atLabel: 'Zmieniono',
				linkLabel: 'Wznów na karcie serwera',
				needs: 'enrollment.manage'
			}
		];
	}
	if (h.state === 'pending') {
		// An open invite has its own item below.
		if (openInvite.has(h.id)) return [];
		return [
			{
				...link,
				id: `${h.id}:awaiting_agent`,
				reason: 'awaiting_agent',
				severity: 'info',
				title: REASON_LABEL.awaiting_agent,
				detail:
					input.enrollments === null
						? 'Nie odczytano zaproszeń, więc nie wiadomo, czy jakieś jest otwarte.'
						: 'Brak otwartego zaproszenia.',
				at: h.createdAt,
				atLabel: 'Dodano',
				href: `/servers/add?host=${encodeURIComponent(h.id)}`,
				linkLabel: 'Zaproś agenta w kreatorze',
				needs: 'enrollment.manage'
			}
		];
	}
	return [
		...agentItems(h, input.agents[h.id], input.now),
		...resourceItems(h, input.resources?.[h.id])
	];
}

function inviteItem(e: Enrollment, h: Host): AttentionItem | null {
	const wizard = {
		hostId: h.id,
		hostAlias: h.alias,
		href: `/servers/add?host=${encodeURIComponent(h.id)}`,
		needs: 'enrollment.manage'
	};
	if (e.state === 'claimed' || e.state === 'pending_verification') {
		return {
			...wizard,
			id: `${e.id}:enrollment_waiting`,
			reason: 'enrollment_waiting',
			severity: 'warning',
			title: REASON_LABEL.enrollment_waiting,
			detail: 'Agent zgłosił klucz; operator musi porównać odcisk z konsolą serwera i zatwierdzić.',
			...(e.claimedAt ? { at: e.claimedAt, atLabel: 'Zgłoszono' } : {}),
			linkLabel: 'Zatwierdź w kreatorze'
		};
	}
	if (e.state === 'approved') {
		return {
			...wizard,
			id: `${e.id}:enrollment_approved`,
			reason: 'enrollment_approved',
			severity: 'info',
			title: REASON_LABEL.enrollment_approved,
			...(e.approvedAt ? { at: e.approvedAt, atLabel: 'Zatwierdzono' } : {}),
			linkLabel: 'Otwórz kreator'
		};
	}
	return null;
}

function runItems(runs: readonly Run[], now: number): AttentionItem[] {
	const out: AttentionItem[] = [];
	for (const r of runs) {
		if (r.state !== 'failed' && r.state !== 'partial') continue;
		const at = r.finishedAt ?? r.startedAt ?? r.createdAt;
		if (now - ms(at) > RUN_WINDOW_MS) continue;
		out.push({
			id: `${r.id}:run_failed`,
			reason: 'run_failed',
			severity: r.state === 'failed' ? 'warning' : 'info',
			title: REASON_LABEL.run_failed,
			detail:
				r.state === 'failed' ? 'Stan: nie powiodło się.' : 'Stan: część serwerów nie powiodła się.',
			at,
			atLabel: 'Zakończono',
			href: `/runs/${encodeURIComponent(r.id)}`,
			linkLabel: 'Szczegóły uruchomienia'
		});
	}
	return out;
}

/** The items, most severe first, then newest statement first within a severity. */
export function computeAttention(input: AttentionInput): AttentionItem[] {
	const byId = new Map(input.hosts.map((h) => [h.id, h]));
	// Newest invite per host that is still open (the list is newest first).
	const openInvite = new Map<string, Enrollment>();
	for (const e of input.enrollments ?? []) {
		if (openInvite.has(e.hostId)) continue;
		if (e.state === 'claimed' || e.state === 'pending_verification' || e.state === 'approved') {
			openInvite.set(e.hostId, e);
		}
	}
	const items: AttentionItem[] = [];
	for (const h of input.hosts) items.push(...hostItems(h, input, openInvite));
	for (const e of openInvite.values()) {
		const h = byId.get(e.hostId);
		const it = h && h.state !== 'retired' ? inviteItem(e, h) : null;
		if (it) items.push(it);
	}
	if (input.runs) items.push(...runItems(input.runs, input.now));
	return items.sort(
		(a, b) =>
			RANK[a.severity] - RANK[b.severity] ||
			(ms(b.at) || 0) - (ms(a.at) || 0) ||
			a.id.localeCompare(b.id)
	);
}

/** Host id -> reasons, for the "attention reason" filter of the host list. Run items have no host. */
export function reasonsByHost(items: readonly AttentionItem[]): Map<string, Set<AttentionReason>> {
	const m = new Map<string, Set<AttentionReason>>();
	for (const i of items) {
		if (!i.hostId) continue;
		const s = m.get(i.hostId) ?? new Set<AttentionReason>();
		s.add(i.reason);
		m.set(i.hostId, s);
	}
	return m;
}
