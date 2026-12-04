// The "Dodaj serwer" wizard as a pure function of SERVER state (NEXT-026). Nothing here reads local storage and nothing is remembered
// between visits except what the hub says: the host, the newest invite of that host and what the gateway recorded about its agent. A
// reload therefore resumes at the same stage. The one thing the hub cannot give back is the invite token (it keeps only its hash), so a
// stage that needs it says so instead of pretending.
import type { Enrollment, EnrollmentConfig, HostAgentState } from '../api/enrollments';
import type { Host } from '../api/hosts';

export type StageId = 'host' | 'invite' | 'command' | 'approve' | 'activate';
export const STAGES: readonly { id: StageId; label: string }[] = [
	{ id: 'host', label: 'Serwer' },
	{ id: 'invite', label: 'Zaproszenie' },
	{ id: 'command', label: 'Polecenie na serwerze' },
	{ id: 'approve', label: 'Zatwierdzenie klucza' },
	{ id: 'activate', label: 'Aktywacja' }
];

/** Why the invite stage is offered again after an earlier attempt. */
export type Ended =
	| { kind: 'expired'; claimed: boolean }
	| { kind: 'rejected' }
	/** The host is active but its agent identity was revoked. */
	| { kind: 'deenrolled' }
	| { kind: 'revoked'; reason?: string };

export type View =
	| { stage: 'host' }
	/** The host exists and may get an invite; `ended` says what happened to the previous one, if there was one. */
	| { stage: 'invite'; ended?: Ended }
	/** The host cannot be enrolled in its current state. */
	| { stage: 'blocked'; why: 'retired' | 'suspended' }
	| { stage: 'command'; invite: Enrollment }
	| { stage: 'approve'; invite: Enrollment }
	| { stage: 'activate'; invite?: Enrollment; active: boolean; online: boolean };

export interface Snapshot {
	host: Host | null;
	/** The newest invite of the host, if any. */
	invite: Enrollment | null;
	agent: HostAgentState | null;
}

export function deriveView(s: Snapshot): View {
	const { host, invite, agent } = s;
	if (!host) return { stage: 'host' };
	if (host.state === 'retired') return { stage: 'blocked', why: 'retired' };
	// Before the active and de-enrolled branches: a suspended host is never shown as active, whatever its invite or identity says.
	if (host.state === 'suspended') return { stage: 'blocked', why: 'suspended' };
	// An active host whose agent identity was revoked (de-enrolled) is NOT active in the wizard's sense: it is invited again. A newer invite
	// that is still in flight (issued, claimed, approved) is shown as such, never as "active".
	const deenrolled = host.state === 'active' && agent?.identityState === 'revoked';
	const inFlight =
		invite !== null &&
		(invite.state === 'issued' ||
			invite.state === 'claimed' ||
			invite.state === 'pending_verification' ||
			invite.state === 'approved');
	if (deenrolled && !inFlight) return { stage: 'invite', ended: { kind: 'deenrolled' } };
	if (!deenrolled && (host.state === 'active' || invite?.state === 'active')) {
		return {
			stage: 'activate',
			...(invite ? { invite } : {}),
			active: true,
			online: agent?.status === 'online'
		};
	}
	if (!invite) return { stage: 'invite' };
	switch (invite.state) {
		case 'issued':
			return { stage: 'command', invite };
		case 'claimed':
		case 'pending_verification':
			return { stage: 'approve', invite };
		case 'approved':
			return {
				stage: 'activate',
				invite,
				active: false,
				online: agent?.status === 'online' && agent.identityState !== 'revoked'
			};
		case 'expired':
			return { stage: 'invite', ended: { kind: 'expired', claimed: invite.attempt !== undefined } };
		case 'rejected':
			return { stage: 'invite', ended: { kind: 'rejected' } };
		case 'revoked':
			return {
				stage: 'invite',
				ended: { kind: 'revoked', ...(invite.closedReason ? { reason: invite.closedReason } : {}) }
			};
		default:
			return { stage: 'invite' };
	}
}

/** The index (0-based) of the stage in the stepper; a blocked host shows the invite step as the one that cannot proceed. */
export function stageIndex(v: View): number {
	const id: StageId = v.stage === 'blocked' ? 'invite' : v.stage;
	return STAGES.findIndex((s) => s.id === id);
}

/** Whether the view still changes without the operator doing anything (the hub or the host moves it), so it is polled. */
export function isLive(v: View): boolean {
	if (v.stage === 'command' || v.stage === 'approve') return true;
	if (v.stage === 'activate') return !v.active || !v.online;
	return false;
}

/** Delay before the next poll, in ms: 2 s, then 3, 5, 8, 13 and 15 s from there on (reset to the first after a change). */
const BACKOFF = [2000, 3000, 5000, 8000, 13000, 15000] as const;
export function pollDelay(unchangedPolls: number): number {
	const n = Number.isFinite(unchangedPolls) ? Math.max(0, Math.floor(unchangedPolls)) : 0;
	return BACKOFF[Math.min(n, BACKOFF.length - 1)] as number;
}

/** A stable text of what a poll saw, to tell "changed" from "same again" (it is compared, never shown). */
export function viewKey(v: View): string {
	switch (v.stage) {
		case 'command':
		case 'approve':
			return `${v.stage}:${v.invite.state}:${v.invite.mismatches}:${v.invite.attempt?.id ?? ''}`;
		case 'activate':
			return `activate:${v.invite?.state ?? ''}:${v.active}:${v.online}`;
		case 'invite':
			return `invite:${v.ended?.kind ?? ''}`;
		default:
			return v.stage;
	}
}

// ---- the fingerprint the operator types -------------------------------------------------------------------------------------

export type FingerprintCheck =
	{ ok: true; value: string } | { ok: false; code: 'empty' | 'shape'; message: string };

/**
 * What the operator typed or pasted from the HOST's console. Spaces, colons, dashes and the `SHA256:` prefix are tolerated (the agent prints
 * sixteen groups of four hex digits); anything that is not exactly 64 hex digits afterwards is refused here, before the server counts a
 * mismatch. The value sent is exactly what was typed (the server normalises it the same way and compares in constant time).
 */
export function checkFingerprint(raw: string): FingerprintCheck {
	const t = raw.trim();
	if (t === '')
		return {
			ok: false,
			code: 'empty',
			message: 'Wpisz odcisk klucza odczytany z konsoli serwera.'
		};
	const body = t.replace(/^sha256:/i, '').replace(/[\s:-]/g, '');
	if (!/^[0-9a-fA-F]{64}$/.test(body) || t.length > 160)
		return {
			ok: false,
			code: 'shape',
			message:
				'To nie wygląda jak odcisk klucza: oczekiwane jest 64 cyfry szesnastkowe (może być z „SHA256:” i grupami po cztery znaki). Nic nie wysłano.'
		};
	return { ok: true, value: t };
}

// ---- the command the operator runs on the host ----------------------------------------------------------------------------------

/** Where the operator puts the independently obtained files on the host (root-owned; docs/dev/enroll-script.md). */
export const HOST_PATHS = {
	script: '/root/sakuraops/sakuraops-enroll.sh',
	releaseDir: '/root/sakuraops/release',
	publicKey: '/root/sakuraops/release.pub',
	verifier: '/root/sakuraops/sakuraops-release',
	controllerCa: '/root/sakuraops/controller-ca.crt',
	gatewayCa: '/root/sakuraops/gateway-ca.crt',
	tokenFile: '/root/sakuraops/token'
} as const;

// The same shapes the installer applies to each option and the hub applies to the configuration: a value that fails here is NOT put in a
// command line, whatever the server said.
export const SHAPES = {
	controller: /^https:\/\/([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?$/,
	address: /^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}$/,
	serverName: /^[A-Za-z0-9.:-]{1,253}$/,
	hex64: /^[0-9a-f]{64}$/,
	releaseKey: /^rel-ed25519:[0-9a-f]{32}$/,
	version: /^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$/,
	keyId: /^ed25519:[0-9a-f]{32}$/,
	uuid: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
	invite: /^[A-Za-z0-9_-]{1,64}$/
} as const;

/** Plain words stay as they are; anything else (an IPv6 address has brackets that a shell would glob) is single-quoted. */
export function shellWord(v: string): string {
	if (/^[A-Za-z0-9._:/=@%+-]+$/.test(v)) return v;
	if (v.includes("'")) throw new Error('a value with a quote never reaches a command line');
	return `'${v}'`;
}

export interface HostCommands {
	/** `--check` first: read-only, changes nothing. Null while something it needs is missing: no half-filled line is ever offered. */
	check: string | null;
	/** The install and enrollment. The token is NOT in it: the script asks for it on the terminal. Null while something is missing. */
	install: string | null;
	/** What the check line lacks (a subset of `missing`). */
	missingForCheck: string[];
	/** What is missing for the install line, by the hub's vocabulary (plus `invite`); empty when it is complete. */
	missing: string[];
	/** Notes the operator should read next to the command (never an invented value). */
	notes: string[];
}

/**
 * Builds the two commands from the hub's configuration and the ids of this enrollment. A missing or malformed value makes the command
 * ABSENT and says which: the panel never fills in a default, a placeholder, or a value that fails the installer's own pattern. Release
 * key id and verifier pin are included only when configured (the installer then enforces them); without them the notes say that the
 * installer will only print what it found.
 */
export function buildCommands(
	cfg: EnrollmentConfig,
	hostId: string,
	inviteId: string
): HostCommands {
	const gaps: string[] = [];
	const gap = (name: string): void => void gaps.push(name);
	const ok = (v: string | undefined, re: RegExp): v is string => v !== undefined && re.test(v);
	const notes: string[] = [];
	// A value is quoted for the shell only after it passed its pattern; one that did not is already a gap and never reaches the line.
	const word = (v: string | undefined, re: RegExp): string => (ok(v, re) ? shellWord(v) : '');

	const common: string[] = [];
	if (!ok(cfg.minVersion, SHAPES.version)) gap('min_version');
	common.push(
		`--release-dir ${HOST_PATHS.releaseDir}`,
		`--public-key ${HOST_PATHS.publicKey}`,
		`--min-version ${cfg.minVersion ?? ''}`,
		`--verifier ${HOST_PATHS.verifier}`
	);
	if (ok(cfg.verifierSha256, SHAPES.hex64)) common.push(`--verifier-sha256 ${cfg.verifierSha256}`);
	else
		notes.push(
			'Hub nie ma skonfigurowanego skrótu SHA-256 weryfikatora: polecenie nie zawiera --verifier-sha256, więc instalator uzna weryfikator „tak jak podano” i tylko wypisze jego skrót.'
		);
	if (ok(cfg.releaseKeyId, SHAPES.releaseKey)) common.push(`--release-key-id ${cfg.releaseKeyId}`);
	else
		notes.push(
			'Hub nie ma skonfigurowanego identyfikatora klucza wydania: polecenie nie zawiera --release-key-id, więc instalator tylko wypisze, kluczem którego wydania zweryfikowano paczkę. Porównaj go z kopią właściciela wydania.'
		);
	if (!ok(cfg.controllerUrl, SHAPES.controller)) gap('controller_url');
	common.push(
		`--controller ${word(cfg.controllerUrl, SHAPES.controller)}`,
		`--controller-ca ${HOST_PATHS.controllerCa}`
	);
	const gapsForCheck = [...gaps];

	if (!SHAPES.uuid.test(hostId) || !SHAPES.invite.test(inviteId)) gap('invite');
	const keys = cfg.trustKeys.filter(
		(k) => SHAPES.keyId.test(k.keyId) && SHAPES.hex64.test(k.publicKey)
	);
	if (keys.length === 0 || keys.length !== cfg.trustKeys.length) gap('trust_keys');
	if (!ok(cfg.gatewayAddress, SHAPES.address)) gap('gateway_address');
	if (!ok(cfg.gatewayServerName, SHAPES.serverName)) gap('gateway_server_name');
	const install: string[] = [
		...common,
		`--host-id ${hostId}`,
		...keys.map((k) => `--trust-key ${k.keyId}=${k.publicKey}`),
		`--invite-id ${inviteId}`,
		`--gateway-address ${word(cfg.gatewayAddress, SHAPES.address)}`,
		`--gateway-server-name ${word(cfg.gatewayServerName, SHAPES.serverName)}`,
		`--gateway-ca ${HOST_PATHS.gatewayCa}`
	];

	const join = (head: string, args: string[]): string => [head, ...args].join(' \\\n  ');
	const missing = [...new Set(gaps)];
	const missingForCheck = [...new Set(gapsForCheck)];
	return {
		check:
			missingForCheck.length === 0 ? join(`sudo sh ${HOST_PATHS.script} --check`, common) : null,
		install: missing.length === 0 ? join(`sudo sh ${HOST_PATHS.script}`, install) : null,
		missingForCheck,
		missing,
		notes
	};
}

/** Operator wording of the hub's `missing` vocabulary. */
export const MISSING_LABEL: Record<string, string> = {
	controller_url: 'adres odbiorcy zgłoszeń (--controller)',
	gateway_address: 'adres bramy agentów (--gateway-address)',
	gateway_server_name: 'nazwa TLS bramy (--gateway-server-name)',
	trust_keys: 'klucze podpisu poleceń (--trust-key)',
	min_version: 'najniższa wersja wydania (--min-version)',
	invite: 'identyfikatory serwera i zaproszenia'
};
