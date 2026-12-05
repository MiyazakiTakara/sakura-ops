// How the status and update observations of a host are shown (host card). A part the agent could not determine is shown as such
// ("nieobsługiwane" / "nieznane"), never as 0 and never as a green "all good".
import type { SystemStatus, UpdatesStatus } from '../api/hostStatus';
import { errorCodeLabel, formatUptime } from '../runs/results';

type Collected<T> = Extract<T, { collected: true }>;

export const UNSUPPORTED = 'nieobsługiwane na tym systemie';
export const UNKNOWN = 'nieznane';

const stateText = (state: 'ok' | 'unsupported' | 'unknown'): string =>
	state === 'unsupported' ? UNSUPPORTED : UNKNOWN;

export function servicesText(s: Collected<SystemStatus>): string {
	if (s.servicesState !== 'ok' || s.servicesRunningCount === undefined)
		return stateText(s.servicesState);
	return `${s.servicesRunningCount} działających`;
}

export function packagesText(s: Collected<SystemStatus>): string {
	const mgr = s.pkgManager === 'dpkg' ? 'dpkg' : s.pkgManager === 'rpm' ? 'rpm' : 'brak menedżera';
	if (s.packagesState !== 'ok' || s.packagesInstalledCount === undefined)
		return `${stateText(s.packagesState)} (${mgr})`;
	return `${s.packagesInstalledCount} (${mgr})`;
}

export function rebootText(s: Collected<SystemStatus>): string {
	switch (s.rebootState) {
		case 'required':
			return 'wymagany';
		case 'not_required':
			return 'niewymagany';
		default:
			return UNKNOWN;
	}
}

/** Cache age in the largest sensible unit: "5 min", "3 h", "2 d". */
export function ageText(seconds: number | undefined): string {
	if (seconds === undefined) return 'brak informacji';
	if (seconds < 60) return `${seconds} s`;
	if (seconds < 3600) return `${Math.floor(seconds / 60)} min`;
	if (seconds < 172800) return `${Math.floor(seconds / 3600)} h`;
	return formatUptime(seconds).split(' ').slice(0, 2).join(' ');
}

export function updatesText(u: Collected<UpdatesStatus>): string {
	if (u.updatesState !== 'ok' || u.upgradableCount === undefined) return UNKNOWN;
	return `${u.upgradableCount} do aktualizacji, w tym ${u.securityCount ?? 0} bezpieczeństwa`;
}

export function sourceText(u: Collected<UpdatesStatus>): string {
	return u.updatesSource === 'apt'
		? 'pamięć podręczna apt'
		: u.updatesSource === 'dnf'
			? 'pamięć podręczna dnf'
			: 'brak obsługiwanego menedżera pakietów';
}

export const reasonText = (o: { errorCode?: string }): string =>
	o.errorCode === undefined ? '' : `${errorCodeLabel(o.errorCode)} (${o.errorCode})`;

/** Profiles that predate the status tasks: linux-basic below version 3 does not pin them. */
export function needsLinuxBasicV3(profile: { slug: string; version: number } | undefined): boolean {
	return profile !== undefined && profile.slug === 'linux-basic' && profile.version < 3;
}
