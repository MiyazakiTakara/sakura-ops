// How the resource observation of a host is shown (host card and skr). Values come from the agent through the hub, which checked them
// against the action's contract and the table's constraints; a value the agent could not read is absent and is shown as "brak odczytu",
// never as 0.
import type { HostResources, ObservedResources } from '../api/hostResources';
import { formatDate } from '../account/format';
import {
	errorCodeLabel,
	formatBytes as sharedBytes,
	formatLoad as sharedLoad,
	formatUptime
} from '../runs/results';

export const MISSING = 'brak odczytu';

/** The four states of the card besides loading, error and forbidden, which the shared resource states cover. */
export type ObservationState = 'none' | 'fresh' | 'stale';

export function observationState(r: HostResources): ObservationState {
	if (!r.collected) return 'none';
	return r.stale ? 'stale' : 'fresh';
}

export const isPartial = (r: HostResources): boolean => r.collected && r.status === 'partial';

/** A value the agent did not read is shown as MISSING; formatting is shared with the run screen. */
export const formatBytes = (n: number | undefined): string =>
	n === undefined ? MISSING : sharedBytes(n);
export const formatLoad = (milli: number | undefined): string =>
	milli === undefined ? MISSING : sharedLoad(milli);

export const formatPercent = (p: number | undefined): string =>
	p === undefined ? MISSING : `${p}%`;

/** Memory in use is total minus available (what the kernel can still hand out), only when both were read. */
export function memoryUsed(r: ObservedResources): string {
	if (r.memTotalBytes === undefined || r.memAvailableBytes === undefined) return MISSING;
	return `${formatBytes(r.memTotalBytes - r.memAvailableBytes)} z ${formatBytes(r.memTotalBytes)}`;
}

export function swapUsed(r: ObservedResources): string {
	if (r.swapTotalBytes === undefined || r.swapUsedBytes === undefined) return MISSING;
	if (r.swapTotalBytes === 0) return 'brak swapu';
	return `${formatBytes(r.swapUsedBytes)} z ${formatBytes(r.swapTotalBytes)}`;
}

export function loadText(r: ObservedResources): string {
	if (r.load1Milli === undefined || r.load5Milli === undefined || r.load15Milli === undefined)
		return MISSING;
	return `${formatLoad(r.load1Milli)} / ${formatLoad(r.load5Milli)} / ${formatLoad(r.load15Milli)}`;
}

export function diskText(r: ObservedResources): string {
	if (r.diskMaxUsedPercent === undefined || r.diskMaxUsedMount === undefined) return MISSING;
	const n =
		r.diskMountsCount === undefined ? '' : `, sprawdzono systemów plików: ${r.diskMountsCount}`;
	return `${r.diskMaxUsedPercent}% (${r.diskMaxUsedMount})${n}`;
}

export const uptimeText = (r: ObservedResources): string =>
	r.uptimeSeconds === undefined ? MISSING : formatUptime(r.uptimeSeconds);

/** Why the reading is partial, in Polish, with the stable code in brackets. */
export const partialReason = (r: ObservedResources): string =>
	r.errorCode === undefined ? '' : `${errorCodeLabel(r.errorCode)} (${r.errorCode})`;

/** "60 min" / "2 h": the age after which the observation is stale. */
export function ttlText(seconds: number): string {
	return seconds % 3600 === 0 ? `${seconds / 3600} h` : `${Math.round(seconds / 60)} min`;
}

/** The two times of the reading, always shown together: the agent's clock and the hub's clock. */
export const timesText = (r: ObservedResources): { observed: string; received: string } => ({
	observed: formatDate(r.observedAt),
	received: formatDate(r.receivedAt)
});

/**
 * The built-in profile `linux-basic` pins `linux-resources` from its version 2; a host still pinned to an older version of it (every host
 * created before NEXT-030) cannot plan the task, so "run the task" would be a dead end. Only this known case is recognised: for any other
 * profile the pinned tasks are not known to this card, and nothing is claimed.
 */
export function needsLinuxBasicV2(profile: { slug: string; version: number } | undefined): boolean {
	return profile !== undefined && profile.slug === 'linux-basic' && profile.version < 2;
}
