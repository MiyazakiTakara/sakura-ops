// Batch results of one run over many hosts: counts per host state, the "only failed" filter and the retry offer. Pure
// presentation helpers; the server decides every retry and export (finished, read-only, permissions).
import {
	RETRYABLE_HOST_STATES,
	isFinishedRun,
	type HostRunState,
	type Run,
	type RunHost
} from '../api/runs';

export type HostFilter = 'all' | 'failed';

/** Host runs per state, in the order the summary shows them; states with no host are omitted. */
export function hostCounts(
	hosts: readonly RunHost[]
): Array<{ state: HostRunState; count: number }> {
	const order: HostRunState[] = [
		'succeeded',
		'failed',
		'unknown',
		'blocked',
		'running',
		'queued',
		'cancelled'
	];
	return order
		.map((state) => ({ state, count: hosts.filter((h) => h.state === state).length }))
		.filter((c) => c.count > 0);
}

/** Hosts that ended without a usable result (the ones a retry runs again). */
export const isProblemHost = (h: Pick<RunHost, 'state'>): boolean =>
	RETRYABLE_HOST_STATES.includes(h.state);

export function filterHosts(hosts: readonly RunHost[], f: HostFilter): RunHost[] {
	return f === 'failed' ? hosts.filter(isProblemHost) : [...hosts];
}

/** How many hosts a retry would run again; 0 means "do not offer it". The server still decides. */
export function retryOffer(run: Pick<Run, 'state' | 'hostRuns'>): number {
	if (!isFinishedRun(run.state)) return 0;
	return (run.hostRuns ?? []).filter(isProblemHost).length;
}
