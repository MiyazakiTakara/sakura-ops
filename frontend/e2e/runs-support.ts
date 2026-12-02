// Shared setup of the run specs: a published simulator task, an ACTIVE lab host (enrollment is a later stage, so the
// owner of the throwaway database simulates it) and the state changes the worker would make (no worker runs in e2e).
import { randomBytes } from 'node:crypto';
import type { adminApi } from './helpers';
import { ownerSql } from './helpers';

type Admin = Awaited<ReturnType<typeof adminApi>>;
const rnd = () => randomBytes(4).toString('hex');

export function simulatorTask(id: string): string {
	return JSON.stringify({
		apiVersion: 'sakuraops/v1',
		kind: 'Task',
		metadata: { id, version: 1, name: 'E2E echo' },
		inputs: {
			message: { type: 'string', label: 'Wiadomość' },
			count: { type: 'integer', label: 'Liczba', default: 3 }
		},
		steps: [
			{
				id: 'one',
				action: 'sakura.simulator.echo',
				version: 1,
				with: { message: { input: 'message' } }
			}
		]
	});
}

export async function publish(api: Admin, id: string): Promise<void> {
	await api.reauth();
	const d = await api.send('POST', '/api/v1/task-drafts', {
		format: 'json',
		source: simulatorTask(id)
	});
	if (d.status() !== 201) throw new Error(`create draft failed: ${d.status()}`);
	const draftId = ((await d.json()) as { id: string }).id;
	const p = await api.send('POST', `/api/v1/task-drafts/${draftId}/publish`, undefined, {
		'If-Match': d.headers()['etag']!
	});
	if (p.status() !== 201) throw new Error(`publish failed: ${p.status()}`);
	await api.send('DELETE', `/api/v1/task-drafts/${draftId}`);
}

/** A lab host that is ACTIVE: enrollment is a later stage, so the owner of the throwaway database simulates it. */
export async function activeHost(
	api: Admin,
	group?: string,
	env = 'lab'
): Promise<{ id: string; alias: string }> {
	const alias = `lab-${rnd()}`;
	const r = await api.send('POST', '/api/v1/hosts', {
		alias,
		description: 'Fictional host',
		env,
		tags: []
	});
	if (r.status() !== 201) throw new Error(`create host failed: ${r.status()}`);
	const id = ((await r.json()) as { id: string }).id;
	ownerSql(`UPDATE sakuraops.hosts SET state='active', policy_rev=policy_rev+1 WHERE id='${id}';`);
	if (group) {
		await api.reauth();
		const j = await api.send('PUT', `/api/v1/hosts/${id}/groups/${group}`);
		if (j.status() !== 200) throw new Error(`join group failed: ${j.status()}`);
	}
	return { id, alias };
}

export async function group(api: Admin, name: string): Promise<string> {
	await api.reauth();
	const r = await api.send('POST', '/api/v1/groups', { name });
	if (r.status() !== 201) throw new Error(`create group failed: ${r.status()}`);
	return ((await r.json()) as { id: string }).id;
}

export const idFrom = (url: string): string => /([0-9a-f-]{36})$/.exec(url)![1]!;

/** What the worker would do: start the run, claim the host, reserve a command (signing). */
export function driveSigning(runId: string): void {
	ownerSql(`
UPDATE sakuraops.runs SET state='running', started_at=now() WHERE id='${runId}';
UPDATE sakuraops.host_runs SET state='running', started_at=now(), fence=fence+1, lease_owner='e2e', lease_until=now()+interval '1 hour' WHERE run_id='${runId}';
UPDATE sakuraops.step_runs SET state='signing', command_id=gen_random_uuid(), updated_at=now() WHERE host_run_id IN (SELECT id FROM sakuraops.host_runs WHERE run_id='${runId}');`);
}

/** The run ends because the signer is unavailable (a reason the UI must word in Polish). */
export function driveFailed(runId: string): void {
	ownerSql(`
UPDATE sakuraops.step_runs SET state='failed', reason='signer_unavailable', updated_at=now() WHERE host_run_id IN (SELECT id FROM sakuraops.host_runs WHERE run_id='${runId}');
UPDATE sakuraops.host_runs SET state='failed', reason='signer_unavailable', finished_at=now(), lease_owner=NULL, lease_until=NULL WHERE run_id='${runId}';
UPDATE sakuraops.runs SET state='failed', finished_at=now() WHERE id='${runId}';`);
}

/** What the worker does for a queued run whose cancel was requested: host runs and steps end `cancelled`, the run is settled. */
export function driveCancelled(runId: string): void {
	ownerSql(`
UPDATE sakuraops.step_runs SET state='cancelled', reason='host_run_cancelled', updated_at=now() WHERE host_run_id IN (SELECT id FROM sakuraops.host_runs WHERE run_id='${runId}');
UPDATE sakuraops.host_runs SET state='cancelled', finished_at=now() WHERE run_id='${runId}';
UPDATE sakuraops.runs SET state='cancelled', finished_at=now() WHERE id='${runId}';`);
}
