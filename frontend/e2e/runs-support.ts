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

/** Creates the agent identity of a host (the id a signed command names); the issuer is not involved. */
export async function agentIdentity(api: Admin, hostId: string): Promise<void> {
	await api.reauth();
	const r = await api.send('POST', `/api/v1/hosts/${hostId}/agent-identity`);
	if (r.status() !== 201) throw new Error(`create identity failed: ${r.status()}`);
}

/**
 * The state an accepted Hello leaves behind (issue #97): the connection row of the host's active agent identity with the
 * action set the agent reported (`id@version` strings) and a new epoch. No agent runs in e2e, so the owner of the throwaway
 * database writes what the gateway would; every guard of the schema stays enabled (the set changes only with an epoch increase).
 * Planning refuses a real action for a host whose agent reported nothing (`capability_unknown`).
 */
export function reportCapabilities(hostId: string, actions: string[]): void {
	if (
		!/^[0-9a-f-]{36}$/.test(hostId) ||
		!actions.every((a) => /^[a-z][a-z0-9_.]*@[1-9][0-9]*$/.test(a))
	) {
		throw new Error('reportCapabilities: unexpected argument');
	}
	const set = `ARRAY[${actions.map((a) => `'${a}'`).join(',')}]::text[]`;
	ownerSql(`
INSERT INTO sakuraops.agent_connections (agent_id, host_id)
  SELECT id, host_id FROM sakuraops.agent_identities WHERE host_id='${hostId}' AND state='active' ON CONFLICT (agent_id) DO NOTHING;
UPDATE sakuraops.agent_connections SET epoch = epoch + 1, action_capabilities = ${set}, capabilities_reported_at = now()
  WHERE agent_id = (SELECT id FROM sakuraops.agent_identities WHERE host_id='${hostId}' AND state='active');
`);
}

export interface ResultSeam {
	/** The action the command names (documentation only: the hub does not read it back). */
	action: string;
	/** The version the command names (default 1); the resources trigger accepts linux.resources@2 only. */
	actionVersion?: number;
	/** The `outputs` of the agent's result, as JSON. */
	outputs: Record<string, string | number | boolean>;
	/** Milliseconds between offering the command and its acknowledgement (what the hub measures). */
	ackMs?: number;
	/** Extra members of the stored result payload, e.g. a refusal by the gateway. */
	payload?: Record<string, unknown>;
	/** Final command status; `failed` with `reason` for a result the gateway did not believe. */
	status?: 'succeeded' | 'failed';
	reason?: string;
	/** Also record the host fact (what the gateway does for a complete linux.facts result). */
	fact?: {
		osId: string;
		osVersion: string;
		kernel: string;
		arch: string;
		uptime: number;
		bootId: string;
		receivedAgo?: string;
	};
	/**
	 * Also record the resource observation (what the gateway does for a succeeded linux.resources result). `values` are the table's
	 * columns (snake_case) and are quoted here; a column that is left out is NULL, as for a partial reading.
	 */
	resources?: {
		status: 'ok' | 'partial';
		errorCode?: string;
		values: Record<string, string | number>;
		receivedAgo?: string;
	};
}

/**
 * What the worker, the gateway and the agent would do for a one-step run whose first step is already `signing` (driveSigning):
 * the signed command is stored (the database's triggers check the envelope against the step, the host run, the fence and the plan,
 * exactly as for the real signer's), it is offered, acknowledged, started, the agent's result event is stored and the command, step,
 * host run and run finish. Only the owner of the throwaway database can write like this; every guard of the schema stays enabled.
 */
export function driveResult(runId: string, s: ResultSeam): void {
	const status = s.status ?? 'succeeded';
	const reason = s.reason ? `'${s.reason}'` : 'NULL';
	const payload = JSON.stringify({
		outcome: 'succeeded',
		effect: 'none',
		schema: 'sakuraops.agent.core-result/draft1',
		observed_at: '2026-03-04T05:06:07Z',
		code: '',
		outputs: s.outputs,
		...(s.payload ?? {})
	}).replace(/'/g, "''");
	const ack = s.ackMs ?? 25;
	const fact = s.fact
		? `INSERT INTO sakuraops.host_facts (host_id, command_id, os_id, os_version, kernel, arch, uptime_seconds, boot_id, observed_at, received_at)
   VALUES (hr.host_id, sr.command_id, '${s.fact.osId}', '${s.fact.osVersion}', '${s.fact.kernel}', '${s.fact.arch}', ${s.fact.uptime}, '${s.fact.bootId}',
           now() - interval '${s.fact.receivedAgo ?? '0 seconds'}', now() - interval '${s.fact.receivedAgo ?? '0 seconds'}');`
		: '';
	const rs = s.resources;
	const rcols = rs ? Object.keys(rs.values) : [];
	const rq = (v: string | number): string =>
		typeof v === 'number' ? String(v) : `'${v.replace(/'/g, "''")}'`;
	const resources = rs
		? `INSERT INTO sakuraops.host_resources (host_id, command_id, status, error_code, ${rcols.join(', ')}, observed_at, received_at)
   VALUES (hr.host_id, sr.command_id, '${rs.status}', ${rs.errorCode ? `'${rs.errorCode}'` : 'NULL'}, ${rcols.map((c) => rq((rs.values as Record<string, string | number>)[c] as string | number)).join(', ')},
           now() - interval '${rs.receivedAgo ?? '0 seconds'}', now() - interval '${rs.receivedAgo ?? '0 seconds'}');`
		: '';
	ownerSql(`
DO $do$
DECLARE
  hr record; sr record; aid uuid; pd text; env jsonb; exp timestamptz := date_trunc('second', now() + interval '5 minutes'); envb bytea;
BEGIN
  SELECT h.id AS id, h.host_id AS host_id, h.fence AS fence, r.plan_id AS plan_id INTO hr
    FROM sakuraops.host_runs h JOIN sakuraops.runs r ON r.id = h.run_id WHERE h.run_id = '${runId}';
  SELECT s.id AS id, s.step_id AS step_id, s.command_id AS command_id INTO sr
    FROM sakuraops.step_runs s WHERE s.host_run_id = hr.id AND s.state = 'signing' ORDER BY s.step_index LIMIT 1;
  SELECT id INTO aid FROM sakuraops.agent_identities WHERE host_id = hr.host_id LIMIT 1;
  SELECT digest INTO pd FROM sakuraops.plans WHERE id = hr.plan_id;
  env := jsonb_build_object('command_id', sr.command_id, 'plan_id', hr.plan_id, 'host_id', hr.host_id, 'agent_id', aid, 'step_id', sr.step_id,
    'key_id', 'ed25519:' || repeat('0', 32), 'plan_digest', pd, 'expires_at', to_char(exp AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'action_id', '${s.action}', 'action_version', ${s.actionVersion ?? 1}, 'timeout_seconds', 10);
  envb := convert_to(env::text, 'UTF8');
  INSERT INTO sakuraops.commands (command_id, step_run_id, host_run_id, plan_id, host_id, agent_id, fence, envelope, signature, key_id, envelope_digest, expires_at, created_at)
  VALUES (sr.command_id, sr.id, hr.id, hr.plan_id, hr.host_id, aid, hr.fence, envb, decode(repeat('00', 64), 'hex'), 'ed25519:' || repeat('0', 32),
          'sha256:' || encode(sha256(envb), 'hex'), exp, now());
  UPDATE sakuraops.step_runs SET state = 'ready', updated_at = now() WHERE id = sr.id;
  UPDATE sakuraops.commands SET status = 'offered', offer_epoch = 1, offer_attempts = 1, offered_at = now() - interval '${ack} milliseconds' WHERE command_id = sr.command_id;
  UPDATE sakuraops.commands SET status = 'acked', acked_at = now() WHERE command_id = sr.command_id;
  UPDATE sakuraops.commands SET status = 'running', started_at = now(), deadline_at = now() + interval '1 minute' WHERE command_id = sr.command_id;
  UPDATE sakuraops.step_runs SET state = 'running', updated_at = now() WHERE id = sr.id;
  INSERT INTO sakuraops.command_events (command_id, seq, kind, payload, received_at) VALUES (sr.command_id, 1, 'started', '{}'::jsonb, now());
  INSERT INTO sakuraops.command_events (command_id, seq, kind, payload, received_at) VALUES (sr.command_id, 2, 'result', '${payload}'::jsonb, now());
  UPDATE sakuraops.commands SET status = '${status}', reason = ${reason}, finished_at = now(), result_seq = 2 WHERE command_id = sr.command_id;
  ${fact}
  ${resources}
  UPDATE sakuraops.step_runs SET state = '${status}', reason = ${reason}, updated_at = now() WHERE id = sr.id;
  UPDATE sakuraops.host_runs SET state = '${status}', reason = ${reason}, finished_at = now(), lease_owner = NULL, lease_until = NULL WHERE id = hr.id;
  UPDATE sakuraops.runs SET state = '${status}', finished_at = now() WHERE id = '${runId}';
END $do$;`);
}
