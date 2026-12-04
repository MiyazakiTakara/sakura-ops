// Starts the REAL hub with login enabled against a throwaway PostgreSQL, for the browser tests
// in e2e/auth.spec.ts. Playwright runs it as a webServer (playwright.config.ts) and stops it
// with SIGTERM; everything it creates is removed on exit.
//
// Steps: PostgreSQL (docker, pinned digest; or a local cluster when SAKURAOPS_E2E_PG_BIN names a
// PostgreSQL bin directory) -> db/bootstrap/roles.sql -> sakuraops-migrate up -> first
// administrator "alice" through `sakuraops-server admin bootstrap -password-file` -> hub with
// -database-url-file, -public-origin and -insecure-dev-cookies on 127.0.0.1.
//
// All names and passwords are fictional and random per run. Secrets go through 0600 files and
// stdin, never argv, and are never printed. Credentials for the tests are written to
// bin/e2e-auth-<port>/ (mode 0700, git-ignored) and deleted on exit.
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const port = Number(process.env.SAKURAOPS_E2E_AUTH_PORT ?? '18182');
const pgBin = process.env.SAKURAOPS_E2E_PG_BIN ?? '';
const DB = 'sakuraops_e2e';
const ADMIN = 'alice';

if (!Number.isInteger(port) || port < 1024 || port > 65535) {
	fail(`SAKURAOPS_E2E_AUTH_PORT must be 1024-65535, got "${process.env.SAKURAOPS_E2E_AUTH_PORT}"`);
}

/** @param {number} n */
const hex = (n) => randomBytes(n).toString('hex');
const credDir = join(root, 'bin', `e2e-auth-${port}`);
const server = join(root, 'bin', 'sakuraops-server');
const migrate = join(root, 'bin', 'sakuraops-migrate');

/** @type {import('node:child_process').ChildProcess | null} */
let child = null;
let containerName = '';
let localPgData = '';
let localPgTmp = '';
let cleaned = false;

/** @param {string} msg @returns {never} */
function fail(msg) {
	console.error(`auth-server: ${msg}`);
	cleanup();
	process.exit(1);
}

/**
 * @param {string} cmd
 * @param {string[]} args
 * @param {import('node:child_process').SpawnSyncOptionsWithStringEncoding | Record<string, unknown>} [opts]
 */
function run(cmd, args, opts = {}) {
	const r = spawnSync(cmd, args, { encoding: 'utf8', ...opts });
	if (r.error || r.status !== 0) {
		const why = r.error
			? r.error.message
			: (r.stderr || '').trim().split('\n').slice(-5).join('\n');
		fail(`${cmd} ${args[0] ?? ''} failed: ${why}`);
	}
	return r.stdout ?? '';
}

function cleanup() {
	if (cleaned) return;
	cleaned = true;
	if (child && child.exitCode === null) child.kill('SIGTERM');
	if (containerName) spawnSync('docker', ['rm', '-f', containerName], { stdio: 'ignore' });
	if (localPgData) {
		spawnSync(join(pgBin, 'pg_ctl'), ['-D', localPgData, '-m', 'immediate', '-w', 'stop'], {
			stdio: 'ignore'
		});
	}
	if (localPgTmp) rmSync(localPgTmp, { recursive: true, force: true });
	rmSync(credDir, { recursive: true, force: true });
}

for (const sig of ['SIGTERM', 'SIGINT', 'SIGHUP']) {
	process.on(sig, () => {
		cleanup();
		process.exit(0);
	});
}
process.on('exit', cleanup);

/** @param {number} ms */
function sleepSync(ms) {
	Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

if (!existsSync(server))
	fail(`${server} is missing; run "make build" first (the first webServer does)`);

rmSync(credDir, { recursive: true, force: true });
mkdirSync(credDir, { recursive: true, mode: 0o700 });
const migPW = hex(16);
const appPW = hex(16);
const signerPW = hex(16);
const issuerPW = hex(16);
const gatewayPW = hex(16);
const workerPW = hex(16);
const enrollPW = hex(16);
const superPW = hex(16);
// The fixed prefix is a marker: e2e/support/check-no-secrets.mjs searches the reports for it,
// so any artifact that contains the whole password is caught without keeping the password.
const PASSWORD_MARKER = 'sakuraops-e2e-secret-';
const adminPW = PASSWORD_MARKER + randomBytes(18).toString('base64url');
/** @param {string} name @param {string} text */
const write = (name, text) => {
	const p = join(credDir, name);
	writeFileSync(p, text, { mode: 0o600 });
	return p;
};

// --- PostgreSQL ---------------------------------------------------------------------------
/** @type {[string, string[]]} */
let psqlArgs; // [command, args] prefix that runs psql as the superuser
let psqlEnv = process.env;
/** @type {string} */
let host; // URL authority part and query for the DSNs
let query = 'sslmode=disable';

if (pgBin) {
	localPgTmp = mkdtempSync(join(tmpdir(), 'sakuraops-e2e-pg-'));
	const sock = join(localPgTmp, 's');
	mkdirSync(sock, { mode: 0o700 });
	const data = join(localPgTmp, 'data');
	const pwfile = join(localPgTmp, 'superpw');
	writeFileSync(pwfile, superPW, { mode: 0o600 });
	run(join(pgBin, 'initdb'), [
		'-D',
		data,
		'-U',
		'postgres',
		'-E',
		'UTF8',
		'--auth-local=scram-sha-256',
		'--auth-host=reject',
		`--pwfile=${pwfile}`,
		'--no-sync'
	]);
	localPgData = data;
	run(join(pgBin, 'pg_ctl'), [
		'-D',
		data,
		'-w',
		'-l',
		join(localPgTmp, 'pg.log'),
		'-o',
		`-c listen_addresses='' -c unix_socket_directories='${sock}' -c fsync=off -c full_page_writes=off`,
		'start'
	]);
	psqlArgs = [
		join(pgBin, 'psql'),
		['-X', '-q', '-h', sock, '-U', 'postgres', '-v', 'ON_ERROR_STOP=1']
	];
	psqlEnv = { ...process.env, PGPASSWORD: superPW };
	host = '';
	query += `&host=${encodeURIComponent(sock)}`;
} else {
	if (spawnSync('docker', ['version'], { stdio: 'ignore' }).status !== 0) {
		fail(
			'no PostgreSQL available: install docker or set SAKURAOPS_E2E_PG_BIN to a PostgreSQL bin dir'
		);
	}
	const dockerfile = readFileSync(join(root, 'deployment/docker/postgres.Dockerfile'), 'utf8');
	const image = /^FROM\s+(postgres@sha256:[0-9a-f]{64})\s*$/m.exec(dockerfile)?.[1];
	if (!image) fail('no pinned postgres image in deployment/docker/postgres.Dockerfile');
	containerName = `sakuraops-e2e-${hex(4)}`;
	const envFile = write('pg.env', `POSTGRES_PASSWORD=${superPW}\n`);
	run('docker', [
		'run',
		'-d',
		'--rm',
		'--name',
		containerName,
		'--env-file',
		envFile,
		'-p',
		'127.0.0.1::5432',
		'--tmpfs',
		'/var/lib/postgresql:rw,size=512m',
		'--cap-drop',
		'ALL',
		'--cap-add',
		'CHOWN',
		'--cap-add',
		'DAC_OVERRIDE',
		'--cap-add',
		'FOWNER',
		'--cap-add',
		'SETGID',
		'--cap-add',
		'SETUID',
		'--security-opt',
		'no-new-privileges:true',
		image,
		'-c',
		'fsync=off',
		'-c',
		'full_page_writes=off'
	]);
	rmSync(envFile, { force: true });
	const mapped = run('docker', ['port', containerName, '5432/tcp']).trim().split('\n')[0] ?? '';
	host = mapped.slice(mapped.lastIndexOf(':') + 1);
	psqlArgs = [
		'docker',
		['exec', '-i', containerName, 'psql', '-X', '-q', '-U', 'postgres', '-v', 'ON_ERROR_STOP=1']
	];
	// The entrypoint runs a temporary socket-only server first; TCP answers only for the final one.
	let ready = false;
	for (let i = 0; i < 120 && !ready; i++) {
		ready =
			spawnSync(
				'docker',
				['exec', containerName, 'pg_isready', '-h', '127.0.0.1', '-U', 'postgres'],
				{
					stdio: 'ignore'
				}
			).status === 0;
		if (!ready) sleepSync(500);
	}
	if (!ready) fail('postgres container did not become ready');
}

/** @param {string} db @param {string} input */
const psql = (db, input) => run(psqlArgs[0], [...psqlArgs[1], '-d', db], { input, env: psqlEnv });
psql('postgres', `CREATE DATABASE ${DB};\n`);
const prelude = `\\set migrator_password '${migPW}'\n\\set app_password '${appPW}'\n\\set signer_password '${signerPW}'\n\\set issuer_password '${issuerPW}'\n\\set gateway_password '${gatewayPW}'\n\\set worker_password '${workerPW}'\n\\set enroll_password '${enrollPW}'\n`;
psql(DB, prelude + readFileSync(join(root, 'db/bootstrap/roles.sql'), 'utf8'));

// Test seam: how e2e specs reach the throwaway database as its owner (to simulate enrollment, i.e. make a host
// active, and to drive run states while no worker or agent runs). The file lives next to the admin password
// (0600 in the 0700, git-ignored credential directory, removed on exit); the cluster is disposable and local.
write(
	'sql-command.json',
	JSON.stringify({
		cmd: psqlArgs[0],
		args: [...psqlArgs[1], '-d', DB, '-At'],
		env: pgBin ? { PGPASSWORD: superPW } : {}
	})
);

/** @param {string} role @param {string} pw */
const dsn = (role, pw) =>
	`postgres://${role}:${pw}@${host ? '127.0.0.1:' + host : ''}/${DB}?${query}\n`;
const migUrl = write('migrator_url', dsn('sakuraops_migrator', migPW));
const appUrl = write('app_url', dsn('sakuraops_app', appPW));

// --- Schema, first administrator, hub -----------------------------------------------------
run('go', ['build', '-trimpath', '-o', migrate, './cmd/sakuraops-migrate'], {
	cwd: root,
	env: { ...process.env, CGO_ENABLED: '0' }
});
run(migrate, ['-database-url-file', migUrl, 'up']);

const pwFile = write('admin-password', adminPW);
run(server, [
	'admin',
	'bootstrap',
	'-database-url-file',
	appUrl,
	'-username',
	ADMIN,
	'-password-file',
	pwFile
]);
write('admin-username', ADMIN);

// The PUBLIC enrollment values of the "Dodaj serwer" wizard (NEXT-026): fictional hosts, a fictional command-signing key whose id is
// derived from it, and NO release key and NO verifier pin (the lab before the key ceremony: the wizard must say so, not invent one).
const signKey = '07'.repeat(32);
const signKeyId =
	'ed25519:' + createHash('sha256').update(Buffer.from(signKey, 'hex')).digest('hex').slice(0, 32);
const infoFile = write(
	'enrollment-info.json',
	JSON.stringify({
		controller_url: 'https://enroll.example.test:9444',
		controller_ca_sha256: 'a'.repeat(64),
		gateway_address: 'gw.example.test:8443',
		gateway_server_name: 'gw.example.test',
		gateway_ca_sha256: 'b'.repeat(64),
		trust_keys: [{ key_id: signKeyId, public_key: signKey }],
		min_version: '0.2.0'
	})
);

const origin = `http://127.0.0.1:${port}`;
child = spawn(
	server,
	[
		'-listen',
		`127.0.0.1:${port}`,
		'-database-url-file',
		appUrl,
		'-public-origin',
		origin,
		'-insecure-dev-cookies',
		// The specs publish and run a simulator task: the test hub opts in explicitly. The hub default is OFF (issue #105).
		'-simulator',
		'lab',
		'-enrollment-info-file',
		infoFile
	],
	{ stdio: ['ignore', 'ignore', 'inherit'] }
);
child.on('exit', (code, signal) => {
	console.error(`auth-server: hub exited (${signal ?? code})`);
	cleanup();
	process.exit(code ?? 1);
});
console.error(`auth-server: hub with login on ${origin}`);
