// Runs after every e2e run (make e2e). The auth tests sign in with a random password that starts
// with a fixed marker (auth-server.mjs). CI uploads test-results/ and playwright-report/ from a
// public repository, so none of those files may contain it. On a hit the offending directory is
// deleted (so the artifact upload cannot publish it) and the exit code is 1. Prints file names
// only, never content.
import { readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

const MARKER = Buffer.from('sakuraops-e2e-secret-');
const frontend = resolve(import.meta.dirname, '..', '..');
const roots = ['test-results', 'playwright-report'].map((d) => join(frontend, d));

/** @param {string} dir @returns {string[]} */
function files(dir) {
	/** @type {string[]} */
	const out = [];
	let entries;
	try {
		entries = readdirSync(dir);
	} catch {
		return out; // directory does not exist: nothing was recorded
	}
	for (const e of entries) {
		const p = join(dir, e);
		if (statSync(p).isDirectory()) out.push(...files(p));
		else out.push(p);
	}
	return out;
}

let bad = false;
for (const root of roots) {
	const hits = files(root).filter((f) => readFileSync(f).includes(MARKER));
	if (hits.length > 0) {
		bad = true;
		console.error(`check-no-secrets: the e2e password appears in ${root}; deleted. Files:`);
		for (const h of hits) console.error(`  ${h}`);
		rmSync(root, { recursive: true, force: true });
	}
}
if (bad) process.exit(1);
console.error('check-no-secrets: no e2e password in test-results or playwright-report');
