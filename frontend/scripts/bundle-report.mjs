// Measures the client bundle from the build output: raw and gzip bytes of what a first page load
// downloads (the static import graph of the app entry and of the route) versus what loads only on
// demand (dynamic imports: the terminal pane with xterm.js, the editor with CodeMirror).
// Usage: npm run build && node scripts/bundle-report.mjs
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';

const root = join(import.meta.dirname, '..', '.svelte-kit', 'output', 'client');
const manifest = JSON.parse(readFileSync(join(root, '.vite', 'manifest.json'), 'utf8'));

const size = (file) => {
	const buf = readFileSync(join(root, file));
	return { raw: buf.length, gzip: gzipSync(buf, { level: 9 }).length };
};

// Files reachable through static imports (and CSS) from the given manifest keys.
function staticGraph(keys) {
	const seen = new Set();
	const files = new Set();
	const visit = (k) => {
		if (seen.has(k) || !manifest[k]) return;
		seen.add(k);
		const c = manifest[k];
		files.add(c.file);
		for (const css of c.css ?? []) files.add(css);
		for (const i of c.imports ?? []) visit(i);
	};
	keys.forEach(visit);
	return files;
}

function total(files) {
	let raw = 0;
	let gzip = 0;
	for (const f of files) {
		const s = size(f);
		raw += s.raw;
		gzip += s.gzip;
	}
	return { raw, gzip };
}

const kb = (n) => `${(n / 1024).toFixed(1)} KB`;
const fmt = (t) => `${t.raw} B raw (${kb(t.raw)}), ${t.gzip} B gzip (${kb(t.gzip)})`;

const entries = Object.entries(manifest);
const keyOf = (re) => entries.filter(([k]) => re.test(k)).map(([k]) => k);
const base = keyOf(/client\/entry\.js$|client-optimized\/app\.js$/);
const nodeKeys = keyOf(/client-optimized\/nodes\/\d+\.js$/).sort(
	(a, b) => Number(a.match(/(\d+)\.js$/)[1]) - Number(b.match(/(\d+)\.js$/)[1])
);
const read = (files) => [...files].map((f) => readFileSync(join(root, f), 'utf8')).join('\n');
const flags = (files) => {
	const t = read(files);
	return `xterm=${/xterm-helper-textarea/.test(t)} codemirror=${/cm-editor|cm-content/.test(t)}`;
};

const baseFiles = staticGraph(base);
console.log('Always loaded (SvelteKit entry and app shell code):');
console.log(`  ${fmt(total(baseFiles))}; ${flags(baseFiles)}`);
console.log('First load of each route node = entry + the node and its static imports:');
const firstLoads = [];
for (const k of nodeKeys) {
	const files = staticGraph([...base, k]);
	firstLoads.push({ k, files });
	console.log(`  ${k.replace(/.*nodes\//, 'node ')}: ${fmt(total(files))}; ${flags(files)}`);
}
const shell = new Set(
	firstLoads.filter((n) => !/codemirror=true/.test(flags(n.files))).flatMap((n) => [...n.files])
);
console.log('Union of all route nodes without CodeMirror (the application, not the spike page):');
console.log(`  ${fmt(total(shell))}; ${flags(shell)}`);

// Dynamic imports that matter: what they add beyond the union above.
console.log('On demand (dynamic imports, bytes not already in the application first load):');
for (const [k, c] of entries) {
	if (!/(skr\/(TerminalPane|ScratchEditor)|tasks\/CodeEditor)\.svelte$/.test(k)) continue;
	const extra = new Set([...staticGraph([k])].filter((f) => !shell.has(f)));
	console.log(`  ${k}: ${fmt(total(extra))}; ${flags(extra)}`);
}
