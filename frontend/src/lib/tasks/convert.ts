// Format conversion of a task document for the editor's format switch. Only a document the server
// has just accepted is converted: its canonical model (JSON values only: maps, lists, strings,
// integers, booleans, null) is re-written in the other format. Comments and key order of the
// author's text are not kept (YAML to JSON loses comments anyway); the result is validated again
// by the server like any other text, so a conversion bug could only produce a rejected draft.
import { prettyDocument } from './model';

function scalar(v: unknown): string {
	if (v === null) return 'null';
	if (typeof v === 'string') return JSON.stringify(v); // a JSON string is a valid YAML 1.2 scalar
	if (typeof v === 'number' || typeof v === 'boolean') return String(v);
	throw new Error('unsupported value');
}

function emit(v: unknown, indent: string): string[] {
	if (Array.isArray(v)) {
		if (v.length === 0) return ['[]'];
		const out: string[] = [];
		for (const item of v) {
			if (typeof item === 'object' && item !== null) {
				const inner = emit(item, indent + '  ');
				if (inner.length === 1 && (inner[0] === '[]' || inner[0] === '{}')) {
					out.push(`${indent}- ${inner[0]}`);
				} else {
					// "- " plus the first line of a nested block, the rest aligned under it
					out.push(`${indent}- ${(inner[0] as string).trimStart()}`, ...inner.slice(1));
				}
			} else out.push(`${indent}- ${scalar(item)}`);
		}
		return out;
	}
	if (typeof v === 'object' && v !== null) {
		const entries = Object.entries(v as Record<string, unknown>);
		if (entries.length === 0) return ['{}'];
		const out: string[] = [];
		for (const [k, val] of entries) {
			const key = JSON.stringify(k);
			if (typeof val === 'object' && val !== null) {
				const inner = emit(val, indent + '  ');
				if (inner.length === 1 && (inner[0] === '[]' || inner[0] === '{}')) {
					out.push(`${indent}${key}: ${inner[0]}`);
				} else {
					out.push(`${indent}${key}:`, ...inner);
				}
			} else out.push(`${indent}${key}: ${scalar(val)}`);
		}
		return out;
	}
	return [`${indent}${scalar(v)}`];
}

/** The document as block-style YAML (keys and strings double-quoted, so nothing is ambiguous). */
export function toYaml(doc: Record<string, unknown>): string {
	return emit(doc, '').join('\n') + '\n';
}

export function toJson(doc: Record<string, unknown>): string {
	return prettyDocument(doc) + '\n';
}

/** The text of a validated document in the requested format. */
export function convertDocument(doc: Record<string, unknown>, to: 'yaml' | 'json'): string {
	return to === 'json' ? toJson(doc) : toYaml(doc);
}
