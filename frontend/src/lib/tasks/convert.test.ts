import { describe, expect, it } from 'vitest';
import { convertDocument, toJson, toYaml } from './convert';

const doc = {
	apiVersion: 'sakuraops/v1',
	kind: 'Task',
	metadata: { id: 'my-task', version: 2, name: 'Zadanie "x"' },
	inputs: {
		scope: { type: 'string', label: 'Zakres', default: 'all', enum: ['all', 'security'] },
		on: { type: 'boolean', label: 'y', default: true }
	},
	steps: [
		{ id: 'a', action: 'linux.facts', version: 1, with: {} },
		{
			id: 'b',
			action: 'linux.updates.audit',
			version: 1,
			with: { scope: { input: 'scope' } },
			when: { left: { output: { step: 'a', field: 'n' } }, op: 'gt', right: 0 }
		}
	],
	empty: [],
	nothing: null
};

describe('convert', () => {
	it('writes block YAML with every key and string quoted, so nothing is ambiguous', () => {
		const y = toYaml(doc);
		expect(y).toContain('"apiVersion": "sakuraops/v1"\n');
		expect(y).toContain('  "name": "Zadanie \\"x\\""');
		expect(y).toContain('  "on":\n    "type": "boolean"');
		expect(y).toContain('"with": {}');
		expect(y).toContain('"empty": []');
		expect(y).toContain('"nothing": null');
		expect(y).toContain('  - "id": "a"\n    "action": "linux.facts"');
		expect(y).toContain('    "enum":\n      - "all"\n      - "security"');
		expect(y.endsWith('\n')).toBe(true);
	});

	it('YAML output is also valid JSON-in-YAML for scalars: a quoted y/on key stays a string', () => {
		expect(toYaml({ y: 'no', on: 1 })).toBe('"y": "no"\n"on": 1\n');
	});

	it('writes pretty JSON that parses back to the same model', () => {
		expect(JSON.parse(toJson(doc))).toEqual(doc);
		expect(convertDocument(doc, 'json')).toBe(toJson(doc));
		expect(convertDocument(doc, 'yaml')).toBe(toYaml(doc));
	});
});
