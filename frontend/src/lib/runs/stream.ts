// Client of GET /api/v1/runs/{id}/events (Server-Sent Events), over fetch: EventSource cannot report a 401/404/429, cannot
// back off on its own terms and reconnects blindly. Same origin, cookie session, no token. The parser is bounded and ignores
// everything but `id`, `event` and `data` (comments are heartbeats).
import type { Requester } from '../api/client';
import { toCommand } from '../api/runs';
import { isRecord } from '../api/client';

export interface SseFrame {
	/** Revision of the event (a non-negative integer) or null when the frame had no usable id. */
	id: number | null;
	event: string;
	data: string;
}

const MAX_LINE = 64 * 1024;
const MAX_DATA = 256 * 1024;

/** Incremental parser of text/event-stream. Throws on a line or event beyond the bounds. */
export class SseParser {
	#buf = '';
	#id: number | null = null;
	#event = '';
	#data: string[] = [];
	#size = 0;
	/** True when the last chunk contained a comment line (a heartbeat). */
	heartbeat = false;

	push(chunk: string): SseFrame[] {
		this.heartbeat = false;
		this.#buf += chunk;
		const out: SseFrame[] = [];
		for (;;) {
			const m = /\r\n|\n|\r/.exec(this.#buf);
			if (!m) break;
			const line = this.#buf.slice(0, m.index);
			// A lone \r at the very end may be the first half of \r\n: wait for more.
			if (m[0] === '\r' && m.index + 1 === this.#buf.length) break;
			this.#buf = this.#buf.slice(m.index + m[0].length);
			const f = this.#line(line);
			if (f) out.push(f);
		}
		if (this.#buf.length > MAX_LINE) throw new Error('sse line too long');
		return out;
	}

	#line(line: string): SseFrame | null {
		if (line.length > MAX_LINE) throw new Error('sse line too long');
		if (line === '') {
			const had = this.#data.length > 0 || this.#event !== '';
			const f: SseFrame = {
				id: this.#id,
				event: this.#event || 'message',
				data: this.#data.join('\n')
			};
			this.#event = '';
			this.#data = [];
			this.#size = 0;
			return had ? f : null;
		}
		if (line.startsWith(':')) {
			this.heartbeat = true;
			return null;
		}
		const i = line.indexOf(':');
		const field = i < 0 ? line : line.slice(0, i);
		let value = i < 0 ? '' : line.slice(i + 1);
		if (value.startsWith(' ')) value = value.slice(1);
		switch (field) {
			case 'id':
				this.#id = /^[0-9]{1,15}$/.test(value) ? Number(value) : null;
				break;
			case 'event':
				this.#event = value;
				break;
			case 'data':
				this.#size += value.length;
				if (this.#size > MAX_DATA) throw new Error('sse event too large');
				this.#data.push(value);
				break;
		}
		return null;
	}
}

/** Typed live events. Anything that does not match the contract becomes `unknown` and is ignored by the reducer. */
export type LiveEvent =
	| { type: 'snapshot'; id: number | null; raw: unknown }
	| {
			type: 'run.status';
			id: number | null;
			state: string;
			startedAt?: string;
			finishedAt?: string;
			cancelRequestedAt?: string;
	  }
	| {
			type: 'host.status';
			id: number | null;
			hostId: string;
			state: string;
			reason?: string;
			currentStep: number;
			stepCount: number;
			startedAt?: string;
			finishedAt?: string;
	  }
	| {
			type: 'step.status';
			id: number | null;
			hostId: string;
			index: number;
			stepId: string;
			state: string;
			reason?: string;
			command?: ReturnType<typeof toCommand>;
	  }
	| { type: 'closed'; id: number | null; reason: string }
	| { type: 'end'; id: number | null }
	| { type: 'unknown'; id: number | null };

const opt = (v: unknown): string | undefined => (typeof v === 'string' && v !== '' ? v : undefined);

export function toLiveEvent(f: SseFrame): LiveEvent {
	let d: unknown;
	try {
		d = f.data === '' ? {} : JSON.parse(f.data);
	} catch {
		return { type: 'unknown', id: f.id };
	}
	if (!isRecord(d)) return { type: 'unknown', id: f.id };
	const id = f.id;
	switch (f.event) {
		case 'snapshot':
			return { type: 'snapshot', id, raw: d };
		case 'run.status':
			if (typeof d.state !== 'string') break;
			return {
				type: 'run.status',
				id,
				state: d.state,
				startedAt: opt(d.started_at),
				finishedAt: opt(d.finished_at),
				cancelRequestedAt: opt(d.cancel_requested_at)
			};
		case 'host.status':
			if (typeof d.host_id !== 'string' || typeof d.state !== 'string') break;
			if (!Number.isInteger(d.current_step) || !Number.isInteger(d.step_count)) break;
			return {
				type: 'host.status',
				id,
				hostId: d.host_id,
				state: d.state,
				reason: opt(d.reason),
				currentStep: d.current_step as number,
				stepCount: d.step_count as number,
				startedAt: opt(d.started_at),
				finishedAt: opt(d.finished_at)
			};
		case 'step.status': {
			if (
				typeof d.host_id !== 'string' ||
				typeof d.step_id !== 'string' ||
				typeof d.state !== 'string'
			)
				break;
			if (!Number.isInteger(d.index)) break;
			let command: ReturnType<typeof toCommand> | undefined;
			if (d.command !== undefined) {
				command = toCommand(d.command);
				if (!command) break;
			}
			return {
				type: 'step.status',
				id,
				hostId: d.host_id,
				index: d.index as number,
				stepId: d.step_id,
				state: d.state,
				reason: opt(d.reason),
				command
			};
		}
		case 'closed':
			return {
				type: 'closed',
				id,
				reason: typeof d.reason === 'string' ? d.reason : 'unavailable'
			};
		case 'end':
			return { type: 'end', id };
	}
	return { type: 'unknown', id };
}

export type StreamEnd =
	| { kind: 'ended' }
	| { kind: 'closed'; reason: string }
	| { kind: 'http'; status: number; retryAfterSec?: number }
	| { kind: 'dropped' }
	| { kind: 'aborted' };

/**
 * Reads one connection until it ends. Resolves with why it ended; never throws. `onFrame` is called for every event and
 * `onBeat` for every heartbeat comment (so the caller can tell a silent line from a quiet run).
 */
export async function readRunStream(
	r: Requester,
	runId: string,
	onEvent: (e: LiveEvent) => void,
	signal: AbortSignal,
	onBeat?: () => void
): Promise<StreamEnd> {
	let res: Response;
	try {
		res = await r.fetch(`/api/v1/runs/${encodeURIComponent(runId)}/events`, {
			method: 'GET',
			headers: { Accept: 'text/event-stream' },
			cache: 'no-store',
			signal
		});
	} catch {
		return signal.aborted ? { kind: 'aborted' } : { kind: 'dropped' };
	}
	if (!res.ok || !res.body) {
		const ra = Number(res.headers.get('Retry-After'));
		void res.body?.cancel().catch(() => undefined);
		return {
			kind: 'http',
			status: res.status,
			...(Number.isFinite(ra) && ra > 0 ? { retryAfterSec: ra } : {})
		};
	}
	const type = res.headers.get('Content-Type') ?? '';
	if (!type.startsWith('text/event-stream')) {
		void res.body.cancel().catch(() => undefined);
		return { kind: 'http', status: 0 };
	}
	const reader = res.body.getReader();
	const dec = new TextDecoder();
	const parser = new SseParser();
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) return { kind: 'dropped' };
			for (const f of parser.push(dec.decode(value, { stream: true }))) {
				const e = toLiveEvent(f);
				onEvent(e);
				if (e.type === 'end') return { kind: 'ended' };
				if (e.type === 'closed') return { kind: 'closed', reason: e.reason };
			}
			if (parser.heartbeat) onBeat?.();
		}
	} catch {
		return signal.aborted ? { kind: 'aborted' } : { kind: 'dropped' };
	} finally {
		void reader.cancel().catch(() => undefined);
	}
}
