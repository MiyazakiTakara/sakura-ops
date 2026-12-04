import { describe, expect, it } from 'vitest';
import type { ApiFailure } from '../api/client';
import type { EnrollmentConfig } from '../api/enrollments';
import {
	approveMessage,
	BLOCKED,
	endedMessage,
	inviteMessage,
	loadMessage,
	releaseGuide,
	revokeMessage
} from './messages';

const fail = (code: string, status = 409): ApiFailure => ({
	ok: false,
	status,
	code,
	fieldErrors: []
});
const cfg = (more: Partial<EnrollmentConfig> = {}): EnrollmentConfig => ({
	trustKeys: [],
	commandReady: false,
	missing: [],
	minVersion: '0.2.0',
	...more
});

describe('endedMessage', () => {
	it('says what happened and what to do for each end', () => {
		expect(endedMessage({ kind: 'expired', claimed: false })).toMatch(
			/wygasło, zanim serwer go użył/
		);
		expect(endedMessage({ kind: 'expired', claimed: true })).toMatch(/30 minut/);
		expect(endedMessage({ kind: 'rejected' })).toMatch(/trzech błędnych odciskach/);
		expect(endedMessage({ kind: 'revoked', reason: 'registered_in_error' })).toMatch(/omyłkowo/);
		expect(endedMessage({ kind: 'revoked' })).not.toMatch(/\(/);
		for (const e of [
			{ kind: 'expired', claimed: false },
			{ kind: 'expired', claimed: true },
			{ kind: 'rejected' },
			{ kind: 'revoked' }
		] as const)
			expect(endedMessage(e)).toMatch(/Wystaw nowe zaproszenie/);
	});
});

describe('approveMessage', () => {
	it('names the mismatch count read from the hub and warns about the third', () => {
		const m = approveMessage(fail('fingerprint_mismatch', 422), 2);
		expect(m).toMatch(/2 z 3/);
		expect(m).toMatch(/konsoli serwera/);
	});
	it('rejection, expiry and a changed state', () => {
		expect(approveMessage(fail('enrollment_rejected'))).toMatch(/Trzecia błędna próba/);
		expect(approveMessage(fail('enrollment_expired'))).toMatch(/wygasło/);
		expect(approveMessage(fail('invalid_state'))).toMatch(/innym stanie/);
	});
	it('never echoes a server message and falls back to the shared wording', () => {
		const f: ApiFailure = { ...fail('reauth_required', 403), requestId: 'r1' };
		expect(approveMessage(f)).toMatch(/hasło/);
		expect(approveMessage(fail('unreachable', 0))).toMatch(/połączyć/);
	});
});

describe('inviteMessage / revokeMessage / loadMessage', () => {
	it('explains an existing open invite as the lost-token case', () => {
		expect(inviteMessage(fail('invite_exists'))).toMatch(/pokazano tylko raz/);
		expect(inviteMessage(fail('identity_exists'))).toMatch(/tożsamość agenta/);
		expect(inviteMessage(fail('host_retired'))).toBe(BLOCKED.retired);
		expect(inviteMessage(fail('forbidden', 403))).toMatch(/Brak uprawnień/);
	});
	it('a missing host is the same text for hidden and absent', () => {
		expect(loadMessage(fail('not_found', 404))).toMatch(/nie ma do niego dostępu/);
		expect(revokeMessage(fail('invalid_state'))).toMatch(/innym stanie/);
	});
});

describe('releaseGuide', () => {
	it('says explicitly that no release key is configured and invents none', () => {
		const g = releaseGuide(cfg());
		expect(g.keyConfigured).toBe(false);
		expect(g.keyStatement).toMatch(/Nie skonfigurowano klucza wydania/);
		expect(g.keyStatement).not.toMatch(/rel-ed25519/);
		expect(g.verifierConfigured).toBe(false);
		expect(g.compare.join(' ')).toMatch(/kopią u właściciela wydania/);
	});
	it('shows the configured key id and verifier pin, and says the panel is not the independent channel', () => {
		const key = 'rel-ed25519:' + 'c'.repeat(32);
		const g = releaseGuide(cfg({ releaseKeyId: key, verifierSha256: 'd'.repeat(64) }));
		expect(g.keyConfigured && g.verifierConfigured).toBe(true);
		expect(g.keyStatement).toContain(key);
		expect(g.keyStatement).toMatch(/nie niezależny kanał/);
		expect(g.compare.join(' ')).toContain('d'.repeat(64));
	});
	it('the commands change nothing and use the documented verifier flags', () => {
		const g = releaseGuide(cfg({ verifierSha256: 'd'.repeat(64) }));
		expect(g.commands[0]).toMatch(/^sha256sum /);
		expect(g.commands[1]).toMatch(
			/ verify -dir \S+ -public-key \S+ -min-version 0\.2\.0 -arch amd64$/
		);
		expect(g.commands.join('\n')).not.toMatch(/install|rm |curl|sudo/);
	});
	it('does not make up a minimum version: no verify command at all, an instruction outside the block', () => {
		const g = releaseGuide(cfg({ minVersion: undefined }));
		expect(g.commands).toHaveLength(1);
		expect(g.commands.join('\n')).not.toMatch(/[<>]|verify/);
		expect(g.notes.join(' ')).toMatch(/min_version/);
	});
	it('without a verifier pin the verifier is not run as root: a note points to --check', () => {
		const g = releaseGuide(cfg());
		expect(g.commands.join('\n')).not.toMatch(/ verify /);
		expect(g.notes.join(' ')).toMatch(/nobody/);
		expect(g.notes.join(' ')).toContain('/root/sakuraops/sakuraops-enroll.sh --check');
	});
	it('with a pin the verify line is offered, after the sha256sum comparison', () => {
		const g = releaseGuide(cfg({ verifierSha256: 'd'.repeat(64) }));
		expect(g.commands[1]).toMatch(
			/ verify -dir \S+ -public-key \S+ -min-version 0\.2\.0 -arch amd64$/
		);
		expect(g.notes).toHaveLength(0);
	});
	it('values that fail the installer patterns never reach a command or the text', () => {
		const g = releaseGuide(
			cfg({
				minVersion: '0.2.0; rm -rf /',
				verifierSha256: 'x'.repeat(64),
				releaseKeyId: 'rel-ed25519:$(id)'
			})
		);
		const all = [...g.commands, ...g.compare, ...g.notes, g.keyStatement, g.verifierStatement].join(
			'\n'
		);
		expect(all).not.toMatch(/rm -rf|\$\(id\)|xxxx/);
		expect(g.keyConfigured || g.verifierConfigured).toBe(false);
		expect(g.commands).toHaveLength(1);
	});
});
