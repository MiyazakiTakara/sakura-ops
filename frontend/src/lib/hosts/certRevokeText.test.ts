import { describe, expect, it } from 'vitest';
import { CERT_REVOKE_CONFIRM, CERT_REVOKE_EFFECT, CERT_REVOKE_RECOVERY } from './certRevokeText';

describe('certificate revoke wording (review L2)', () => {
	it('says recovery is de-enrol then reinstall, never "register again" in place', () => {
		expect(CERT_REVOKE_RECOVERY).toContain('wyrejestruj agenta');
		expect(CERT_REVOKE_RECOVERY).toContain('zainstaluj agenta od nowa');
		expect(CERT_REVOKE_EFFECT).toContain('nie będzie miała żadnego ważnego certyfikatu');
		for (const t of [CERT_REVOKE_EFFECT, CERT_REVOKE_RECOVERY, CERT_REVOKE_CONFIRM])
			expect(t).not.toContain('zostanie zarejestrowany ponownie');
	});
});
