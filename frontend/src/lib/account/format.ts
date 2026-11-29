// Display helpers. Dates are shown in the viewer's locale; the server sends UTC instants.
const fmt = new Intl.DateTimeFormat('pl-PL', { dateStyle: 'medium', timeStyle: 'short' });

export function formatDate(iso: string | undefined): string {
	if (!iso) return '—';
	const d = new Date(iso);
	return Number.isNaN(d.getTime()) ? '—' : fmt.format(d);
}

export type TokenStatus = 'active' | 'expired' | 'revoked';

export function tokenStatus(
	t: { revokedAt?: string; expiresAt: string },
	nowMs: number
): TokenStatus {
	if (t.revokedAt) return 'revoked';
	return Date.parse(t.expiresAt) <= nowMs ? 'expired' : 'active';
}

export const TOKEN_STATUS_LABEL: Record<TokenStatus, string> = {
	active: 'aktywny',
	expired: 'wygasł',
	revoked: 'unieważniony'
};
