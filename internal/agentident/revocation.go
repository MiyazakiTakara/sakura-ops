package agentident

import "context"

// RevocationChecker answers whether a verified certificate may still be used. The gateway (NEXT-017b) calls it at every
// handshake and then periodically for every open stream; the implementation reads PostgreSQL, which is the single source of
// truth so that every replica agrees (internal/gateway/revocation).
//
// IsRevoked reports true when the certificate, its identity or its host no longer allows a connection, and also when the
// certificate is unknown to the registry, names another agent than the one presented, or the lookup itself failed: the
// error is returned for logging and the caller MUST treat any non-nil error as "deny" (fail closed). A certificate
// that verified cryptographically but is not in the registry was not issued by the issuer's database (a copied CA key, a
// restored old database) and is never accepted.
type RevocationChecker interface {
	IsRevoked(ctx context.Context, issuerKeyID, serial, agentID string) (revoked bool, err error)
}
