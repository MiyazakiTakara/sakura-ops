package store

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	audpkg "github.com/MiyazakiTakara/sakura-ops/internal/audit"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
)

// Bounds of the refused-request accounting (docs/dev/audit.md). Every refusal increments exactly one counter; these
// numbers only bound how many ROWS exist.
const (
	maxBucketsPerSubjectHour   = 30  // distinct (action, route, method, code, minute) buckets per subject and hour
	maxAnonBucketsPerHour      = 200 // distinct buckets over all anonymous sources and an hour
	maxIndividualDeniedPerHour = 60  // forensic authz.denied rows per actor and hour before they fall into buckets
)

type denialClass int

const (
	denialNone   denialClass = iota // written as one row
	denialBucket                    // counted in audit_denied_buckets
	denialCapped                    // forensic: individual row up to a per-actor cap, then counted
)

// classifyDenial decides how a failed event is stored. no_grant, reauth_required and login_throttled are routine refusals
// (a viewer pressing a button it should not see): counted. The other authz.denied codes (explicit_deny, token_scope,
// subject_invalid, stale_revision, unknown_permission) are forensic and stay individual rows, capped per actor and hour.
func classifyDenial(ev auth.AuditEvent) denialClass {
	if ev.Result != auth.ResultFailure {
		return denialNone
	}
	switch ev.Code {
	case "no_grant", "reauth_required", "login_throttled":
		return denialBucket
	}
	if ev.Action == "authz.denied" {
		return denialCapped
	}
	return denialNone
}

var (
	bucketActionRE = regexp.MustCompile(`^[a-z_]+\.[a-z_]+$`)
	routeKeyRE     = regexp.MustCompile(`^[a-z_.]{1,64}$`)
)

type bucketKey struct {
	subject, net, action, route, method, code string
	actor                                     pgtype.UUID
	minute, hour                              time.Time
	requestID                                 string
	at                                        time.Time
}

func newBucketKey(ev auth.AuditEvent) (bucketKey, error) {
	actor, err := parseUUID(ev.ActorUserID)
	if err != nil {
		return bucketKey{}, err
	}
	at := ev.OccurredAt.UTC()
	k := bucketKey{actor: actor, net: audpkg.NetOf(ev.ClientAddr), code: truncate(ev.Code, 64),
		minute: at.Truncate(time.Minute), hour: at.Truncate(time.Hour), at: at, requestID: truncate(ev.RequestID, 64)}
	if actor.Valid {
		k.subject = "u:" + actor.String()
	} else {
		n := k.net
		if n == "" {
			n = "unknown"
		}
		k.subject = "n:" + n
	}
	if bucketActionRE.MatchString(ev.Action) {
		k.action = ev.Action
	}
	if p := ev.Details["permission"]; routeKeyRE.MatchString(p) {
		k.route = p
	}
	switch m := ev.Details["method"]; m {
	case "POST", "PUT", "PATCH", "DELETE":
		k.method = m
	}
	return k, nil
}

func (s *Store) recordBucket(ctx context.Context, ev auth.AuditEvent) error {
	k, err := newBucketKey(ev)
	if err != nil {
		return err
	}
	return s.rawTx(ctx, func(tx pgx.Tx) error { return bumpBucket(ctx, tx, k) })
}

func (s *Store) rawTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

const bucketUpdateSQL = `UPDATE sakuraops.audit_denied_buckets
SET count = count + 1, last_at = GREATEST(last_at, $8), last_request_id = $9, client_net = $10
WHERE subject = $1 AND kind = $2 AND action = $3 AND route_key = $4 AND method = $5 AND code = $6 AND bucket_start = $7`

const bucketInsertSQL = `INSERT INTO sakuraops.audit_denied_buckets
    (subject, actor_user_id, client_net, kind, action, route_key, method, code, bucket_start, count, first_at, last_at, last_request_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1, $10, $10, $11)
ON CONFLICT (subject, kind, action, route_key, method, code, bucket_start)
DO UPDATE SET count = sakuraops.audit_denied_buckets.count + 1, last_at = GREATEST(sakuraops.audit_denied_buckets.last_at, EXCLUDED.last_at),
              last_request_id = EXCLUDED.last_request_id, client_net = EXCLUDED.client_net`

// bumpBucket counts one refusal. Under a per-subject advisory lock it increments the matching bucket, creates it while
// the subject is under its hourly cap, and otherwise counts the refusal in the subject's single "suppressed" row of the
// hour. Anonymous subjects additionally share a global cap and one global overflow row.
func bumpBucket(ctx context.Context, tx pgx.Tx, k bucketKey) error {
	anon := !k.actor.Valid
	if anon {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('sakuraops.denied.anon', 0))`); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, k.subject); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, bucketUpdateSQL, k.subject, "denial", k.action, k.route, k.method, k.code, k.minute, k.at, k.requestID, k.net)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	hourEnd := k.hour.Add(time.Hour)
	var perSubject, global int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM sakuraops.audit_denied_buckets WHERE subject = $1 AND kind = 'denial' AND bucket_start >= $2 AND bucket_start < $3`,
		k.subject, k.hour, hourEnd).Scan(&perSubject); err != nil {
		return err
	}
	if anon {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM sakuraops.audit_denied_buckets WHERE actor_user_id IS NULL AND kind = 'denial' AND bucket_start >= $1 AND bucket_start < $2`,
			k.hour, hourEnd).Scan(&global); err != nil {
			return err
		}
	}
	if perSubject < maxBucketsPerSubjectHour && (!anon || global < maxAnonBucketsPerHour) {
		_, err = tx.Exec(ctx, bucketInsertSQL, k.subject, k.actor, k.net, "denial", k.action, k.route, k.method, k.code, k.minute, k.at, k.requestID)
		return err
	}
	// Over a cap: still counted, in one row.
	sub, actor, net := k.subject, k.actor, k.net
	if anon && perSubject < maxBucketsPerSubjectHour {
		sub, net = "n:*", ""
	}
	_, err = tx.Exec(ctx, bucketInsertSQL, sub, actor, net, "suppressed", "", "", "", "suppressed", k.hour, k.at, k.requestID)
	return err
}

// recordCappedDenial writes a forensic authz.denied row, unless the actor already has maxIndividualDeniedPerHour of them
// in the last hour; then it is counted like any routine refusal. The decision and the write share one lock.
func (s *Store) recordCappedDenial(ctx context.Context, ev auth.AuditEvent) error {
	ap, err := auditParams(ev)
	if err != nil {
		return err
	}
	k, err := newBucketKey(ev)
	if err != nil {
		return err
	}
	return s.rawTx(ctx, func(tx pgx.Tx) error {
		if k.actor.Valid {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 1))`, k.subject); err != nil {
				return err
			}
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM sakuraops.audit_events WHERE actor_user_id = $1 AND action = 'authz.denied' AND occurred_at >= $2 AND occurred_at <= $3`,
				k.actor, k.at.Add(-time.Hour), k.at).Scan(&n); err != nil {
				return err
			}
			if n >= maxIndividualDeniedPerHour {
				return bumpBucket(ctx, tx, k)
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO sakuraops.audit_events
    (occurred_at, actor_user_id, action, result, code, client_addr, request_id, target_user_id, details)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, ap.OccurredAt, ap.ActorUserID, ap.Action, ap.Result, ap.Code, ap.ClientAddr, ap.RequestID, ap.TargetUserID, ap.Details)
		return err
	})
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func nullUUID(s string) pgtype.UUID {
	u, _ := parseUUID(s)
	return u
}

func actorOf(id pgtype.UUID, name *string) *audpkg.Actor {
	if !id.Valid {
		return nil
	}
	a := &audpkg.Actor{ID: id.String()}
	if name != nil {
		a.Username = *name
	}
	return a
}

const listAuditSQL = `SELECT e.seq, e.occurred_at, e.action, e.result, e.code, e.actor_user_id, a.username, e.target_user_id, t.username,
       e.client_addr, e.request_id, e.details
FROM sakuraops.audit_events e
LEFT JOIN sakuraops.users a ON a.id = e.actor_user_id
LEFT JOIN sakuraops.users t ON t.id = e.target_user_id
WHERE ($1::text = '' OR e.action LIKE $1 || '%' ESCAPE '\')
  AND ($2::text = '' OR e.result = $2)
  AND ($3::uuid IS NULL OR e.actor_user_id = $3)
  AND ($4::uuid IS NULL OR e.target_user_id = $4)
  AND ($5::text = '' OR e.details ->> 'host_id' = $5)
  AND ($6::timestamptz IS NULL OR e.occurred_at >= $6)
  AND ($7::timestamptz IS NULL OR e.occurred_at < $7)
  AND ($8::timestamptz IS NULL OR (e.occurred_at, e.seq) < ($8, $9::bigint))
ORDER BY e.occurred_at DESC, e.seq DESC
LIMIT $10`

// ListAudit returns Limit+1 rows (the extra one tells the caller there is a next page). Every filter is a parameter.
func (s *Store) ListAudit(ctx context.Context, q audpkg.Query, after *audpkg.Position) ([]audpkg.Event, error) {
	var at pgtype.Timestamptz
	var id int64
	if after != nil {
		at, id = ts(after.At), after.ID
	}
	rows, err := s.pool.Query(ctx, listAuditSQL, escapeLike(q.ActionPrefix), q.Result, nullUUID(q.ActorID), nullUUID(q.TargetID), q.HostID,
		ts(q.Since), ts(q.Until), at, id, int32(q.Limit+1))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []audpkg.Event{}
	for rows.Next() {
		var (
			ev                 audpkg.Event
			occ                pgtype.Timestamptz
			actor, target      pgtype.UUID
			actorName, tgtName *string
			raw                []byte
		)
		if err := rows.Scan(&ev.Seq, &occ, &ev.Action, &ev.Result, &ev.Code, &actor, &actorName, &target, &tgtName, &ev.ClientNet, &ev.RequestID, &raw); err != nil {
			return nil, err
		}
		ev.OccurredAt = tsOut(occ)
		ev.Actor, ev.Target = actorOf(actor, actorName), actorOf(target, tgtName)
		ev.Details = flattenDetails(raw)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// flattenDetails turns the stored jsonb object into strings (writers store strings; a number would be formatted).
func flattenDetails(raw []byte) map[string]string {
	out := map[string]string{}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return out
	}
	for k, v := range m {
		switch x := v.(type) {
		case string:
			out[k] = x
		case float64:
			out[k] = strconv.FormatFloat(x, 'f', -1, 64)
		case bool:
			out[k] = strconv.FormatBool(x)
		}
	}
	return out
}

const listDeniedSQL = `SELECT b.id, b.bucket_start, b.kind, b.actor_user_id, u.username, b.client_net, b.action, b.route_key, b.method, b.code,
       b.count, b.first_at, b.last_at, b.last_request_id
FROM sakuraops.audit_denied_buckets b
LEFT JOIN sakuraops.users u ON u.id = b.actor_user_id
WHERE ($1::uuid IS NULL OR b.actor_user_id = $1)
  AND ($2::timestamptz IS NULL OR b.bucket_start >= $2)
  AND ($3::timestamptz IS NULL OR b.bucket_start < $3)
  AND ($4::timestamptz IS NULL OR (b.bucket_start, b.id) < ($4, $5::bigint))
ORDER BY b.bucket_start DESC, b.id DESC
LIMIT $6`

// ListDenied returns Limit+1 aggregated buckets, newest first.
func (s *Store) ListDenied(ctx context.Context, q audpkg.BucketQuery, after *audpkg.Position) ([]audpkg.Bucket, error) {
	var at pgtype.Timestamptz
	var id int64
	if after != nil {
		at, id = ts(after.At), after.ID
	}
	rows, err := s.pool.Query(ctx, listDeniedSQL, nullUUID(q.ActorID), ts(q.Since), ts(q.Until), at, id, int32(q.Limit+1))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []audpkg.Bucket{}
	for rows.Next() {
		var (
			b                  audpkg.Bucket
			start, first, last pgtype.Timestamptz
			actor              pgtype.UUID
			name               *string
		)
		if err := rows.Scan(&b.ID, &start, &b.Kind, &actor, &name, &b.ClientNet, &b.Action, &b.RouteKey, &b.Method, &b.Code, &b.Count, &first, &last, &b.RequestID); err != nil {
			return nil, err
		}
		b.BucketStart, b.FirstAt, b.LastAt = tsOut(start), tsOut(first), tsOut(last)
		b.Actor = actorOf(actor, name)
		out = append(out, b)
	}
	return out, rows.Err()
}

// PruneResult is what audit-prune did (or would do).
type PruneResult struct {
	Events, Buckets      int64
	Cutoff, BucketCutoff time.Time
}

// PruneAudit deletes audit rows older than the cutoffs, in ONE transaction that writes the audit.prune row first. It must
// run as the migrator role (the application role has no DELETE; the retention triggers of 00016 still refuse rows
// younger than 90 days / 7 days for every role). With dryRun it only counts and writes nothing.
func (s *Store) PruneAudit(ctx context.Context, cutoff, bucketCutoff, now time.Time, olderThanDays int, dryRun bool) (PruneResult, error) {
	res := PruneResult{Cutoff: cutoff.UTC(), BucketCutoff: bucketCutoff.UTC()}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var maxSeq, maxBucket *int64
	if err := tx.QueryRow(ctx, `SELECT count(*), max(seq) FROM sakuraops.audit_events WHERE occurred_at < $1`, res.Cutoff).Scan(&res.Events, &maxSeq); err != nil {
		return res, err
	}
	if err := tx.QueryRow(ctx, `SELECT count(*), max(id) FROM sakuraops.audit_denied_buckets WHERE bucket_start < $1`, res.BucketCutoff).Scan(&res.Buckets, &maxBucket); err != nil {
		return res, err
	}
	if dryRun {
		return res, nil
	}
	details, _ := json.Marshal(map[string]string{"count": strconv.FormatInt(res.Events, 10), "denied_count": strconv.FormatInt(res.Buckets, 10),
		"cutoff": res.Cutoff.Format(time.RFC3339), "denied_cutoff": res.BucketCutoff.Format(time.RFC3339), "older_than_days": strconv.Itoa(olderThanDays)})
	if _, err := tx.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code, client_addr, details)
VALUES ($1, 'audit.prune', 'success', 'ok', 'local', $2)`, now.UTC(), details); err != nil {
		return res, fmt.Errorf("write audit.prune: %w", err)
	}
	if maxSeq != nil {
		if _, err := tx.Exec(ctx, `DELETE FROM sakuraops.audit_events WHERE occurred_at < $1 AND seq <= $2`, res.Cutoff, *maxSeq); err != nil {
			return res, fmt.Errorf("delete audit_events: %w", err)
		}
	}
	if maxBucket != nil {
		if _, err := tx.Exec(ctx, `DELETE FROM sakuraops.audit_denied_buckets WHERE bucket_start < $1 AND id <= $2`, res.BucketCutoff, *maxBucket); err != nil {
			return res, fmt.Errorf("delete audit_denied_buckets: %w", err)
		}
	}
	return res, tx.Commit(ctx)
}
