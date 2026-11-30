package worker

import (
	"context"
	"time"
)

// reconcile settles runs one at a time until none has anything to decide. It reports whether it changed anything. A signed cancel
// is requested from the signer outside the database transaction and stored afterwards; a failing signer puts the command in a
// short cooldown (and does not count as progress), so the loop neither spins nor starves other runs.
func (w *Worker) reconcile(ctx context.Context) bool {
	worked := false
	for i := 0; i < 64 && ctx.Err() == nil; i++ {
		res, err := w.st.Reconcile(ctx, w.now(), w.cfg.Grace, w.cooling())
		if err != nil {
			w.fail("reconcile", err)
			return worked
		}
		if !res.Found {
			return worked
		}
		progress := res.Changed
		if res.Changed {
			w.reconciled.Add(1)
		}
		for _, id := range res.Cancels {
			if w.signCancel(ctx, id) {
				progress = true
			}
		}
		if !progress {
			return worked
		}
		worked = true
	}
	return worked
}

func (w *Worker) cooling() []string {
	w.cdMu.Lock()
	defer w.cdMu.Unlock()
	now := w.now()
	out := []string{}
	for id, until := range w.cooldown {
		if now.Before(until) {
			out = append(out, id)
		} else {
			delete(w.cooldown, id)
		}
	}
	return out
}

func (w *Worker) signCancel(ctx context.Context, commandID string) bool {
	sg, err := w.sg.SignCancel(ctx, commandID, "operator_cancel")
	if err == nil && len(sg.Signature) == 64 && len(sg.Envelope) > 0 {
		exp, perr := time.Parse(time.RFC3339, sg.ExpiresAt)
		if perr != nil {
			exp = w.now().Add(time.Minute) // the signer's TTL is at least that in practice; a parse failure stays conservative
		}
		if err = w.st.StoreCancel(ctx, commandID, StoredCancel{Envelope: sg.Envelope, Signature: sg.Signature, KeyID: sg.KeyID, ExpiresAt: exp}, w.now()); err == nil {
			w.cancelsSigned.Add(1)
			return true
		}
	}
	if ctx.Err() == nil {
		w.log.Warn("signing or storing a cancel failed; retrying shortly", "command_id", commandID, "err", errString(err))
		w.cdMu.Lock()
		w.cooldown[commandID] = w.now().Add(5 * time.Second)
		w.cdMu.Unlock()
		w.errs.Add(1)
	}
	return false
}

func errString(err error) string {
	if err == nil {
		return "bad signer reply"
	}
	return err.Error()
}
