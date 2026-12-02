package enroll

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/config"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/agentkey"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/secretfile"
)

// File names inside the state directory.
const (
	AttemptFile = "enroll-attempt.json" // the attempt id and credential (0600), so a lost response can be resumed
	CertFile    = "agent.crt"
	CAFile      = "agent-ca.crt"
)

// Outcome errors the command maps to exit codes.
var (
	ErrClosed       = errors.New("enroll: the enrollment was expired, revoked or rejected; ask the administrator for a new invite")
	ErrAlreadyEnrol = errors.New("enroll: the configuration already names an agent identity; refusing to enroll over it (de-enroll explicitly first)")
)

// Options of a run.
type Options struct {
	Cfg        *config.Loaded
	ConfigPath string
	Client     *Client
	InviteID   string
	// Token returns the one-time token; it is called only when a new claim is needed (not on resume).
	Token func() (string, error)
	// Gateway, when set, is written into the configuration so the agent connects after enrollment.
	Gateway *config.Gateway
	Out     io.Writer
	Now     func() time.Time
	Sleep   func(context.Context, time.Duration)
}

type attemptState struct {
	AttemptID   string    `json:"attempt_id"`
	Credential  string    `json:"attempt_credential"`
	ExpiresAt   time.Time `json:"expires_at"`
	Fingerprint string    `json:"key_fingerprint"`
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// Run enrolls this host. The private key is generated here and never leaves; only the request and a signature leave. It prints the key
// fingerprint, which the administrator compares with the panel's request through an independent channel, then polls for approval.
func Run(ctx context.Context, o Options) error {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Sleep == nil {
		o.Sleep = sleep
	}
	cfg := o.Cfg
	if cfg.AgentID != "" || cfg.CertFile != "" {
		return ErrAlreadyEnrol
	}
	statePath := filepath.Join(cfg.StateDir, AttemptFile)
	var st attemptState
	var priv *ecdsa.PrivateKey
	if b, err := secretfile.ReadPrivate(statePath, 4096); err == nil {
		// Resume after a lost response or a restart: the attempt credential, not the old token, continues the same attempt.
		if err := json.Unmarshal(b, &st); err != nil || st.AttemptID == "" || st.Credential == "" {
			return errors.New("enroll: the saved attempt is unreadable; remove it and the key deliberately to start over")
		}
		if priv, err = agentkey.Load(cfg.KeyPath()); err != nil {
			return fmt.Errorf("enroll: key of the saved attempt: %w", err)
		}
		fmt.Fprintln(o.Out, "Resuming the saved enrollment attempt (the invite token is not used again).")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("enroll: saved attempt: %w", err)
	} else {
		tok, err := o.Token()
		if err != nil {
			return err
		}
		if priv, err = agentkey.Generate(cfg.KeyPath()); err != nil {
			if errors.Is(err, secretfile.ErrExist) {
				return fmt.Errorf("enroll: %s already exists without a saved attempt; refusing to overwrite a key (remove it deliberately to start over)", cfg.KeyPath())
			}
			return err
		}
		csr, err := agentkey.EnrollCSR(priv)
		if err != nil {
			return err
		}
		info, err := agentident.ParseEnrollCSR(string(csr))
		if err != nil {
			return err
		}
		claim, err := o.Client.Claim(ctx, o.InviteID, tok, string(csr))
		if err != nil {
			// Nothing was certified and no credential was received: the key is useless (a lost answer needs a new invite anyway).
			_ = os.Remove(cfg.KeyPath())
			return err
		}
		st = attemptState{AttemptID: claim.AttemptID, Credential: claim.AttemptCredential, ExpiresAt: claim.ExpiresAt, Fingerprint: info.Fingerprint}
		b, _ := json.Marshal(st)
		if err := secretfile.WriteNew(statePath, b, 0o600); err != nil {
			return fmt.Errorf("enroll: saving the attempt: %w", err)
		}
	}
	fmt.Fprintf(o.Out, "Key fingerprint of this host (the administrator types it to approve; compare it only through this console):\n  %s\n", agentident.FormatFingerprint(st.Fingerprint))
	fmt.Fprintf(o.Out, "Waiting for approval until %s.\n", st.ExpiresAt.Format(time.RFC3339))
	delay := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s, err := o.Client.Status(ctx, st.AttemptID, st.Credential)
		var ae *APIError
		switch {
		case errors.As(err, &ae) && (ae.Status == 410 || ae.Status == 401):
			return fmt.Errorf("%w (%s)", ErrClosed, ae.Code)
		case err != nil && !errors.As(err, &ae):
			// transport trouble: keep trying within the deadline
		case err != nil:
			if ae.Status != 429 && ae.Status < 500 {
				return err
			}
		case s.State == "approved" && s.Nonce != "":
			return finish(ctx, o, st, priv, s.Nonce)
		case s.State == "expired" || s.State == "revoked" || s.State == "rejected":
			return ErrClosed
		}
		if !o.Now().Before(st.ExpiresAt) {
			return ErrClosed
		}
		o.Sleep(ctx, delay)
		if delay < 15*time.Second {
			delay = delay * 3 / 2
		}
	}
}

func finish(ctx context.Context, o Options, st attemptState, priv *ecdsa.PrivateKey, nonceB64 string) error {
	nonce, err := base64.RawURLEncoding.Strict().DecodeString(nonceB64)
	if err != nil || len(nonce) != 32 {
		return errors.New("enroll: malformed challenge")
	}
	sig, err := agentkey.SignPoP(priv, agentident.PoPMessage(st.AttemptID, nonce, st.Fingerprint))
	if err != nil {
		return err
	}
	res, err := o.Client.Certificate(ctx, st.AttemptID, st.Credential, nonceB64, base64.RawURLEncoding.EncodeToString(sig))
	if err != nil {
		return err
	}
	cfg := o.Cfg
	// Nothing the server returned is trusted before it is checked: the chain, the profile, the ids, the key.
	roots, err := agentident.ParseRootsPEM([]byte(res.CAPEM))
	if err != nil {
		return fmt.Errorf("enroll: the delivered CA is not acceptable: %w", err)
	}
	cert, err := agentident.ParseCertPEM([]byte(res.CertificatePEM))
	if err != nil {
		return fmt.Errorf("enroll: the delivered certificate is not acceptable: %w", err)
	}
	id, err := roots.Verify(cert, o.Now())
	if err != nil {
		return fmt.Errorf("enroll: the delivered certificate does not verify: %w", err)
	}
	if id.HostID != cfg.HostID || id.AgentID != res.AgentID || res.HostID != cfg.HostID {
		return errors.New("enroll: the certificate names another host or agent than this configuration; refusing it")
	}
	if err := agentkey.Matches(priv, cert); err != nil {
		return err
	}
	certPath, caPath := filepath.Join(cfg.StateDir, CertFile), filepath.Join(cfg.StateDir, CAFile)
	if err := secretfile.WriteNew(certPath, []byte(res.CertificatePEM), 0o644); err != nil {
		return err
	}
	if err := secretfile.WriteNew(caPath, []byte(res.CAPEM), 0o644); err != nil {
		return err
	}
	if err := rewriteConfig(o.ConfigPath, cfg, res.AgentID, certPath, caPath, o.Gateway); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(cfg.StateDir, AttemptFile))
	fmt.Fprintf(o.Out, "Enrolled: agent %s, certificate serial %s valid until %s.\nConfiguration updated: %s\n", res.AgentID, res.Serial, res.NotAfter.Format(time.RFC3339), o.ConfigPath)
	return nil
}

// rewriteConfig writes the configuration with the new identity: a private temporary file in the same directory, then rename.
func rewriteConfig(path string, cfg *config.Loaded, agentID, certPath, caPath string, gw *config.Gateway) error {
	f := cfg.File
	f.AgentID, f.CertFile, f.CABundle = agentID, certPath, caPath
	if gw != nil {
		f.Gateway = gw
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if _, err := config.Parse(b); err != nil {
		return fmt.Errorf("enroll: the new configuration would be invalid: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".agent-config-*.tmp")
	if err != nil {
		return fmt.Errorf("enroll: cannot write the configuration directory: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
