package labkit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/action"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/config"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/core"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/transport"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/agentkey"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
)

// Fleet is a set of SIMULATED agents: the real agent core (verification, policy, journal, simulator action) and the real transport
// (mTLS to the real gateway) running as goroutines of the calling process, each with its own state directory, key and
// certificate under the lab directory. What is simulated is only the process boundary: they share one Go process and the kernel
// clock check is the core's default ("assumed synchronised"); the real binary installs a kernel (adjtimex) check.
// They go through the same hub API, issuer socket and gateway as a real agent.
type Fleet struct {
	Nodes  []Node
	cores  []*core.Core
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// StartFleet creates n fictional hosts lab-fleet-001.. (through the public API), marks them active (lab only), certifies a fresh
// key per host through the issuer socket and connects every agent to the gateway. It does not wait for them to be online.
func (l *Lab) StartFleet(ctx context.Context, admin *Client, n int, log *slog.Logger) (*Fleet, error) {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	f := &Fleet{}
	ids := make([]string, 0, n)
	for i := 1; i <= n; i++ {
		node, err := l.EnsureNode(ctx, admin, "sim", FleetAlias(i))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", FleetAlias(i), err)
		}
		f.Nodes = append(f.Nodes, node)
		ids = append(ids, node.HostID)
	}
	if err := l.Activate(ctx, ids...); err != nil {
		return nil, err
	}
	rctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel
	issuer := issuerwire.Client{Socket: l.Path("run", "issuer.sock")}
	for _, node := range f.Nodes {
		if _, err := os.Stat(node.Key()); errors.Is(err, os.ErrNotExist) {
			priv, err := agentkey.Generate(node.Key())
			if err != nil {
				f.Stop()
				return nil, err
			}
			csr, err := agentkey.CSR(priv, node.AgentID)
			if err != nil {
				f.Stop()
				return nil, err
			}
			got, err := issuer.Issue(ctx, node.AgentID, string(csr))
			if err != nil {
				f.Stop()
				return nil, fmt.Errorf("certificate for %s: %w", node.Alias, err)
			}
			if err := os.WriteFile(node.Cert(), []byte(got.CertPEM), 0o644); err != nil {
				f.Stop()
				return nil, err
			}
		}
		if err := l.WriteAgentConfig(node); err != nil {
			f.Stop()
			return nil, err
		}
		cfg, err := config.Load(node.Config())
		if err != nil {
			f.Stop()
			return nil, err
		}
		if err := config.CheckStateDir(cfg.StateDir, os.Geteuid()); err != nil {
			f.Stop()
			return nil, err
		}
		c, err := core.Open(cfg.StateDir, core.Config{Trust: cfg.Trust, HostID: cfg.HostID, AgentID: cfg.AgentID, Allow: cfg.Allow, Actions: action.DefaultWith(action.Options{Simulator: true}),
			MaxConcurrent: cfg.MaxConcurrent, MaxSkew: time.Duration(cfg.MaxSkewSecs) * time.Second})
		if err != nil {
			f.Stop()
			return nil, fmt.Errorf("%s: %w", node.Alias, err)
		}
		f.cores = append(f.cores, c)
		cl, err := transport.FromConfig(cfg, c, "lab-sim", "lab", log.With("agent", node.Alias), nil)
		if err != nil {
			f.Stop()
			return nil, fmt.Errorf("%s: %w", node.Alias, err)
		}
		f.wg.Add(1)
		go func() { defer f.wg.Done(); _ = cl.Run(rctx) }()
	}
	return f, nil
}

// Stop disconnects every simulated agent and closes their journals.
func (f *Fleet) Stop() {
	if f.cancel != nil {
		f.cancel()
	}
	f.wg.Wait()
	for _, c := range f.cores {
		c.Close()
	}
	f.cores = nil
}
