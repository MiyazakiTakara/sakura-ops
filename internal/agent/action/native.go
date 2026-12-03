package action

import (
	"context"
	"os"
	"sync/atomic"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/buildinfo"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

// Protocol is the result of the agent's protocol version check, fed by the transport: it says whether the gateway session this agent is on
// negotiated a protocol major the agent implements. Unknown until a session is established (and again after it ends): there is no guess.
// A nil *Protocol is always unknown. Safe for concurrent use.
type Protocol struct{ v atomic.Int32 }

const (
	protoUnknown int32 = iota
	protoCompatible
	protoIncompatible
)

// Set records the outcome of a handshake.
func (p *Protocol) Set(compatible bool) {
	if p == nil {
		return
	}
	if compatible {
		p.v.Store(protoCompatible)
	} else {
		p.v.Store(protoIncompatible)
	}
}

// Reset returns to unknown (the session ended).
func (p *Protocol) Reset() {
	if p != nil {
		p.v.Store(protoUnknown)
	}
}

// Compatible reports the check; known is false until a handshake completed.
func (p *Protocol) Compatible() (compatible, known bool) {
	if p == nil {
		return false, false
	}
	switch p.v.Load() {
	case protoCompatible:
		return true, true
	case protoIncompatible:
		return false, true
	}
	return false, false
}

// Options injects what the real adapters read. The zero value is the production configuration.
type Options struct {
	Sources  Sources               // zero: os.DirFS("/") and RealUname
	Protocol *Protocol             // nil: protocol_compatible is reported as unknown (absent, status partial)
	Build    func() buildinfo.Info // nil: buildinfo.Get
	// Simulator registers the test simulator (sakura.simulator.echo@1). Zero: NOT registered, so a command for it is refused (unknown
	// action) even when the local allow-list names it, and Hello never reports it (issue #105).
	Simulator bool
}

func (o Options) sources() Sources {
	s := o.Sources
	if s.FS == nil {
		s.FS = os.DirFS("/")
	}
	if s.Uname == nil {
		s.Uname = RealUname
	}
	return s
}

func (o Options) build() buildinfo.Info {
	if o.Build != nil {
		return o.Build()
	}
	return buildinfo.Get()
}

const nativeAdapter, nativeAdapterVer = "agent-native", "1"

func nativeCommon(now time.Time) Outputs {
	return Outputs{"changed": false, "observed_at": now.UTC().Format(signing.TimeFormat),
		"adapter_id": nativeAdapter, "adapter_version": nativeAdapterVer}
}

// ping implements agent.ping@1. The signed command is the challenge: the agent answers only a command it verified (signature, host,
// agent id, nonce, expiry) and the answer is bound to the command id on the agent's own mutually authenticated stream, so a result proves
// that this agent, with this identity, was reachable and executed the command.
//
// The contract also declares `latency_ms` and `last_seen`. They are NOT reported: the agent cannot know the network round trip (it has
// no common clock with the hub) nor when the hub last saw it, and a number it made up would be a fake measurement. The hub measures what
// it can know (offer to acknowledgement, time of the result) and shows that, labelled as hub-measured (docs/dev/facts.md).
func (o Options) ping(ctx context.Context, _ map[string]any, now time.Time) (Outputs, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := nativeCommon(now)
	out["agent_version"] = o.build().Version
	out["status"], out["error_code"] = StatusOK, ""
	return out, nil
}

// version implements agent.version@1: the release version, the build (VCS revision, "+modified" for a dirty tree) and whether the
// session's protocol negotiation succeeded. Facts the build or the session cannot supply are absent, with status partial.
func (o Options) version(ctx context.Context, _ map[string]any, now time.Time) (Outputs, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := nativeCommon(now)
	bi := o.build()
	out["agent_version"] = bi.Version
	code := ""
	if bi.Commit == "" {
		code = CodeBuildUnknown
	} else {
		b := bi.Commit
		if bi.Modified {
			b += "+modified"
		}
		out["build"] = b
	}
	if c, known := o.Protocol.Compatible(); known {
		out["protocol_compatible"] = c
	} else if code == "" {
		code = CodeProtocolUnknown
	}
	if code == "" {
		out["status"], out["error_code"] = StatusOK, ""
	} else {
		out["status"], out["error_code"] = StatusPartial, code
	}
	return out, nil
}
