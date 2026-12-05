package main

import (
	"context"
	"crypto/ed25519"
	"io"
	"log/slog"
	"time"

	"github.com/CosminMilica/ariguard/agent/internal/mutes"
	"github.com/CosminMilica/ariguard/agent/internal/sink"
)

// muteInterval is how often the agent refreshes the operator allowlist from the console (F5).
const muteInterval = 10 * time.Second

// consoleComponent is the agent's link to the console: registration, the audit push and the
// operator's mute and observe-only lists. Without --sink-url it is inert: snk is nil and the
// lists stay empty.
type consoleComponent struct {
	url   string
	snk   *sink.Sink
	track func(func())
	log   *slog.Logger

	// Operator allowlist (F5): muted pods are neither killed (excluded from AG_PODS) nor
	// quarantined. Muting an already quarantined pod also releases it (F6).
	muted *mutes.Set
	// Observe-only namespaces: like mutes (no kill, no quarantine, release of an already-isolated
	// pod), but keyed by namespace and NOT reported as muted, so the console still counts the traffic
	// as attack. Lets a discovery honeypot run next to an enforcing fleet and still promote its rules.
	observe *mutes.Set
}

// newConsole builds the console client for cfg.sinkURL; track runs a goroutine the agent waits for.
func newConsole(cfg config, reg sink.Registration, rules []sink.Rule, pub ed25519.PublicKey, track func(func()), log *slog.Logger) *consoleComponent {
	c := &consoleComponent{url: cfg.sinkURL, track: track, log: log, muted: mutes.New(), observe: mutes.New()}
	if cfg.sinkURL == "" {
		return c
	}
	c.snk = sink.New(cfg.sinkURL, reg, log)
	c.snk.SetToken(cfg.authToken)
	c.snk.SetPolicyPubkey(pub) // C2: control-plane bundles verified against this key (if set)
	c.snk.SetBundle(rules)
	return c
}

// writer adds the console push to the audit output.
func (c *consoleComponent) writer(out io.Writer) io.Writer {
	if c.snk == nil {
		return out
	}
	return io.MultiWriter(out, c.snk)
}

// Start registers the agent, polls the mute and observe-only lists and pushes audit lines.
func (c *consoleComponent) Start(ctx context.Context) error {
	if c.snk == nil {
		return nil
	}
	c.snk.Register(ctx)
	go mutes.Poll(ctx, c.muted, muteInterval, c.snk.Mutes, c.log)
	go mutes.Poll(ctx, c.observe, muteInterval, c.snk.ObserveNamespaces, c.log)
	c.track(func() {
		c.log.Info("pushing to console", "url", c.url)
		c.snk.Run(ctx)
	})
	return nil
}
