package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/CosminMilica/ariguard/agent/internal/audit"
	"github.com/CosminMilica/ariguard/agent/internal/policy"
	"github.com/CosminMilica/ariguard/agent/internal/policysync"
	"github.com/CosminMilica/ariguard/agent/internal/sink"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// policyInterval is how often the agent polls the control plane for a newer policy bundle (F7).
const policyInterval = 15 * time.Second

// policyComponent owns the policy in the kernel maps: the --bundle file (and its SIGHUP reload),
// control-plane pushes (F7) and the console's global detect/enforce mode (F10). Every write to the
// maps holds mu, so the three sources never interleave.
type policyComponent struct {
	maps       policy.Maps
	names      *audit.Names
	bundlePath string
	deny       bool              // --deny: the LSM programs may refuse a syscall with -EPERM
	pub        ed25519.PublicKey // C2: when set, every bundle must carry a valid signature
	sync       bool              // poll the console for newer bundles
	snk        *sink.Sink        // console; nil disables policy sync and the mode switch
	log        *slog.Logger

	mu      sync.Mutex
	enforce atomic.Bool // live fleet mode: the launch flag, then whatever the console sets
	last    []byte      // bytes last written to the kernel, re-applied on a mode switch or rollback

	ctx context.Context
	hup chan os.Signal
}

// newPolicy loads the policy public key, verifies and applies the --bundle file, and returns the
// component and the applied bundle. It writes the kernel maps, so it runs before the programs attach.
func newPolicy(cfg config, maps policy.Maps, names *audit.Names, log *slog.Logger) (*policyComponent, fsm.Bundle, error) {
	p := &policyComponent{maps: maps, names: names, bundlePath: cfg.bundlePath, deny: cfg.deny, sync: cfg.policySync, log: log}
	p.enforce.Store(cfg.enforce)
	if cfg.policyPubkey != "" {
		keyBytes, err := os.ReadFile(cfg.policyPubkey)
		if err != nil {
			return nil, fsm.Bundle{}, fmt.Errorf("read policy pubkey: %w", err)
		}
		if p.pub, err = fsm.ParsePublicKey(string(keyBytes)); err != nil {
			return nil, fsm.Bundle{}, fmt.Errorf("parse policy pubkey: %w", err)
		}
		log.Info("policy signature verification enabled", "pubkey", cfg.policyPubkey)
	}
	// The local bundle must verify too (an attacker who swaps the file pre-start would otherwise
	// bypass control-plane verification); a missing/invalid signature here is fatal (fail-closed).
	data, err := readSignedBundle(cfg.bundlePath, p.pub, log)
	if err != nil {
		return nil, fsm.Bundle{}, fmt.Errorf("read bundle: %w", err)
	}
	b, err := applyBundleData(maps, names, data, p.enforce.Load(), p.deny)
	if err != nil {
		return nil, fsm.Bundle{}, err
	}
	p.last = data
	log.Info("policy applied", "bundle", cfg.bundlePath, "enforce", p.enforce.Load())
	return p, b, nil
}

// Enforce reports the live detect/enforce mode.
func (p *policyComponent) Enforce() bool { return p.enforce.Load() }

// Start reloads the --bundle file on SIGHUP and, with a console, follows its policy pushes and
// global mode.
func (p *policyComponent) Start(ctx context.Context) error {
	p.ctx = ctx
	p.hup = make(chan os.Signal, 1)
	signal.Notify(p.hup, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-p.hup:
				p.reload()
			}
		}
	}()
	if p.snk != nil && p.sync {
		go policysync.Poll(ctx, policyInterval, p.snk.Policy, p.push, p.log)
		p.log.Info("control-plane policy sync enabled", "interval", policyInterval)
	}
	if p.snk != nil {
		go func() {
			tick := time.NewTicker(muteInterval)
			defer tick.Stop()
			p.followMode()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					p.followMode()
				}
			}
		}()
	}
	return nil
}

// Stop stops catching SIGHUP.
func (p *policyComponent) Stop() {
	if p.hup != nil {
		signal.Stop(p.hup)
	}
}

// reload re-reads and re-verifies the --bundle file and hot-swaps it (SIGHUP).
func (p *policyComponent) reload() {
	data, err := readSignedBundle(p.bundlePath, p.pub, p.log) // C2: verify the reloaded file too
	if err != nil {
		p.log.Error("policy reload failed", "bundle", p.bundlePath, "err", err)
		return
	}
	if err := p.push(data); err != nil {
		p.log.Error("policy reload failed", "bundle", p.bundlePath, "err", err)
		return
	}
	p.log.Info("policy reloaded", "bundle", p.bundlePath)
}

// push hot-swaps data under the live mode, rolling back to the last good bundle on failure.
func (p *policyComponent) push(data []byte) error {
	p.mu.Lock()
	enf := p.enforce.Load()
	b, applied, err := applySwap(p.maps, p.names, data, enf, p.deny, p.last, enf, p.log)
	if applied {
		p.last = data
	}
	p.mu.Unlock()
	if err != nil {
		return err
	}
	p.snk.SetBundle(sink.RulesFromBundle(b))
	p.snk.Register(p.ctx)
	return nil
}

// followMode applies the console's desired detect/enforce mode, if it set one and it differs.
func (p *policyComponent) followMode() {
	enf, set, err := p.snk.Mode(p.ctx)
	if err != nil || !set || enf == p.enforce.Load() {
		return
	}
	p.setMode(enf)
}

// setMode re-applies the last bundle under enf; on failure the old mode stays.
func (p *policyComponent) setMode(enf bool) {
	p.mu.Lock()
	old := p.enforce.Load()
	b, applied, err := applySwap(p.maps, p.names, p.last, enf, p.deny, p.last, old, p.log)
	if applied {
		p.enforce.Store(enf)
	}
	p.mu.Unlock()
	if err != nil {
		p.log.Error("enforcement mode switch failed", "enforce", enf, "err", err)
		return
	}
	p.snk.SetEnforce(enf)
	p.snk.SetBundle(sink.RulesFromBundle(b))
	p.snk.Register(p.ctx)
	p.log.Info("enforcement mode switched", "enforce", enf)
}

// readSignedBundle reads a policy bundle file and, when pub is set (C2), verifies a detached ed25519
// signature from the sidecar "<path>.sig". A PRESENT but invalid signature is an error (tamper →
// fail-closed). A MISSING sidecar is allowed with a warning: the --bundle file ships inside the
// immutable agent image (a trusted artifact), unlike the control-plane push which is always verified;
// this keeps signing deployable without forcing the baked bundle to be signed at image-build time.
func readSignedBundle(path string, pub ed25519.PublicKey, log *slog.Logger) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if pub == nil {
		return data, nil
	}
	sigText, err := os.ReadFile(path + ".sig")
	if err != nil {
		if os.IsNotExist(err) {
			log.Warn("policy bundle file has no signature; trusting the image (control-plane pushes are still verified)", "bundle", path)
			return data, nil
		}
		return nil, fmt.Errorf("read signature %s.sig: %w", path, err)
	}
	sig, err := fsm.DecodeSignature(string(sigText))
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	if !fsm.VerifyBundle(pub, data, sig) {
		return nil, fmt.Errorf("bundle signature verification failed for %s", path)
	}
	return data, nil
}

// applyBundleData hot-swaps a bundle given as bytes (from a file or the control plane) into the
// kernel maps without reloading programs.
func applyBundleData(m policy.Maps, names *audit.Names, data []byte, enforce, deny bool) (fsm.Bundle, error) {
	b, err := fsm.UnmarshalBundle(data)
	if err != nil {
		return fsm.Bundle{}, fmt.Errorf("decode bundle: %w", err)
	}
	if err := policy.Apply(m, b, policy.WithEnforce(enforce), policy.WithDeny(deny)); err != nil {
		return fsm.Bundle{}, fmt.Errorf("apply bundle: %w", err)
	}
	names.Store(b.Meta)
	return *b, nil
}

// applySwap applies data under enforce and, on failure, rolls the kernel back to lastGood under
// rollbackEnforce — so a failed hot-swap never leaves AG_POLICY zeroed and detection/enforcement
// disabled (fail-open). It returns the applied bundle, whether the new data took effect, and the
// apply error. If the rollback itself fails the policy may be degraded, which is logged loudly.
func applySwap(m policy.Maps, names *audit.Names, data []byte, enforce, deny bool, lastGood []byte, rollbackEnforce bool, log *slog.Logger) (fsm.Bundle, bool, error) {
	b, err := applyBundleData(m, names, data, enforce, deny)
	if err == nil {
		return b, true, nil
	}
	if lastGood != nil {
		if rb, rerr := applyBundleData(m, names, lastGood, rollbackEnforce, deny); rerr != nil {
			log.Error("policy swap failed AND rollback failed; policy may be degraded", "err", err, "rollback_err", rerr)
		} else {
			log.Error("policy swap failed; rolled back to last-good policy", "err", err)
			return rb, false, err
		}
	}
	return fsm.Bundle{}, false, err
}
