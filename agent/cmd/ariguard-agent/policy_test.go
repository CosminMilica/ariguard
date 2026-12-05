package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/CosminMilica/ariguard/agent/internal/audit"
	"github.com/CosminMilica/ariguard/agent/internal/sink"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// fakeMaps records the policies written and fails every write while fail is set.
type fakeMaps struct {
	policies []fsm.Policy
	fail     bool
}

func (m *fakeMaps) err() error {
	if m.fail {
		return errors.New("map write failed")
	}
	return nil
}

func (m *fakeMaps) PutPolicy(p fsm.Policy) error {
	if err := m.err(); err != nil {
		return err
	}
	m.policies = append(m.policies, p)
	return nil
}
func (m *fakeMaps) PutRule(uint32, fsm.Rule) error             { return m.err() }
func (m *fakeMaps) PutTransition(uint32, fsm.Transition) error { return m.err() }
func (m *fakeMaps) PutBindings(uint32, fsm.HookBindings) error { return m.err() }

func (m *fakeMaps) lastEnforce(t *testing.T) uint32 {
	t.Helper()
	if len(m.policies) == 0 {
		t.Fatal("no policy written")
	}
	return uint32(m.policies[len(m.policies)-1].Enforce)
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func golden(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "golden", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newTestPolicy(t *testing.T, cfg config) (*policyComponent, *fakeMaps) {
	t.Helper()
	m := &fakeMaps{}
	p, _, err := newPolicy(cfg, m, &audit.Names{}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	p.ctx = context.Background()
	return p, m
}

func TestNewPolicyWritesDeny(t *testing.T) {
	path := writeFile(t, t.TempDir(), "p.bin", golden(t, "policy.bin"))
	for _, deny := range []bool{false, true} {
		p, m := newTestPolicy(t, config{bundlePath: path, deny: deny})
		if got := m.policies[len(m.policies)-1].Deny; (got == 1) != deny {
			t.Errorf("deny=%v: kernel Deny = %d", deny, got)
		}
		p.setMode(true)
		if got := m.policies[len(m.policies)-1].Deny; (got == 1) != deny {
			t.Errorf("deny=%v: Deny lost on a mode switch (%d)", deny, got)
		}
	}
}

func TestNewPolicyAppliesBundle(t *testing.T) {
	data := golden(t, "policy.bin")
	path := writeFile(t, t.TempDir(), "policy.bin", data)
	p, m := newTestPolicy(t, config{bundlePath: path, enforce: true})
	if !p.Enforce() || m.lastEnforce(t) != 1 {
		t.Errorf("enforce = %v, kernel Enforce = %d; want true, 1", p.Enforce(), m.lastEnforce(t))
	}
	if !bytes.Equal(p.last, data) {
		t.Error("last-good bundle is not the applied file")
	}
}

func TestNewPolicyErrors(t *testing.T) {
	dir := t.TempDir()
	bundle := writeFile(t, dir, "policy.bin", golden(t, "policy.bin"))
	for name, tc := range map[string]struct {
		cfg  config
		fail bool
	}{
		"missing bundle":   {cfg: config{bundlePath: filepath.Join(dir, "nope.bin")}},
		"corrupt bundle":   {cfg: config{bundlePath: writeFile(t, dir, "bad.bin", []byte("garbage"))}},
		"missing pubkey":   {cfg: config{bundlePath: bundle, policyPubkey: filepath.Join(dir, "nope.pub")}},
		"invalid pubkey":   {cfg: config{bundlePath: bundle, policyPubkey: writeFile(t, dir, "bad.pub", []byte("x"))}},
		"map write failed": {cfg: config{bundlePath: bundle}, fail: true},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := newPolicy(tc.cfg, &fakeMaps{fail: tc.fail}, &audit.Names{}, quietLog()); err == nil {
				t.Error("no error")
			}
		})
	}
}

func TestReadSignedBundle(t *testing.T) {
	pub, priv, err := fsm.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := fsm.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	data := golden(t, "policy.bin")
	dir := t.TempDir()
	signed := writeFile(t, dir, "signed.bin", data)
	writeFile(t, dir, "signed.bin.sig", []byte(fsm.EncodeSignature(fsm.SignBundle(priv, data))))
	unsigned := writeFile(t, dir, "unsigned.bin", data)
	garbled := writeFile(t, dir, "garbled.bin", data)
	writeFile(t, dir, "garbled.bin.sig", []byte("%%%"))

	for name, tc := range map[string]struct {
		path    string
		pub     []byte
		wantErr bool
	}{
		"no key":                 {path: unsigned},
		"valid signature":        {path: signed, pub: pub},
		"wrong key":              {path: signed, pub: otherPub, wantErr: true},
		"missing sidecar":        {path: unsigned, pub: pub},
		"undecodable signature":  {path: garbled, pub: pub, wantErr: true},
		"missing file, with key": {path: filepath.Join(dir, "nope.bin"), pub: pub, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := readSignedBundle(tc.path, tc.pub, quietLog())
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && !bytes.Equal(got, data) {
				t.Error("returned bytes differ from the file")
			}
		})
	}
}

func TestPushSwapsAndRollsBack(t *testing.T) {
	first, second := golden(t, "policy.bin"), golden(t, "policy-full.bin")
	p, m := newTestPolicy(t, config{bundlePath: writeFile(t, t.TempDir(), "p.bin", first)})

	writes := len(m.policies)
	if err := p.push([]byte("garbage")); err == nil {
		t.Fatal("garbage bundle applied")
	}
	if !bytes.Equal(p.last, first) || len(m.policies) <= writes {
		t.Errorf("rollback: last changed or no policy rewritten (%d writes before, %d after)", writes, len(m.policies))
	}

	if err := p.push(second); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.last, second) {
		t.Error("last-good bundle not updated after a good push")
	}
}

func TestApplySwapRollbackFails(t *testing.T) {
	m := &fakeMaps{fail: true}
	b, applied, err := applySwap(m, &audit.Names{}, golden(t, "policy-full.bin"), false, false, golden(t, "policy.bin"), false, quietLog())
	if err == nil || applied || b.Meta.Rules != nil {
		t.Errorf("got applied=%v err=%v rules=%v; want a failed, empty swap", applied, err, b.Meta.Rules)
	}
}

func TestSetMode(t *testing.T) {
	p, m := newTestPolicy(t, config{bundlePath: writeFile(t, t.TempDir(), "p.bin", golden(t, "policy.bin"))})
	p.setMode(true)
	if !p.Enforce() || m.lastEnforce(t) != 1 {
		t.Fatalf("enforce = %v, kernel Enforce = %d; want true, 1", p.Enforce(), m.lastEnforce(t))
	}
	m.fail = true
	p.setMode(false)
	if !p.Enforce() {
		t.Error("mode changed although the swap failed")
	}
}

func TestReload(t *testing.T) {
	dir := t.TempDir()
	first, second := golden(t, "policy.bin"), golden(t, "policy-full.bin")
	path := writeFile(t, dir, "p.bin", first)
	p, _ := newTestPolicy(t, config{bundlePath: path})

	writeFile(t, dir, "p.bin", second)
	p.reload()
	if !bytes.Equal(p.last, second) {
		t.Fatal("reload did not apply the new file")
	}
	writeFile(t, dir, "p.bin", []byte("garbage"))
	p.reload()
	if !bytes.Equal(p.last, second) {
		t.Error("a corrupt file replaced the last-good bundle")
	}
}

func TestStartReloadsOnSIGHUP(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, dir, "p.bin", golden(t, "policy.bin"))
	p, _ := newTestPolicy(t, config{bundlePath: path})
	second := golden(t, "policy-full.bin")
	writeFile(t, dir, "p.bin", second)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := p.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.mu.Lock()
		done := bytes.Equal(p.last, second)
		p.mu.Unlock()
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("SIGHUP did not reload the bundle")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStartFollowsConsole(t *testing.T) {
	pushed := golden(t, "policy-full.bin")
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/mode":
			_, _ = io.WriteString(w, `{"enforce":true,"set":true}`)
		case "/api/v1/policy":
			if r.URL.Query().Get("have") == "v2" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("X-Policy-Version", "v2")
			_, _ = w.Write(pushed)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer console.Close()

	p, m := newTestPolicy(t, config{bundlePath: writeFile(t, t.TempDir(), "p.bin", golden(t, "policy.bin")), policySync: true})
	p.sync = true
	p.snk = sink.New(console.URL, sink.Registration{}, quietLog())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := p.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()

	deadline := time.Now().Add(5 * time.Second)
	for {
		p.mu.Lock()
		done := p.Enforce() && bytes.Equal(p.last, pushed) && m.lastEnforce(t) == 1
		p.mu.Unlock()
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("console mode/policy not applied: enforce=%v pushed=%v", p.Enforce(), bytes.Equal(p.last, pushed))
		}
		time.Sleep(10 * time.Millisecond)
	}
}
