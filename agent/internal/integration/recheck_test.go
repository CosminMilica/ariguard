//go:build integration && linux

package integration

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CosminMilica/ariguard/agent/internal/loader"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// S.2: the LSM programs re-check pointer predicates on the kernel's copy of the argument, so a
// path swapped after sys_enter read it (TOCTOU) or written another way ("//", "/./", a dirfd,
// a symlink) still matches.

// secretBundle is one rule, "secret", with a single event bound to hook through a path predicate.
// A kill rule moves normal -> hit; a deny rule stays in normal and refuses every match.
func secretBundle(hook, pathArg, kind uint32, pattern string, action uint32) *fsm.Bundle {
	to := uint32(1)
	if action == fsm.ActionDeny {
		to = 0
	}
	return &fsm.Bundle{
		Rules:       []fsm.Rule{{NumStates: 2, NumEvents: 1, Scope: fsm.ScopeProcess, TerminalFrom: 1}},
		Transitions: []fsm.Transition{{NextState: to, Action: action}, {NextState: 1}},
		Bindings:    []fsm.Binding{pathBinding(hook, 0, 0, pathArg, kind, pattern)},
		Meta: fsm.Meta{Rules: []fsm.RuleMeta{{
			Name: "secret", Scope: "process", States: []string{"normal", "hit"}, Events: []string{"secret_access"},
		}}},
	}
}

// secretDir creates a short directory under /tmp (patterns are at most 31 bytes) with a file
// "key" and a copy of `true` named "bin", and returns it.
func secretDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ags")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.WriteFile(filepath.Join(dir, "key"), []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bin"), src, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// recheckHarness loads the object with the re-check and applies b; it skips unless hook is
// re-checked on the kernel's copy on this kernel.
func recheckHarness(t *testing.T, b *fsm.Bundle, hook string) *harness {
	t.Helper()
	if !bpfLSMActive() {
		t.Skip("BPF LSM not active (needs lsm=bpf on the kernel cmdline)")
	}
	h := newHarness(t, loadObject(t), b)
	if got := h.obj.Recheck()[hook]; got != loader.CoverageKernel {
		t.Skipf("%s re-check coverage is %q on this kernel", hook, got)
	}
	h.setEnforce(t, 1)
	t.Cleanup(func() { h.setEnforce(t, 0) })
	return h
}

func countAction(records []fsm.AuditRecord, action uint32, enforced bool) int {
	n := 0
	for _, r := range records {
		if r.Action == action && (!enforced || r.Enforced == 1) {
			n++
		}
	}
	return n
}

type variant struct {
	name     string
	steps    []string
	mismatch bool // sys_enter cannot see the match, the LSM side catches it up
}

func checkKilled(t *testing.T, h *harness, vs []variant) {
	t.Helper()
	for _, v := range vs {
		t.Run(v.name, func(t *testing.T) {
			killed, records := h.runEnforce(t, true, v.steps...)
			if !killed || countAction(records, fsm.ActionKill, true) == 0 {
				t.Fatalf("not killed (killed=%v); records=%+v", killed, records)
			}
			if got := countAction(records, fsm.ActionToctouMismatch, false) > 0; got != v.mismatch {
				t.Fatalf("toctou_mismatch recorded = %v, want %v; records=%+v", got, v.mismatch, records)
			}
		})
	}
}

func TestRecheckOpenVariants(t *testing.T) {
	dir := secretDir(t)
	link := dir + "-link"
	if err := os.Symlink(filepath.Join(dir, "key"), link); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(link) })
	h := recheckHarness(t, secretBundle(fsm.HookOpenat, 1, fsm.PathPrefix, dir+"/", fsm.ActionKill), "openat")

	t.Run("benign open untouched", func(t *testing.T) {
		killed, records := h.runEnforce(t, true, "openat:/etc/hostname")
		if killed || len(records) != 0 {
			t.Fatalf("killed=%v records=%+v", killed, records)
		}
	})
	base := strings.TrimPrefix(dir, "/tmp/")
	checkKilled(t, h, []variant{
		{name: "direct", steps: []string{"openat:" + dir + "/key"}},
		{name: "double slash", steps: []string{"openat:/tmp//" + base + "/key"}, mismatch: true},
		{name: "dot segment", steps: []string{"openat:/tmp/./" + base + "/key"}, mismatch: true},
		{name: "dirfd", steps: []string{"openat-dirfd:" + dir + ":key"}, mismatch: true},
		{name: "symlink", steps: []string{"openat:" + link}, mismatch: true},
	})
}

// TestRecheckSymlinkedPattern: a pattern that names a path through a symlinked directory (like
// /var/run -> /run) matches at sys_enter but not on the resolved kernel path. That is not a decoy:
// the deny must hold and no mismatch is recorded.
func TestRecheckSymlinkedPattern(t *testing.T) {
	dir := secretDir(t)
	alias := dir + "-d"
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(alias) })
	h := recheckHarness(t, secretBundle(fsm.HookOpenat, 1, fsm.PathPrefix, alias+"/", fsm.ActionDeny), "openat")
	_, out, records := h.runOut(t, true, "openat-probe:"+alias+"/key")
	if strings.TrimSpace(out) != "eperm" {
		t.Fatalf("open through the pattern's symlinked path: %q, want eperm; records=%+v", out, records)
	}
	if n := countAction(records, fsm.ActionToctouMismatch, false); n != 0 {
		t.Fatalf("%d toctou_mismatch records for a symlinked pattern; records=%+v", n, records)
	}
}

func TestRecheckExecVariants(t *testing.T) {
	dir := secretDir(t)
	link := dir + "-exe"
	if err := os.Symlink(filepath.Join(dir, "bin"), link); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(link) })
	h := recheckHarness(t, secretBundle(fsm.HookExecve, 0, fsm.PathPrefix, dir+"/", fsm.ActionKill), "execve")

	base := strings.TrimPrefix(dir, "/tmp/")
	checkKilled(t, h, []variant{
		{name: "direct", steps: []string{"execve:" + dir + "/bin"}},
		{name: "double slash", steps: []string{"execve:/tmp//" + base + "/bin"}, mismatch: true},
		{name: "dot segment", steps: []string{"execve:/tmp/./" + base + "/bin"}, mismatch: true},
		{name: "symlink", steps: []string{"execve:" + link}, mismatch: true},
	})
}

// raceIterations keeps the race test to a few seconds per kernel; it still yields thousands of
// opens where sys_enter and the kernel copy saw different paths.
const raceIterations = 20000

// TestRecheckRace swaps the path between a benign and a protected file while opening it in a
// loop, against a rule that denies every protected open: no open may reach the protected file.
func TestRecheckRace(t *testing.T) {
	dir := secretDir(t)
	h := recheckHarness(t, secretBundle(fsm.HookOpenat, 1, fsm.PathPrefix, dir+"/", fsm.ActionDeny), "openat")
	_, out, records := h.runOut(t, true, fmt.Sprintf("race-open:/etc/hostname|%s/key|%d", dir, raceIterations))
	reached := strings.Count(out, "protected\n")
	summary := "eperm=?"
	if i := strings.LastIndex(out, "eperm="); i >= 0 {
		summary = strings.TrimSpace(out[i:])
	}
	eperm := summary != "eperm=?" && summary != "eperm=0"
	t.Logf("protected opens reached=%d, %s, mismatches=%d, enforced denies=%d", reached, summary,
		countAction(records, fsm.ActionToctouMismatch, false), countAction(records, fsm.ActionDeny, true))
	if reached != 0 {
		t.Fatalf("%d opens reached the protected file", reached)
	}
	if !eperm {
		t.Fatalf("no open was refused; output %q", out)
	}
}

// TestRecheckFallback is the sys_enter-only path (no BPF LSM, as on main): every hook reports
// user coverage, and a symlink to a protected file is not seen.
func TestRecheckFallback(t *testing.T) {
	requireRoot(t)
	dir := secretDir(t)
	link := dir + "-link"
	if err := os.Symlink(filepath.Join(dir, "key"), link); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(link) })
	objPath := envOr("ARIGUARD_OBJECT", filepath.Join(repoRoot(t), "bin", "ariguard.bpf.o"))
	obj, err := loader.Load(objPath, slog.New(slog.NewTextHandler(io.Discard, nil)), loader.WithoutLSM())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(func() { _ = obj.Close() })
	h := newHarness(t, obj, secretBundle(fsm.HookOpenat, 1, fsm.PathPrefix, dir+"/", fsm.ActionKill))
	for hook, level := range obj.Recheck() {
		if level != loader.CoverageUser {
			t.Errorf("%s coverage %q without LSM, want %q", hook, level, loader.CoverageUser)
		}
	}
	h.setEnforce(t, 1)
	t.Cleanup(func() { h.setEnforce(t, 0) })

	if killed, records := h.runEnforce(t, true, "openat:"+link); killed || len(records) != 0 {
		t.Fatalf("symlink open seen without the re-check (killed=%v records=%+v)", killed, records)
	}
}

// TestRecheckConnect needs the socket LSM hooks (not in the vimto kernels; the CI host leg has
// them): a connect to a protected unix socket through a symlink, a relative path or "//" is
// matched on the name the server bound.
func TestRecheckConnect(t *testing.T) {
	dir := secretDir(t)
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	link := dir + "-sock"
	if err := os.Symlink(sock, link); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(link) })
	h := recheckHarness(t, secretBundle(fsm.HookConnect, 1, fsm.PathSunPrefix, sock, fsm.ActionKill), "connect")

	base := strings.TrimPrefix(dir, "/tmp/")
	checkKilled(t, h, []variant{
		{name: "direct", steps: []string{"connect-unix:" + sock}},
		{name: "double slash", steps: []string{"connect-unix:/tmp//" + base + "/s"}, mismatch: true},
		{name: "relative", steps: []string{"chdir:" + dir, "connect-unix:s"}, mismatch: true},
		{name: "symlink", steps: []string{"connect-unix:" + link}, mismatch: true},
	})
}
