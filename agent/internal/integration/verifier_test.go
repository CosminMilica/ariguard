//go:build integration && linux

package integration

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/rlimit"

	"github.com/CosminMilica/ariguard/agent/internal/loader"
)

const (
	kernelEnv         = "ARIGUARD_KERNEL"          // CI matrix label: 5.15, 6.1, ..., stable, host
	verifierOutEnv    = "ARIGUARD_VERIFIER_OUT"    // write this kernel's stats as JSON here
	verifierUpdateEnv = "ARIGUARD_VERIFIER_UPDATE" // rewrite this kernel's baseline entry instead of checking
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		return
	}
	if os.Getenv("ARIGUARD_REQUIRE_OBJECT") != "" {
		t.Fatal("integration tests need root")
	}
	t.Skip("integration tests need root")
}

// TestVerifierStats loads every program with verifier stats, prints them, and fails on
// the budget in loader.CheckVerifierBudget against testdata/verifier/baseline.json.
func TestVerifierStats(t *testing.T) {
	requireRoot(t)
	root := repoRoot(t)
	kernel := envOr(kernelEnv, "host")
	stats, err := loader.VerifierStats(envOr("ARIGUARD_OBJECT", filepath.Join(root, "bin", "ariguard.bpf.o")))
	if err != nil {
		t.Fatal(err)
	}
	baselinePath := filepath.Join(root, "testdata", "verifier", "baseline.json")
	baseline, err := readBaseline(baselinePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("verifier stats on kernel %s (%s)\n%s", kernel, kernelRelease(), statsTable(stats, baseline[kernel]))
	baselined := loader.RegressionChecked(kernel)
	violations := loader.CheckVerifierBudget(stats, baseline[kernel], baselined)

	if out := os.Getenv(verifierOutEnv); out != "" {
		writeJSON(t, out, map[string]any{
			"kernel": kernel, "release": kernelRelease(), "baselined": baselined,
			"programs": stats, "violations": violations,
		})
	}
	if os.Getenv(verifierUpdateEnv) != "" {
		if !baselined {
			t.Skipf("kernel %s is not baselined", kernel)
		}
		entries := map[string]loader.BaselineEntry{}
		for _, s := range stats {
			if s.Error != "" {
				t.Fatalf("%s failed to load, not baselining: %s", s.Program, s.Error)
			}
			if s.Skipped == "" {
				entries[s.Program] = loader.BaselineEntry{Insns: s.Insns, PeakStates: s.PeakStates}
			}
		}
		baseline[kernel] = entries
		writeJSON(t, baselinePath, baseline)
		return
	}
	for _, v := range violations {
		t.Error(v)
	}
}

// TestVerifierGateRejectsBloat proves the gate end to end on this kernel: a bounded loop
// the verifier walks for ~800k insns (above the ceiling, below the kernel limit) loads,
// and the stats it reports fail loader.CheckVerifierBudget.
func TestVerifierGateRejectsBloat(t *testing.T) {
	requireRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	const iterations = 400_000
	prog, err := ebpf.NewProgramWithOptions(&ebpf.ProgramSpec{
		Name: "bloat",
		Type: ebpf.SocketFilter,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Add.Imm(asm.R0, 1).WithSymbol("loop"),
			asm.JLT.Imm(asm.R0, iterations, "loop"),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
		License: "MIT",
	}, ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats})
	if err != nil {
		t.Fatalf("load bloated program: %v", err)
	}
	t.Cleanup(func() { _ = prog.Close() })
	insns, peak, err := loader.ParseVerifierStats(prog.VerifierLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("bloated program: %d insns processed, peak_states %d", insns, peak)
	if insns <= loader.VerifierCeiling || insns >= loader.VerifierInsnLimit {
		t.Fatalf("fixture processed %d insns, want between %d and %d", insns, loader.VerifierCeiling, loader.VerifierInsnLimit)
	}
	got := loader.CheckVerifierBudget([]loader.ProgramStats{{Program: "bloat", Insns: insns, PeakStates: peak}}, nil, false)
	if len(got) != 1 || !strings.Contains(got[0].Reason, "ceiling") {
		t.Fatalf("gate returned %v, want one ceiling violation", got)
	}
}

func readBaseline(path string) (loader.Baseline, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return loader.Baseline{}, nil
	}
	if err != nil {
		return nil, err
	}
	var b loader.Baseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if b == nil {
		b = loader.Baseline{}
	}
	return b, nil
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func kernelRelease() string {
	raw, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(raw))
}

func statsTable(stats []loader.ProgramStats, baseline map[string]loader.BaselineEntry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-24s %9s %7s %9s %11s\n", "program", "insns", "% of 1M", "vs base", "peak_states")
	for _, s := range stats {
		switch {
		case s.Error != "":
			fmt.Fprintf(&b, "%-24s FAILED: %s\n", s.Program, s.Error)
			continue
		case s.Skipped != "":
			fmt.Fprintf(&b, "%-24s skipped: %s\n", s.Program, s.Skipped)
			continue
		}
		delta := "new"
		if base, ok := baseline[s.Program]; ok && base.Insns > 0 {
			delta = fmt.Sprintf("%+.1f%%", 100*float64(s.Insns-base.Insns)/float64(base.Insns))
		}
		fmt.Fprintf(&b, "%-24s %9d %6.1f%% %9s %11d\n", s.Program, s.Insns,
			100*float64(s.Insns)/loader.VerifierInsnLimit, delta, s.PeakStates)
	}
	return b.String()
}
