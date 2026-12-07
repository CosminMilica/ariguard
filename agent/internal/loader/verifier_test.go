package loader

import (
	"strings"
	"testing"
)

func TestParseVerifierStats(t *testing.T) {
	for name, tc := range map[string]struct {
		log         string
		insns, peak int
	}{
		"5.15": {
			log:   "verification time 34 usec\nstack depth 12\nprocessed 64 insns (limit 1000000) max_states_per_insn 1 total_states 5 peak_states 5 mark_read 1\n",
			insns: 64, peak: 5,
		},
		"7.2": {
			log:   "verification time 86 usec\nstack depth 16 max 16\ninsns processed 68\nprocessed 68 insns (limit 1000000) max_states_per_insn 1 total_states 6 peak_states 6 mark_read 0\n",
			insns: 68, peak: 6,
		},
		"large": {
			log:   "processed 550934 insns (limit 1000000) max_states_per_insn 21 total_states 18333 peak_states 918 mark_read 412\n",
			insns: 550934, peak: 918,
		},
	} {
		t.Run(name, func(t *testing.T) {
			insns, peak, err := ParseVerifierStats(tc.log)
			if err != nil {
				t.Fatal(err)
			}
			if insns != tc.insns || peak != tc.peak {
				t.Errorf("got insns=%d peak=%d, want %d %d", insns, peak, tc.insns, tc.peak)
			}
		})
	}
	if _, _, err := ParseVerifierStats("verification time 34 usec\n"); err == nil {
		t.Error("log without a stats line parsed")
	}
}

func TestCheckVerifierBudget(t *testing.T) {
	baseline := map[string]BaselineEntry{"sw_a": {Insns: 100_000}, "sw_small": {Insns: 200}}
	for name, tc := range map[string]struct {
		stats      ProgramStats
		regression bool
		want       string
	}{
		"within budget":            {stats: ProgramStats{Program: "sw_a", Insns: 110_000}, regression: true},
		"above ceiling":            {stats: ProgramStats{Program: "sw_a", Insns: 700_001}, want: "above the 700000 ceiling"},
		"at ceiling":               {stats: ProgramStats{Program: "sw_a", Insns: 700_000}},
		"regression":               {stats: ProgramStats{Program: "sw_a", Insns: 115_001}, regression: true, want: "over baseline 100000"},
		"regression not checked":   {stats: ProgramStats{Program: "sw_a", Insns: 200_000}},
		"small program +50%":       {stats: ProgramStats{Program: "sw_small", Insns: 300}, regression: true},
		"over min but under 15%":   {stats: ProgramStats{Program: "sw_a", Insns: 114_000}, regression: true},
		"no baseline":              {stats: ProgramStats{Program: "sw_new", Insns: 10}, regression: true, want: "no baseline entry"},
		"no baseline, not checked": {stats: ProgramStats{Program: "sw_new", Insns: 10}},
		"load failure":             {stats: ProgramStats{Program: "sw_a", Error: "BPF program is too large"}, want: "failed to load"},
		"skipped":                  {stats: ProgramStats{Program: "lsm_x", Skipped: "no BTF"}, regression: true},
	} {
		t.Run(name, func(t *testing.T) {
			errs := CheckVerifierBudget([]ProgramStats{tc.stats}, baseline, tc.regression)
			switch {
			case tc.want == "" && len(errs) > 0:
				t.Errorf("unexpected errors: %v", errs)
			case tc.want != "" && (len(errs) != 1 || !strings.Contains(errs[0].Error(), tc.want)):
				t.Errorf("errors %v, want one containing %q", errs, tc.want)
			}
		})
	}
}

func TestRegressionChecked(t *testing.T) {
	for kernel, want := range map[string]bool{"5.15": true, "6.1": true, "6.6": true, "6.12": true, "7.0": false, "stable": false, "host": false, "": false, "6.6-arm64": false, "host-arm64": false} {
		if got := RegressionChecked(kernel); got != want {
			t.Errorf("RegressionChecked(%q) = %v, want %v", kernel, got, want)
		}
	}
}
