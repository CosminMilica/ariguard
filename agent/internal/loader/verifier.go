package loader

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	// VerifierInsnLimit is the kernel's processed-instruction limit (BPF_COMPLEXITY_LIMIT_INSNS).
	VerifierInsnLimit = 1_000_000
	// VerifierCeiling fails any program above 70% of VerifierInsnLimit.
	VerifierCeiling = VerifierInsnLimit * 7 / 10
	// A regression needs both: more than RegressionPercent and more than RegressionMinInsns over baseline.
	RegressionPercent  = 15
	RegressionMinInsns = 2_000
)

// ProgramStats is what the verifier reports for one program on one kernel.
type ProgramStats struct {
	Program    string `json:"program"`
	Insns      int    `json:"insns,omitempty"`
	PeakStates int    `json:"peak_states,omitempty"`
	Skipped    string `json:"skipped,omitempty"`
	Error      string `json:"error,omitempty"`
}

// BaselineEntry is the committed verifier cost of one program.
type BaselineEntry struct {
	Insns      int `json:"insns"`
	PeakStates int `json:"peak_states"`
}

// Baseline maps kernel label -> program -> committed cost.
type Baseline map[string]map[string]BaselineEntry

var statsLine = regexp.MustCompile(`processed (\d+) insns \(limit \d+\) max_states_per_insn \d+ total_states \d+ peak_states (\d+)`)

// ParseVerifierStats extracts processed insns and peak states from a LogLevelStats verifier log.
func ParseVerifierStats(log string) (insns, peakStates int, err error) {
	m := statsLine.FindStringSubmatch(log)
	if m == nil {
		return 0, 0, fmt.Errorf("no verifier stats line in log %q", log)
	}
	insns, _ = strconv.Atoi(m[1])
	peakStates, _ = strconv.Atoi(m[2])
	return insns, peakStates, nil
}

// movingKernels change under the same label (rolling images, the runner kernel), so they
// get the ceiling check only.
var movingKernels = map[string]bool{"stable": true, "7.0": true, "host": true, "": true}

// RegressionChecked reports whether kernel is pinned enough to compare against a baseline. The
// baseline holds x86 numbers, so arm64 legs (label suffix -arm64) get the ceiling check only.
func RegressionChecked(kernel string) bool {
	return !movingKernels[kernel] && !strings.HasSuffix(kernel, "-arm64")
}

// Violation is one program breaking the verifier budget.
type Violation struct {
	Program string `json:"program"`
	Reason  string `json:"reason"`
}

func (v Violation) Error() string { return v.Program + ": " + v.Reason }

// CheckVerifierBudget returns one violation per program that failed to load, is above
// VerifierCeiling, or (when regression is set) has no baseline or regressed past it.
func CheckVerifierBudget(stats []ProgramStats, baseline map[string]BaselineEntry, regression bool) []Violation {
	var out []Violation
	add := func(s ProgramStats, format string, args ...any) {
		out = append(out, Violation{Program: s.Program, Reason: fmt.Sprintf(format, args...)})
	}
	for _, s := range stats {
		switch {
		case s.Skipped != "":
			continue
		case s.Error != "":
			add(s, "failed to load: %s", s.Error)
			continue
		case s.Insns > VerifierCeiling:
			add(s, "%d insns processed, above the %d ceiling (70%% of %d)", s.Insns, VerifierCeiling, VerifierInsnLimit)
		}
		if !regression {
			continue
		}
		base, ok := baseline[s.Program]
		if !ok {
			add(s, "no baseline entry (run make verifier-baseline)")
			continue
		}
		delta := s.Insns - base.Insns
		if delta > RegressionMinInsns && s.Insns*100 > base.Insns*(100+RegressionPercent) {
			add(s, "%d insns processed, +%d (%.1f%%) over baseline %d",
				s.Insns, delta, 100*float64(delta)/float64(base.Insns), base.Insns)
		}
	}
	return out
}
