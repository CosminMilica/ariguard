package main

import (
	"errors"
	"flag"
	"fmt"
	"math"
	"time"

	"github.com/CosminMilica/ariguard/agent/internal/responder"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// config is the agent's launch configuration, parsed and validated before anything is loaded.
type config struct {
	objectPath      string
	bundlePath      string
	auditOut        string
	kubeconfig      string
	enforce         bool
	deny            bool
	metricsAddr     string
	bpfStats        bool
	sinkURL         string
	authToken       string
	isolate         responder.Mode
	isolateFallback responder.Fallback
	policySync      bool
	policyPubkey    string
	learn           bool
	learnWindow     time.Duration
	telemetry       string
	protectedNS     string // comma-separated
	stateCapacity   uint32
	k8s             k8sMode
}

// k8sMode selects the Kubernetes integration: pod identity, the kill-gate, isolation, learn-mode.
type k8sMode int

const (
	k8sAuto k8sMode = iota // use the API when reachable (in-cluster or --kubeconfig)
	k8sOff                 // no API: no pod names, kill-gate (AG_PODS), isolation or learn-mode
)

func parseK8sMode(s string) (k8sMode, error) {
	switch s {
	case "auto":
		return k8sAuto, nil
	case "off":
		return k8sOff, nil
	}
	return k8sAuto, fmt.Errorf("invalid k8s mode %q (want auto|off)", s)
}

// devFlags registers flags that exist only in dev builds (k8s_dev.go); it returns a func that
// applies them to the parsed config.
var devFlags func(fs *flag.FlagSet) func(*config) error

var errRequired = errors.New("--object and --bundle are required")

// flagValueError is an invalid flag value the agent reports and exits 2 on.
type flagValueError struct {
	flag string
	err  error
}

func (e *flagValueError) Error() string { return "invalid " + e.flag + ": " + e.err.Error() }
func (e *flagValueError) Unwrap() error { return e.err }

// parseConfig defines the agent flags on fs, parses args and validates the result.
func parseConfig(fs *flag.FlagSet, args []string, getenv func(string) string) (config, error) {
	var c config
	fs.StringVar(&c.objectPath, "object", "", "path to the ariguard eBPF object (required)")
	fs.StringVar(&c.bundlePath, "bundle", "", "path to the policy bundle v3 (required)")
	fs.StringVar(&c.auditOut, "audit-out", "-", `audit JSON lines output file, "-" for stdout`)
	fs.StringVar(&c.kubeconfig, "kubeconfig", "", "kubeconfig for pod names (empty: in-cluster config)")
	fs.BoolVar(&c.enforce, "enforce", false, "kill on matching kill actions in pod cgroups (default: detect only)")
	fs.BoolVar(&c.deny, "deny", false, "refuse deny-action syscalls with -EPERM via BPF LSM where a hook exists (needs --enforce and a kernel with BPF LSM; falls back to kill otherwise)")
	fs.StringVar(&c.metricsAddr, "metrics-addr", "", `Prometheus listen address such as ":9102" (empty: disabled)`)
	fs.BoolVar(&c.bpfStats, "bpf-stats", false, "enable BPF_STATS_RUN_TIME and expose per-program run-time metrics (small per-event overhead)")
	fs.StringVar(&c.sinkURL, "sink-url", "", `console base URL such as "http://console:8080" (empty: disabled)`)
	fs.StringVar(&c.authToken, "auth-token", getenv("ARIGUARD_TOKEN"), "shared bearer token for the console control plane (empty: none)")
	isolate := fs.String("isolate", "off", "autonomous workload isolation on a confirmed terminal mitigation: off|dryrun|on (on applies a deny-all NetworkPolicy; dryrun only labels the pod; needs Kubernetes API access)")
	isolateFallback := fs.String("isolate-fallback", "off", "extra isolation for CNIs that ignore NetworkPolicy (e.g. kindnet): off|evict (evict deletes the quarantined pod to cut its network now; destructive)")
	fs.BoolVar(&c.policySync, "policy-sync", true, "poll the console for a newer policy bundle and hot-swap it (control plane, F7; needs --sink-url)")
	fs.StringVar(&c.policyPubkey, "policy-pubkey", "", "path to an ed25519 public key file; when set, every policy bundle (the --bundle file and control-plane pushes) must carry a valid signature before it is applied (C2). Empty: no verification")
	fs.BoolVar(&c.learn, "learn", false, "learn-mode: emit full-syscall traces from this node's pods to the console for novel-chain mining (F11; needs --sink-url). Adds a second program per hook and extra load; off by default")
	fs.DurationVar(&c.learnWindow, "learn-window", 10*time.Second, "learn-mode: idle gap after which a per-process syscall trace is closed and posted")
	fs.StringVar(&c.telemetry, "telemetry", "", "path to the ev_* telemetry object (bin/ariguard-ev.bpf.o); exec events go to stdout as JSON lines. Experimental (E0.3); a load failure only disables telemetry")
	stateCapacity := fs.Uint("fsm-state-capacity", uint(fsm.MaxTrackedWorkloads), "entries in the FSM state map: chains in progress, one per pod (cgroup rules) or process (process rules). When full, a new chain is audited as state_full instead of evicting one in progress")
	fs.StringVar(&c.protectedNS, "protected-namespaces", "ariguard-system", "comma-separated namespaces autonomous isolation never touches (AriGuard's own), in addition to kube-system, kube-public and kube-node-lease")
	applyDev := func(*config) error { return nil }
	if devFlags != nil {
		applyDev = devFlags(fs)
	}
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if c.objectPath == "" || c.bundlePath == "" {
		fs.Usage()
		return config{}, errRequired
	}
	if *stateCapacity == 0 || *stateCapacity > math.MaxUint32 {
		return config{}, &flagValueError{flag: "--fsm-state-capacity", err: errors.New("must be between 1 and 2^32-1")}
	}
	c.stateCapacity = uint32(*stateCapacity)
	var err error
	if c.isolate, err = responder.ParseMode(*isolate); err != nil {
		return config{}, &flagValueError{flag: "--isolate", err: err}
	}
	if c.isolateFallback, err = responder.ParseFallback(*isolateFallback); err != nil {
		return config{}, &flagValueError{flag: "--isolate-fallback", err: err}
	}
	if err := applyDev(&c); err != nil {
		return config{}, err
	}
	return c, nil
}
