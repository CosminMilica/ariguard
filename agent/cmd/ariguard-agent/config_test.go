package main

import (
	"errors"
	"flag"
	"io"
	"testing"
	"time"

	"github.com/CosminMilica/ariguard/agent/internal/responder"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

func parse(t *testing.T, env map[string]string, args ...string) (config, error) {
	t.Helper()
	fs := flag.NewFlagSet("ariguard-agent", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return parseConfig(fs, args, func(k string) string { return env[k] })
}

func TestParseConfigDefaults(t *testing.T) {
	c, err := parse(t, nil, "--object", "o.bpf", "--bundle", "p.bin")
	if err != nil {
		t.Fatal(err)
	}
	want := config{
		objectPath: "o.bpf", bundlePath: "p.bin", auditOut: "-",
		isolate: responder.ModeOff, isolateFallback: responder.FallbackOff,
		policySync: true, learnWindow: 10 * time.Second, protectedNS: "ariguard-system",
		stateCapacity: uint(fsm.MaxTrackedWorkloads),
	}
	if c != want {
		t.Errorf("got %+v, want %+v", c, want)
	}
}

func TestParseConfigAllFlags(t *testing.T) {
	c, err := parse(t, map[string]string{"ARIGUARD_TOKEN": "from-env"},
		"--object", "o", "--bundle", "b", "--audit-out", "a.jsonl", "--kubeconfig", "kc",
		"--enforce", "--deny", "--metrics-addr", ":9102", "--bpf-stats", "--sink-url", "http://c:8080",
		"--isolate", "dryrun", "--isolate-fallback", "evict", "--policy-sync=false",
		"--policy-pubkey", "k.pub", "--learn", "--learn-window", "3s", "--telemetry", "ev.bpf.o",
		"--protected-namespaces", "ariguard,ariguard-agent", "--fsm-state-capacity", "65536")
	if err != nil {
		t.Fatal(err)
	}
	want := config{
		objectPath: "o", bundlePath: "b", auditOut: "a.jsonl", kubeconfig: "kc",
		enforce: true, deny: true, metricsAddr: ":9102", bpfStats: true, sinkURL: "http://c:8080",
		authToken: "from-env", isolate: responder.ModeDryRun, isolateFallback: responder.FallbackEvict,
		policyPubkey: "k.pub", learn: true, learnWindow: 3 * time.Second, telemetry: "ev.bpf.o",
		protectedNS: "ariguard,ariguard-agent", stateCapacity: 65536,
	}
	if c != want {
		t.Errorf("got %+v, want %+v", c, want)
	}
}

func TestParseConfigAuthTokenFlagOverridesEnv(t *testing.T) {
	c, err := parse(t, map[string]string{"ARIGUARD_TOKEN": "env"}, "--object", "o", "--bundle", "b", "--auth-token", "flag")
	if err != nil {
		t.Fatal(err)
	}
	if c.authToken != "flag" {
		t.Errorf("authToken = %q, want flag", c.authToken)
	}
}

func TestParseConfigErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		flag string
	}{
		"missing object":   {args: []string{"--bundle", "b"}},
		"missing bundle":   {args: []string{"--object", "o"}},
		"bad isolate":      {args: []string{"--object", "o", "--bundle", "b", "--isolate", "bogus"}, flag: "--isolate"},
		"bad fallback":     {args: []string{"--object", "o", "--bundle", "b", "--isolate-fallback", "x"}, flag: "--isolate-fallback"},
		"unknown flag":     {args: []string{"--nope"}},
		"bad learn-window": {args: []string{"--object", "o", "--bundle", "b", "--learn-window", "soon"}},
		"zero capacity":    {args: []string{"--object", "o", "--bundle", "b", "--fsm-state-capacity", "0"}, flag: "--fsm-state-capacity"},
		"huge capacity":    {args: []string{"--object", "o", "--bundle", "b", "--fsm-state-capacity", "4294967296"}, flag: "--fsm-state-capacity"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parse(t, nil, tc.args...)
			if err == nil {
				t.Fatal("no error")
			}
			var fe *flagValueError
			switch {
			case tc.flag != "" && (!errors.As(err, &fe) || fe.flag != tc.flag):
				t.Errorf("error %v, want a flagValueError for %s", err, tc.flag)
			case tc.flag == "" && errors.As(err, &fe):
				t.Errorf("error %v is a flagValueError, want a plain error", err)
			}
		})
	}
	if _, err := parse(t, nil, "--bundle", "b"); !errors.Is(err, errRequired) {
		t.Errorf("missing object: %v, want errRequired", err)
	}
}

func TestParseK8sMode(t *testing.T) {
	for in, want := range map[string]k8sMode{"auto": k8sAuto, "off": k8sOff} {
		if got, err := parseK8sMode(in); err != nil || got != want {
			t.Errorf("parseK8sMode(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := parseK8sMode("on"); err == nil {
		t.Error("parseK8sMode(on) accepted")
	}
}
