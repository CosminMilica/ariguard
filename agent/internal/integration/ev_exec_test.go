//go:build integration && linux

package integration

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/CosminMilica/ariguard/agent/internal/telemetry"
	"github.com/CosminMilica/ariguard/agent/internal/telemetry/sensor"
)

// clockTicks is USER_HZ, the unit of /proc/<pid>/stat starttime (100 on every Linux arch).
const clockTicks = 100

var verifierStats = regexp.MustCompile(`processed (\d+) insns .* peak_states (\d+)`)

// TestEvExec loads the telemetry object with offsets from this kernel's BTF and checks ev_exec
// against /proc for a process it starts: ppid, start time, uid, comm and argv (E0.3).
func TestEvExec(t *testing.T) {
	s, offs := openSensor(t, ebpf.CollectionOptions{Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats}})
	release, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	t.Logf("kernel %s, offsets %v", strings.TrimSpace(string(release)), offs)
	if m := verifierStats.FindStringSubmatch(s.VerifierLog()); m != nil {
		t.Logf("verifier: %s processed %s insns, peak_states %s", telemetry.ProgramExec, m[1], m[2])
	} else {
		t.Errorf("no verifier stats in log: %q", s.VerifierLog())
	}

	ctx, cancel := context.WithCancel(context.Background())
	events := make(chan telemetry.Exec, 1024)
	done := make(chan error, 1)
	go func() {
		done <- s.Read(ctx, func(ev telemetry.Exec) {
			select {
			case events <- ev:
			default:
			}
		}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	marker := "ev-exec-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	t.Run("argv", func(t *testing.T) {
		checkExec(t, events, self, []string{self, marker, "two words", ""}, false)
	})
	t.Run("truncated", func(t *testing.T) {
		checkExec(t, events, self, []string{self, marker, strings.Repeat("a", 600)}, true)
	})
}

// openSensor loads and attaches the telemetry object; it skips (or fails under
// ARIGUARD_REQUIRE_OBJECT) without root or the object.
func openSensor(t *testing.T, opts ebpf.CollectionOptions) (*sensor.Sensor, map[string]uint32) {
	t.Helper()
	if os.Geteuid() != 0 {
		if os.Getenv("ARIGUARD_REQUIRE_OBJECT") != "" {
			t.Fatal("integration tests need root")
		}
		t.Skip("integration tests need root")
	}
	path := envOr("ARIGUARD_EV_OBJECT", filepath.Join(repoRoot(t), "bin", "ariguard-ev.bpf.o"))
	if _, err := os.Stat(path); err != nil {
		if os.Getenv("ARIGUARD_REQUIRE_OBJECT") != "" {
			t.Fatal(err)
		}
		t.Skipf("telemetry object: %v", err)
	}
	spec, offs, err := sensor.Spec(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := sensor.Open(spec, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, offs
}

// checkExec starts the test binary with args (it only sleeps), then compares its exec event
// with what /proc reports while it is alive.
func checkExec(t *testing.T, events <-chan telemetry.Exec, self string, args []string, truncated bool) {
	t.Helper()
	cmd := exec.Command(self, args[1:]...)
	cmd.Args = args
	cmd.Env = append(os.Environ(), stepsEnv+"=sleep,sleep,sleep,sleep,sleep")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	startTicks, err := procStartTicks(pid)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Wait() }()

	var ev telemetry.Exec
	timeout := time.After(5 * time.Second)
	for found := false; !found; {
		select {
		case ev = <-events:
			found = ev.Tgid == uint32(pid)
		case <-timeout:
			t.Fatalf("no exec event for pid %d", pid)
		}
	}
	t.Logf("event: %+v", ev)

	if ev.Pid != uint32(pid) || ev.Ppid != uint32(os.Getpid()) {
		t.Errorf("pid/ppid = %d/%d, want %d/%d", ev.Pid, ev.Ppid, pid, os.Getpid())
	}
	if got := int64(ev.StartBoottimeNs / (1e9 / clockTicks)); got != startTicks {
		t.Errorf("start_boottime %d ns = %d ticks, /proc starttime %d", ev.StartBoottimeNs, got, startTicks)
	}
	if ev.UID != uint32(os.Getuid()) || ev.GID != uint32(os.Getgid()) {
		t.Errorf("uid/gid = %d/%d, want %d/%d", ev.UID, ev.GID, os.Getuid(), os.Getgid())
	}
	if ev.CgroupID == 0 {
		t.Error("cgroup_id is 0")
	}
	if want := filepath.Base(self); !strings.HasPrefix(want, ev.Comm) || ev.Comm == "" {
		t.Errorf("comm = %q, want a prefix of %q", ev.Comm, want)
	}
	if ev.ArgvUnreadable || ev.ArgvTruncated != truncated {
		t.Errorf("flags: truncated=%v unreadable=%v, want truncated=%v", ev.ArgvTruncated, ev.ArgvUnreadable, truncated)
	}
	if !truncated {
		if !slices.Equal(ev.Argv, args) {
			t.Errorf("argv = %q, want %q", ev.Argv, args)
		}
		return
	}
	block := strings.Join(args, "\x00")[:telemetry.ExecArgvLen-1]
	if got := strings.Join(ev.Argv, "\x00"); got != block {
		t.Errorf("truncated argv = %q, want the first %d bytes %q", got, len(block), block)
	}
}

func procStartTicks(pid int) (int64, error) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	// Fields after the parenthesised comm; starttime is field 22, the 20th after it.
	rest := string(raw[strings.LastIndexByte(string(raw), ')')+2:])
	return strconv.ParseInt(strings.Fields(rest)[19], 10, 64)
}
