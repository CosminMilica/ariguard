//go:build linux

package statemap

import (
	"errors"
	"os"
	"syscall"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/CosminMilica/ariguard/agent/internal/fsmgc"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// Map is AG_STATE with its AG_RULES.
type Map struct{ State, RuleMap *ebpf.Map }

func (m Map) Entries() ([]fsmgc.Entry, error) {
	var out []fsmgc.Entry
	var e fsmgc.Entry
	it := m.State.Iterate()
	for it.Next(&e.Key, &e.State) {
		out = append(out, e)
	}
	return out, it.Err()
}

func (m Map) Rules() ([]fsm.Rule, error) {
	out := make([]fsm.Rule, fsm.MaxRules)
	for i := range out {
		if err := m.RuleMap.Lookup(uint32(i), &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// DeleteIfUnchanged re-reads e first; a sys_enter racing between that read and the delete can
// still lose one step.
func (m Map) DeleteIfUnchanged(e fsmgc.Entry) (bool, error) {
	var cur fsm.FsmState
	if err := m.State.Lookup(&e.Key, &cur); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		return false, err
	}
	if cur != e.State {
		return false, nil
	}
	if err := m.State.Delete(&e.Key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, err
	}
	return true, nil
}

func (m Map) Capacity() uint32 { return m.State.MaxEntries() }

// Now is CLOCK_MONOTONIC in ns, the clock of bpf_ktime_get_ns.
func Now() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(max(ts.Nano(), 0))
}

// Alive reports whether tgid exists. It is meaningful only in the host PID namespace, where the
// kernel's tgids are visible (see HostPIDNamespace).
func Alive(tgid uint32) bool {
	err := unix.Kill(int(tgid), 0)
	return err == nil || errors.Is(err, unix.EPERM)
}

// initPIDNamespace is PROC_PID_INIT_INO, the inode of the initial PID namespace.
const initPIDNamespace = 0xEFFFFFFC

// HostPIDNamespace reports whether this process runs in the initial PID namespace (hostPID).
func HostPIDNamespace() bool {
	fi, err := os.Stat("/proc/self/ns/pid")
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Ino == initPIDNamespace
}
