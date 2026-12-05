package loader

import (
	"testing"

	"github.com/CosminMilica/ariguard/pkg/fsm"
)

func TestRecheckCoverage(t *testing.T) {
	all := map[uint32]bool{fsm.HookOpenat: true, fsm.HookExecve: true, fsm.HookExecveat: true, fsm.HookConnect: true}
	for name, tc := range map[string]struct {
		records map[uint32]bool
		lsm     map[string]bool
		want    map[string]string
	}{
		"no BPF LSM": {records: map[uint32]bool{}, lsm: map[string]bool{},
			want: map[string]string{"openat": CoverageUser, "execve": CoverageUser, "execveat": CoverageUser, "connect": CoverageUser}},
		"everything": {records: all, lsm: map[string]bool{"lsm_file_open": true, "lsm_bprm_check": true, "lsm_socket_connect": true, "lsm_unix_connect": true},
			want: map[string]string{"openat": CoverageKernel, "execve": CoverageKernel, "execveat": CoverageKernel, "connect": CoverageKernel}},
		"no socket LSM hooks": {records: map[uint32]bool{fsm.HookOpenat: true, fsm.HookExecve: true, fsm.HookExecveat: true}, lsm: map[string]bool{"lsm_file_open": true, "lsm_bprm_check": true},
			want: map[string]string{"openat": CoverageKernel, "execve": CoverageKernel, "execveat": CoverageKernel, "connect": CoverageUser}},
		"AF_INET only": {records: all, lsm: map[string]bool{"lsm_file_open": true, "lsm_bprm_check": true, "lsm_socket_connect": true},
			want: map[string]string{"openat": CoverageKernel, "execve": CoverageKernel, "execveat": CoverageKernel, "connect": CoveragePartial}},
		"record not attached": {records: map[uint32]bool{}, lsm: map[string]bool{"lsm_file_open": true},
			want: map[string]string{"openat": CoverageUser, "execve": CoverageUser, "execveat": CoverageUser, "connect": CoverageUser}},
	} {
		t.Run(name, func(t *testing.T) {
			got := RecheckCoverage(tc.records, tc.lsm)
			for h, w := range tc.want {
				if got[h] != w {
					t.Errorf("%s = %q, want %q (all %v)", h, got[h], w, got)
				}
			}
		})
	}
}

func TestRecheckTablesAgree(t *testing.T) {
	for hook, prog := range RecheckPrograms {
		if len(RecheckConsumers[hook]) == 0 {
			t.Errorf("%s has no consumer", prog)
		}
	}
	vars := map[string]bool{}
	for _, f := range RecheckFields {
		vars[f.Var] = true
	}
	for prog, needs := range recheckNeeds {
		for _, v := range needs {
			if !vars[v] {
				t.Errorf("%s needs %s, which is not in RecheckFields", prog, v)
			}
		}
	}
}
