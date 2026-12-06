package metrics

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeReader struct {
	c   Counters
	err error
}

func (f fakeReader) Read() (Counters, error) { return f.c, f.err }

func TestFormat(t *testing.T) {
	got := Format(Counters{Events: 7, Kills: 2, Denies: 4, AuditDropped: 1, ReadFailed: 3, Toctou: 5,
		State: &StateStats{Capacity: 16384, Full: true, Entries: map[string]uint64{"cgroup": 2, "process": 9},
			Swept: map[string]uint64{"exited": 4, "expired": 1}},
		Recheck: map[string]string{"openat": "kernel", "connect": "partial"},
		Rings:   []RingStat{{Ring: "audit", Dropped: 9, Lost: 8}, {Ring: "priority"}}})
	for _, want := range []string{
		"# TYPE ariguard_events_total counter\nariguard_events_total 7\n",
		"# TYPE ariguard_kills_total counter\nariguard_kills_total 2\n",
		"# TYPE ariguard_denies_total counter\nariguard_denies_total 4\n",
		"# TYPE ariguard_audit_dropped_total counter\nariguard_audit_dropped_total 1\n",
		"# TYPE ariguard_read_failures_total counter\nariguard_read_failures_total 3\n",
		"# TYPE ariguard_toctou_mismatches_total counter\nariguard_toctou_mismatches_total 5\n",
		"# TYPE ariguard_fsm_state_full gauge\nariguard_fsm_state_full 1\n",
		"# TYPE ariguard_fsm_state_entries gauge\nariguard_fsm_state_entries{scope=\"cgroup\"} 2\nariguard_fsm_state_entries{scope=\"process\"} 9\n",
		"# TYPE ariguard_fsm_state_capacity gauge\nariguard_fsm_state_capacity 16384\n",
		"# TYPE ariguard_fsm_state_swept_total counter\nariguard_fsm_state_swept_total{reason=\"exited\"} 4\nariguard_fsm_state_swept_total{reason=\"expired\"} 1\n",
		"# TYPE ariguard_ring_dropped_total counter\nariguard_ring_dropped_total{ring=\"audit\"} 9\nariguard_ring_dropped_total{ring=\"priority\"} 0\n",
		"# TYPE ariguard_events_lost_total counter\nariguard_events_lost_total{ring=\"audit\"} 8\nariguard_events_lost_total{ring=\"priority\"} 0\n",
		"# TYPE ariguard_toctou_recheck gauge\nariguard_toctou_recheck{hook=\"connect\",level=\"partial\"} 1\nariguard_toctou_recheck{hook=\"openat\",level=\"kernel\"} 1\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

func TestHandler(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler(fakeReader{c: Counters{Kills: 3}}).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "ariguard_kills_total 3\n") {
		t.Fatalf("code %d body %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	Handler(fakeReader{err: errors.New("boom")}).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 500 {
		t.Fatalf("code %d, want 500", rec.Code)
	}
}

func TestServe(t *testing.T) {
	if err := Serve(context.Background(), "127.0.0.1:99999", fakeReader{}, NewHealth()); err == nil {
		t.Fatal("expected a listen error for an invalid port")
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- Serve(ctx, "127.0.0.1:0", fakeReader{}, NewHealth()) }()
	cancel()
	if err := <-errc; err != nil {
		t.Fatalf("serve: %v", err)
	}
}

func TestServeShutsDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, ln, fakeReader{c: Counters{Events: 5}}, NewHealth()) }()
	resp, err := http.Get("http://" + ln.Addr().String() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "ariguard_events_total 5") {
		t.Fatalf("body %s", body)
	}
	cancel()
	if err := <-errc; err != nil {
		t.Fatalf("serve: %v", err)
	}
}

func TestFormatWorkloads(t *testing.T) {
	got := FormatWorkloads([]Workload{
		{Pod: "web", Namespace: "prod", Node: "n1", Comm: "nginx", Rule: "escape", State: 2},
		{Pod: "db", Namespace: "prod", Node: "n1", Comm: "pg", State: 9},
	})
	for _, want := range []string{
		"# TYPE ariguard_workload_state gauge\n",
		`ariguard_workload_state{pod="web",namespace="prod",node="n1",comm="nginx",rule="escape"} 2` + "\n",
		`ariguard_workload_state{pod="db",namespace="prod",node="n1",comm="pg",rule=""} 4` + "\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

type workloadReader struct {
	fakeReader
	ws []Workload
}

func (f workloadReader) Workloads() ([]Workload, error) { return f.ws, nil }

func TestHandlerWorkloads(t *testing.T) {
	rec := httptest.NewRecorder()
	r := workloadReader{ws: []Workload{{Pod: "p", Namespace: "n", Node: "x", Comm: "c"}}}
	Handler(r).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(rec.Body.String(), `ariguard_workload_state{pod="p",namespace="n",node="x",comm="c",rule=""} 0`) {
		t.Fatalf("body %s", rec.Body)
	}
}

func TestFormatMemory(t *testing.T) {
	got := FormatMemory(1234)
	for _, want := range []string{
		"# TYPE ariguard_bpf_map_bytes gauge\n",
		"ariguard_bpf_map_bytes 1234\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

func TestFormatPrograms(t *testing.T) {
	if got := FormatPrograms(nil); got != "" {
		t.Errorf("empty slice rendered %q, want nothing", got)
	}
	got := FormatPrograms([]ProgramStat{
		{Name: "sw_openat", Runs: 10, RuntimeNs: 500},
		{Name: "lsm_mount", Runs: 3, RuntimeNs: 120},
	})
	for _, want := range []string{
		"# TYPE ariguard_program_run_time_ns_total counter\n",
		`ariguard_program_run_time_ns_total{program="sw_openat"} 500` + "\n",
		`ariguard_program_run_time_ns_total{program="lsm_mount"} 120` + "\n",
		"# TYPE ariguard_program_runs_total counter\n",
		`ariguard_program_runs_total{program="sw_openat"} 10` + "\n",
		`ariguard_program_runs_total{program="lsm_mount"} 3` + "\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

type fullReader struct {
	fakeReader
	ps []ProgramStat
}

func (f fullReader) MapBytes() uint64                 { return 4096 }
func (f fullReader) Programs() ([]ProgramStat, error) { return f.ps, nil }

func TestHandlerMemoryAndPrograms(t *testing.T) {
	rec := httptest.NewRecorder()
	r := fullReader{ps: []ProgramStat{{Name: "sw_openat", Runs: 2, RuntimeNs: 9}}}
	Handler(r).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		"ariguard_bpf_map_bytes 4096\n",
		`ariguard_program_run_time_ns_total{program="sw_openat"} 9` + "\n",
		`ariguard_program_runs_total{program="sw_openat"} 2` + "\n",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in\n%s", want, body)
		}
	}
	// A plain Reader emits neither memory nor program rows.
	rec = httptest.NewRecorder()
	Handler(fakeReader{}).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if strings.Contains(rec.Body.String(), "ariguard_bpf_map_bytes") || strings.Contains(rec.Body.String(), "ariguard_program_runs_total") {
		t.Fatalf("plain reader leaked optional rows:\n%s", rec.Body)
	}
}
