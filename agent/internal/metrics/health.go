package metrics

import (
	"fmt"
	"net/http"
	"sync/atomic"
	"time"
)

// DrainStale is how long the audit drain may go without a heartbeat before the agent reports
// itself unhealthy. The drain beats at least once a second, even with no events.
const DrainStale = 30 * time.Second

// Health backs the /healthz and /readyz probes: the audit drain is alive (it beats), and for
// readiness the BPF programs are attached too.
type Health struct {
	attached atomic.Int64
	beat     atomic.Int64
	now      func() time.Time
}

// NewHealth returns a Health that reports unhealthy until the first Beat.
func NewHealth() *Health { return &Health{now: time.Now} }

// SetAttached records how many BPF programs are attached.
func (h *Health) SetAttached(n int) { h.attached.Store(int64(n)) }

// Beat records that the audit drain is running.
func (h *Health) Beat() { h.beat.Store(h.now().UnixNano()) }

// Live returns nil while the drain has beaten within DrainStale.
func (h *Health) Live() error {
	last := h.beat.Load()
	if last == 0 {
		return fmt.Errorf("audit drain not started")
	}
	if age := h.now().Sub(time.Unix(0, last)); age > DrainStale {
		return fmt.Errorf("audit drain silent for %s", age.Round(time.Second))
	}
	return nil
}

// Ready returns nil when the drain is live and programs are attached.
func (h *Health) Ready() error {
	if err := h.Live(); err != nil {
		return err
	}
	if h.attached.Load() == 0 {
		return fmt.Errorf("no BPF programs attached")
	}
	return nil
}

func probe(check func() error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := check(); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
}
