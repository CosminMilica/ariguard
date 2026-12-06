package scrape

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/CosminMilica/ariguard/console/backend/store"
)

// TestStoreSumsEventsLost: ariguard_events_lost_total has one series per ring (S.3); the node's
// sample holds their sum.
func TestStoreSumsEventsLost(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	prom := `ariguard_audit_dropped_total 9
ariguard_events_lost_total{ring="audit"} 3
ariguard_events_lost_total{ring="priority"} 0
ariguard_events_lost_total{ring="exec"} 4
`
	if err := New(db).store("n1", ParseProm(strings.NewReader(prom))); err != nil {
		t.Fatal(err)
	}
	var dropped, lost int64
	if err := db.QueryRow(`SELECT audit_dropped, events_lost FROM metric_samples WHERE node='n1'`).Scan(&dropped, &lost); err != nil {
		t.Fatal(err)
	}
	if dropped != 9 || lost != 7 {
		t.Fatalf("audit_dropped=%d events_lost=%d, want 9 and 7", dropped, lost)
	}
}
