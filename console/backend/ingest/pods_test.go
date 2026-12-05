package ingest

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

func postPods(t *testing.T, h *Handler, body string) {
	t.Helper()
	if rec := do(t, h, h.PodIPs, http.MethodPost, "/api/v1/pods", body); rec.Code != http.StatusNoContent {
		t.Fatalf("pods: status=%d body=%s", rec.Code, rec.Body)
	}
}

func postConnect(t *testing.T, h *Handler, tsNS int64, dstIP string) {
	t.Helper()
	body := fmt.Sprintf(`[{"ts_ns":%d,"node":"n1","pod":"web","namespace":"ns-a","rule":"reverse-shell","hook":"connect","from":"normal","to":"suspicious","action":"observe","dst_ip":%q,"dst_port":5432}]`, tsNS, dstIP)
	if rec := do(t, h, h.Audit, http.MethodPost, "/api/v1/audit", body); rec.Code != http.StatusNoContent {
		t.Fatalf("audit: status=%d body=%s", rec.Code, rec.Body)
	}
}

func dstOf(t *testing.T, h *Handler, dstIP string) (pod, ns string) {
	t.Helper()
	if err := h.DB.QueryRow(`SELECT dst_pod, dst_ns FROM audit_events WHERE dst_ip = ? ORDER BY id DESC LIMIT 1`, dstIP).Scan(&pod, &ns); err != nil {
		t.Fatal(err)
	}
	return pod, ns
}

func TestAuditResolvesDestinationOnAnotherNode(t *testing.T) {
	h := testDB(t)
	postPods(t, h, `{"node":"n2","pods":[{"namespace":"ns-b","pod":"db","ips":["10.0.0.5","fd00::5"],"since_ns":1}]}`)
	now := time.Now().UnixNano()
	postConnect(t, h, now, "10.0.0.5")
	if pod, ns := dstOf(t, h, "10.0.0.5"); pod != "db" || ns != "ns-b" {
		t.Fatalf("dst = %s/%s, want ns-b/db", ns, pod)
	}
	postConnect(t, h, now, "fd00::5")
	if pod, _ := dstOf(t, h, "fd00::5"); pod != "db" {
		t.Fatalf("IPv6 dst = %q, want db", pod)
	}
	postConnect(t, h, now, "8.8.8.8")
	if pod, _ := dstOf(t, h, "8.8.8.8"); pod != "" {
		t.Errorf("off-cluster dst resolved to %q", pod)
	}
}

func TestAuditKeepsAgentResolvedDestination(t *testing.T) {
	h := testDB(t)
	postPods(t, h, `{"node":"n2","pods":[{"namespace":"ns-b","pod":"other","ips":["10.0.0.5"]}]}`)
	body := fmt.Sprintf(`[{"ts_ns":%d,"node":"n1","pod":"web","namespace":"ns-a","rule":"r","hook":"connect","to":"s","dst_ip":"10.0.0.5","dst_pod":"local","dst_ns":"ns-a"}]`, time.Now().UnixNano())
	do(t, h, h.Audit, http.MethodPost, "/api/v1/audit", body)
	if pod, _ := dstOf(t, h, "10.0.0.5"); pod != "local" {
		t.Errorf("agent-resolved dst overwritten: %q", pod)
	}
}

func TestPodIPsBackfillsRecentEvents(t *testing.T) {
	h := testDB(t)
	now := time.Now().UnixNano()
	postConnect(t, h, now, "10.0.0.7") // event arrives before the target's node reported it
	postConnect(t, h, now-int64(2*podIPBackfill), "10.0.0.8")
	if pod, _ := dstOf(t, h, "10.0.0.7"); pod != "" {
		t.Fatalf("resolved before any inventory: %q", pod)
	}
	postPods(t, h, `{"node":"n2","pods":[{"namespace":"ns-b","pod":"cache","ips":["10.0.0.7","10.0.0.8"],"since_ns":1}]}`)
	if pod, ns := dstOf(t, h, "10.0.0.7"); pod != "cache" || ns != "ns-b" {
		t.Errorf("backfill = %s/%s, want ns-b/cache", ns, pod)
	}
	if pod, _ := dstOf(t, h, "10.0.0.8"); pod != "" {
		t.Errorf("an event older than the backfill window must stay unresolved, got %q", pod)
	}
}

func TestPodIPsNotAttributedBeforePodStart(t *testing.T) {
	h := testDB(t)
	now := time.Now().UnixNano()
	postConnect(t, h, now-int64(time.Minute), "10.0.0.9") // the IP belonged to an earlier pod
	postPods(t, h, fmt.Sprintf(`{"node":"n2","pods":[{"namespace":"ns-b","pod":"newer","ips":["10.0.0.9"],"since_ns":%d}]}`, now))
	if pod, _ := dstOf(t, h, "10.0.0.9"); pod != "" {
		t.Errorf("backfill attributed an event to a pod that started later: %q", pod)
	}
	postConnect(t, h, now-int64(time.Second), "10.0.0.9")
	if pod, _ := dstOf(t, h, "10.0.0.9"); pod != "" {
		t.Errorf("live resolution attributed an event to a pod that started later: %q", pod)
	}
}

func TestPodIPsSnapshotReplacesNodeAndDropsStale(t *testing.T) {
	h := testDB(t)
	postPods(t, h, `{"node":"n2","pods":[{"namespace":"ns","pod":"a","ips":["10.0.0.1"]},{"namespace":"ns","pod":"b","ips":["10.0.0.2"]}]}`)
	postPods(t, h, `{"node":"n2","pods":[{"namespace":"ns","pod":"b","ips":["10.0.0.2"]}]}`)
	if n := countRows(t, h, `SELECT COUNT(*) FROM pod_ips WHERE node='n2'`); n != 1 {
		t.Fatalf("n2 rows after a smaller snapshot = %d, want 1", n)
	}
	old := time.Now().Add(-2 * podIPStale).UnixNano()
	if _, err := h.DB.Exec(`INSERT INTO pod_ips(ip,node,namespace,pod,since_ns,updated_ns) VALUES('10.0.9.9','gone','ns','z',0,?)`, old); err != nil {
		t.Fatal(err)
	}
	postPods(t, h, `{"node":"n3","pods":[{"namespace":"ns","pod":"c","ips":["10.0.0.2","not-an-ip"]}]}`)
	if n := countRows(t, h, `SELECT COUNT(*) FROM pod_ips WHERE node='gone'`); n != 0 {
		t.Errorf("stale inventory of a silent node kept: %d rows", n)
	}
	var node string
	if err := h.DB.QueryRow(`SELECT node FROM pod_ips WHERE ip='10.0.0.2'`).Scan(&node); err != nil || node != "n3" {
		t.Errorf("a moved IP belongs to node %q (%v), want n3", node, err)
	}
	if n := countRows(t, h, `SELECT COUNT(*) FROM pod_ips WHERE ip='not-an-ip'`); n != 0 {
		t.Error("an invalid IP was stored")
	}
}

func TestPodIPsRejectsBadInput(t *testing.T) {
	h := testDB(t)
	if rec := do(t, h, h.PodIPs, http.MethodPost, "/api/v1/pods", `{"pods":[]}`); rec.Code != http.StatusBadRequest {
		t.Errorf("missing node: status=%d", rec.Code)
	}
	if rec := do(t, h, h.PodIPs, http.MethodPost, "/api/v1/pods", `{ nope`); rec.Code != http.StatusBadRequest {
		t.Errorf("bad json: status=%d", rec.Code)
	}
}
