package ingest

import (
	"net"
	"net/http"
	"time"
)

const (
	// podIPStale drops a node's inventory once its agent stops refreshing it (agents resend every 30s).
	podIPStale = 5 * time.Minute
	// podIPBackfill is how far back unresolved connect destinations are re-checked when an inventory
	// arrives, covering events that reached the console before their target's node reported it.
	podIPBackfill = 10 * time.Minute
)

type podAddr struct {
	Namespace string   `json:"namespace"`
	Pod       string   `json:"pod"`
	IPs       []string `json:"ips"`
	SinceNS   int64    `json:"since_ns"`
}

type podIPsReq struct {
	Node string    `json:"node"`
	Pods []podAddr `json:"pods"`
}

// PodIPs replaces a node's pod-IP inventory, drops inventories no agent refreshed lately, and fills
// in recent connect destinations that now resolve to one of the node's pods (F2).
func (h *Handler) PodIPs(w http.ResponseWriter, r *http.Request) {
	var req podIPsReq
	if !decode(w, r, &req) {
		return
	}
	if req.Node == "" {
		http.Error(w, "node required", http.StatusBadRequest)
		return
	}
	now := time.Now().UnixNano()
	tx, err := h.DB.Begin()
	if err != nil {
		serverError(w, err)
		return
	}
	defer tx.Rollback()

	if _, err = tx.Exec(`DELETE FROM pod_ips WHERE node = ? OR updated_ns < ?`, req.Node, now-podIPStale.Nanoseconds()); err != nil {
		serverError(w, err)
		return
	}
	for _, p := range req.Pods {
		if p.Namespace == "" || p.Pod == "" {
			continue
		}
		for _, ip := range p.IPs {
			if net.ParseIP(ip) == nil {
				continue
			}
			if _, err = tx.Exec(`INSERT INTO pod_ips(ip,node,namespace,pod,since_ns,updated_ns) VALUES(?,?,?,?,?,?)
				ON CONFLICT(ip) DO UPDATE SET node=excluded.node, namespace=excluded.namespace, pod=excluded.pod,
				  since_ns=excluded.since_ns, updated_ns=excluded.updated_ns`,
				ip, req.Node, p.Namespace, p.Pod, p.SinceNS, now); err != nil {
				serverError(w, err)
				return
			}
		}
	}
	if _, err = tx.Exec(`UPDATE audit_events SET
		  dst_pod = (SELECT pod FROM pod_ips p WHERE p.ip = audit_events.dst_ip),
		  dst_ns = (SELECT namespace FROM pod_ips p WHERE p.ip = audit_events.dst_ip)
		WHERE dst_pod = '' AND dst_ip != '' AND ts_ns >= ?
		  AND EXISTS (SELECT 1 FROM pod_ips p WHERE p.ip = audit_events.dst_ip AND p.node = ? AND audit_events.ts_ns >= p.since_ns)`,
		now-podIPBackfill.Nanoseconds(), req.Node); err != nil {
		serverError(w, err)
		return
	}
	if err = tx.Commit(); err != nil {
		serverError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
