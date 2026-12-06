//go:build linux

package main

import (
	"context"
	"io"
	"log/slog"

	"github.com/CosminMilica/ariguard/agent/internal/audit"
	"github.com/CosminMilica/ariguard/agent/internal/audit/ringbuf"
	"github.com/CosminMilica/ariguard/agent/internal/loader"
	"github.com/CosminMilica/ariguard/agent/internal/seqgap"
)

// auditStream drains AG_AUDIT and AG_AUDIT_PRIO into the audit output in the foreground; when it
// returns, the agent stops.
type auditStream struct {
	obj        *loader.Object
	out        io.Writer
	outPath    string
	names      *audit.Names
	pods       audit.Pods
	reactor    audit.Reactor
	markThreat func(cgroup uint64)
	auditGaps  *seqgap.Tracker
	prioGaps   *seqgap.Tracker
	beat       func()
	log        *slog.Logger
}

// Run streams audit records until ctx is done or the ring fails.
func (a auditStream) Run(ctx context.Context) error {
	a.log.Info("streaming audit", "out", a.outPath)
	m := a.obj.Maps
	rings := []ringbuf.Ring{{M: m.Audit, Gaps: a.auditGaps}, {M: m.AuditPrio, Gaps: a.prioGaps}}
	return ringbuf.Stream(ctx, rings, m.Ppid, m.ConnDst, m.Path, m.Argv, a.out, a.names, a.pods, a.reactor, a.markThreat, a.beat, a.log)
}
