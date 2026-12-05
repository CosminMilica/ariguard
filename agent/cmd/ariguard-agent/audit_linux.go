//go:build linux

package main

import (
	"context"
	"io"
	"log/slog"

	"github.com/CosminMilica/ariguard/agent/internal/audit"
	"github.com/CosminMilica/ariguard/agent/internal/audit/ringbuf"
	"github.com/CosminMilica/ariguard/agent/internal/loader"
)

// auditStream drains AG_AUDIT into the audit output in the foreground; when it returns, the agent
// stops.
type auditStream struct {
	obj        *loader.Object
	out        io.Writer
	outPath    string
	names      *audit.Names
	pods       audit.Pods
	reactor    audit.Reactor
	markThreat func(cgroup uint64)
	beat       func()
	log        *slog.Logger
}

// Run streams audit records until ctx is done or the ring fails.
func (a auditStream) Run(ctx context.Context) error {
	a.log.Info("streaming audit", "out", a.outPath)
	m := a.obj.Maps
	return ringbuf.Stream(ctx, m.Audit, m.Ppid, m.ConnDst, m.Path, m.Argv, a.out, a.names, a.pods, a.reactor, a.markThreat, a.beat, a.log)
}
