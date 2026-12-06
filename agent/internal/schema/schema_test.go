// Package schema_test checks that every field the sensor produces today has a home in
// proto/ariguard/events/v1 (E0.5).
package schema_test

import (
	"reflect"
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/CosminMilica/ariguard/agent/internal/audit"
	"github.com/CosminMilica/ariguard/agent/internal/loader"
	"github.com/CosminMilica/ariguard/agent/internal/metrics"
	"github.com/CosminMilica/ariguard/agent/internal/seqgap"
	"github.com/CosminMilica/ariguard/agent/internal/telemetry"
	"github.com/CosminMilica/ariguard/pkg/fsm"
	eventsv1 "github.com/CosminMilica/ariguard/pkg/proto/ariguard/events/v1"
)

var events = eventsv1.File_ariguard_events_v1_events_proto

// Go field name -> "Message.field" in events.v1.
var fields = map[reflect.Type]map[string]string{
	reflect.TypeFor[telemetry.Exec](): {
		"Event":           "Event.process_exec",
		"TsNs":            "Header.ts_boot_ns",
		"StartBoottimeNs": "ProcessExec.start_boottime_ns",
		"CgroupID":        "Header.cgroup_id",
		"Pid":             "Header.pid",
		"Tgid":            "Header.tgid",
		"Ppid":            "Header.ppid",
		"UID":             "Header.uid",
		"GID":             "Header.gid",
		"Comm":            "Header.comm",
		"Argv":            "ProcessExec.argv",
		"ArgvTruncated":   "ProcessExec.argv_truncated",
		"ArgvUnreadable":  "ProcessExec.argv_unreadable",
		"Seq":             "Header.seq",
		"CPU":             "Header.cpu",
	},
	reflect.TypeFor[fsm.AuditRecord](): {
		"CgroupID":  "Header.cgroup_id",
		"TsNs":      "Header.ts_boot_ns",
		"Pid":       "Header.pid",
		"Hook":      "FsmAudit.hook",
		"Rule":      "FsmAudit.rule",
		"Event":     "FsmAudit.event",
		"FromState": "FsmAudit.from_state",
		"ToState":   "FsmAudit.to_state",
		"Action":    "FsmAudit.action",
		"Enforced":  "FsmAudit.enforced",
		"Comm":      "Header.comm",
		"Seq":       "Header.seq",
		"CPU":       "Header.cpu",
	},
	reflect.TypeFor[audit.Event](): {
		"TsNs":      "Header.ts_boot_ns",
		"CgroupID":  "Header.cgroup_id",
		"Pid":       "Header.pid",
		"Ppid":      "Header.ppid",
		"Comm":      "Header.comm",
		"Hook":      "FsmAudit.hook",
		"Rule":      "FsmAudit.rule",
		"Event":     "FsmAudit.event",
		"From":      "FsmAudit.from_state",
		"To":        "FsmAudit.to_state",
		"Action":    "FsmAudit.action",
		"Enforced":  "FsmAudit.enforced",
		"Namespace": "WorkloadInfo.namespace",
		"Pod":       "WorkloadInfo.pod",
		"Container": "WorkloadInfo.container",
		"Image":     "WorkloadInfo.image",
		"ImageID":   "WorkloadInfo.image_id",
		"Owner":     "WorkloadInfo.owner",
		"App":       "WorkloadInfo.app",
		"DstIP":     "FsmAudit.dst_ip",
		"DstPort":   "FsmAudit.dst_port",
		"DstPod":    "FsmAudit.dst_pod",
		"DstNs":     "FsmAudit.dst_namespace",
		"Path":      "FsmAudit.path",
		"Argv":      "FsmAudit.argv",
	},
	reflect.TypeFor[seqgap.Gap](): {
		"Event":     "Event.events_lost",
		"TsNs":      "Header.ts_boot_ns",
		"Ring":      "EventsLost.ring",
		"CPU":       "EventsLost.cpu",
		"FirstSeq":  "EventsLost.first_seq",
		"Lost":      "EventsLost.lost",
		"AfterTsNs": "EventsLost.after_ts_ns",
	},
	reflect.TypeFor[metrics.Counters](): {
		"Events":       "AgentHealth.matched_events",
		"Kills":        "AgentHealth.kills",
		"Denies":       "AgentHealth.denies",
		"AuditDropped": "RingHealth.dropped",
		"ReadFailed":   "AgentHealth.read_failures",
		"Toctou":       "AgentHealth.toctou_mismatches",
		"State":        "AgentHealth.fsm_state",
		"Recheck":      "AgentHealth.recheck",
		"Rings":        "AgentHealth.rings",
	},
	reflect.TypeFor[metrics.RingStat](): {
		"Ring":    "RingHealth.ring",
		"Dropped": "RingHealth.dropped",
		"Lost":    "RingHealth.lost",
	},
	reflect.TypeFor[metrics.StateStats](): {
		"Capacity": "FsmStateHealth.capacity",
		"Full":     "FsmStateHealth.full",
		"Entries":  "FsmStateHealth.entries",
		"Swept":    "FsmStateHealth.swept",
	},
}

func protoField(t *testing.T, path string) protoreflect.FieldDescriptor {
	t.Helper()
	msg, field, _ := strings.Cut(path, ".")
	md := events.Messages().ByName(protoreflect.Name(msg))
	if md == nil {
		t.Errorf("%s: no message %s", path, msg)
		return nil
	}
	fd := md.Fields().ByName(protoreflect.Name(field))
	if fd == nil {
		t.Errorf("%s: no field %s in %s", path, field, msg)
	}
	return fd
}

func TestSensorFieldsHaveProtoFields(t *testing.T) {
	for typ, m := range fields {
		for f := range typ.Fields() {
			if !f.IsExported() {
				continue
			}
			path, ok := m[f.Name]
			if !ok {
				t.Errorf("%s.%s has no events.v1 field; add one and map it here", typ, f.Name)
				continue
			}
			protoField(t, path)
		}
		for name := range m {
			if _, ok := typ.FieldByName(name); !ok {
				t.Errorf("%s has no field %s; remove it from the map", typ, name)
			}
		}
	}
}

func enumValue(t *testing.T, enum, value string) {
	t.Helper()
	ed := events.Enums().ByName(protoreflect.Name(enum))
	if ed == nil || ed.Values().ByName(protoreflect.Name(value)) == nil {
		t.Errorf("events.v1 %s has no value %s", enum, value)
	}
}

func TestSensorNamesHaveEnumValues(t *testing.T) {
	for a := fsm.ActionObserve; a <= fsm.ActionToctouMismatch; a++ {
		enumValue(t, "FsmAction", "FSM_ACTION_"+strings.ToUpper(audit.ActionName(a)))
	}
	rings := map[string]string{
		seqgap.RingAudit:    "RING_AUDIT",
		seqgap.RingPriority: "RING_PRIORITY",
		seqgap.RingExec:     "RING_EVENTS",
	}
	for _, v := range rings {
		enumValue(t, "Ring", v)
	}
	for _, l := range []string{loader.CoverageKernel, loader.CoveragePartial, loader.CoverageUser} {
		enumValue(t, "RecheckLevel", "RECHECK_LEVEL_"+strings.ToUpper(l))
	}
}
