// Package telemetry holds the portable side of the ev_* telemetry object (bin/ariguard-ev.bpf.o):
// the kernel struct offsets its EV_OFF_* globals need, resolved from BTF (E0.3, D10), and the
// AG_EVENTS record decoder. Loading and attaching live in telemetry/sensor.
package telemetry

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf/btf"
)

// Field is one kernel struct member the object reads, the global that carries its byte offset,
// and the member size the program assumes.
type Field struct {
	Var    string
	Struct string
	Names  []string
	Size   int
}

// ExecFields are the members ev_exec reads.
var ExecFields = []Field{
	{Var: "EV_OFF_TASK_REAL_PARENT", Struct: "task_struct", Names: []string{"real_parent"}, Size: 8},
	{Var: "EV_OFF_TASK_TGID", Struct: "task_struct", Names: []string{"tgid"}, Size: 4},
	{Var: "EV_OFF_TASK_START_BOOTTIME", Struct: "task_struct", Names: []string{"start_boottime"}, Size: 8},
	{Var: "EV_OFF_TASK_MM", Struct: "task_struct", Names: []string{"mm"}, Size: 8},
	{Var: "EV_OFF_MM_ARG_START", Struct: "mm_struct", Names: []string{"arg_start"}, Size: 8},
	{Var: "EV_OFF_MM_ARG_END", Struct: "mm_struct", Names: []string{"arg_end"}, Size: 8},
}

// StructFinder returns the named struct from a BTF spec.
type StructFinder func(name string) (*btf.Struct, error)

// KernelStructs adapts a BTF spec (usually btf.LoadKernelSpec) to a StructFinder.
func KernelStructs(spec *btf.Spec) StructFinder {
	return func(name string) (*btf.Struct, error) {
		var s *btf.Struct
		if err := spec.TypeByName(name, &s); err != nil {
			return nil, fmt.Errorf("struct %s: %w", name, err)
		}
		return s, nil
	}
}

// Resolve returns the byte offset of every field, keyed by its global. Any missing, bitfield or
// resized member is an error: the program would read the wrong bytes.
func Resolve(find StructFinder, fields []Field) (map[string]uint32, error) {
	out := make(map[string]uint32, len(fields))
	var errs []error
	for _, f := range fields {
		off, err := resolveField(find, f)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.Var, err))
			continue
		}
		out[f.Var] = off
	}
	return out, errors.Join(errs...)
}

func resolveField(find StructFinder, f Field) (uint32, error) {
	s, err := find(f.Struct)
	if err != nil {
		return 0, err
	}
	for _, name := range f.Names {
		bits, m, ok := memberOffset(s, name)
		if !ok {
			continue
		}
		if m.BitfieldSize != 0 || bits%8 != 0 {
			return 0, fmt.Errorf("%s.%s is a bitfield", f.Struct, name)
		}
		size, err := btf.Sizeof(m.Type)
		if err != nil {
			return 0, fmt.Errorf("%s.%s: %w", f.Struct, name, err)
		}
		if size != f.Size {
			return 0, fmt.Errorf("%s.%s is %d bytes, the program reads %d", f.Struct, name, size, f.Size)
		}
		return uint32(bits / 8), nil
	}
	return 0, fmt.Errorf("%s has none of %v", f.Struct, f.Names)
}

// memberOffset finds name in t, descending into anonymous structs and unions (mm_struct keeps
// arg_start inside one), and returns its offset from the start of t.
func memberOffset(t btf.Type, name string) (btf.Bits, btf.Member, bool) {
	var members []btf.Member
	switch c := btf.UnderlyingType(t).(type) {
	case *btf.Struct:
		members = c.Members
	case *btf.Union:
		members = c.Members
	default:
		return 0, btf.Member{}, false
	}
	for _, m := range members {
		if m.Name == name {
			return m.Offset, m, true
		}
		if m.Name == "" {
			if off, inner, ok := memberOffset(m.Type, name); ok {
				return m.Offset + off, inner, true
			}
		}
	}
	return 0, btf.Member{}, false
}
