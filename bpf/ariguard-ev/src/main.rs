#![no_std]
#![no_main]

// E0.3 spike: exec telemetry in its own object and verifier budget. Kernel struct offsets are not
// compiled in: the agent resolves them from the running kernel's BTF and sets the EV_OFF_*
// globals (.rodata) before load, so one object serves every kernel and architecture. The verifier
// sees frozen .rodata as constants, so task/mm fields are plain loads it checks against BTF.

use core::ffi::c_void;
use core::ptr::{addr_of_mut, read_volatile};

use ariguard_common::events::{
    ExecEvent, EV_EXEC, EXEC_ARGV_LEN, EXEC_ARGV_TRUNCATED, EXEC_ARGV_UNREADABLE,
};
use aya_ebpf::{
    btf_maps::{PerCpuArray, RingBuf},
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_uid_gid, bpf_ktime_get_ns, generated,
    },
    macros::{btf_map, btf_tracepoint},
    programs::BtfTracePointContext,
};

#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
pub static LICENSE: [u8; 4] = *b"GPL\0";

const EVENTS_RING_BYTES: usize = 1024 * 1024;

const METRIC_EVENTS: u32 = 0;
const METRIC_DROPPED: u32 = 1;

const OFF_UNSET: u32 = u32::MAX;

#[unsafe(no_mangle)]
static EV_OFF_TASK_REAL_PARENT: u32 = OFF_UNSET;
#[unsafe(no_mangle)]
static EV_OFF_TASK_TGID: u32 = OFF_UNSET;
#[unsafe(no_mangle)]
static EV_OFF_TASK_START_BOOTTIME: u32 = OFF_UNSET;
#[unsafe(no_mangle)]
static EV_OFF_TASK_MM: u32 = OFF_UNSET;
#[unsafe(no_mangle)]
static EV_OFF_MM_ARG_START: u32 = OFF_UNSET;
#[unsafe(no_mangle)]
static EV_OFF_MM_ARG_END: u32 = OFF_UNSET;

#[btf_map]
static AG_EVENTS: RingBuf<ExecEvent, EVENTS_RING_BYTES> = RingBuf::new();

#[btf_map]
static AG_EV_METRICS: PerCpuArray<u64, 2> = PerCpuArray::new();

// Next AG_EVENTS sequence number per CPU (S.3).
#[btf_map]
static AG_EV_SEQ: PerCpuArray<u64, 1> = PerCpuArray::new();

#[inline(always)]
fn off(v: &u32) -> Option<u64> {
    let o = unsafe { read_volatile(v) };
    if o == OFF_UNSET {
        None
    } else {
        Some(o as u64)
    }
}

#[inline(always)]
fn load<T: Copy>(base: u64, off: Option<u64>) -> Option<T> {
    let off = off?;
    if base == 0 {
        return None;
    }
    Some(unsafe { read_volatile((base + off) as *const T) })
}

// Takes the next sequence number before the reserve, so a dropped event leaves a gap.
#[inline(always)]
fn next_seq() -> u64 {
    match AG_EV_SEQ.get_ptr_mut(0) {
        Some(p) => unsafe {
            let seq = *p;
            *p = seq + 1;
            seq
        },
        None => 0,
    }
}

#[inline(always)]
fn count(i: u32) {
    if let Some(c) = AG_EV_METRICS.get_ptr_mut(i) {
        unsafe { *c += 1 };
    }
}

// sched_process_exec(struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm), fired in the
// context of the task after the new image is installed, so current's mm holds the new argv.
#[btf_tracepoint(function = "sched_process_exec")]
pub fn ev_exec(ctx: BtfTracePointContext) -> i32 {
    let task: *const c_void = ctx.arg(0);
    let task = task as u64;
    let seq = next_seq();
    let Some(mut entry) = AG_EVENTS.reserve(0) else {
        count(METRIC_DROPPED);
        return 0;
    };
    let e = entry.as_mut_ptr();
    let pid_tgid = bpf_get_current_pid_tgid();
    let uid_gid = bpf_get_current_uid_gid();
    let parent: u64 = load(task, off(&EV_OFF_TASK_REAL_PARENT)).unwrap_or(0);
    let mm: u64 = load(task, off(&EV_OFF_TASK_MM)).unwrap_or(0);
    let arg_start: u64 = load(mm, off(&EV_OFF_MM_ARG_START)).unwrap_or(0);
    let arg_end: u64 = load(mm, off(&EV_OFF_MM_ARG_END)).unwrap_or(0);
    unsafe {
        addr_of_mut!((*e).kind).write(EV_EXEC);
        addr_of_mut!((*e).ts_ns).write(bpf_ktime_get_ns());
        addr_of_mut!((*e).start_boottime)
            .write(load(task, off(&EV_OFF_TASK_START_BOOTTIME)).unwrap_or(0));
        addr_of_mut!((*e).cgroup_id).write(bpf_get_current_cgroup_id());
        addr_of_mut!((*e).pid).write(pid_tgid as u32);
        addr_of_mut!((*e).tgid).write((pid_tgid >> 32) as u32);
        addr_of_mut!((*e).ppid).write(load::<u32>(parent, off(&EV_OFF_TASK_TGID)).unwrap_or(0));
        addr_of_mut!((*e).uid).write(uid_gid as u32);
        addr_of_mut!((*e).gid).write((uid_gid >> 32) as u32);
        addr_of_mut!((*e).comm).write(bpf_get_current_comm().unwrap_or([0; 16]));
        addr_of_mut!((*e).seq).write(seq);
        addr_of_mut!((*e).cpu).write(generated::bpf_get_smp_processor_id());
        addr_of_mut!((*e)._pad).write(0);
    }

    let mut flags = 0;
    let mut len: u32 = 0;
    if arg_start == 0 || arg_end <= arg_start {
        flags |= EXEC_ARGV_UNREADABLE;
    } else {
        let mut n = arg_end - arg_start;
        if n > (EXEC_ARGV_LEN - 1) as u64 {
            n = (EXEC_ARGV_LEN - 1) as u64;
            flags |= EXEC_ARGV_TRUNCATED;
        }
        let n = (n as u32) & (EXEC_ARGV_LEN as u32 - 1);
        let dst = unsafe { addr_of_mut!((*e).argv) } as *mut c_void;
        if unsafe { generated::bpf_probe_read_user(dst, n, arg_start as *const c_void) } == 0 {
            len = n;
        } else {
            flags |= EXEC_ARGV_UNREADABLE;
        }
    }
    unsafe {
        addr_of_mut!((*e).flags).write(flags);
        addr_of_mut!((*e).argv_len).write(len);
    }
    entry.submit(0);
    count(METRIC_EVENTS);
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
