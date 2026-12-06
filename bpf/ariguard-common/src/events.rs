//! Telemetry event ABI (`ev_*` programs, AG_EVENTS). Mirrored in agent/internal/telemetry.

use crate::COMM_LEN;

/// Bytes of the raw argv block (NUL-separated, as in /proc/<pid>/cmdline) kept per exec.
pub const EXEC_ARGV_LEN: usize = 512;

/// The argv block was longer than `EXEC_ARGV_LEN - 1` bytes and was cut.
pub const EXEC_ARGV_TRUNCATED: u32 = 1;
/// `mm` or the argv range could not be read; `argv_len` is 0.
pub const EXEC_ARGV_UNREADABLE: u32 = 2;

pub const EV_EXEC: u32 = 1;

/// Emitted to AG_EVENTS by `ev_exec` (tp_btf/sched_process_exec).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecEvent {
    pub kind: u32,
    pub flags: u32,
    pub ts_ns: u64,
    /// `task_struct.start_boottime`, ns since boot.
    pub start_boottime: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    pub tgid: u32,
    /// `real_parent->tgid`.
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub argv_len: u32,
    pub comm: [u8; COMM_LEN],
    pub argv: [u8; EXEC_ARGV_LEN],
    /// Per-CPU sequence number: a gap means events were dropped (S.3).
    pub seq: u64,
    pub cpu: u32,
    pub _pad: u32,
}
