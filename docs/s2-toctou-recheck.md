# S.2: re-check pointer predicates on the kernel's copy (TOCTOU)

The FSM matches a path or socket address that `sys_enter_*` reads from **user** memory. A
second thread can swap it after that read and before the kernel copies it (TOCTOU), and the raw
string can be written another way (`//`, `/./`, a `dirfd`, a symlink). On kernels with BPF LSM,
an LSM hook now re-evaluates those predicates on the kernel's own copy.
Trail of Bits pitfalls "TOCTOU" and "truncation" (`edr-plan.md` §4.1).

## How it works

```
sys_enter_<hook>
  sw_<hook>_recheck   AG_RECHECK[pid_tgid] = {hook, done = 0, args[6], ts}   (attached first)
  sw_<hook>           FSM on user memory, as before; advance() sets done |= 1 << rule
LSM hook of the same syscall
  lsm_*               kernel view -> per pointer binding: scalar args (saved registers)
                      + pointer predicate (kernel copy)
                      kernel match, rule not in done  -> catch-up: advance + toctou_mismatch audit
                      exec: rule in done, no kernel match -> decoy: toctou_mismatch audit, deny token dropped
                      verdict: -EPERM for a deny (Policy.deny) or a kill (+ SIGKILL)
```

| Hook | LSM program | Kernel view |
|---|---|---|
| openat | `lsm_file_open` | `bpf_d_path(file)`: absolute, symlinks and `.` resolved |
| execve, execveat | `lsm_bprm_check` | `bpf_d_path(bprm->file)` (the real binary) or `bprm->filename` with `//` and `/./` removed |
| connect, AF_INET | `lsm_socket_connect` | the kernel's copy of the `sockaddr` |
| connect, AF_UNIX stream | `lsm_unix_connect` | the name the **server** bound (symlinks and relative paths resolved) |

Scalar predicates use the argument registers saved at sys_enter: they cannot be swapped, and the
kernel rewrites some of them (`f_flags` drops `O_CREAT`).

Decoys (sys_enter matched, the kernel copy does not) are detected on exec only, where the kernel
view includes the raw name. Open and unix connect only see the resolved path, which cannot tell a
swapped string from a pattern that names a symlink (`/var/run` -> `/run`), so there sys_enter's
decision stands: no decoy audit, and its deny is honoured (fail-closed). Bindings without a pointer predicate
(mount, setns, ptrace, ...) need no re-check.

Kernel struct offsets come from the running kernel's BTF (`telemetry.Resolve`, as in E0.3). All
`lsm_*` programs load whenever BPF LSM is active; `--deny` only sets `Policy.deny`.

## Coverage

The agent logs and exports `ariguard_toctou_recheck{hook, level}`:

| Level | Meaning |
|---|---|
| `kernel` | the hook's pointer predicates are re-checked |
| `partial` | connect with only one of its two LSM programs |
| `user` | sys_enter only: no BPF LSM, hook BTF missing, or offsets unresolved |

## Limits

- Exec of a symlinked name (`/bin/sh` -> `dash`) is matched lexically, not through the link:
  rules should also list the real binary.
- Exec names are normalised for up to 8 `//` or `/./` in their first 64 bytes.
- AF_UNIX datagram sockets stay on sys_enter. `io_uring` opens reach neither side (no
  `sys_enter_openat`, so no record): out of scope here.
- The arm64 vimto kernels lack the socket LSM hooks (`CONFIG_SECURITY_NETWORK`); the x86 CI
  kernels and the host have them, so the connect re-check is tested on every CI leg.
- A record its syscall never used (an `openat` that fails before `file_open`, or `O_PATH`) stays
  valid for the TTL: a kernel-internal open by that thread in the window is re-checked as that
  `openat`. It can only add detection, never remove it.

## Cost

Measured on an arm64 VM (6.8), benign `openat` loop, BPF stats off:

| | per `openat` |
|---|---|
| agent on `main` | +0.10 µs |
| agent with S.2 | +0.38 µs |

Verifier (x86 CI, 5.15): `lsm_bprm_check` 9.2%, `lsm_file_open` 3.4%, `lsm_socket_connect` 5.1%,
`lsm_unix_connect` 4.7% of the 1M limit; `sw_*` +0.6 to 2.3% (+3.5% at most on 6.6).

## Tests

`agent/internal/integration/recheck_test.go`: path variants for open, exec and connect, a racing
thread (no open reaches the protected file), and the sys_enter-only fallback.
