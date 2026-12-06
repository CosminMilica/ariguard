# Scenario → event map

Which `ariguard.events.v1` events (proto/ariguard/events/v1/events.proto) each attack scenario of
the EDR plan produces. A scenario is visible to user-space rules only if its events exist; the
scenario runner (E3) and the Sigma rules (E4) build on this table.

`Payload.OP` is the `Event` payload and its op (`FileOp`, `NetworkOp`, `KernelOp`). **Bold** marks
what T.2 (#74) added. `FsmAudit` means the in-kernel FSM rule fires too.

## Container escape

| ID | Attack | Events |
|---|---|---|
| ESC-01 | mount the host filesystem (also the new mount API) | **`FileActivity.MOUNT`** (`fs_type`, `new_path` = source), `FsmAudit` container-escape |
| ESC-02 | hostPath `/`, chroot, write a host cron file | `ProcessExec` chroot, `FileActivity.CREATE` under the host mount |
| ESC-03 | create a privileged container over the runtime socket | `NetworkActivity.CONNECT` (`unix_path`), `FsmAudit` container-escape |
| ESC-04 | `nsenter -t 1 -a` | **`KernelActivity.NS_CHANGE`** (`old_ns` → `new_ns`), `ProcessExec` nsenter, `FsmAudit` container-escape |
| ESC-05 | CVE-2019-5736, overwrite runc | `FileActivity.OPEN` (write flags) on the runc binary, `FileHash` drift |
| ESC-06 | CVE-2024-21626 Leaky Vessels | **`ProcessExec.cwd`** outside the container rootfs |
| ESC-07 | CVE-2022-0492 cgroup v1 `release_agent` | **`FileActivity.MOUNT`** (`fs_type` cgroup), `FileActivity.OPEN` (write) on `release_agent` |
| ESC-08 | `core_pattern` hijack | `FileActivity.OPEN` (write) on `/proc/sys/kernel/core_pattern`, `ProcessExit` (`signal`) |

## Reverse shell

| ID | Attack | Events |
|---|---|---|
| RS-01 | `bash -i >& /dev/tcp/…` via the testbed RCE | `ProcessExec` (parent is the web app), `NetworkActivity.CONNECT`, `FsmAudit` reverse-shell |
| RS-02 | Python socket + dup2 + pty | `ProcessExec`, `NetworkActivity.CONNECT`, `FsmAudit` reverse-shell |
| RS-03 | `socat exec:'bash -li',pty` | `ProcessExec` (`argv`), `NetworkActivity.CONNECT`, `FsmAudit` |
| RS-04 | `ncat -e /bin/sh` on a host VM | `ProcessExec`, `NetworkActivity.CONNECT`, `WorkloadInfo` (`systemd_unit`) |
| RS-05 (xfail) | mkfifo + `openssl s_client` + sh | `FileActivity.CREATE` (fifo), `ProcessExec` openssl, `NetworkActivity.CONNECT` |

## Fileless and dropped payloads

| ID | Attack | Events |
|---|---|---|
| FL-01 | memfd_create → exec `/proc/self/fd/N`, execveat | `ProcessExec` (`filename`), `FsmAudit` fileless-exec |
| FL-02 | curl to `/dev/shm`, chmod, exec, rm | `NetworkActivity.CONNECT`, `FileActivity.CREATE`, `.SET_ATTRIBUTES`, `.DELETE`, `ProcessExec` (`filename` in `/dev/shm`) |
| FL-03 | `curl \| sh` drops a miner stand-in | `ProcessExec`, `FileHash` (IOC hash), `NetworkActivity.CONNECT` (IOC IP) |
| FL-04 | `kubectl cp` a binary in and run it | `FileActivity.CREATE`, `ProcessExec` (`exe` not in the image), `FileHash` |
| FL-05 | PHP webshell | `FileActivity.CREATE` in the webroot, `ProcessExec` (parent is the web server) |

## Credential access

| ID | Attack | Events |
|---|---|---|
| CA-01 | read `/etc/shadow`, then connect out | **`FileActivity.READ_SENSITIVE`**, `NetworkActivity.CONNECT`, `FsmAudit` cred-access-exfil |
| CA-02 | copy private SSH keys | **`FileActivity.READ_SENSITIVE`** (`~/.ssh`) |
| CA-03 | IMDSv2 token → role credentials | `NetworkActivity.CONNECT` to 169.254.169.254 |
| CA-04 | read the SA token, call the API for secrets | **`FileActivity.READ_SENSITIVE`** (SA token), `NetworkActivity.CONNECT` to the API server |
| CA-05 | dump a canary process's memory | **`KernelActivity.PTRACE`** (`ptrace_mode` ATTACH: opening `/proc/<pid>/mem` checks attach even to read; `target_key`) |

## Persistence

| ID | Attack | Events |
|---|---|---|
| PE-01 | cron (crontab, cron subfolders) | `FileActivity.CREATE` / `.OPEN` (write) under `/etc/cron*`, `/var/spool/cron` |
| PE-02 | new systemd service | `FileActivity.CREATE` in `/etc/systemd/system`, `ProcessExec` systemctl |
| PE-03 | modify `authorized_keys` | `FileActivity.OPEN` (write) on `~/.ssh/authorized_keys` |
| PE-04 | `/etc/ld.so.preload` | `FileActivity.CREATE` / `.OPEN` (write) on `/etc/ld.so.preload` |
| PE-05 | `LD_PRELOAD` injection | **`ProcessExec.env`** (`LD_PRELOAD`) |
| PE-06 | create a user + sudoers drop-in | `ProcessExec` useradd, `FileActivity.OPEN` (write) on `/etc/passwd`, `/etc/shadow`, `.CREATE` in `/etc/sudoers.d` |

## Privilege escalation

| ID | Attack | Events |
|---|---|---|
| PRV-01 | set a setuid bit, exec as uid 1000 | `FileActivity.SET_ATTRIBUTES` (`mode`), `ProcessExec`, `CredChange` |
| PRV-02 | `sudo find -exec /bin/sh` | `ProcessExec` sudo → find → sh, `CredChange` |
| PRV-03 | CVE-2021-4034 PwnKit | `ProcessExec` pkexec (empty `argv`), `CredChange` |
| PRV-04 (xfail) | CVE-2022-0847 Dirty Pipe | `CredChange` without an auth chain; no file event (gap below) |

## Kernel, ptrace, defense evasion

| ID | Attack | Events |
|---|---|---|
| KM-01 | insmod a lab module | `KernelActivity.MODULE_LOAD`, `FsmAudit` kernel-module-load |
| KM-02 | `bpftool prog load` | `KernelActivity.BPF_PROG_LOAD`, `FsmAudit` bpf-tampering |
| PT-01 | `gdb -p` injection; `/proc/pid/mem` write | **`KernelActivity.PTRACE`** (`ptrace_mode` ATTACH, `target_key`), `FsmAudit` ptrace-injection |
| DE-01 | clear logs and bash history | `FileActivity.OPEN` (`O_TRUNC`) / `.DELETE` under `/var/log`, `ProcessExec` journalctl |
| DE-02 | kill or stop the agent | `AgentHealth` stops arriving (sensor silent) |
| DE-03 | detach links, overwrite `AG_POLICY` | `AgentHealth` (`programs_attached`), `FsmAudit` bpf-tampering |
| DE-04 | bash copied to `/usr/sbin/kworkerd`, kworker name | `FileActivity.CREATE`, `ProcessExec` (`filename`, `Header.comm`) |

## Lateral movement and exfiltration

| ID | Attack | Events |
|---|---|---|
| LM-01 | stolen SA token, exec into a pod on another node | **`FileActivity.READ_SENSITIVE`** (SA token), `NetworkActivity.CONNECT` to the API server, `ProcessExec` + `WorkloadInfo` on the target node |
| LM-02 | key from CA-02 used for `ssh A → B` | **`FileActivity.READ_SENSITIVE`**, `ProcessExec` ssh, `NetworkActivity.CONNECT` on A; `.ACCEPT` + `ProcessExec` on B |
| EX-01 (xfail) | DNS tunnel | `NetworkActivity.CONNECT` UDP/53 only; no query names (gap below) |
| EX-02 | tar `/etc` + upload | `ProcessExec` tar and curl, `NetworkActivity.CONNECT` (IOC IP) |

## Gaps

| Gap | Scenarios | Plan |
|---|---|---|
| FSM has no rule for a shell over a fifo + TLS client | RS-05 | Sigma on the events above; the FSM row stays xfail |
| Dirty Pipe writes the page cache, no VFS write hook fires | PRV-04 | xfail by nature; detect the credential gain |
| No DNS query names | EX-01 | decision D6, after the MVP |
| `truncate(2)` is not a file event | DE-01 | `O_TRUNC` opens are covered; truncate stays a gap |
| No BPF map-update event | DE-03 | agent integrity check (E7) |
| Exec flags (memfd, deleted, setuid) and namespace numbers on `ProcessExec` | FL-01, FL-02 | E1 adds them with the capture; `filename` covers the rows today |
