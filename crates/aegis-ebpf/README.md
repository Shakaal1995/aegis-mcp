# aegis-ebpf

Kernel programs used by `aegis-mcp wrap --kernel`. They are kept out of the
main workspace because they target `bpfel-unknown-none` and need a nightly
toolchain plus `bpf-linker`.

```bash
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
cd crates/aegis-ebpf
cargo +nightly build --release --target bpfel-unknown-none -Z build-std=core
# then build the CLI with the kernel backend:
cd ../.. && cargo build --release -p aegis-cli --features ebpf
sudo AEGIS_EBPF_OBJECT=crates/aegis-ebpf/target/bpfel-unknown-none/release/aegis-ebpf \
  ./target/release/aegis-mcp wrap --kernel -- <server>
```

## Status

The programs type-check on stable (`cargo check` in this directory), and the
user-space loader compiles with `--features ebpf`. The BPF object build and
the in-kernel behaviour have **not** been verified yet: that needs a Linux
host with BTF, root and a working `bpf-linker`. The CI job for it is marked
experimental. Until it's green, use the default user-space monitor, which is
covered by the integration tests.

## What the programs do

| program | tracepoint | action |
|---|---|---|
| `aegis_fork` | `sched/sched_process_fork` | adds children of tracked PIDs to `TRACKED_PIDS` |
| `aegis_execve` | `syscalls/sys_enter_execve` | if `allow_exec == 0`: event + `bpf_send_signal(SIGKILL)` |
| `aegis_openat` | `syscalls/sys_enter_openat` | path contains a deny substring: event + SIGKILL |
| `aegis_connect` | `syscalls/sys_enter_connect` | AF_INET/AF_INET6 with `allow_net == 0`: event + SIGKILL |

Tracepoints can't make a syscall fail, so enforcement is by signal: SIGKILL
is delivered before the task returns to user space, which means an exec'd
binary never runs and an opened file is never read. An LSM program
(`bprm_check_security`) would allow a clean `-EPERM` instead; that's on the
list for kernels with `CONFIG_BPF_LSM`.
