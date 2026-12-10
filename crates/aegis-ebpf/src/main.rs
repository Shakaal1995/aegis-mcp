//! Kernel side of aegis-mcp.
//!
//! Four tracepoints. `sched_process_fork` keeps `TRACKED_PIDS` in sync with
//! the wrapped server's process tree; the three `sys_enter_*` hooks check
//! each attempt against that PID's flags, write a `SecurityEvent` to the
//! `EVENTS` ring buffer, and when `enforce` is set, send SIGKILL to the
//! offending task with `bpf_send_signal`. The signal is delivered before the
//! task returns to user space, so an exec'd binary never runs its first
//! instruction and an opened file is never read.
//!
//! Tracepoint argument offsets come from
//! /sys/kernel/tracing/events/syscalls/sys_enter_*/format: 8 bytes of common
//! fields, then `__syscall_nr` padded to 8, so syscall args start at 16.
#![no_std]
#![no_main]

use aegis_common::events::{EventKind, PolicyFlags, SecurityEvent, PATH_LEN};
use aya_ebpf::{
    bindings::BPF_ANY,
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_probe_read_user,
        bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint},
    maps::{HashMap, RingBuf},
    programs::TracePointContext,
};

#[map(name = "TRACKED_PIDS")]
static TRACKED_PIDS: HashMap<u32, PolicyFlags> = HashMap::with_max_entries(4096, 0);

#[map(name = "EVENTS")]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

const ARG0: usize = 16;
const ARG1: usize = 24;
const SIGKILL: u32 = 9;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// Substrings that must never be opened (kept in sync with
/// aegis_common::events::SENSITIVE_PATHS; the verifier needs fixed-size
/// literals, so they're spelled out here).
const DENY: [&[u8]; 6] = [
    b"/etc/shadow",
    b"/etc/passwd",
    b"/.ssh/",
    b"/.aws/",
    b"/.gnupg/",
    b"/.kube/config",
];

#[inline(always)]
fn current() -> (u32, Option<PolicyFlags>) {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    // SAFETY: read-only lookup, value copied out immediately.
    let flags = unsafe { TRACKED_PIDS.get(&tgid) }.copied();
    (tgid, flags)
}

#[inline(always)]
fn emit(kind: EventKind, pid: u32, blocked: bool, fill: impl FnOnce(&mut SecurityEvent)) {
    if let Some(mut entry) = EVENTS.reserve::<SecurityEvent>(0) {
        let mut ev = SecurityEvent::zeroed();
        ev.kind = kind as u32;
        ev.pid = pid;
        ev.blocked = blocked as u32;
        if let Ok(comm) = bpf_get_current_comm() {
            ev.comm = comm;
        }
        fill(&mut ev);
        entry.write(ev);
        entry.submit(0);
    }
}

#[inline(always)]
fn kill_if(flags: &PolicyFlags) -> bool {
    if flags.enforce == 1 {
        // SAFETY: helper with no memory arguments.
        unsafe { aya_ebpf::helpers::gen::bpf_send_signal(SIGKILL) };
        true
    } else {
        false
    }
}

#[inline(always)]
fn contains(hay: &[u8; PATH_LEN], len: usize, needle: &[u8]) -> bool {
    let n = needle.len();
    if n == 0 || len < n {
        return false;
    }
    let mut i = 0;
    // bounded loop for the verifier
    while i < PATH_LEN - 16 {
        if i + n > len {
            return false;
        }
        let mut j = 0;
        let mut ok = true;
        while j < 16 {
            if j >= n {
                break;
            }
            if hay[i + j] != needle[j] {
                ok = false;
                break;
            }
            j += 1;
        }
        if ok {
            return true;
        }
        i += 1;
    }
    false
}

#[tracepoint]
pub fn aegis_fork(ctx: TracePointContext) -> u32 {
    // sched_process_fork: parent_comm[16]@8, parent_pid@24, child_comm[16]@28, child_pid@44
    let parent: u32 = unsafe { ctx.read_at(24) }.unwrap_or(0);
    let child: u32 = unsafe { ctx.read_at(44) }.unwrap_or(0);
    if let Some(flags) = unsafe { TRACKED_PIDS.get(&parent) }.copied() {
        let _ = TRACKED_PIDS.insert(&child, &flags, BPF_ANY as u64);
    }
    0
}

#[tracepoint]
pub fn aegis_execve(ctx: TracePointContext) -> u32 {
    let (pid, Some(flags)) = current() else {
        return 0;
    };
    if flags.allow_exec == 1 || pid == flags.root_pid {
        return 0;
    }
    let filename: *const u8 = unsafe { ctx.read_at(ARG0) }.unwrap_or(core::ptr::null());
    let blocked = kill_if(&flags);
    emit(EventKind::Exec, pid, blocked, |ev| {
        let _ = unsafe { bpf_probe_read_user_str_bytes(filename, &mut ev.path) };
    });
    0
}

#[tracepoint]
pub fn aegis_openat(ctx: TracePointContext) -> u32 {
    let (pid, Some(flags)) = current() else {
        return 0;
    };
    let filename: *const u8 = unsafe { ctx.read_at(ARG1) }.unwrap_or(core::ptr::null());
    let mut buf = [0u8; PATH_LEN];
    let len = match unsafe { bpf_probe_read_user_str_bytes(filename, &mut buf) } {
        Ok(s) => s.len(),
        Err(_) => return 0,
    };
    let mut hit = false;
    for d in DENY.iter() {
        if contains(&buf, len, d) {
            hit = true;
            break;
        }
    }
    if !hit {
        return 0;
    }
    let blocked = kill_if(&flags);
    emit(EventKind::Open, pid, blocked, |ev| ev.path = buf);
    0
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrIn {
    family: u16,
    port_be: u16,
    addr_be: u32,
}

#[tracepoint]
pub fn aegis_connect(ctx: TracePointContext) -> u32 {
    let (pid, Some(flags)) = current() else {
        return 0;
    };
    let uservaddr: *const SockaddrIn = unsafe { ctx.read_at(ARG1) }.unwrap_or(core::ptr::null());
    let Ok(sa) = (unsafe { bpf_probe_read_user(uservaddr) }) else {
        return 0;
    };
    if sa.family != AF_INET && sa.family != AF_INET6 {
        return 0; // unix sockets etc.
    }
    // The fine-grained allowlist (CIDRs, ports) is applied in user space;
    // here we only enforce the all-or-nothing allow_net switch.
    let blocked = if flags.allow_net == 0 {
        kill_if(&flags)
    } else {
        false
    };
    emit(EventKind::Connect, pid, blocked, |ev| {
        ev.family = sa.family;
        ev.port = u16::from_be(sa.port_be);
        ev.addr_v4 = if sa.family == AF_INET { sa.addr_be } else { 0 };
    });
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
