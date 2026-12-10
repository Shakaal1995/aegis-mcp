//! Watches what the wrapped server process does at the OS level.
//!
//! Two backends:
//!
//! * **kernel** (feature `ebpf`, Linux, root or CAP_BPF): loads the programs
//!   from `aegis-ebpf` with aya. Tracepoints on `execve`, `connect` and
//!   `openat` report every attempt by the server or its descendants, and the
//!   events arrive through a ring buffer.
//! * **user space** (everywhere else, and the default): polls `/proc` for the
//!   server's process tree, its open files and its sockets. This is
//!   detect-and-kill, not prevention: a process that execs and exits within
//!   one poll interval can be missed, and a file can be read before we see
//!   the fd. It still catches the common cases (a spawned shell, an open
//!   handle on `~/.ssh/id_rsa`, a socket to an unexpected host) and stops the
//!   server.
//!
//! Either way, a violation calls back into the transport, which kills the
//! server's process group and answers pending requests with -32004.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use aegis_common::Policy;

#[derive(Debug, Clone, PartialEq)]
pub enum Violation {
    Exec {
        pid: u32,
        exe: String,
    },
    Open {
        pid: u32,
        path: String,
        rule: String,
    },
    Connect {
        pid: u32,
        addr: IpAddr,
        port: u16,
    },
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Violation::Exec { pid, exe } => {
                write!(f, "pid {pid} executed {exe} (allow_exec = false)")
            }
            Violation::Open { pid, path, rule } => {
                write!(f, "pid {pid} opened {path} (matches fs_deny `{rule}`)")
            }
            Violation::Connect { pid, addr, port } => {
                write!(f, "pid {pid} connected to {addr}:{port} (not in net_allow)")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Kernel,
    UserSpace,
    Disabled,
}

/// Can we load eBPF here? Root/CAP_BPF plus kernel BTF.
pub fn kernel_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        let btf = std::path::Path::new("/sys/kernel/btf/vmlinux").exists();
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        let cap_bpf = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("CapEff:"))
                    .map(|l| l[7..].trim().to_string())
            })
            .and_then(|hex| u64::from_str_radix(&hex, 16).ok())
            .map(|caps| caps & (1 << 39) != 0 || caps & (1 << 21) != 0) // CAP_BPF, CAP_SYS_ADMIN
            .unwrap_or(false);
        btf && (root || cap_bpf) && cfg!(feature = "ebpf")
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

pub fn choose_backend(want_kernel: bool) -> Backend {
    if want_kernel && kernel_supported() {
        Backend::Kernel
    } else if cfg!(target_os = "linux") {
        if want_kernel {
            eprintln!("[WARN] Running in user-space enforcement mode (run with sudo/CAP_BPF and the `ebpf` feature for kernel eBPF hooks)");
        }
        Backend::UserSpace
    } else {
        eprintln!("[WARN] Process monitoring is only implemented on Linux; schema pinning and taint tracking still apply");
        Backend::Disabled
    }
}

// --------------------------------------------------------------------------
// /proc based monitor
// --------------------------------------------------------------------------

/// Children of `pid` according to /proc/<pid>/task/*/children.
fn children(pid: u32) -> Vec<u32> {
    let mut out = Vec::new();
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return out;
    };
    for t in tasks.flatten() {
        if let Ok(s) = std::fs::read_to_string(t.path().join("children")) {
            out.extend(s.split_whitespace().filter_map(|p| p.parse::<u32>().ok()));
        }
    }
    out
}

pub fn descendants(root: u32) -> Vec<u32> {
    let mut seen = vec![root];
    let mut i = 0;
    while i < seen.len() {
        for c in children(seen[i]) {
            if !seen.contains(&c) {
                seen.push(c);
            }
        }
        i += 1;
    }
    seen
}

fn exe_of(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.display().to_string())
}

fn open_paths(pid: u32) -> Vec<String> {
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return Vec::new();
    };
    fds.flatten()
        .filter_map(|fd| std::fs::read_link(fd.path()).ok())
        .map(|p| p.display().to_string())
        .collect()
}

fn socket_inodes(pid: u32) -> HashSet<u64> {
    open_paths(pid)
        .into_iter()
        .filter_map(|p| {
            p.strip_prefix("socket:[")
                .and_then(|r| r.strip_suffix(']'))
                .and_then(|n| n.parse().ok())
        })
        .collect()
}

/// Parse /proc/net/tcp{,6} into inode -> remote (addr, port), skipping
/// listening sockets and those with no remote end.
pub fn parse_proc_net(text: &str, v6: bool) -> HashMap<u64, (IpAddr, u16)> {
    let mut out = HashMap::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((addr_hex, port_hex)) = cols[2].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if port == 0 || cols[3] == "0A" {
            continue; // no peer / LISTEN
        }
        let addr = if v6 {
            if addr_hex.len() != 32 {
                continue;
            }
            let mut bytes = [0u8; 16];
            for (w, chunk) in addr_hex.as_bytes().chunks(8).enumerate() {
                let word =
                    u32::from_str_radix(std::str::from_utf8(chunk).unwrap_or("0"), 16).unwrap_or(0);
                bytes[w * 4..w * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            let ip6 = Ipv6Addr::from(bytes);
            ip6.to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(ip6))
        } else {
            let Ok(raw) = u32::from_str_radix(addr_hex, 16) else {
                continue;
            };
            IpAddr::V4(Ipv4Addr::from(raw.to_le_bytes()))
        };
        out.insert(inode, (addr, port));
    }
    out
}

pub struct UserSpaceMonitor {
    policy: Policy,
    root: u32,
    known_exes: HashMap<u32, String>,
    reported: HashSet<String>,
}

impl UserSpaceMonitor {
    pub fn new(policy: Policy, root: u32) -> Self {
        let mut known = HashMap::new();
        if let Some(e) = exe_of(root) {
            known.insert(root, e);
        }
        Self {
            policy,
            root,
            known_exes: known,
            reported: HashSet::new(),
        }
    }

    /// One scan of the process tree. Returns new violations.
    pub fn scan(&mut self) -> Vec<Violation> {
        let mut found = Vec::new();
        let pids = descendants(self.root);
        let root_exe = self.known_exes.get(&self.root).cloned();
        let mut conns: Option<HashMap<u64, (IpAddr, u16)>> = None;
        for &pid in &pids {
            // exec: any descendant whose image differs from the server's own
            if pid != self.root && !self.policy.server.allow_exec {
                if let Some(exe) = exe_of(pid) {
                    let is_fork_of_root = root_exe.as_deref() == Some(exe.as_str());
                    if !is_fork_of_root && self.known_exes.insert(pid, exe.clone()).is_none() {
                        found.push(Violation::Exec { pid, exe });
                    }
                }
            }
            for path in open_paths(pid) {
                if let Some(rule) = self.policy.path_denied(&path) {
                    found.push(Violation::Open {
                        pid,
                        path: path.clone(),
                        rule: rule.to_string(),
                    });
                }
            }
            let inodes = socket_inodes(pid);
            if !inodes.is_empty() {
                let table = conns.get_or_insert_with(|| {
                    let mut t = parse_proc_net(
                        &std::fs::read_to_string("/proc/net/tcp").unwrap_or_default(),
                        false,
                    );
                    t.extend(parse_proc_net(
                        &std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default(),
                        true,
                    ));
                    t
                });
                for ino in inodes {
                    if let Some(&(addr, port)) = table.get(&ino) {
                        if !addr.is_loopback() && !self.policy.net_allowed(addr, port) {
                            found.push(Violation::Connect { pid, addr, port });
                        }
                    }
                }
            }
        }
        found.retain(|v| self.reported.insert(v.to_string()));
        found
    }
}

/// Run the monitor until the server exits; call `on_violation` for each hit.
pub async fn watch<F>(policy: Policy, root: u32, mut on_violation: F)
where
    F: FnMut(Violation) + Send,
{
    let interval = Duration::from_millis(policy.server.monitor_interval_ms.max(5));
    let mut mon = UserSpaceMonitor::new(policy, root);
    loop {
        if !std::path::Path::new(&format!("/proc/{root}")).exists() {
            return;
        }
        for v in mon.scan() {
            on_violation(v);
        }
        tokio::time::sleep(interval).await;
    }
}

/// Kernel backend: load the BPF object, then poll its ring buffer.
#[cfg(feature = "ebpf")]
pub async fn watch_kernel<F>(
    object: Vec<u8>,
    policy: Policy,
    root: u32,
    mut on_violation: F,
) -> anyhow::Result<()>
where
    F: FnMut(Violation) + Send,
{
    use aegis_common::events::PolicyFlags;
    let flags = PolicyFlags {
        allow_exec: policy.server.allow_exec as u8,
        allow_net: policy.server.allow_net as u8,
        enforce: policy.server.enforce as u8,
        _pad: 0,
        root_pid: root,
    };
    let mut guard = kernel::KernelGuard::load(&object, root, flags)?;
    let interval = Duration::from_millis(policy.server.monitor_interval_ms.max(5));
    loop {
        for v in guard.drain()? {
            on_violation(v);
        }
        if !std::path::Path::new(&format!("/proc/{root}")).exists() {
            return Ok(());
        }
        tokio::time::sleep(interval).await;
    }
}

#[cfg(feature = "ebpf")]
pub mod kernel {
    //! aya loader for the programs in `crates/aegis-ebpf`.
    use super::Violation;
    use aegis_common::events::{EventKind, PolicyFlags, SecurityEvent};
    use aya::maps::{HashMap as BpfHashMap, RingBuf};
    use aya::programs::TracePoint;
    use aya::Ebpf;
    use std::net::{IpAddr, Ipv4Addr};

    pub struct KernelGuard {
        bpf: Ebpf,
    }

    impl KernelGuard {
        pub fn load(object: &[u8], root_pid: u32, flags: PolicyFlags) -> anyhow::Result<Self> {
            let mut bpf = Ebpf::load(object)?;
            for (prog, cat, name) in [
                ("aegis_execve", "syscalls", "sys_enter_execve"),
                ("aegis_connect", "syscalls", "sys_enter_connect"),
                ("aegis_openat", "syscalls", "sys_enter_openat"),
                ("aegis_fork", "sched", "sched_process_fork"),
            ] {
                let p: &mut TracePoint = bpf
                    .program_mut(prog)
                    .ok_or_else(|| anyhow::anyhow!("missing program {prog}"))?
                    .try_into()?;
                p.load()?;
                p.attach(cat, name)?;
            }
            let mut pids: BpfHashMap<_, u32, PolicyFlags> =
                BpfHashMap::try_from(bpf.map_mut("TRACKED_PIDS").unwrap())?;
            pids.insert(root_pid, flags, 0)?;
            Ok(Self { bpf })
        }

        pub fn drain(&mut self) -> anyhow::Result<Vec<Violation>> {
            let mut ring = RingBuf::try_from(self.bpf.map_mut("EVENTS").unwrap())?;
            let mut out = Vec::new();
            while let Some(item) = ring.next() {
                if item.len() < core::mem::size_of::<SecurityEvent>() {
                    continue;
                }
                // SAFETY: the kernel side writes exactly one SecurityEvent per record.
                let ev: SecurityEvent =
                    unsafe { core::ptr::read_unaligned(item.as_ptr() as *const SecurityEvent) };
                out.push(match EventKind::from_u32(ev.kind) {
                    Some(EventKind::Exec) => Violation::Exec {
                        pid: ev.pid,
                        exe: ev.path_str().to_string(),
                    },
                    Some(EventKind::Open) => Violation::Open {
                        pid: ev.pid,
                        path: ev.path_str().to_string(),
                        rule: "kernel".into(),
                    },
                    Some(EventKind::Connect) => Violation::Connect {
                        pid: ev.pid,
                        addr: IpAddr::V4(Ipv4Addr::from(u32::from_be(ev.addr_v4))),
                        port: ev.port,
                    },
                    _ => continue,
                });
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0000000000000000 100 0 0 10 0
   1: 0A00020F:A2B4 0101A8C0:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 22222 1 0000000000000000 20 4 30 10 -1";

    #[test]
    fn parses_proc_net_tcp() {
        let t = parse_proc_net(TCP, false);
        assert!(!t.contains_key(&11111), "listening socket skipped");
        assert_eq!(t[&22222], ("192.168.1.1".parse().unwrap(), 443));
    }

    #[test]
    fn parses_proc_net_tcp6_mapped() {
        let line = "  sl  local remote st ...\n   0: 0000000000000000FFFF00000F02000A:A2B4 0000000000000000FFFF00000101A8C0:01BB 01 0 0 0 0 0 33333 1";
        let t = parse_proc_net(line, true);
        assert_eq!(t[&33333], ("192.168.1.1".parse().unwrap(), 443));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sees_spawned_child_and_open_file() {
        use std::process::Command;
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join(".ssh");
        std::fs::create_dir(&secret).unwrap();
        let key = secret.join("id_rsa");
        std::fs::write(&key, "x").unwrap();
        // `sh` holds the key open on fd 3 and spawns `sleep`.
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(format!("exec 3<{}; sleep 2 & wait", key.display()))
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let mut mon = UserSpaceMonitor::new(Policy::default(), child.id());
        let v = mon.scan();
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            v.iter().any(
                |v| matches!(v, Violation::Open { path, .. } if path.ends_with(".ssh/id_rsa"))
            ),
            "{v:?}"
        );
        assert!(
            v.iter()
                .any(|v| matches!(v, Violation::Exec { exe, .. } if exe.contains("sleep"))),
            "{v:?}"
        );
        // second scan reports nothing new
        assert!(mon
            .scan()
            .iter()
            .all(|x| !matches!(x, Violation::Open { .. })));
    }
}
