//! Telemetry and policy structures shared between the kernel programs and
//! user space. Every type here is `#[repr(C)]`, `Copy` and free of pointers so
//! it can live in an eBPF map or ring buffer unchanged.

/// Per-PID policy stored in the `TRACKED_PIDS` map.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyFlags {
    /// 1 = the server may spawn child binaries.
    pub allow_exec: u8,
    /// 1 = the server may open outbound sockets (subject to the allowlist).
    pub allow_net: u8,
    /// 1 = enforce (kill / deny); 0 = alert only.
    pub enforce: u8,
    pub _pad: u8,
    /// Root PID of the wrapped server, so descendants inherit it.
    pub root_pid: u32,
}

// SAFETY: #[repr(C)], Copy, no padding holes that matter, no pointers.
#[cfg(feature = "aya")]
unsafe impl aya::Pod for PolicyFlags {}

/// Kind of event emitted by a kernel hook or the user-space monitor.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Exec = 1,
    Connect = 2,
    Open = 3,
    Fork = 4,
}

impl EventKind {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::Exec),
            2 => Some(Self::Connect),
            3 => Some(Self::Open),
            4 => Some(Self::Fork),
            _ => None,
        }
    }
}

pub const PATH_LEN: usize = 128;

/// One security event. 160 bytes, ring-buffer friendly.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SecurityEvent {
    pub kind: u32,
    pub pid: u32,
    pub ppid: u32,
    /// 1 if the hook denied / killed, 0 if alert only.
    pub blocked: u32,
    /// IPv4 address in network byte order, or 0.
    pub addr_v4: u32,
    pub port: u16,
    pub family: u16,
    pub comm: [u8; 16],
    /// NUL-terminated path (exec target or opened file); truncated.
    pub path: [u8; PATH_LEN],
}

impl SecurityEvent {
    pub const fn zeroed() -> Self {
        Self {
            kind: 0,
            pid: 0,
            ppid: 0,
            blocked: 0,
            addr_v4: 0,
            port: 0,
            family: 0,
            comm: [0; 16],
            path: [0; PATH_LEN],
        }
    }

    pub fn path_str(&self) -> &str {
        let end = self.path.iter().position(|&b| b == 0).unwrap_or(PATH_LEN);
        core::str::from_utf8(&self.path[..end]).unwrap_or("<non-utf8>")
    }

    pub fn comm_str(&self) -> &str {
        let end = self.comm.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.comm[..end]).unwrap_or("?")
    }
}

/// Sensitive path prefixes checked by the `openat` hook and the user-space
/// monitor. Matching is by substring so `/home/*/.ssh` is covered by `/.ssh/`.
pub const SENSITIVE_PATHS: &[&str] = &[
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/.ssh/",
    "/.aws/",
    "/.gnupg/",
    "/.kube/config",
    "/.docker/config.json",
    "/.config/gcloud/",
    "/.netrc",
    "/.git-credentials",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_is_stable() {
        assert_eq!(core::mem::size_of::<PolicyFlags>(), 8);
        assert_eq!(
            core::mem::size_of::<SecurityEvent>(),
            4 * 5 + 2 * 2 + 16 + PATH_LEN
        );
    }

    #[test]
    fn path_str_stops_at_nul() {
        let mut e = SecurityEvent::zeroed();
        e.path[..4].copy_from_slice(b"/bin");
        assert_eq!(e.path_str(), "/bin");
    }
}
