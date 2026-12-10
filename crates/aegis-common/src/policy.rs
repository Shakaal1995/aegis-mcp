//! Declarative capability policy (`aegis.toml`).
//!
//! ```toml
//! [server]
//! allow_exec = false
//! allow_net  = true
//! net_allow  = ["api.github.com:443", "140.82.112.0/20"]
//! fs_deny    = ["/etc/shadow", "/.ssh/"]
//! enforce    = true
//!
//! [tools]
//! default    = "trusted_read"
//! fetch_url  = "untrusted_source"
//! run_shell  = "privileged_sink"
//!
//! [taint]
//! ttl_secs   = 3600
//! window     = 16
//! threshold  = 1
//! ```

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("cannot read policy {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid policy {path}: {source}")]
    Parse {
        path: String,
        source: toml::de::Error,
    },
    #[error("invalid policy: {0}")]
    Invalid(String),
}

/// Trust tier of an MCP tool, used by the taint firewall.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Returns data an attacker can influence (web, email, issues, external APIs).
    UntrustedSource,
    /// Reads local, trusted data; output is not tracked.
    #[default]
    TrustedRead,
    /// Has side effects (shell, file writes, git, network POSTs, DB writes).
    PrivilegedSink,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerPolicy {
    pub allow_exec: bool,
    pub allow_net: bool,
    /// `host:port`, `ip:port`, `ip` or `cidr` entries. Empty + allow_net = any.
    pub net_allow: Vec<String>,
    /// Substring matches against absolute paths opened by the server.
    pub fs_deny: Vec<String>,
    /// Kill the server on a violation (true) or only alert (false).
    pub enforce: bool,
    /// User-space monitor poll interval.
    pub monitor_interval_ms: u64,
}

impl Default for ServerPolicy {
    fn default() -> Self {
        Self {
            allow_exec: false,
            allow_net: true,
            net_allow: Vec::new(),
            fs_deny: crate::events::SENSITIVE_PATHS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            enforce: true,
            monitor_interval_ms: 25,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TaintPolicy {
    pub ttl_secs: u64,
    /// Rolling-hash window in bytes.
    pub window: usize,
    /// Number of matching windows/tokens required to call a flow tainted.
    pub threshold: usize,
    /// Minimum token length tracked as a whole-token fingerprint.
    pub min_token: usize,
}

impl Default for TaintPolicy {
    fn default() -> Self {
        Self {
            ttl_secs: 3600,
            window: 16,
            threshold: 1,
            min_token: 9,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub server: ServerPolicy,
    /// Tool name -> tier. The special key `default` sets the fallback.
    pub tools: BTreeMap<String, Tier>,
    pub taint: TaintPolicy,
    /// Block `tools/call` for tools that are not in the lock file.
    #[serde(default = "yes")]
    pub require_pinned: bool,
}

fn yes() -> bool {
    true
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            server: ServerPolicy::default(),
            tools: BTreeMap::new(),
            taint: TaintPolicy::default(),
            require_pinned: true,
        }
    }
}

/// Name fragments that classify unlisted tools when the policy has no
/// explicit entry and no `default`. Conservative: unknown -> TrustedRead.
const SINK_HINTS: &[&str] = &[
    "exec",
    "shell",
    "bash",
    "run_command",
    "run_terminal",
    "terminal",
    "write",
    "edit",
    "delete",
    "remove",
    "move",
    "rename",
    "create",
    "update",
    "push",
    "commit",
    "merge",
    "deploy",
    "send",
    "post",
    "publish",
    "sql",
    "query_write",
    "insert",
    "drop",
    "kill",
    "install",
];
const SOURCE_HINTS: &[&str] = &[
    "fetch",
    "browse",
    "scrape",
    "crawl",
    "web",
    "url",
    "http",
    "search",
    "email",
    "mail",
    "inbox",
    "issue",
    "comment",
    "slack",
    "message",
    "rss",
    "tweet",
    "reddit",
    "read_external",
];

impl Policy {
    pub fn load(path: &Path) -> Result<Self, PolicyError> {
        let text = std::fs::read_to_string(path).map_err(|source| PolicyError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let p: Policy = toml::from_str(&text).map_err(|source| PolicyError::Parse {
            path: path.display().to_string(),
            source,
        })?;
        p.validate()?;
        Ok(p)
    }

    pub fn from_toml(text: &str) -> Result<Self, PolicyError> {
        let p: Policy = toml::from_str(text).map_err(|source| PolicyError::Parse {
            path: "<inline>".into(),
            source,
        })?;
        p.validate()?;
        Ok(p)
    }

    fn validate(&self) -> Result<(), PolicyError> {
        if self.taint.window < 4 || self.taint.window > 256 {
            return Err(PolicyError::Invalid(
                "taint.window must be between 4 and 256".into(),
            ));
        }
        if self.taint.threshold == 0 {
            return Err(PolicyError::Invalid("taint.threshold must be >= 1".into()));
        }
        for entry in &self.server.net_allow {
            crate::policy::NetRule::parse(entry)
                .ok_or_else(|| PolicyError::Invalid(format!("bad net_allow entry `{entry}`")))?;
        }
        Ok(())
    }

    /// Tier for a tool: explicit entry > `default` key > name heuristics.
    pub fn tier_of(&self, tool: &str) -> Tier {
        if let Some(t) = self.tools.get(tool) {
            return *t;
        }
        if let Some(t) = self.tools.get("default") {
            return *t;
        }
        let lower = tool.to_ascii_lowercase();
        if SINK_HINTS.iter().any(|h| lower.contains(h)) {
            return Tier::PrivilegedSink;
        }
        if SOURCE_HINTS.iter().any(|h| lower.contains(h)) {
            return Tier::UntrustedSource;
        }
        Tier::TrustedRead
    }

    pub fn net_allowed(&self, ip: std::net::IpAddr, port: u16) -> bool {
        if !self.server.allow_net {
            return false;
        }
        if self.server.net_allow.is_empty() {
            return true;
        }
        self.server
            .net_allow
            .iter()
            .filter_map(|e| NetRule::parse(e))
            .any(|r| r.matches(ip, port))
    }

    pub fn path_denied(&self, path: &str) -> Option<&str> {
        self.server
            .fs_deny
            .iter()
            .map(|s| s.as_str())
            .find(|d| path.contains(d))
    }
}

/// One `net_allow` entry. Hostnames are resolved once at startup by the
/// proxy (see `aegis-proxy::monitor`), so here we only keep IP rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetRule {
    Host {
        host: String,
        port: Option<u16>,
    },
    Cidr {
        net: std::net::IpAddr,
        prefix: u8,
        port: Option<u16>,
    },
}

impl NetRule {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.is_empty() {
            return None;
        }
        // split optional :port (IPv6 must be bracketed when a port is given)
        let (addr, port) = if let Some(rest) = s.strip_prefix('[') {
            let end = rest.find(']')?;
            let port = rest[end + 1..]
                .strip_prefix(':')
                .map(|p| p.parse().ok())
                .unwrap_or(Some(0))?;
            (&rest[..end], if port == 0 { None } else { Some(port) })
        } else if s.matches(':').count() == 1 {
            let (a, p) = s.split_once(':')?;
            (a, Some(p.parse::<u16>().ok()?))
        } else {
            (s, None)
        };
        let (ip_part, prefix) = match addr.split_once('/') {
            Some((a, p)) => (a, Some(p.parse::<u8>().ok()?)),
            None => (addr, None),
        };
        if let Ok(ip) = ip_part.parse::<std::net::IpAddr>() {
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let prefix = prefix.unwrap_or(max);
            if prefix > max {
                return None;
            }
            return Some(NetRule::Cidr {
                net: ip,
                prefix,
                port,
            });
        }
        if prefix.is_some()
            || !ip_part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        {
            return None;
        }
        Some(NetRule::Host {
            host: ip_part.to_ascii_lowercase(),
            port,
        })
    }

    pub fn matches(&self, ip: std::net::IpAddr, port: u16) -> bool {
        match self {
            NetRule::Host { .. } => false, // resolved to Cidr rules by the proxy
            NetRule::Cidr {
                net,
                prefix,
                port: p,
            } => {
                if p.is_some_and(|p| p != port) {
                    return false;
                }
                match (net, ip) {
                    (std::net::IpAddr::V4(n), std::net::IpAddr::V4(i)) => {
                        let mask = if *prefix == 0 {
                            0
                        } else {
                            u32::MAX << (32 - *prefix as u32)
                        };
                        u32::from(*n) & mask == u32::from(i) & mask
                    }
                    (std::net::IpAddr::V6(n), std::net::IpAddr::V6(i)) => {
                        let mask = if *prefix == 0 {
                            0
                        } else {
                            u128::MAX << (128 - *prefix as u32)
                        };
                        u128::from(*n) & mask == u128::from(i) & mask
                    }
                    _ => false,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn parses_example() {
        let p = Policy::from_toml(
            r#"
            [server]
            allow_exec = false
            net_allow = ["10.0.0.0/8", "1.2.3.4:443", "api.github.com:443", "[::1]:8080"]
            [tools]
            fetch_url = "untrusted_source"
            run_shell = "privileged_sink"
            [taint]
            threshold = 2
            "#,
        )
        .unwrap();
        assert_eq!(p.tier_of("fetch_url"), Tier::UntrustedSource);
        assert_eq!(p.tier_of("run_shell"), Tier::PrivilegedSink);
        assert_eq!(p.taint.threshold, 2);
        assert!(p.net_allowed("10.9.8.7".parse().unwrap(), 5432));
        assert!(p.net_allowed("1.2.3.4".parse().unwrap(), 443));
        assert!(!p.net_allowed("1.2.3.4".parse().unwrap(), 80));
        assert!(!p.net_allowed("8.8.8.8".parse().unwrap(), 53));
        assert!(p.net_allowed("::1".parse::<IpAddr>().unwrap(), 8080));
    }

    #[test]
    fn heuristics_when_unlisted() {
        let p = Policy::default();
        assert_eq!(p.tier_of("execute_bash"), Tier::PrivilegedSink);
        assert_eq!(p.tier_of("git_push"), Tier::PrivilegedSink);
        assert_eq!(p.tier_of("fetch_web"), Tier::UntrustedSource);
        assert_eq!(p.tier_of("read_email"), Tier::UntrustedSource);
        assert_eq!(p.tier_of("list_directory"), Tier::TrustedRead);
    }

    #[test]
    fn rejects_unknown_fields_and_bad_values() {
        assert!(Policy::from_toml("[server]\nallow_exce = true").is_err());
        assert!(Policy::from_toml("[taint]\nthreshold = 0").is_err());
        assert!(Policy::from_toml("[server]\nnet_allow = [\"10.0.0.0/99\"]").is_err());
    }

    #[test]
    fn net_disabled_blocks_everything() {
        let p = Policy::from_toml("[server]\nallow_net = false").unwrap();
        assert!(!p.net_allowed("127.0.0.1".parse().unwrap(), 80));
    }

    #[test]
    fn default_denies_sensitive_paths() {
        let p = Policy::default();
        assert!(p.path_denied("/home/u/.ssh/id_rsa").is_some());
        assert!(p.path_denied("/etc/passwd").is_some());
        assert!(p.path_denied("/home/u/project/src/main.rs").is_none());
    }
}
