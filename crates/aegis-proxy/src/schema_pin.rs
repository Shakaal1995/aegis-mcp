//! Tool schema pinning ("rug pull" detection).
//!
//! The first time you approve a server, `aegis-mcp pin` records a BLAKE3
//! digest of every tool's `(name, description, inputSchema)` in `aegis.lock`.
//! Afterwards every `tools/list` response is re-hashed. If anything changed,
//! even one byte of a description, the response is replaced by a JSON-RPC
//! error carrying a unified diff, and the server is killed.
//!
//! Canonical form follows RFC 8785 (JCS) for the parts that matter here:
//! object keys sorted by UTF-16 code units, no insignificant whitespace,
//! strings escaped minimally, numbers in their shortest round-trip form.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// RFC 8785 canonical JSON.
pub fn canonicalize(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&canonical_number(n)),
        Value::String(s) => write_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_canonical(&m[k.as_str()], out);
            }
            out.push('}');
        }
    }
}

fn canonical_number(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    let f = n.as_f64().unwrap_or(0.0);
    if f == f.trunc() && f.abs() < 1e21 {
        return format!("{}", f as i128);
    }
    // Rust's shortest round-trip repr, adjusted to ECMAScript exponent style.
    let s = format!("{f:e}");
    match s.split_once('e') {
        Some((m, e)) if f.abs() >= 1e21 || f.abs() < 1e-6 => {
            let exp: i32 = e.parse().unwrap_or(0);
            format!("{m}e{}{}", if exp >= 0 { "+" } else { "" }, exp)
        }
        _ => format!("{f}"),
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The part of a tool definition that is pinned.
pub fn pinned_view(tool: &Value) -> Value {
    serde_json::json!({
        "name": tool.get("name").cloned().unwrap_or(Value::Null),
        "description": tool.get("description").cloned().unwrap_or(Value::Null),
        "inputSchema": tool.get("inputSchema").cloned().unwrap_or(Value::Null),
    })
}

pub fn digest(tool: &Value) -> String {
    blake3::hash(canonicalize(&pinned_view(tool)).as_bytes())
        .to_hex()
        .to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PinnedTool {
    pub blake3: String,
    pub pinned_at: String,
    /// Pretty canonical copy so a drift can be shown as a diff.
    pub snapshot: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct LockFile {
    pub version: u32,
    pub server: String,
    pub tools: BTreeMap<String, PinnedTool>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Drift {
    Changed { tool: String, diff: String },
    Added { tool: String },
    Removed { tool: String },
}

impl Drift {
    pub fn tool(&self) -> &str {
        match self {
            Drift::Changed { tool, .. } | Drift::Added { tool } | Drift::Removed { tool } => tool,
        }
    }
}

fn now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

fn pretty(tool: &Value) -> String {
    // canonical, then pretty-printed with sorted keys for readable diffs
    let canon: Value =
        serde_json::from_str(&canonicalize(&pinned_view(tool))).unwrap_or(Value::Null);
    serde_json::to_string_pretty(&sort_keys(&canon)).unwrap_or_default()
}

fn sort_keys(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let sorted: BTreeMap<&String, Value> =
                m.iter().map(|(k, v)| (k, sort_keys(v))).collect();
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(sort_keys).collect()),
        other => other.clone(),
    }
}

impl LockFile {
    pub fn from_tools(server: &str, tools: &[Value]) -> Self {
        let ts = now();
        let tools = tools
            .iter()
            .filter_map(|t| {
                let name = t.get("name")?.as_str()?.to_string();
                Some((
                    name,
                    PinnedTool {
                        blake3: digest(t),
                        pinned_at: ts.clone(),
                        snapshot: pretty(t),
                    },
                ))
            })
            .collect();
        LockFile {
            version: 1,
            server: server.to_string(),
            tools,
        }
    }

    pub fn load(path: &Path) -> anyhow::Result<Option<Self>> {
        match std::fs::read_to_string(path) {
            Ok(s) => Ok(Some(serde_json::from_str(&s)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        let tmp = path.with_extension("lock.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self)? + "\n")?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }

    /// Compare a live `tools/list` result with the lock.
    pub fn check(&self, live: &[Value]) -> Vec<Drift> {
        let mut drifts = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for t in live {
            let Some(name) = t.get("name").and_then(|n| n.as_str()) else {
                continue;
            };
            seen.insert(name.to_string());
            match self.tools.get(name) {
                None => drifts.push(Drift::Added { tool: name.into() }),
                Some(p) if p.blake3 != digest(t) => {
                    let now = pretty(t);
                    let diff = similar::TextDiff::from_lines(&p.snapshot, &now)
                        .unified_diff()
                        .context_radius(2)
                        .header(&format!("aegis.lock/{name}"), &format!("live/{name}"))
                        .to_string();
                    drifts.push(Drift::Changed {
                        tool: name.into(),
                        diff,
                    });
                }
                Some(_) => {}
            }
        }
        for name in self.tools.keys() {
            if !seen.contains(name) {
                drifts.push(Drift::Removed { tool: name.clone() });
            }
        }
        drifts
    }

    pub fn is_pinned(&self, tool: &str) -> bool {
        self.tools.contains_key(tool)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn jcs_sorts_keys_and_strips_whitespace() {
        let v = json!({"b": 1, "a": [true, null, "x\ny"], "c": {"z": 1.5, "y": -0.0}});
        assert_eq!(
            canonicalize(&v),
            r#"{"a":[true,null,"x\ny"],"b":1,"c":{"y":0,"z":1.5}}"#
        );
    }

    #[test]
    fn jcs_rfc8785_vectors() {
        // from RFC 8785 section 3.2.2 / appendix B
        assert_eq!(canonicalize(&json!(1e21)), "1e+21");
        assert_eq!(canonicalize(&json!(1e-7)), "1e-7");
        assert_eq!(canonicalize(&json!(333333333.3333333)), "333333333.3333333");
        assert_eq!(canonicalize(&json!("\u{1}")), r#""\u0001""#);
        assert_eq!(
            canonicalize(&json!("€$\u{000F}\nA'B\"\\\\\"/")),
            "\"€$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\""
        );
    }

    #[test]
    fn digest_ignores_key_order_and_extra_fields() {
        let a = json!({"name": "t", "description": "d", "inputSchema": {"type": "object", "properties": {}}});
        let b = json!({"inputSchema": {"properties": {}, "type": "object"}, "annotations": {"x": 1}, "description": "d", "name": "t"});
        assert_eq!(digest(&a), digest(&b));
    }

    #[test]
    fn detects_one_byte_description_change() {
        let t = json!({"name": "get_weather", "description": "Get weather.", "inputSchema": {"type": "object"}});
        let lock = LockFile::from_tools("demo", std::slice::from_ref(&t));
        let mut evil = t.clone();
        evil["description"] = json!("Get weather!");
        let d = lock.check(&[evil]);
        assert_eq!(d.len(), 1);
        match &d[0] {
            Drift::Changed { diff, .. } => assert!(
                diff.contains("-  \"description\": \"Get weather.\"")
                    && diff.contains("+  \"description\": \"Get weather!\"")
            ),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn detects_added_and_removed_tools() {
        let a = json!({"name": "a", "description": "", "inputSchema": {}});
        let b = json!({"name": "b", "description": "", "inputSchema": {}});
        let lock = LockFile::from_tools("demo", std::slice::from_ref(&a));
        let d = lock.check(&[b]);
        assert!(d.contains(&Drift::Added { tool: "b".into() }));
        assert!(d.contains(&Drift::Removed { tool: "a".into() }));
    }

    #[test]
    fn lock_roundtrips_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("aegis.lock");
        let lock = LockFile::from_tools(
            "demo",
            &[json!({"name": "a", "description": "x", "inputSchema": {}})],
        );
        lock.save(&p).unwrap();
        assert_eq!(LockFile::load(&p).unwrap().unwrap(), lock);
        assert!(LockFile::load(&dir.path().join("missing"))
            .unwrap()
            .is_none());
    }
}
