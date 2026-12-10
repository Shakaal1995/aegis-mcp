//! Measures what aegis-mcp costs per request.
//!
//! Spawns `aegis-mcp echo-server` once directly and once behind
//! `aegis-mcp wrap`, then sends `tools/call` requests with 1 KB, 16 KB and
//! 64 KB arguments:
//!
//! * sequential: one request in flight, gives per-request latency
//! * pipelined: 64 in flight, gives throughput
//!
//! The echo tool is classified as a privileged sink and the ledger is primed
//! with untrusted text, so the wrapped numbers include a real taint check,
//! not just JSON forwarding.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

pub struct Conn {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Conn {
    pub fn spawn(cmd: &[String]) -> anyhow::Result<Self> {
        let mut child = Command::new(&cmd[0])
            .args(&cmd[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut c = Conn {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 0,
        };
        c.request("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "aegis-bench", "version": "0"}}))?;
        c.notify("notifications/initialized")?;
        c.request("tools/list", json!({}))?;
        Ok(c)
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    fn send(&mut self, v: &Value) -> anyhow::Result<()> {
        let mut line = serde_json::to_vec(v)?;
        line.push(b'\n');
        let stdin = self.stdin.as_mut().expect("stdin in use");
        stdin.write_all(&line)?;
        stdin.flush()?;
        Ok(())
    }

    pub fn notify(&mut self, method: &str) -> anyhow::Result<()> {
        self.send(&json!({"jsonrpc": "2.0", "method": method}))
    }

    pub fn send_request(&mut self, method: &str, params: Value) -> anyhow::Result<u64> {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))?;
        Ok(id)
    }

    pub fn read(&mut self) -> anyhow::Result<Value> {
        let mut line = String::new();
        loop {
            line.clear();
            if self.stdout.read_line(&mut line)? == 0 {
                anyhow::bail!("server closed the connection");
            }
            let v: Value = serde_json::from_str(line.trim())?;
            if v.get("id").is_some() {
                return Ok(v);
            }
        }
    }

    pub fn request(&mut self, method: &str, params: Value) -> anyhow::Result<Value> {
        self.send_request(method, params)?;
        self.read()
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn percentile(sorted: &[Duration], p: f64) -> f64 {
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx].as_secs_f64() * 1e6
}

/// Peak RSS of a process and its descendants in MB (Linux only).
fn peak_rss_mb(pid: u32) -> Option<f64> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let kb: f64 = s
        .lines()
        .find(|l| l.starts_with("VmHWM:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    Some(kb / 1024.0)
}

#[derive(Debug, Clone)]
pub struct Row {
    pub mode: &'static str,
    pub size: usize,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub rps: f64,
    pub rss_mb: Option<f64>,
}

fn payload(size: usize) -> String {
    // printable, low-repetition text so the taint check has real work to do
    let mut s = String::with_capacity(size);
    let mut x: u32 = 0x9E37_79B9;
    while s.len() < size {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        s.push((b'a' + (x % 26) as u8) as char);
        if x.is_multiple_of(7) {
            s.push(' ');
        }
    }
    s.truncate(size);
    s
}

pub fn measure(
    cmd: &[String],
    mode: &'static str,
    size: usize,
    n: usize,
    rss_pid_of: impl Fn(&Conn) -> u32,
) -> anyhow::Result<Row> {
    let mut c = Conn::spawn(cmd)?;
    // prime the taint ledger with untrusted text (unrelated to the payload)
    c.request(
        "tools/call",
        json!({"name": "fetch_web", "arguments": {"url": "x"}}),
    )?;
    let args = json!({"name": "echo", "arguments": {"text": payload(size)}});
    for _ in 0..50 {
        c.request("tools/call", args.clone())?; // warm-up
    }
    let mut lat = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        let r = c.request("tools/call", args.clone())?;
        lat.push(t.elapsed());
        if r.get("error").is_some() {
            anyhow::bail!("unexpected error from {mode}: {r}");
        }
    }
    lat.sort();
    // pipelined throughput: a writer thread keeps up to `window` requests in
    // flight while this thread reads, so neither side blocks on a full pipe.
    let window = 64usize;
    let total = n;
    let inflight = std::sync::Arc::new((std::sync::Mutex::new(0usize), std::sync::Condvar::new()));
    let mut stdin = c.stdin.take().expect("stdin");
    let base_id = c.next_id;
    let line = {
        let mut v = serde_json::to_vec(
            &json!({"jsonrpc": "2.0", "id": 0, "method": "tools/call", "params": args}),
        )?;
        v.push(b'\n');
        v
    };
    let t = Instant::now();
    let gate = inflight.clone();
    let writer = std::thread::spawn(move || -> std::io::Result<ChildStdin> {
        for i in 0..total {
            {
                let (m, cv) = &*gate;
                let mut n = m.lock().unwrap();
                while *n >= window {
                    n = cv.wait(n).unwrap();
                }
                *n += 1;
            }
            // ids don't need to be unique for an echo benchmark, but keep them distinct anyway
            let id = (base_id + 1 + i as u64).to_string();
            let msg =
                String::from_utf8_lossy(&line).replacen("\"id\":0", &format!("\"id\":{id}"), 1);
            stdin.write_all(msg.as_bytes())?;
        }
        stdin.flush()?;
        Ok(stdin)
    });
    for _ in 0..total {
        c.read()?;
        let (m, cv) = &*inflight;
        *m.lock().unwrap() -= 1;
        cv.notify_one();
    }
    c.stdin = Some(
        writer
            .join()
            .map_err(|_| anyhow::anyhow!("writer panicked"))??,
    );
    c.next_id += total as u64;
    let rps = total as f64 / t.elapsed().as_secs_f64();
    let rss_mb = peak_rss_mb(rss_pid_of(&c));
    Ok(Row {
        mode,
        size,
        p50: percentile(&lat, 0.50),
        p95: percentile(&lat, 0.95),
        p99: percentile(&lat, 0.99),
        rps,
        rss_mb,
    })
}

pub fn default_aegis_exe() -> PathBuf {
    let me = std::env::current_exe().unwrap_or_default();
    let dir = me.parent().map(Path::to_path_buf).unwrap_or_default();
    let name = if cfg!(windows) {
        "aegis-mcp.exe"
    } else {
        "aegis-mcp"
    };
    let candidate = dir.join(name);
    if candidate.exists() {
        candidate
    } else {
        dir.parent().map(|d| d.join(name)).unwrap_or(candidate)
    }
}

/// Run the full matrix and return a Markdown table.
pub fn run(aegis: &Path, n: usize, sizes: &[usize]) -> anyhow::Result<String> {
    let exe = aegis.display().to_string();
    let direct = vec![exe.clone(), "echo-server".into()];
    let policy = std::env::temp_dir().join(format!("aegis-bench-{}.toml", std::process::id()));
    std::fs::write(&policy, "require_pinned = false\n[tools]\necho = \"privileged_sink\"\nfetch_web = \"untrusted_source\"\n")?;
    let wrapped = vec![
        exe.clone(),
        "wrap".into(),
        "--pin".into(),
        "off".into(),
        "--no-monitor".into(),
        "--policy".into(),
        policy.display().to_string(),
        "--".into(),
        exe,
        "echo-server".into(),
    ];
    let mut rows = Vec::new();
    for &size in sizes {
        let d = measure(&direct, "direct", size, n, |c| c.pid())?;
        let w = measure(&wrapped, "aegis-mcp", size, n, |c| c.pid())?;
        rows.push((d, w));
    }
    let _ = std::fs::remove_file(&policy);
    let mut out = String::new();
    out.push_str(&format!("{n} sequential requests per row, then {n} pipelined (64 in flight). Latency in µs, RSS = proxy process.\n\n"));
    out.push_str("| payload | mode | p50 | p95 | p99 | added p50 | req/s | peak RSS |\n");
    out.push_str("|---:|---|---:|---:|---:|---:|---:|---:|\n");
    for (d, w) in rows {
        let kb = d.size / 1024;
        out.push_str(&format!(
            "| {kb} KB | direct | {:.0} | {:.0} | {:.0} | | {:.0} | |\n",
            d.p50, d.p95, d.p99, d.rps
        ));
        out.push_str(&format!(
            "| {kb} KB | aegis-mcp | {:.0} | {:.0} | {:.0} | +{:.0} | {:.0} | {} |\n",
            w.p50,
            w.p95,
            w.p99,
            w.p50 - d.p50,
            w.rps,
            w.rss_mb
                .map(|m| format!("{m:.1} MB"))
                .unwrap_or_else(|| "n/a".into())
        ));
    }
    Ok(out)
}
