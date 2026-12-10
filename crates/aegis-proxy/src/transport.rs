//! Wiring the engine to real transports.
//!
//! * stdio: MCP's stdio transport is newline-delimited JSON-RPC. We spawn the
//!   server in its own process group, sit between our stdin/stdout and its
//!   stdin/stdout, and run every line through the [`Engine`].
//! * HTTP: a small reverse proxy for the Streamable HTTP transport. Request
//!   bodies are checked before they leave; responses are checked whether they
//!   come back as `application/json` or as an SSE stream.

use std::process::Stdio;
use std::sync::Arc;

use serde_json::Value;
use std::sync::Mutex;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;

use crate::{ebpf_loader, rpc_error, Engine, Verdict};

pub type Shared = Arc<Mutex<Engine>>;

/// How the server process is watched.
pub enum Monitor {
    None,
    UserSpace,
    /// Compiled BPF object (see crates/aegis-ebpf). Needs the `ebpf` feature.
    Kernel(Vec<u8>),
}

/// Kill the server and everything it spawned.
pub fn kill_group(pid: u32) {
    #[cfg(unix)]
    // SAFETY: plain syscall; a negative pid targets the process group.
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
        libc::kill(pid as i32, libc::SIGKILL);
    }
}

pub fn spawn_server(cmd: &[String]) -> anyhow::Result<Child> {
    let (prog, args) = cmd
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("no server command given"))?;
    let mut c = Command::new(prog);
    c.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    #[cfg(unix)]
    c.process_group(0);
    Ok(c.spawn()?)
}

fn split_inline_replies(v: Value) -> (Option<Value>, Vec<Value>) {
    // Engine::batch encodes refused members of a mixed batch as
    // {"__aegis_replies": [...]} entries; peel them off here.
    match v {
        Value::Array(items) => {
            let mut fwd = Vec::new();
            let mut replies = Vec::new();
            for it in items {
                if let Some(r) = it.get("__aegis_replies").and_then(|r| r.as_array()) {
                    replies.extend(r.iter().cloned());
                } else {
                    fwd.push(it);
                }
            }
            ((!fwd.is_empty()).then_some(Value::Array(fwd)), replies)
        }
        other => (Some(other), Vec::new()),
    }
}

/// Run a stdio MCP server behind the engine. Returns the server's exit code.
pub async fn run_stdio(engine: Shared, cmd: Vec<String>, monitor: Monitor) -> anyhow::Result<i32> {
    let mut child = spawn_server(&cmd)?;
    let pid = child.id().unwrap_or(0);
    let mut server_in = child.stdin.take().expect("piped stdin");
    let server_out = child.stdout.take().expect("piped stdout");

    // Everything we print to the client goes through one channel so lines
    // from the two directions never interleave mid-line.
    let (to_client, mut client_rx) = mpsc::unbounded_channel::<String>();
    let writer = tokio::spawn(async move {
        let mut out = tokio::io::stdout();
        while let Some(line) = client_rx.recv().await {
            if out.write_all(line.as_bytes()).await.is_err() || out.write_all(b"\n").await.is_err()
            {
                break;
            }
            let _ = out.flush().await;
        }
    });

    if !matches!(monitor, Monitor::None) {
        let policy = engine.lock().unwrap().policy.clone();
        let eng = engine.clone();
        let tx = to_client.clone();
        let enforce = policy.server.enforce;
        let on_violation = move |v: ebpf_loader::Violation| {
            let mut e = eng.lock().unwrap();
            e.log(
                "syscall_violation",
                serde_json::json!({"violation": v.to_string(), "enforced": enforce}),
            );
            if enforce {
                if e.tripped.is_none() {
                    e.tripped = Some(v.to_string());
                }
                kill_group(pid);
                let note = serde_json::json!({"jsonrpc": "2.0", "method": "notifications/message",
                        "params": {"level": "error", "logger": "aegis-mcp", "data": format!("AEGIS_SYSCALL_VIOLATION: {v}")}});
                let _ = tx.send(note.to_string());
            }
        };
        tokio::spawn(async move {
            match monitor {
                Monitor::UserSpace => ebpf_loader::watch(policy, pid, on_violation).await,
                #[cfg(feature = "ebpf")]
                Monitor::Kernel(object) => {
                    if let Err(e) =
                        ebpf_loader::watch_kernel(object, policy.clone(), pid, on_violation).await
                    {
                        eprintln!(
                            "[aegis] kernel monitor failed ({e}); the server is NOT being watched"
                        );
                    }
                }
                #[cfg(not(feature = "ebpf"))]
                Monitor::Kernel(_) => eprintln!(
                    "[aegis] built without the `ebpf` feature; the server is NOT being watched"
                ),
                Monitor::None => {}
            }
        });
    }

    // server -> client
    let eng = engine.clone();
    let tx = to_client.clone();
    let from_server = tokio::spawn(async move {
        let mut lines = BufReader::new(server_out).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let Ok(msg) = serde_json::from_str::<Value>(&line) else {
                let _ = tx.send(line); // not JSON: pass through untouched
                continue;
            };
            let verdict = eng.lock().unwrap().on_server(msg);
            match verdict {
                Verdict::Forward(v) | Verdict::Reply(v) => {
                    let _ = tx.send(v.to_string());
                }
                Verdict::Kill(v) => {
                    let _ = tx.send(v.to_string());
                    kill_group(pid);
                    break;
                }
            }
        }
    });

    // client -> server
    let eng = engine.clone();
    let tx = to_client.clone();
    let from_client = tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let msg = match serde_json::from_str::<Value>(&line) {
                Ok(m) => m,
                Err(_) => {
                    let _ = tx.send(
                        rpc_error(&Value::Null, -32700, "Parse error", Value::Null).to_string(),
                    );
                    continue;
                }
            };
            let verdict = eng.lock().unwrap().on_client(msg);
            match verdict {
                Verdict::Forward(v) => {
                    let (fwd, replies) = split_inline_replies(v);
                    for r in replies {
                        let _ = tx.send(r.to_string());
                    }
                    if let Some(f) = fwd {
                        if server_in
                            .write_all(format!("{f}\n").as_bytes())
                            .await
                            .is_err()
                        {
                            break;
                        }
                        let _ = server_in.flush().await;
                    }
                }
                Verdict::Reply(v) => {
                    let _ = tx.send(v.to_string());
                }
                Verdict::Kill(v) => {
                    let _ = tx.send(v.to_string());
                    kill_group(pid);
                    break;
                }
            }
        }
        // client hung up: close the server's stdin so it can exit
        drop(server_in);
    });

    let status = child.wait().await?;
    let _ = from_server.await;
    {
        let mut e = engine.lock().unwrap();
        if e.tripped.is_some() {
            for r in e.fail_pending() {
                let _ = to_client.send(r.to_string());
            }
        }
    }
    from_client.abort();
    drop(to_client);
    let _ = writer.await;
    let tripped = engine.lock().unwrap().tripped.is_some();
    Ok(if tripped {
        3
    } else {
        status.code().unwrap_or(1)
    })
}

// --------------------------------------------------------------------------
// Streamable HTTP
// --------------------------------------------------------------------------

pub mod http {
    use super::*;
    use axum::body::Body;
    use axum::extract::State;
    use axum::http::{HeaderMap, Method, Response, StatusCode};
    use axum::Router;
    use futures_util::StreamExt;

    #[derive(Clone)]
    struct Ctx {
        engine: Shared,
        upstream: String,
        client: reqwest::Client,
    }

    const PASS_HEADERS: &[&str] = &[
        "authorization",
        "mcp-session-id",
        "mcp-protocol-version",
        "accept",
        "last-event-id",
        "content-type",
    ];

    pub async fn serve(engine: Shared, listen: &str, upstream: String) -> anyhow::Result<()> {
        let listener = tokio::net::TcpListener::bind(listen).await?;
        eprintln!(
            "[aegis] HTTP proxy listening on http://{}",
            listener.local_addr()?
        );
        serve_listener(engine, listener, upstream).await
    }

    pub async fn serve_listener(
        engine: Shared,
        listener: tokio::net::TcpListener,
        upstream: String,
    ) -> anyhow::Result<()> {
        let ctx = Ctx {
            engine,
            upstream,
            client: reqwest::Client::builder().build()?,
        };
        let app = Router::new().fallback(handle).with_state(ctx);
        axum::serve(listener, app).await?;
        Ok(())
    }

    fn json_response(status: StatusCode, v: &Value) -> Response<Body> {
        Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap()
    }

    async fn handle(
        State(ctx): State<Ctx>,
        method: Method,
        headers: HeaderMap,
        body: bytes::Bytes,
    ) -> Response<Body> {
        let mut forward_body = body.clone();
        if method == Method::POST {
            let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &rpc_error(&Value::Null, -32700, "Parse error", Value::Null),
                );
            };
            match ctx.engine.lock().unwrap().on_client(msg) {
                Verdict::Forward(v) => {
                    let (fwd, replies) = split_inline_replies(v);
                    match fwd {
                        Some(f) => forward_body = bytes::Bytes::from(f.to_string()),
                        None => return json_response(StatusCode::OK, &Value::Array(replies)),
                    }
                }
                Verdict::Reply(v) | Verdict::Kill(v) => return json_response(StatusCode::OK, &v),
            }
        }
        let mut req = ctx.client.request(method.clone(), &ctx.upstream);
        for h in PASS_HEADERS {
            if let Some(v) = headers.get(*h) {
                req = req.header(*h, v.clone());
            }
        }
        let resp = match req.body(forward_body).send().await {
            Ok(r) => r,
            Err(e) => {
                return json_response(
                    StatusCode::BAD_GATEWAY,
                    &serde_json::json!({"error": e.to_string()}),
                )
            }
        };
        let status =
            StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let mut builder = Response::builder().status(status);
        for (k, v) in resp.headers() {
            let k = k.as_str();
            if PASS_HEADERS.contains(&k) || k == "content-type" {
                builder = builder.header(k, v.as_bytes());
            }
        }
        let ctype = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if ctype.starts_with("text/event-stream") {
            let engine = ctx.engine.clone();
            let mut buf = String::new();
            let stream = resp.bytes_stream().map(move |chunk| {
                let chunk = chunk.map_err(std::io::Error::other)?;
                buf.push_str(&String::from_utf8_lossy(&chunk));
                let mut out = String::new();
                // SSE events end with a blank line; process complete events only.
                while let Some(end) = buf.find("\n\n") {
                    let event: String = buf.drain(..end + 2).collect();
                    out.push_str(&rewrite_sse_event(&engine, &event));
                }
                Ok::<_, std::io::Error>(bytes::Bytes::from(out))
            });
            return builder.body(Body::from_stream(stream)).unwrap();
        }
        let body = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                return json_response(
                    StatusCode::BAD_GATEWAY,
                    &serde_json::json!({"error": e.to_string()}),
                )
            }
        };
        if ctype.starts_with("application/json") {
            if let Ok(msg) = serde_json::from_slice::<Value>(&body) {
                let v = match ctx.engine.lock().unwrap().on_server(msg) {
                    Verdict::Forward(v) | Verdict::Reply(v) | Verdict::Kill(v) => v,
                };
                return builder.body(Body::from(v.to_string())).unwrap();
            }
        }
        builder.body(Body::from(body)).unwrap()
    }

    fn rewrite_sse_event(engine: &Shared, event: &str) -> String {
        let data: Vec<&str> = event
            .lines()
            .filter_map(|l| l.strip_prefix("data:").map(|d| d.trim_start()))
            .collect();
        if data.is_empty() {
            return event.to_string();
        }
        let Ok(msg) = serde_json::from_str::<Value>(&data.join("\n")) else {
            return event.to_string();
        };
        let verdict = engine.lock().unwrap().on_server(msg);
        let v = match verdict {
            Verdict::Forward(v) | Verdict::Reply(v) | Verdict::Kill(v) => v,
        };
        let mut out: String = event
            .lines()
            .filter(|l| !l.starts_with("data:"))
            .map(|l| format!("{l}\n"))
            .collect();
        out.push_str(&format!("data: {v}\n\n"));
        out
    }
}
