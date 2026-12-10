//! Zero-dependency single-core HTTP/SSE web server (`network-doctor --web`).
//!
//! Shares the exact same `EngineHandle`, collectors, diagnostics, and async storage
//! as the native GPUI desktop client across macOS, Windows, and Linux.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::engine::EngineHandle;
use crate::model::{ProbeMode, WorkerCommand};

const EMBEDDED_INDEX_HTML: &str = include_str!("../../web/index.html");

pub fn serve(host: &str, port: u16) {
    let engine = Arc::new(EngineHandle::start());
    let addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&addr).unwrap_or_else(|e| {
        eprintln!("Failed to bind web server on http://{addr}: {e}");
        std::process::exit(1);
    });

    println!("Network Doctor (Rust single-core) running at http://{addr}");
    for incoming in listener.incoming().flatten() {
        let eng = Arc::clone(&engine);
        thread::spawn(move || handle_client(incoming, eng));
    }
}

pub(crate) fn parse_request_line(line: &str) -> Option<(&str, &str, &str)> {
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Some((method, path, query))
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, String, Vec<u8>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().ok()?);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let (method, path, query) = parse_request_line(request_line.trim())?;
    let (method, path, query) = (method.to_string(), path.to_string(), query.to_string());

    let mut content_length = 0usize;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse::<usize>().unwrap_or(0).min(256 * 1024);
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body).is_err() {
        return None;
    }

    Some((method, path, query, body))
}

fn write_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn write_json(stream: &mut TcpStream, status: &str, json: &str) {
    write_response(
        stream,
        status,
        "application/json; charset=utf-8",
        json.as_bytes(),
    );
}

fn serve_sse(stream: &mut TcpStream, engine: &EngineHandle) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n";
    if stream.write_all(header.as_bytes()).is_err() {
        return;
    }

    let mut last_rev = 0u64;
    loop {
        let payload = {
            let st = engine.state.lock().unwrap();
            if st.revision != last_rev {
                last_rev = st.revision;
                serde_json::to_string(&*st).ok()
            } else {
                None
            }
        };

        if let Some(json) = payload {
            let chunk = format!("data: {json}\n\n");
            if stream.write_all(chunk.as_bytes()).is_err() || stream.flush().is_err() {
                break;
            }
        }
        thread::sleep(Duration::from_millis(350));
    }
}

fn handle_client(mut stream: TcpStream, engine: Arc<EngineHandle>) {
    let Some((method, path, query, body)) = read_http_request(&mut stream) else {
        return;
    };

    match (method.as_str(), path.as_str()) {
        (
            "GET",
            "/" | "/index.html" | "/route" | "/route.html" | "/claude" | "/claude.html" | "/gemini"
            | "/gemini.html" | "/research" | "/research.html",
        ) => {
            write_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                EMBEDDED_INDEX_HTML.as_bytes(),
            );
        }
        ("GET", "/api/state") => {
            let json = {
                let st = engine.state.lock().unwrap();
                serde_json::to_string(&*st).unwrap_or_else(|_| "{}".into())
            };
            write_json(&mut stream, "200 OK", &json);
        }
        ("GET", "/api/stream") => {
            serve_sse(&mut stream, &engine);
        }
        ("GET", "/api/history") => {
            let json = {
                let st = engine.state.lock().unwrap();
                serde_json::json!({ "history": st.history, "events": st.events }).to_string()
            };
            write_json(&mut stream, "200 OK", &json);
        }
        ("GET", "/api/domains") => {
            let json = {
                let st = engine.state.lock().unwrap();
                serde_json::json!({ "domains": st.domains }).to_string()
            };
            write_json(&mut stream, "200 OK", &json);
        }
        ("GET", "/api/claude/diag") => {
            if query.contains("force=1") {
                engine.send(WorkerCommand::RunClaudeDiag);
            }
            let json = {
                let st = engine.state.lock().unwrap();
                serde_json::to_string(&st.claude_diag).unwrap_or_else(|_| "{}".into())
            };
            write_json(&mut stream, "200 OK", &json);
        }
        ("GET", "/api/gemini/diag") => {
            if query.contains("force=1") {
                engine.send(WorkerCommand::RunGeminiDiag);
            }
            let json = {
                let st = engine.state.lock().unwrap();
                serde_json::to_string(&st.gemini_diag).unwrap_or_else(|_| "{}".into())
            };
            write_json(&mut stream, "200 OK", &json);
        }
        ("POST", "/api/refresh") => {
            engine.send(WorkerCommand::RefreshAll);
            write_json(&mut stream, "200 OK", r#"{"ok":true}"#);
        }
        ("POST", "/api/scan") => {
            engine.send(WorkerCommand::ScanWifiSpectrum);
            write_json(&mut stream, "200 OK", r#"{"ok":true,"started":true}"#);
        }
        ("POST", "/api/audit") => {
            engine.send(WorkerCommand::RunSystemAudit);
            engine.send(WorkerCommand::RunDnsBenchmark);
            write_json(&mut stream, "200 OK", r#"{"ok":true,"started":true}"#);
        }
        ("POST", "/api/snapshot") => {
            engine.send(WorkerCommand::SaveBaseline);
            write_json(&mut stream, "200 OK", r#"{"ok":true}"#);
        }
        ("POST", "/api/burst") => {
            engine.send(WorkerCommand::RunBurst30);
            write_json(&mut stream, "200 OK", r#"{"ok":true,"started":true}"#);
        }
        ("POST", "/api/ping/pause") => {
            engine.send(WorkerCommand::TogglePause);
            write_json(&mut stream, "200 OK", r#"{"ok":true}"#);
        }
        ("POST", "/api/claude/diag") => {
            engine.send(WorkerCommand::RunClaudeDiag);
            write_json(&mut stream, "200 OK", r#"{"ok":true,"started":true}"#);
        }
        ("POST", "/api/gemini/diag") => {
            engine.send(WorkerCommand::RunGeminiDiag);
            write_json(&mut stream, "200 OK", r#"{"ok":true,"started":true}"#);
        }
        ("POST", "/api/route/trace") => {
            engine.send(WorkerCommand::RunRouteTrace);
            write_json(&mut stream, "200 OK", r#"{"ok":true,"started":true}"#);
        }
        ("POST", "/api/route/targets") => {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body)
                && let Some(host) = v
                    .get("host")
                    .or_else(|| v.get("url"))
                    .and_then(|x| x.as_str())
                && !host.trim().is_empty()
            {
                let name = v
                    .get("name")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                engine.send(WorkerCommand::AddRouteTarget {
                    name,
                    host_or_url: host.trim().to_string(),
                });
                write_json(&mut stream, "200 OK", r#"{"ok":true}"#);
            } else {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    r#"{"ok":false,"error":"missing host"}"#,
                );
            }
        }
        ("POST", "/api/route/targets/delete") => {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body)
                && let Some(id) = v.get("id").and_then(|x| x.as_str())
                && !id.trim().is_empty()
            {
                engine.send(WorkerCommand::RemoveRouteTarget(id.trim().to_string()));
                write_json(&mut stream, "200 OK", r#"{"ok":true}"#);
            } else {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    r#"{"ok":false,"error":"missing id"}"#,
                );
            }
        }
        ("GET", "/api/route") => {
            if query.contains("force=1") {
                engine.send(WorkerCommand::RunRouteTrace);
            }
            let json = {
                let st = engine.state.lock().unwrap();
                serde_json::to_string(&st.route_topology).unwrap_or_else(|_| "{}".into())
            };
            write_json(&mut stream, "200 OK", &json);
        }
        ("POST", "/api/domains/probe") => {
            engine.send(WorkerCommand::ProbeAllDomains);
            write_json(&mut stream, "200 OK", r#"{"ok":true,"started":true}"#);
        }
        ("POST", "/api/domains") => {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body)
                && let Some(url) = v.get("url").and_then(|x| x.as_str())
                && !url.trim().is_empty()
            {
                let name = v
                    .get("name")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let mode = match v.get("mode").and_then(|x| x.as_str()) {
                    Some("Direct" | "direct") => ProbeMode::Direct,
                    _ => ProbeMode::AutoProxy,
                };
                engine.send(WorkerCommand::AddDomain {
                    name,
                    url: url.trim().to_string(),
                    mode,
                });
                write_json(&mut stream, "200 OK", r#"{"ok":true}"#);
            } else {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    r#"{"ok":false,"error":"missing url"}"#,
                );
            }
        }
        ("POST", "/api/domains/delete") => {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body)
                && let Some(id) = v.get("id").and_then(|x| x.as_str())
                && !id.trim().is_empty()
            {
                engine.send(WorkerCommand::RemoveDomain(id.trim().to_string()));
                write_json(&mut stream, "200 OK", r#"{"ok":true}"#);
            } else {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    r#"{"ok":false,"error":"missing id"}"#,
                );
            }
        }
        _ => {
            write_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                b"Not Found",
            );
        }
    }
}
