//! The Streamable HTTP transport against a minimal server on 127.0.0.1, answering with plain
//! JSON for some requests and an event stream for others, the way real remote servers do.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use cipher_core::tool::{Tool, ToolCx};
use cipher_mcp::{connect_with, qualified, ServerConfig};
use serde_json::{json, Value};

type Headers = Vec<(String, String)>;

fn serve() -> (String, Arc<Mutex<Vec<Headers>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let mut headers = Vec::new();
            let mut length = 0;
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                let h = h.trim_end();
                if h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_string());
                    if k == "content-length" {
                        length = v.parse().unwrap();
                    }
                    headers.push((k, v));
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            log.lock().unwrap().push(headers);
            let msg: Value = serde_json::from_slice(&body).unwrap();
            let Some(id) = msg.get("id").cloned() else {
                let _ = stream.write_all(b"HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                continue;
            };
            let result = match msg["method"].as_str().unwrap() {
                "initialize" => json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "remote"}}),
                "tools/list" => json!({"tools": [{"name": "ping", "description": "Reply pong.", "inputSchema": {"type": "object"}}]}),
                "tools/call" => json!({"content": [{"type": "text", "text": "pong"}]}),
                _ => json!({}),
            };
            let reply = json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string();
            let response = if msg["method"] == "tools/call" {
                // An event stream: a progress notification first, then the answer.
                let progress = json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}});
                let body = format!("event: message\ndata: {progress}\n\nevent: message\ndata: {reply}\n\n");
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else {
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nmcp-session-id: sess-42\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                    reply.len()
                )
            };
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (url, seen)
}

#[test]
fn a_remote_server_is_reached_over_streamable_http_with_its_session_and_token() {
    let (url, seen) = serve();
    let config = ServerConfig {
        name: "remote".into(),
        url: Some(url),
        auth: Some("bearer".into()),
        timeout_secs: 10,
        ..Default::default()
    };
    let store = |account: &str| (account == "mcp:remote:TOKEN").then(|| "tok-123".to_string());
    let (tools, rejected) = connect_with(&config, &store).unwrap();
    assert!(rejected.is_empty());
    let ping = tools.iter().find(|t| t.spec().name == qualified("remote", "ping")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let result = ping.call(&json!({}), &mut ToolCx { workspace: dir.path() });
    assert!(result.ok, "{}", result.content);
    assert_eq!(result.content, "pong");

    let seen = seen.lock().unwrap();
    assert!(seen.iter().all(|h| h.iter().any(|(k, v)| k == "authorization" && v == "Bearer tok-123")));
    // After the handshake, every request carries the session and the negotiated version.
    let last = seen.last().unwrap();
    assert!(last.iter().any(|(k, v)| k == "mcp-session-id" && v == "sess-42"), "{last:?}");
    assert!(last.iter().any(|(k, v)| k == "mcp-protocol-version" && v == "2025-06-18"), "{last:?}");
}

#[test]
fn a_remote_server_needing_a_token_without_one_is_an_instruction() {
    let config = ServerConfig {
        name: "remote".into(),
        url: Some("https://example.invalid/mcp".into()),
        auth: Some("bearer".into()),
        ..Default::default()
    };
    let err = connect_with(&config, &|_: &str| None).err().unwrap();
    assert!(err.contains("cipher connections secret remote TOKEN"), "{err}");
}
