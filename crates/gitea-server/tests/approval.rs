//! Human approval through the real binary: a gated call is refused, approved
//! on the page, sent once, and never replayed; no approval secret reaches the
//! logs.

use std::{
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{Router, http::StatusCode, routing::delete};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::Command,
};

const BEARER: &str = "synthetic-ingress-bearer-at-least-32-bytes";
const PROXY_BEARER: &str = "synthetic-approval-proxy-bearer-32-bytes";

async fn rpc(
    client: &Client,
    endpoint: &str,
    session: Option<&str>,
    message: Value,
) -> (reqwest::header::HeaderMap, Value) {
    let mut request = client
        .post(endpoint)
        .bearer_auth(BEARER)
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-11-25")
        .json(&message);
    if let Some(session) = session {
        request = request.header("mcp-session-id", session);
    }
    let response = request.send().await.expect("loopback response");
    assert!(response.status().is_success());
    let headers = response.headers().clone();
    let text = response.text().await.expect("response body");
    let value = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or_else(|_| {
            text.lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .find_map(|line| serde_json::from_str(line).ok())
                .expect("SSE result")
        })
    };
    (headers, value)
}

fn repo_delete(id: u64, token: Option<&str>) -> Value {
    let mut arguments = json!({
        "operation_id": "repoDelete",
        "arguments": {"owner": "acme", "repo": "demo"}
    });
    if let Some(token) = token {
        arguments["approval_token"] = json!(token);
    }
    json!({"jsonrpc":"2.0", "id":id, "method":"tools/call", "params":{
        "name":"api_destroy", "arguments":arguments
    }})
}

fn refusal(response: &Value) -> Value {
    assert_eq!(response["result"]["isError"], true, "{response}");
    serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

/// Start the binary with approval enabled; returns the child, its bound
/// address, and a task collecting everything it logs.
async fn start_server(
    upstream_url: &str,
) -> (
    tokio::process::Child,
    String,
    tokio::task::JoinHandle<Vec<u8>>,
) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-gitea-rs"))
        .env_clear()
        .env("GITEA_MCP_UPSTREAM_URL", upstream_url)
        .env("GITEA_MCP_SERVICE_TOKEN", "synthetic-service-token")
        .env("GITEA_MCP_GATEWAY_BEARER_CURRENT", BEARER)
        .env("GITEA_MCP_HOST", "127.0.0.1")
        .env("GITEA_MCP_PORT", "0")
        .env("GITEA_MCP_ALLOWED_HOSTS", "127.0.0.1")
        .env("GITEA_MCP_HUMAN_APPROVAL_ENABLED", "true")
        .env("GITEA_MCP_APPROVAL_PUBLIC_URL", "http://localhost")
        .env("GITEA_MCP_APPROVAL_PROXY_BEARER", PROXY_BEARER)
        .env("GITEA_MCP_APPROVAL_APPROVER_USERS", "alice")
        .env("GITEA_MCP_LOG_LEVEL", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut first_line = String::new();
    tokio::time::timeout(Duration::from_secs(10), stdout.read_line(&mut first_line))
        .await
        .unwrap()
        .unwrap();
    let started: Value = serde_json::from_str(&first_line).expect("startup event");
    let address = started["fields"]["address"]
        .as_str()
        .expect("bound address")
        .to_owned();
    let mut stderr = child.stderr.take().unwrap().take(4 * 1024 * 1024);
    let capture = tokio::spawn(async move {
        let mut stdout = stdout.take(4 * 1024 * 1024);
        let mut out = first_line.into_bytes();
        let mut err = Vec::new();
        tokio::try_join!(stdout.read_to_end(&mut out), stderr.read_to_end(&mut err)).unwrap();
        out.extend(err);
        out
    });
    (child, address, capture)
}

/// Approve one request on the page as the proxy would forward it.
async fn approve_on_page(client: &Client, address: &str, request_id: &str) {
    // The page trusts the loopback proxy address by default, which the
    // server can only see when it records each connection's peer.
    let page = format!("http://{address}/approval/api");
    let snapshot: Value = client
        .get(&page)
        .header("host", "localhost")
        .bearer_auth(PROXY_BEARER)
        .header("x-authentik-username", "alice")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snapshot["requests"][0]["requestId"], json!(request_id));
    let decided = client
        .post(format!(
            "http://{address}/approval/api/requests/{request_id}"
        ))
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .bearer_auth(PROXY_BEARER)
        .header("x-authentik-username", "alice")
        .header("x-csrf-token", snapshot["csrf"].as_str().unwrap())
        .json(&json!({"decision": "approve"}))
        .send()
        .await
        .unwrap();
    assert_eq!(decided.status(), StatusCode::OK);
}

#[tokio::test]
async fn an_approved_call_is_sent_once_and_approval_secrets_stay_out_of_logs() {
    let deletes = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&deletes);
    let upstream = Router::new().route(
        "/api/v1/repos/acme/demo",
        delete(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            async { StatusCode::NO_CONTENT }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, upstream).await.unwrap();
    });
    let (mut child, address, capture) = start_server(&upstream_url).await;
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let endpoint = format!("http://{address}/mcp");
    let (headers, _) = rpc(&client, &endpoint, None, json!({"jsonrpc":"2.0", "id":1, "method":"initialize", "params":{
        "protocolVersion":"2025-11-25", "capabilities":{}, "clientInfo":{"name":"approval-test","version":"1"}
    }})).await;
    let session = headers["mcp-session-id"].to_str().unwrap().to_owned();
    let session = Some(session.as_str());
    rpc(
        &client,
        &endpoint,
        session,
        json!({"jsonrpc":"2.0", "method":"notifications/initialized"}),
    )
    .await;

    let (_, first) = rpc(&client, &endpoint, session, repo_delete(2, None)).await;
    let first = refusal(&first);
    assert_eq!(first["error"]["category"], "approvalRequired");
    let token = first["approval"]["approvalToken"]
        .as_str()
        .unwrap()
        .to_owned();
    let link = first["approval"]["approvalUrl"].as_str().unwrap();
    assert!(link.starts_with("http://localhost/approval?request="));
    assert!(!link.contains(&token));
    let request_id = link.rsplit('=').next().unwrap().to_owned();
    assert_eq!(deletes.load(Ordering::SeqCst), 0);

    approve_on_page(&client, &address, &request_id).await;

    let (_, approved) = rpc(&client, &endpoint, session, repo_delete(3, Some(&token))).await;
    assert_ne!(approved["result"]["isError"], true, "{approved}");
    assert_eq!(deletes.load(Ordering::SeqCst), 1);
    let (_, replay) = rpc(&client, &endpoint, session, repo_delete(4, Some(&token))).await;
    assert_eq!(refusal(&replay)["approval"]["reason"], "consumed");
    assert_eq!(deletes.load(Ordering::SeqCst), 1);

    child.kill().await.unwrap();
    let logs = capture.await.unwrap();
    let text = String::from_utf8_lossy(&logs);
    assert!(text.contains("human approval decided"), "{text}");
    for secret in [PROXY_BEARER, BEARER, token.as_str()] {
        assert!(
            !text.contains(secret),
            "an approval secret appeared in logs"
        );
    }
    task.abort();
}
