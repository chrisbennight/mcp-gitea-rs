use std::time::Duration;

use axum::body::to_bytes;
use gitea_api::GiteaClient;
use gitea_mcp::{GiteaMcp, approval::ApprovalLimits, approval::ApprovalState};
use rmcp::model::CallToolRequestParams;
use serde_json::{Map, Value, json};
use tower::ServiceExt;
use url::Url;

use super::*;

const PROXY_BEARER: &str = "proxy-bearer-0123456789abcdef0123456789";
const ORIGIN: &str = "https://approval.example.test";
const HOST: &str = "approval.example.test";
const PROXY_IP: &str = "10.0.0.5";

fn settings() -> ApprovalSettings {
    ApprovalSettings {
        public_url: Url::parse(ORIGIN).unwrap(),
        proxy_bearer: PROXY_BEARER.into(),
        trusted_proxy_ips: vec![PROXY_IP.parse().unwrap()],
        approver_users: vec!["alice".into(), "carol".into(), "mallory".into()],
        denied_users: vec!["mallory".into()],
        pending_ttl: Duration::from_mins(15),
        once_ttl: Duration::from_mins(5),
    }
}

fn service() -> Arc<ApprovalService> {
    let settings = settings();
    Arc::new(ApprovalService::new(
        &settings.public_url,
        ApprovalLimits {
            pending_ttl: settings.pending_ttl,
            once_ttl: settings.once_ttl,
        },
    ))
}

fn site() -> (Arc<ApprovalService>, Router) {
    let service = service();
    let site = ApprovalSite::new(Arc::clone(&service), &settings()).unwrap();
    (service, site.router())
}

#[derive(Clone)]
struct Call {
    method: &'static str,
    path: String,
    peer: &'static str,
    host: &'static str,
    bearer: Option<&'static str>,
    user: Option<&'static str>,
    origin: Option<&'static str>,
    csrf: Option<String>,
    body: Option<Value>,
}

impl Call {
    fn get(path: &str) -> Self {
        Self {
            method: "GET",
            path: path.into(),
            peer: PROXY_IP,
            host: HOST,
            bearer: Some(PROXY_BEARER),
            user: Some("alice"),
            origin: None,
            csrf: None,
            body: None,
        }
    }

    fn decide(request_id: &str, csrf: &str, decision: &str) -> Self {
        Self {
            method: "POST",
            path: format!("/approval/api/requests/{request_id}"),
            origin: Some(ORIGIN),
            csrf: Some(csrf.into()),
            body: Some(json!({ "decision": decision })),
            ..Self::get("")
        }
    }

    fn request(self) -> Request {
        let mut builder = axum::http::Request::builder()
            .method(self.method)
            .uri(self.path)
            .header("host", self.host);
        if let Some(bearer) = self.bearer {
            builder = builder.header("authorization", format!("Bearer {bearer}"));
        }
        if let Some(user) = self.user {
            builder = builder.header(USERNAME_HEADER, user);
        }
        if let Some(origin) = self.origin {
            builder = builder.header("origin", origin);
        }
        if let Some(csrf) = self.csrf {
            builder = builder.header(CSRF_HEADER, csrf);
        }
        let body = match self.body {
            Some(body) => {
                builder = builder.header("content-type", "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let mut request = builder.body(body).unwrap();
        request.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            self.peer.parse().unwrap(),
            40_000,
        )));
        request
    }
}

async fn send(router: &Router, call: Call) -> (StatusCode, HeaderMap, Value) {
    let response = router.clone().oneshot(call.request()).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, body)
}

/// A server whose Gitea refuses every connection; gated calls never reach it.
fn mcp(service: &Arc<ApprovalService>) -> GiteaMcp {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let client = Arc::new(GiteaClient::new(&url, "test-token", Duration::from_secs(1)).unwrap());
    GiteaMcp::new(client, None).with_approval(Some(Arc::clone(service)))
}

fn repo_delete(token: Option<&str>) -> CallToolRequestParams {
    let mut fields = Map::from_iter([
        ("operation_id".to_string(), json!("repoDelete")),
        (
            "arguments".to_string(),
            json!({"owner": "acme", "repo": "demo"}),
        ),
    ]);
    if let Some(token) = token {
        fields.insert("approval_token".to_string(), json!(token));
    }
    CallToolRequestParams::new("api_destroy").with_arguments(fields)
}

fn payload(result: &rmcp::model::CallToolResult) -> Value {
    serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap()
}

/// Ask for approval of one repository deletion; returns the request ID and
/// the token.
async fn pending_request(service: &Arc<ApprovalService>) -> (String, String) {
    let result = mcp(service).invoke_tool(repo_delete(None)).await.unwrap();
    let payload = payload(&result);
    let id = service.store().views()[0].request_id.clone();
    (
        id,
        payload["approval"]["approvalToken"]
            .as_str()
            .unwrap()
            .into(),
    )
}

async fn csrf(router: &Router) -> String {
    let (status, _, body) = send(router, Call::get("/approval/api")).await;
    assert_eq!(status, StatusCode::OK);
    body["csrf"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn approver_sees_requests_and_approval_admits_the_retry() {
    let (service, router) = site();
    let (id, token) = pending_request(&service).await;
    let (status, headers, body) = send(&router, Call::get("/approval/api")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(
        headers.get("content-security-policy").unwrap(),
        CONTENT_SECURITY_POLICY
    );
    assert_eq!(body["approver"], "alice");
    assert_eq!(body["requests"][0]["requestId"], id);
    assert_eq!(body["requests"][0]["tool"], "api_destroy");
    assert_eq!(
        body["requests"][0]["heading"],
        json!({"label": "Delete a repository", "value": "acme/demo"})
    );
    assert!(!body.to_string().contains(&token));

    let csrf = body["csrf"].as_str().unwrap().to_owned();
    let (status, _, body) = send(&router, Call::decide(&id, &csrf, "approve")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "approved");
    assert_eq!(body["decidedBy"], "alice");
    // The retry is admitted and only then reaches Gitea, which here refuses
    // the connection, so the result reports that nothing was sent.
    let result = mcp(&service)
        .invoke_tool(repo_delete(Some(&token)))
        .await
        .unwrap();
    assert_eq!(result.is_error, Some(true));
    assert!(
        !result.content[0]
            .as_text()
            .unwrap()
            .text
            .contains("approval")
    );
    assert_eq!(service.store().views()[0].state, ApprovalState::Consumed);

    let (status, _, _) = send(&router, Call::decide(&id, &csrf, "deny")).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn deny_is_recorded_and_blocks_the_retry() {
    let (service, router) = site();
    let (id, token) = pending_request(&service).await;
    let csrf = csrf(&router).await;
    let (status, _, body) = send(&router, Call::decide(&id, &csrf, "deny")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "denied");
    let result = mcp(&service)
        .invoke_tool(repo_delete(Some(&token)))
        .await
        .unwrap();
    assert_eq!(payload(&result)["approval"]["reason"], "denied");
}

#[tokio::test]
async fn a_period_can_be_approved_and_revoked_on_the_page() {
    let (service, router) = site();
    let (id, token) = pending_request(&service).await;
    let (_, _, body) = send(&router, Call::get("/approval/api")).await;
    assert_eq!(body["maxDurationSeconds"], 86_400);
    let csrf = body["csrf"].as_str().unwrap();
    let decide = |body: Value| Call {
        body: Some(body),
        ..Call::decide(&id, csrf, "approve")
    };
    let timed = |seconds: u64| decide(json!({"decision": "timed", "durationSeconds": seconds}));
    let (status, _, _) = send(&router, timed(86_401)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _, body) = send(&router, timed(1800)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mode"], "timed");
    assert_eq!(body["remainingSeconds"], 1800);
    let (status, _, body) = send(&router, decide(json!({"decision": "revoke"}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let result = mcp(&service)
        .invoke_tool(repo_delete(Some(&token)))
        .await
        .unwrap();
    assert_eq!(payload(&result)["approval"]["reason"], "revoked");
}

#[tokio::test]
async fn every_identity_check_refuses_when_broken() {
    let (service, router) = site();
    let (id, _) = pending_request(&service).await;
    let csrf = csrf(&router).await;
    // Each check is applied to page reads and to decisions alike.
    let bases = [Call::get("/approval/api"), Call::get("/approval")];
    let decision = Call::decide(&id, &csrf, "approve");
    let mut broken = Vec::new();
    for base in bases.into_iter().chain([decision]) {
        let template = || base.clone();
        broken.extend([
            Call {
                bearer: Some("wrong-bearer-0123456789abcdef0123456789"),
                ..template()
            },
            Call {
                bearer: None,
                ..template()
            },
            Call {
                peer: "10.0.0.6",
                ..template()
            },
            Call {
                host: "other.example.test",
                ..template()
            },
            Call {
                user: Some("bob"),
                ..template()
            },
            Call {
                user: Some("mallory"),
                ..template()
            },
            Call {
                user: None,
                ..template()
            },
        ]);
    }
    for call in broken {
        let (status, headers, body) = send(&router, call).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(headers.get("cache-control").unwrap(), "no-store");
        assert!(body.get("requests").is_none());
        assert!(!body.to_string().contains(PROXY_BEARER));
    }
    assert_eq!(service.store().views()[0].state, ApprovalState::Pending);
    // Without connection information the peer cannot be trusted.
    let mut request = Call::get("/approval/api").request();
    request.extensions_mut().remove::<ConnectInfo<SocketAddr>>();
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn concurrent_page_requests_are_bounded() {
    let site = ApprovalSite::new(service(), &settings()).unwrap();
    let held = Arc::clone(&site.permits)
        .acquire_many_owned(u32::try_from(MAX_IN_FLIGHT).unwrap())
        .await
        .unwrap();
    let router = site.router();
    let (status, headers, _) = send(&router, Call::get("/approval/api")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    drop(held);
    let (status, _, _) = send(&router, Call::get("/approval/api")).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn decisions_require_the_approval_origin_and_the_approvers_csrf_token() {
    let (service, router) = site();
    let (id, _) = pending_request(&service).await;
    let csrf = csrf(&router).await;
    let (_, _, carol) = send(
        &router,
        Call {
            user: Some("carol"),
            ..Call::get("/approval/api")
        },
    )
    .await;
    let other_approver_csrf = carol["csrf"].as_str().unwrap().to_owned();
    assert_ne!(other_approver_csrf, csrf);
    let broken = [
        Call {
            origin: Some("https://evil.example.test"),
            ..Call::decide(&id, &csrf, "approve")
        },
        Call {
            origin: None,
            ..Call::decide(&id, &csrf, "approve")
        },
        Call {
            csrf: None,
            ..Call::decide(&id, &csrf, "approve")
        },
        Call::decide(&id, "not-a-valid-token", "approve"),
        Call::decide(&id, &other_approver_csrf, "approve"),
    ];
    for call in broken {
        let (status, _, _) = send(&router, call).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert_eq!(service.store().views()[0].state, ApprovalState::Pending);

    let (status, _, _) = send(&router, Call::decide(&id, &csrf, "approve-forever")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(service.store().views()[0].state, ApprovalState::Pending);
}

#[tokio::test]
async fn page_assets_are_served_with_a_strict_policy() {
    let (_, router) = site();
    for (path, content_type, marker) in [
        ("/approval", "text/html; charset=utf-8", "/approval/app.js"),
        (
            "/approval/app.js",
            "text/javascript; charset=utf-8",
            "Approve for duration",
        ),
        // Without this a browser collapses repeated spaces in a value.
        (
            "/approval/app.css",
            "text/css; charset=utf-8",
            "white-space:pre-wrap",
        ),
    ] {
        let response = router
            .clone()
            .oneshot(Call::get(path).request())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            content_type
        );
        assert_eq!(
            response.headers().get("content-security-policy").unwrap(),
            CONTENT_SECURITY_POLICY
        );
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains(marker), "{path}");
    }
}
