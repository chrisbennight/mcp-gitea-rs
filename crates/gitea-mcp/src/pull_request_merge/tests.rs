//! `pull_request_merge` against a local fake of Gitea's merge endpoint.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{Method, StatusCode, Uri, header},
    response::IntoResponse,
};
use gitea_api::{GiteaClient, TokenLifecycleClient};
use rmcp::model::{CallToolRequestParams, CallToolResult};
use serde_json::{Value, json};

use crate::{GiteaMcp, OUTCOME_META, lanes};

/// The head of pull request 7 in the fake.
const HEAD: &str = "1111111111111111111111111111111111111111";
/// A commit that was the head before it moved.
const OLD_HEAD: &str = "2222222222222222222222222222222222222222";

#[derive(Debug, Clone)]
struct Received {
    method: Method,
    path: String,
    body: Value,
}

#[derive(Clone, Copy)]
enum Answer {
    /// Merge when the expected head is the current one, as Gitea does.
    Merge,
    /// Refuse with Gitea's status and reason.
    Refuse(StatusCode, &'static str),
    /// Read the request and never reply.
    Silence,
}

struct Fake {
    answer: Answer,
    head: String,
    received: Mutex<Vec<Received>>,
}

async fn handle(
    State(fake): State<Arc<Fake>>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> impl IntoResponse {
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let expected = body["head_commit_id"].clone();
    fake.received.lock().unwrap().push(Received {
        method,
        path: uri.to_string(),
        body,
    });
    let (status, reason) = match fake.answer {
        Answer::Merge if expected == json!(fake.head) => return StatusCode::OK.into_response(),
        Answer::Merge => (StatusCode::CONFLICT, "head out of date"),
        Answer::Refuse(status, reason) => (status, reason),
        Answer::Silence => std::future::pending().await,
    };
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        json!({"message": reason, "url": ""}).to_string(),
    )
        .into_response()
}

/// A server connected to a fresh fake. Every request the fake receives is
/// recorded, whatever its method or path.
async fn connected(answer: Answer, head: &str) -> (GiteaMcp, Arc<Fake>) {
    let fake = Arc::new(Fake {
        answer,
        head: head.to_owned(),
        received: Mutex::default(),
    });
    let router = Router::new().fallback(handle).with_state(Arc::clone(&fake));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = Arc::new(
        GiteaClient::new(&upstream, "test-token", Duration::from_millis(500)).expect("client"),
    );
    (
        GiteaMcp::new(client, None::<Arc<TokenLifecycleClient>>),
        fake,
    )
}

fn arguments() -> Value {
    json!({
        "owner": "alice",
        "repo": "demo",
        "index": 7,
        "head_commit_id": HEAD,
        "style": "squash",
    })
}

async fn call(mcp: &GiteaMcp, tool: &str, arguments: &Value) -> CallToolResult {
    mcp.invoke_tool(
        CallToolRequestParams::new(tool.to_owned())
            .with_arguments(arguments.as_object().unwrap().clone()),
    )
    .await
    .expect("a tool result")
}

async fn merge(mcp: &GiteaMcp, arguments: &Value) -> CallToolResult {
    call(mcp, super::TOOL_NAME, arguments).await
}

fn matches_output_schema(result: &CallToolResult) {
    let schema = Value::Object((*super::tool().output_schema.expect("output schema")).clone());
    let structured = result.structured_content.as_ref().expect("structured");
    assert!(
        crate::compile_schema(&schema)
            .expect("schema compiles")
            .is_valid(structured),
        "{structured}"
    );
}

fn only_request(fake: &Fake) -> Received {
    let received = fake.received.lock().unwrap();
    assert_eq!(received.len(), 1, "{received:?}");
    received[0].clone()
}

#[tokio::test]
async fn a_merge_at_the_current_head_sends_one_request_and_names_what_was_merged() {
    let (mcp, fake) = connected(Answer::Merge, HEAD).await;

    let result = merge(&mcp, &arguments()).await;

    assert_eq!(result.is_error, Some(false), "{result:?}");
    matches_output_schema(&result);
    let structured = result.structured_content.expect("structured");
    assert_eq!(structured["status"], json!(200));
    assert_eq!(
        structured["data"],
        json!({
            "owner": "alice",
            "repo": "demo",
            "index": 7,
            "head_commit_id": HEAD,
            "style": "squash",
        })
    );
    let meta = result.meta.expect("meta").0;
    assert_eq!(
        meta["org.cacahuate/operationId"],
        json!("repoMergePullRequest")
    );
    assert_eq!(meta["org.cacahuate/risk"], json!("destructive"));

    let request = only_request(&fake);
    assert_eq!(request.method, Method::POST);
    assert_eq!(request.path, "/api/v1/repos/alice/demo/pulls/7/merge");
    // The delete flag is sent although the caller left it out, so that a
    // repository default cannot delete the branch.
    assert_eq!(
        request.body,
        json!({"do": "squash", "head_commit_id": HEAD, "delete_branch_after_merge": false})
    );
}

#[tokio::test]
async fn optional_fields_and_a_sha_256_head_reach_gitea() {
    let head = "a".repeat(64);
    let (mcp, fake) = connected(Answer::Merge, &head).await;
    let mut arguments = arguments();
    arguments["head_commit_id"] = json!(head);
    arguments["style"] = json!("rebase-merge");
    arguments["title"] = json!("Add the thing");
    arguments["message"] = json!("Reviewed.");
    arguments["delete_branch_after_merge"] = json!(true);

    let result = merge(&mcp, &arguments).await;

    assert_eq!(result.is_error, Some(false), "{result:?}");
    assert_eq!(
        only_request(&fake).body,
        json!({
            "do": "rebase-merge",
            "head_commit_id": head,
            "merge_title_field": "Add the thing",
            "merge_message_field": "Reviewed.",
            "delete_branch_after_merge": true,
        })
    );
}

#[tokio::test]
async fn a_missing_or_malformed_head_commit_is_refused_before_anything_is_sent() {
    let (mcp, fake) = connected(Answer::Merge, HEAD).await;
    let mut missing = arguments();
    missing.as_object_mut().unwrap().remove("head_commit_id");
    let mut cases = vec![missing];
    for head in [
        json!(null),
        // Gitea skips its comparison for an empty id.
        json!(""),
        json!(&HEAD[..12]),
        json!(format!("{HEAD}1")),
        json!("a".repeat(63)),
        json!("A".repeat(40)),
        json!("g".repeat(40)),
        json!(format!("{HEAD}\n")),
        json!("main"),
    ] {
        let mut case = arguments();
        case["head_commit_id"] = head;
        cases.push(case);
    }

    for case in cases {
        let result = merge(&mcp, &case).await;

        assert_eq!(result.is_error, Some(true), "{case}");
        let text = &result.content[0].as_text().unwrap().text;
        assert!(text.contains("head_commit_id"), "{case}: {text}");
    }
    assert!(fake.received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_forced_scheduled_or_manual_merge_cannot_be_requested() {
    let (mcp, fake) = connected(Answer::Merge, HEAD).await;

    for (field, value) in [
        ("force_merge", json!(true)),
        ("ForceMerge", json!(true)),
        ("merge_when_checks_succeed", json!(true)),
        ("merge_commit_id", json!(HEAD)),
        ("do", json!("manually-merged")),
        ("style", json!("manually-merged")),
        ("body", json!({"do": "merge", "force_merge": true})),
    ] {
        let mut case = arguments();
        case[field] = value;

        let result = merge(&mcp, &case).await;

        assert_eq!(result.is_error, Some(true), "{field}");
        let text = &result.content[0].as_text().unwrap().text;
        assert!(
            text.starts_with("arguments do not match the tool schema"),
            "{field}: {text}"
        );
    }
    assert!(fake.received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn gitea_refusals_reach_the_caller_with_the_reason_and_are_not_retried() {
    for (answer, head, status, reason) in [
        // The head moved after the review.
        (Answer::Merge, HEAD, 409, "head out of date"),
        (
            Answer::Refuse(
                StatusCode::METHOD_NOT_ALLOWED,
                "Does not have enough approvals",
            ),
            OLD_HEAD,
            405,
            "Does not have enough approvals",
        ),
        (
            Answer::Refuse(
                StatusCode::METHOD_NOT_ALLOWED,
                "Not all required status checks successful",
            ),
            OLD_HEAD,
            405,
            "Not all required status checks successful",
        ),
    ] {
        let (mcp, fake) = connected(answer, head).await;
        let mut arguments = arguments();
        arguments["head_commit_id"] = json!(OLD_HEAD);

        let result = merge(&mcp, &arguments).await;

        assert_eq!(result.is_error, Some(true), "{result:?}");
        matches_output_schema(&result);
        let structured = result.structured_content.expect("structured");
        assert_eq!(structured["status"], json!(status));
        assert_eq!(structured["data"], json!({"message": reason, "url": ""}));
        only_request(&fake);
    }
}

#[tokio::test]
async fn a_lost_reply_is_reported_as_an_unknown_outcome_and_not_retried() {
    let (mcp, fake) = connected(Answer::Silence, HEAD).await;

    let result = merge(&mcp, &arguments()).await;

    assert_eq!(result.is_error, Some(true), "{result:?}");
    assert!(result.structured_content.is_none(), "{result:?}");
    let meta = result.meta.expect("meta").0;
    assert_eq!(
        meta[OUTCOME_META],
        json!({"outcome": "sent_outcome_unknown", "safe_to_retry": false})
    );
    assert_eq!(
        meta["org.cacahuate/operationId"],
        json!("repoMergePullRequest")
    );
    only_request(&fake);
}

#[test]
fn the_tool_says_it_is_consequential_and_where_the_other_merges_are() {
    let tool = super::tool();
    let annotations = tool.annotations.expect("annotations");
    assert_eq!(annotations.read_only_hint, Some(false));
    assert_eq!(annotations.destructive_hint, Some(true));
    assert_eq!(annotations.idempotent_hint, Some(false));
    let description = tool.description.expect("description");
    assert!(description.contains("repository.merge_pull_request"));
    assert!(description.contains(lanes::DESTROY_TOOL));
}

#[tokio::test]
async fn discovery_leads_to_the_named_tool_and_keeps_the_generic_operation() {
    let (mcp, fake) = connected(Answer::Merge, HEAD).await;

    let found = call(
        &mcp,
        crate::discovery::SEARCH_TOOL,
        &json!({"query": "merge pull request"}),
    )
    .await
    .structured_content
    .expect("structured");
    assert_eq!(found["matches"][0]["name"], json!(super::TOOL_NAME));
    assert_eq!(
        found["matches"][0]["execution_tool"],
        json!(super::TOOL_NAME)
    );
    assert_eq!(found["matches"][0]["risk"], json!("destructive"));

    let described = call(
        &mcp,
        crate::discovery::DESCRIBE_TOOL,
        &json!({"operation_id": "repository.merge_pull_request", "detail": "summary"}),
    )
    .await
    .structured_content
    .expect("structured");
    let guidance = described["guidance"].as_str().expect("guidance");
    assert!(guidance.contains(super::TOOL_NAME), "{guidance}");

    let forced = call(
        &mcp,
        lanes::DESTROY_TOOL,
        &json!({
            "operation_id": "repository.merge_pull_request",
            "arguments": {
                "owner": "alice", "repo": "demo", "index": 7,
                "body": {"do": "merge", "head_commit_id": HEAD, "force_merge": true},
            },
        }),
    )
    .await;
    assert_eq!(forced.is_error, Some(false), "{forced:?}");
    assert_eq!(only_request(&fake).body["force_merge"], json!(true));
}

#[tokio::test]
async fn a_mistyped_merge_operation_is_suggested_once() {
    let (mcp, _fake) = connected(Answer::Merge, HEAD).await;

    let result = call(
        &mcp,
        crate::discovery::DESCRIBE_TOOL,
        &json!({"operation_id": "repoMergePullReques"}),
    )
    .await;

    let text = &result.content[0].as_text().unwrap().text;
    assert_eq!(text.matches("repoMergePullRequest").count(), 1, "{text}");
}

#[tokio::test]
async fn a_search_by_merge_style_finds_both_ways_to_merge() {
    let (mcp, _fake) = connected(Answer::Merge, HEAD).await;

    for style in ["squash", "rebase", "fast-forward"] {
        let found = call(
            &mcp,
            crate::discovery::SEARCH_TOOL,
            &json!({"query": format!("{style} pull request"), "limit": 100}),
        )
        .await
        .structured_content
        .expect("structured");
        let names: Vec<&str> = found["matches"]
            .as_array()
            .expect("matches")
            .iter()
            .filter_map(|row| row["name"].as_str())
            .collect();
        for name in [super::TOOL_NAME, "repository.merge_pull_request"] {
            assert!(names.contains(&name), "{style}: {names:?}");
        }
    }
}
