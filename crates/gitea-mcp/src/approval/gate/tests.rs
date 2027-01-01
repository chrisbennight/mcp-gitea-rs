//! The gate as callers reach it: through the lanes and the token tool, against
//! a local fake Gitea that records every request it receives.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use gitea_api::{
    GiteaClient, TokenLifecycleClient,
    catalog::{HumanApproval, exposed_operation_by_id, operation_catalog},
};
use rmcp::model::{CallToolRequestParams, CallToolResult};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

use super::conditional_reason;
use crate::approval::{ApprovalLimits, ApprovalService, ApprovalToken, Decision};
use crate::{ACCESS_TOKEN_REVOKE_TOOL, GiteaMcp, ResourceOwner, lanes};

/// A fake Gitea that answers every request and records its request line.
struct FakeGitea {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
}

impl FakeGitea {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let mut buffer = vec![0_u8; 65_536];
                    let length = socket.read(&mut buffer).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buffer[..length]).into_owned();
                    let line = text.lines().next().unwrap_or_default().to_owned();
                    let response = if line.starts_with("DELETE") {
                        "HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_owned()
                    } else {
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}"
                            .to_owned()
                    };
                    seen.lock().unwrap().push(line);
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        Self { url, requests }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

fn service() -> Arc<ApprovalService> {
    Arc::new(ApprovalService::new(
        &Url::parse("https://approvals.example.test").unwrap(),
        ApprovalLimits {
            pending_ttl: Duration::from_mins(15),
            once_ttl: Duration::from_mins(5),
            max_held_bytes: 1024 * 1024,
        },
    ))
}

fn server(fake: &FakeGitea, approval: Option<Arc<ApprovalService>>) -> GiteaMcp {
    let client =
        Arc::new(GiteaClient::new(&fake.url, "test-token", Duration::from_secs(5)).unwrap());
    let token_client = Arc::new(
        TokenLifecycleClient::new(
            &fake.url,
            "token-user",
            "token-password",
            Duration::from_secs(5),
        )
        .unwrap(),
    );
    GiteaMcp::new(client, token_client).with_approval(approval)
}

fn lane_call(operation_id: &str, arguments: &Value, token: Option<&str>) -> CallToolRequestParams {
    let operation = exposed_operation_by_id(operation_id).expect("operation");
    let lane = lanes::lane_of(operation);
    let mut fields = Map::from_iter([
        ("operation_id".to_string(), json!(operation_id)),
        ("arguments".to_string(), arguments.clone()),
    ]);
    if let Some(token) = token {
        fields.insert("approval_token".to_string(), json!(token));
    }
    CallToolRequestParams::new(lane.tool_name()).with_arguments(fields)
}

fn revoke_call(id: i64, token: Option<&str>) -> CallToolRequestParams {
    let mut fields = Map::from_iter([("id".to_string(), json!(id))]);
    if let Some(token) = token {
        fields.insert("approval_token".to_string(), json!(token));
    }
    CallToolRequestParams::new(ACCESS_TOKEN_REVOKE_TOOL).with_arguments(fields)
}

/// The JSON a refusal carries, checking that it is a tool error.
fn refusal(result: &CallToolResult) -> Value {
    assert_eq!(result.is_error, Some(true), "{result:?}");
    let text = &result.content[0].as_text().expect("text").text;
    serde_json::from_str(text).unwrap_or_else(|_| json!({ "text": text }))
}

/// The approval token and public request ID from an approval request.
fn approval_request(approval: &ApprovalService, result: &CallToolResult) -> (String, String) {
    let payload = refusal(result);
    assert_eq!(payload["error"]["code"], "approval_required", "{payload}");
    assert_eq!(payload["approval"]["reason"], "required", "{payload}");
    let token = payload["approval"]["approvalToken"].as_str().unwrap();
    let digest = ApprovalToken::parse(token).unwrap().digest();
    let id = approval.store().lock().0[&digest].request_id.clone();
    (token.to_owned(), id)
}

/// Arguments that pass validation for every operation that is always gated.
fn always_gated() -> Vec<(&'static str, Value)> {
    let repo = json!({"owner": "acme", "repo": "demo"});
    vec![
        ("deleteCurrentToken", json!({})),
        ("orgDeleteRepos", json!({"org": "acme"})),
        (
            "approveWorkflowRun",
            json!({"owner": "acme", "repo": "demo", "run": 1}),
        ),
        ("repoDelete", repo.clone()),
        ("orgDelete", json!({"org": "acme"})),
        ("adminDeleteUser", json!({"username": "bob"})),
        ("adminDeleteUnadoptedRepository", repo.clone()),
        (
            "repoTransfer",
            json!({"owner": "acme", "repo": "demo", "body": {"new_owner": "bob"}}),
        ),
        ("acceptRepoTransfer", repo),
        (
            "adminCreateHook",
            json!({"body": {"type": "gitea", "config": {"url": "https://hooks.example.test", "content_type": "json"}}}),
        ),
        ("adminEditHook", json!({"id": 1, "body": {"active": false}})),
        (
            "repoDeleteBranchProtection",
            json!({"owner": "acme", "repo": "demo", "name": "main"}),
        ),
    ]
}

/// One dangerous call of each conditional operation.
fn conditional_dangerous() -> Vec<(&'static str, Value)> {
    vec![
        (
            "repoEdit",
            json!({"owner": "acme", "repo": "demo", "body": {"private": false}}),
        ),
        (
            "orgEdit",
            json!({"org": "acme", "body": {"visibility": "public"}}),
        ),
        (
            "adminEditUser",
            json!({"username": "bob", "body": {"admin": true, "login_name": "bob", "source_id": 0}}),
        ),
    ]
}

#[test]
fn the_catalog_flags_exactly_the_reviewed_operations() {
    let mut always: Vec<_> = always_gated().into_iter().map(|(id, _)| id).collect();
    let mut conditional: Vec<_> = conditional_dangerous()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    always.sort_unstable();
    conditional.sort_unstable();
    let flagged = |kind: HumanApproval| {
        let mut ids: Vec<_> = operation_catalog()
            .operations
            .iter()
            .filter(|operation| operation.human_approval == Some(kind))
            .map(|operation| operation.operation_id.as_str())
            .collect();
        ids.sort_unstable();
        ids
    };
    assert_eq!(flagged(HumanApproval::Always), always);
    assert_eq!(flagged(HumanApproval::Conditional), conditional);
}

#[test]
fn an_unknown_conditional_operation_is_always_gated() {
    assert!(conditional_reason("somethingNew", &Map::new()).is_some());
}

#[tokio::test]
async fn every_gated_call_is_refused_without_approval_and_sends_nothing() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let mcp = server(&fake, Some(Arc::clone(&approval)));
    let mut calls = always_gated();
    calls.extend(conditional_dangerous());
    for (operation_id, arguments) in &calls {
        let result = mcp
            .invoke_tool(lane_call(operation_id, arguments, None))
            .await
            .expect("tool result");
        approval_request(&approval, &result);
        let meta = result.meta.expect("identity metadata");
        assert_eq!(meta.0["org.cacahuate/operationId"], json!(operation_id));
        assert_eq!(meta.0[crate::OUTCOME_META]["outcome"], "not_sent");
    }
    let result = mcp
        .invoke_tool(revoke_call(7, None))
        .await
        .expect("tool result");
    approval_request(&approval, &result);
    assert!(fake.requests().is_empty(), "{:?}", fake.requests());
    assert_eq!(approval.store().views().len(), calls.len() + 1);
}

#[tokio::test]
async fn without_approval_configured_gated_calls_are_unavailable() {
    let fake = FakeGitea::start().await;
    let mcp = server(&fake, None);
    let token = "A".repeat(43);
    for (operation_id, arguments) in always_gated().iter().chain(&conditional_dangerous()) {
        for token in [None, Some(token.as_str())] {
            let result = mcp
                .invoke_tool(lane_call(operation_id, arguments, token))
                .await
                .expect("tool result");
            assert_eq!(
                refusal(&result)["error"]["code"],
                "approval_unavailable",
                "{operation_id}"
            );
        }
    }
    let result = mcp.invoke_tool(revoke_call(7, None)).await.unwrap();
    assert_eq!(refusal(&result)["error"]["code"], "approval_unavailable");
    assert!(fake.requests().is_empty(), "{:?}", fake.requests());
}

#[tokio::test]
async fn an_approved_call_runs_once_and_cannot_be_replayed() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let mcp = server(&fake, Some(Arc::clone(&approval)));
    let arguments = json!({"owner": "acme", "repo": "demo"});
    let (token, id) = approval_request(
        &approval,
        &mcp.invoke_tool(lane_call("repoDelete", &arguments, None))
            .await
            .unwrap(),
    );
    // Still pending: refused, and the same token comes back.
    let pending = refusal(
        &mcp.invoke_tool(lane_call("repoDelete", &arguments, Some(&token)))
            .await
            .unwrap(),
    );
    assert_eq!(pending["approval"]["reason"], "pending");
    assert_eq!(pending["approval"]["approvalToken"], json!(token));
    approval
        .store()
        .decide(&id, "alice", Decision::Approve)
        .unwrap();
    // Key order and the operation's other name do not matter.
    let call = CallToolRequestParams::new(lanes::DESTROY_TOOL).with_arguments(Map::from_iter([
        ("operation_id".to_string(), json!("repository.delete")),
        (
            "arguments".to_string(),
            json!({"repo": "demo", "owner": "acme"}),
        ),
        ("approval_token".to_string(), json!(token)),
    ]));
    let result = mcp.invoke_tool(call).await.unwrap();
    assert_ne!(result.is_error, Some(true), "{result:?}");
    assert_eq!(fake.requests(), ["DELETE /api/v1/repos/acme/demo HTTP/1.1"]);
    let replay = refusal(
        &mcp.invoke_tool(lane_call("repoDelete", &arguments, Some(&token)))
            .await
            .unwrap(),
    );
    assert_eq!(replay["approval"]["reason"], "consumed");
    assert_eq!(fake.requests().len(), 1);
}

#[tokio::test]
async fn a_conditional_call_runs_once_after_approval() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let mcp = server(&fake, Some(Arc::clone(&approval)));
    let arguments = json!({"owner": "acme", "repo": "demo", "body": {"private": false}});
    let result = mcp
        .invoke_tool(lane_call("repoEdit", &arguments, None))
        .await
        .unwrap();
    let (token, id) = approval_request(&approval, &result);
    let summary = &approval.store().views()[0].summary;
    assert!(
        summary
            .iter()
            .any(|line| line.value == "This makes the repository public."),
        "{summary:?}"
    );
    approval
        .store()
        .decide(&id, "alice", Decision::Approve)
        .unwrap();
    mcp.invoke_tool(lane_call("repoEdit", &arguments, Some(&token)))
        .await
        .unwrap();
    assert_eq!(fake.requests(), ["PATCH /api/v1/repos/acme/demo HTTP/1.1"]);
}

#[tokio::test]
async fn mismatched_denied_and_other_callers_approvals_are_refused() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let alice = server(&fake, Some(Arc::clone(&approval)))
        .for_owner(ResourceOwner::verified("https://gateway.test", "alice").unwrap());
    let bob = server(&fake, Some(Arc::clone(&approval)))
        .for_owner(ResourceOwner::verified("https://gateway.test", "bob").unwrap());
    let arguments = json!({"org": "acme"});
    let (token, id) = approval_request(
        &approval,
        &alice
            .invoke_tool(lane_call("orgDelete", &arguments, None))
            .await
            .unwrap(),
    );
    approval
        .store()
        .decide(&id, "carol", Decision::Approve)
        .unwrap();
    for (mcp, operation_id, arguments) in [
        (&alice, "orgDelete", json!({"org": "other"})),
        (&alice, "orgDeleteRepos", json!({"org": "acme"})),
        (&bob, "orgDelete", json!({"org": "acme"})),
    ] {
        let refused = refusal(
            &mcp.invoke_tool(lane_call(operation_id, &arguments, Some(&token)))
                .await
                .unwrap(),
        );
        assert_eq!(
            refused["approval"]["reason"], "requestMismatch",
            "{refused}"
        );
    }
    // A mismatch does not use the approval up.
    alice
        .invoke_tool(lane_call("orgDelete", &arguments, Some(&token)))
        .await
        .unwrap();
    assert_eq!(fake.requests(), ["DELETE /api/v1/orgs/acme HTTP/1.1"]);

    let (token, id) = approval_request(
        &approval,
        &alice
            .invoke_tool(lane_call("orgDelete", &arguments, None))
            .await
            .unwrap(),
    );
    approval
        .store()
        .decide(&id, "carol", Decision::Deny)
        .unwrap();
    let denied = refusal(
        &alice
            .invoke_tool(lane_call("orgDelete", &arguments, Some(&token)))
            .await
            .unwrap(),
    );
    assert_eq!(denied["approval"]["reason"], "denied");
    assert_eq!(fake.requests().len(), 1);
}

#[tokio::test]
async fn ungated_calls_are_unaffected_and_refuse_a_token() {
    let fake = FakeGitea::start().await;
    let mcp = server(&fake, Some(service()));
    // Edits that make nothing public and grant no administrator rights.
    for (operation_id, arguments) in [
        (
            "repoEdit",
            json!({"owner": "acme", "repo": "demo", "body": {"private": true}}),
        ),
        (
            "repoEdit",
            json!({"owner": "acme", "repo": "demo", "body": {"description": "x"}}),
        ),
        (
            "orgEdit",
            json!({"org": "acme", "body": {"visibility": "limited"}}),
        ),
        (
            "adminEditUser",
            json!({"username": "bob", "body": {"admin": false, "login_name": "bob", "source_id": 0}}),
        ),
        (
            "issueDelete",
            json!({"owner": "acme", "repo": "demo", "index": 1}),
        ),
        ("repoGet", json!({"owner": "acme", "repo": "demo"})),
    ] {
        let result = mcp
            .invoke_tool(lane_call(operation_id, &arguments, None))
            .await
            .unwrap();
        assert_ne!(result.is_error, Some(true), "{operation_id}: {result:?}");
    }
    assert_eq!(fake.requests().len(), 6, "{:?}", fake.requests());
    let token = "A".repeat(43);
    let refused = mcp
        .invoke_tool(lane_call(
            "issueDelete",
            &json!({"owner": "acme", "repo": "demo", "index": 1}),
            Some(&token),
        ))
        .await
        .unwrap();
    assert!(
        refusal(&refused)["text"]
            .as_str()
            .unwrap()
            .contains("does not need human approval")
    );
    // The read lane does not publish the argument at all.
    let refused = mcp
        .invoke_tool(lane_call(
            "repoGet",
            &json!({"owner": "acme", "repo": "demo"}),
            Some(&token),
        ))
        .await
        .unwrap();
    assert_eq!(refused.is_error, Some(true));
    assert_eq!(fake.requests().len(), 6);
}

#[tokio::test]
async fn the_token_tool_revokes_once_after_approval() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let mcp = server(&fake, Some(Arc::clone(&approval)));
    let (token, id) = approval_request(
        &approval,
        &mcp.invoke_tool(revoke_call(7, None)).await.unwrap(),
    );
    // Approval for one token does not revoke another.
    approval
        .store()
        .decide(&id, "alice", Decision::Approve)
        .unwrap();
    let refused = refusal(&mcp.invoke_tool(revoke_call(8, Some(&token))).await.unwrap());
    assert_eq!(refused["approval"]["reason"], "requestMismatch");
    let result = mcp.invoke_tool(revoke_call(7, Some(&token))).await.unwrap();
    assert_ne!(result.is_error, Some(true), "{result:?}");
    assert_eq!(
        fake.requests(),
        ["DELETE /api/v1/users/token-user/tokens/7 HTTP/1.1"]
    );
    let replay = refusal(&mcp.invoke_tool(revoke_call(7, Some(&token))).await.unwrap());
    assert_eq!(replay["approval"]["reason"], "consumed");
    assert_eq!(fake.requests().len(), 1);
}

#[tokio::test]
async fn an_approval_for_a_period_covers_other_tools_until_it_is_revoked() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let mcp = server(&fake, Some(Arc::clone(&approval)));
    let repo = json!({"owner": "acme", "repo": "demo"});
    let asked = mcp
        .invoke_tool(lane_call("repoDelete", &repo, None))
        .await
        .unwrap();
    let (token, id) = approval_request(&approval, &asked);
    let period = Decision::ApproveFor(Duration::from_hours(1));
    approval.store().decide(&id, "alice", period).unwrap();
    for call in [
        lane_call("repoDelete", &repo, Some(&token)),
        lane_call("orgDelete", &json!({"org": "acme"}), Some(&token)),
        revoke_call(7, Some(&token)),
    ] {
        let result = mcp.invoke_tool(call).await.unwrap();
        assert_ne!(result.is_error, Some(true), "{result:?}");
    }
    assert_eq!(fake.requests().len(), 3);
    approval.store().revoke(&id).unwrap();
    let refused = mcp.invoke_tool(revoke_call(8, Some(&token))).await.unwrap();
    assert_eq!(refusal(&refused)["approval"]["reason"], "revoked");
    assert_eq!(fake.requests().len(), 3);
}

#[tokio::test]
async fn the_page_summary_says_what_happens_and_hides_credentials() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let mcp = server(&fake, Some(Arc::clone(&approval)));
    mcp.invoke_tool(lane_call("deleteCurrentToken", &json!({}), None))
        .await
        .unwrap();
    let password = "synthetic-user-password-value";
    let arguments = json!({"username": "bob", "body": {"admin": true, "login_name": "bob", "source_id": 0, "password": password}});
    let result = mcp
        .invoke_tool(lane_call("adminEditUser", &arguments, None))
        .await
        .unwrap();
    let views = approval.store().views();
    let token_warning = &views[0].summary;
    assert!(
        token_warning
            .iter()
            .any(|line| line.label == "Warning" && line.value.contains("server stops working")),
        "{token_warning:?}"
    );
    let edit = &views[1].summary;
    assert!(
        edit.iter().any(|line| line.label == "body.password"
            && line.value == "(hidden credential, 29 characters)"),
        "{edit:?}"
    );
    assert!(edit.iter().any(|line| line.label == "Requested by"));
    let shown = serde_json::to_string(&views).unwrap();
    assert!(!shown.contains(password));
    // The refusal does not echo arguments either.
    assert!(!format!("{result:?}").contains(password));
    assert!(fake.requests().is_empty());
}

#[tokio::test]
async fn the_heading_says_what_is_done_and_to_what() {
    let fake = FakeGitea::start().await;
    for (call, action, target) in [
        (
            lane_call(
                "repoDelete",
                &json!({"owner": "acme", "repo": "demo"}),
                None,
            ),
            "Delete a repository",
            "acme/demo",
        ),
        (
            lane_call("orgDelete", &json!({"org": "acme"}), None),
            "Delete an organization",
            "acme",
        ),
        (
            lane_call(
                "approveWorkflowRun",
                &json!({"owner": "acme", "repo": "demo", "run": 1}),
                None,
            ),
            "Approve a workflow run that requires approval",
            "acme/demo, run 1",
        ),
        (
            lane_call(
                "repoTransfer",
                &json!({"owner": "acme", "repo": "demo", "body": {"new_owner": "bob"}}),
                None,
            ),
            "Transfer a repo ownership",
            "acme/demo, new owner bob",
        ),
        (
            lane_call(
                "repoDeleteBranchProtection",
                &json!({"owner": "acme", "repo": "demo", "name": "release, v*"}),
                None,
            ),
            "Delete a specific branch protection for the repository",
            r#"acme/demo, name "release, v*""#,
        ),
        (
            lane_call(
                "repoEdit",
                &json!({"owner": "acme", "repo": "demo", "body": {"private": false}}),
                None,
            ),
            "Edit repository and make it public",
            "acme/demo",
        ),
        (
            lane_call("deleteCurrentToken", &json!({}), None),
            "Delete the currently authenticated token",
            "",
        ),
        (
            revoke_call(7, None),
            "Revoke one access token of the token-administration account",
            "id 7",
        ),
        (
            bootstrap_call("adopt", false, None),
            "Set up a repository, adopting it if it already exists",
            "acme/demo",
        ),
    ] {
        let approval = service();
        let mcp = server(&fake, Some(Arc::clone(&approval)));
        mcp.invoke_tool(call).await.unwrap();
        let heading = &approval.store().views()[0].heading;
        assert_eq!((&*heading.label, &*heading.value), (action, target));
    }
}

#[test]
fn describe_states_when_approval_is_needed() {
    for (operation_id, expected) in [
        ("repoDelete", "Every call needs a named person's approval"),
        ("deleteCurrentToken", "disables the server"),
        ("repoEdit", "body.private false"),
        ("orgEdit", "body.visibility public"),
        ("adminEditUser", "body.admin true"),
    ] {
        let operation = exposed_operation_by_id(operation_id).unwrap();
        let rule = super::describe_rule(operation).unwrap();
        assert!(rule.contains(expected), "{operation_id}: {rule}");
        assert!(rule.contains("approval_token"), "{operation_id}: {rule}");
    }
    assert!(super::describe_rule(exposed_operation_by_id("issueDelete").unwrap()).is_none());
}

fn bootstrap_call(if_exists: &str, private: bool, token: Option<&str>) -> CallToolRequestParams {
    let mut fields = Map::from_iter([
        ("owner".to_string(), json!("acme")),
        ("owner_kind".to_string(), json!("organization")),
        ("repository".to_string(), json!({"name": "demo"})),
        ("if_exists".to_string(), json!(if_exists)),
        ("settings".to_string(), json!({"private": private})),
    ]);
    if let Some(token) = token {
        fields.insert("approval_token".to_string(), json!(token));
    }
    CallToolRequestParams::new(crate::bootstrap::TOOL_NAME).with_arguments(fields)
}

#[tokio::test]
async fn bootstrap_that_may_make_an_existing_repository_public_needs_approval_first() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let mcp = server(&fake, Some(Arc::clone(&approval)));
    let (token, id) = approval_request(
        &approval,
        &mcp.invoke_tool(bootstrap_call("adopt", false, None))
            .await
            .unwrap(),
    );
    // Nothing at all is sent before approval, not even the lookup.
    assert!(fake.requests().is_empty(), "{:?}", fake.requests());
    approval
        .store()
        .decide(&id, "alice", Decision::Approve)
        .unwrap();
    mcp.invoke_tool(bootstrap_call("adopt", false, Some(&token)))
        .await
        .unwrap();
    assert_eq!(
        fake.requests(),
        [
            "GET /api/v1/repos/acme/demo HTTP/1.1",
            "PATCH /api/v1/repos/acme/demo HTTP/1.1"
        ]
    );
    let replay = refusal(
        &mcp.invoke_tool(bootstrap_call("adopt", false, Some(&token)))
            .await
            .unwrap(),
    );
    assert_eq!(replay["approval"]["reason"], "consumed");
    assert_eq!(fake.requests().len(), 2);

    let unavailable = server(&fake, None)
        .invoke_tool(bootstrap_call("adopt", false, None))
        .await
        .unwrap();
    assert_eq!(
        refusal(&unavailable)["error"]["code"],
        "approval_unavailable"
    );
    assert_eq!(fake.requests().len(), 2);
}

#[tokio::test]
async fn bootstrap_that_cannot_make_an_existing_repository_public_is_not_gated() {
    let fake = FakeGitea::start().await;
    let mcp = server(&fake, None);
    // Adopting with the repository kept private.
    let result = mcp
        .invoke_tool(bootstrap_call("adopt", true, None))
        .await
        .unwrap();
    assert_ne!(result.is_error, Some(true), "{result:?}");
    // Without adoption only a repository this call creates can be changed;
    // here the fake reports that the repository exists, so the call stops.
    mcp.invoke_tool(bootstrap_call("fail", false, None))
        .await
        .unwrap();
    assert_eq!(
        fake.requests(),
        [
            "GET /api/v1/repos/acme/demo HTTP/1.1",
            "PATCH /api/v1/repos/acme/demo HTTP/1.1",
            "GET /api/v1/repos/acme/demo HTTP/1.1"
        ]
    );
    let token = "A".repeat(43);
    let refused = mcp
        .invoke_tool(bootstrap_call("adopt", true, Some(&token)))
        .await
        .unwrap();
    assert!(
        refusal(&refused)["text"]
            .as_str()
            .unwrap()
            .contains("does not need human approval")
    );
}

#[tokio::test]
async fn the_bootstrap_page_summary_hides_secret_values() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let mcp = server(&fake, Some(Arc::clone(&approval)));
    let value = "synthetic-actions-secret-value";
    let mut call = bootstrap_call("adopt", false, None);
    call.arguments.as_mut().unwrap().insert(
        "actions_secrets".to_string(),
        json!([{"name": "DEPLOY", "data": value}]),
    );
    approval_request(&approval, &mcp.invoke_tool(call).await.unwrap());
    let summary = &approval.store().views()[0].summary;
    assert!(
        summary
            .iter()
            .any(|line| line.label == "actions_secrets[0].name" && line.value == "\"DEPLOY\""),
        "{summary:?}"
    );
    assert!(
        summary
            .iter()
            .any(|line| line.label == "actions_secrets[0].data"
                && line.value == "(hidden credential, 30 characters)"),
        "{summary:?}"
    );
    assert!(!serde_json::to_string(&summary).unwrap().contains(value));
    assert!(fake.requests().is_empty());
}

#[tokio::test]
async fn a_call_refused_locally_never_asks_for_approval() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let mcp = server(&fake, Some(Arc::clone(&approval)));
    for repo in ["", ".."] {
        let arguments = json!({"owner": "acme", "repo": repo});
        let result = mcp
            .invoke_tool(lane_call("repoDelete", &arguments, None))
            .await
            .expect("tool result");
        assert_eq!(result.is_error, Some(true), "{result:?}");
        assert!(
            !format!("{result:?}").contains("approval_required"),
            "{result:?}"
        );
    }
    for call in [
        revoke_call(0, None),
        CallToolRequestParams::new(ACCESS_TOKEN_REVOKE_TOOL)
            .with_arguments(Map::from_iter([("name".to_string(), json!("123"))])),
    ] {
        let result = mcp.invoke_tool(call).await.expect("tool result");
        assert_eq!(result.is_error, Some(true), "{result:?}");
        assert!(
            !format!("{result:?}").contains("approval_required"),
            "{result:?}"
        );
    }
    assert!(approval.store().views().is_empty());
    assert!(fake.requests().is_empty(), "{:?}", fake.requests());
}

#[tokio::test]
async fn a_refusal_carrying_an_approval_token_is_marked_sensitive() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let mcp = server(&fake, Some(Arc::clone(&approval)));
    let arguments = json!({"owner": "acme", "repo": "demo"});
    let lane = mcp
        .invoke_tool(lane_call("repoDelete", &arguments, None))
        .await
        .unwrap();
    let revoke = mcp.invoke_tool(revoke_call(7, None)).await.unwrap();
    for result in [&lane, &revoke] {
        approval_request(&approval, result);
        let meta = result.meta.as_ref().expect("metadata");
        assert_eq!(meta.0[crate::SENSITIVE_RESULT_META], true, "{meta:?}");
    }
    assert_eq!(
        lane.meta.as_ref().unwrap().0[crate::OUTCOME_META]["outcome"],
        "not_sent"
    );
    // A refusal without a token is not marked.
    let (_, id) = approval_request(&approval, &lane);
    approval
        .store()
        .decide(&id, "alice", Decision::Deny)
        .unwrap();
    let (token, _) = approval_request(&approval, &lane);
    let denied = mcp
        .invoke_tool(lane_call("repoDelete", &arguments, Some(&token)))
        .await
        .unwrap();
    assert_eq!(refusal(&denied)["approval"]["reason"], "denied");
    assert!(
        denied
            .meta
            .as_ref()
            .is_none_or(|meta| meta.0.get(crate::SENSITIVE_RESULT_META).is_none()),
        "{denied:?}"
    );
}

#[tokio::test]
async fn the_page_summary_hides_mirror_credentials() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let mcp = server(&fake, Some(Arc::clone(&approval)));
    let password = "synthetic-mirror-password";
    let token = "synthetic-mirror-token-value";
    let arguments = json!({"owner": "acme", "repo": "demo", "body": {
        "private": false, "mirror_password": password, "mirror_token": token,
    }});
    let result = mcp
        .invoke_tool(lane_call("repoEdit", &arguments, None))
        .await
        .unwrap();
    approval_request(&approval, &result);
    let shown = serde_json::to_string(&approval.store().views()).unwrap();
    assert!(!shown.contains(password), "{shown}");
    assert!(!shown.contains(token), "{shown}");
    assert!(shown.contains("body.mirror_password"), "{shown}");
    assert!(shown.contains("body.mirror_token"), "{shown}");
    assert!(fake.requests().is_empty());
}

#[tokio::test]
async fn a_pending_token_sent_with_another_call_is_a_mismatch() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let mcp = server(&fake, Some(Arc::clone(&approval)));
    let arguments = json!({"org": "acme"});
    let (token, _) = approval_request(
        &approval,
        &mcp.invoke_tool(lane_call("orgDelete", &arguments, None))
            .await
            .unwrap(),
    );
    let other = refusal(
        &mcp.invoke_tool(lane_call(
            "orgDelete",
            &json!({"org": "other"}),
            Some(&token),
        ))
        .await
        .unwrap(),
    );
    assert_eq!(other["approval"]["reason"], "requestMismatch", "{other}");
    assert!(other["approval"].get("approvalToken").is_none(), "{other}");
    assert!(other["approval"].get("approvalUrl").is_none(), "{other}");
    // The matching call still reports that the request is pending.
    let same = refusal(
        &mcp.invoke_tool(lane_call("orgDelete", &arguments, Some(&token)))
            .await
            .unwrap(),
    );
    assert_eq!(same["approval"]["reason"], "pending", "{same}");
    assert!(fake.requests().is_empty());
}

#[tokio::test]
async fn hand_written_tool_refusals_report_that_nothing_was_sent() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let mcp = server(&fake, Some(Arc::clone(&approval)));
    let unavailable = server(&fake, None);
    for result in [
        mcp.invoke_tool(revoke_call(7, None)).await.unwrap(),
        mcp.invoke_tool(bootstrap_call("adopt", false, None))
            .await
            .unwrap(),
        unavailable.invoke_tool(revoke_call(7, None)).await.unwrap(),
    ] {
        assert_eq!(result.is_error, Some(true), "{result:?}");
        let meta = result.meta.as_ref().expect("metadata");
        assert_eq!(
            meta.0[crate::OUTCOME_META]["outcome"],
            "not_sent",
            "{meta:?}"
        );
    }
    assert!(fake.requests().is_empty());
}

#[tokio::test]
async fn the_page_summary_hides_credential_named_hook_settings() {
    let fake = FakeGitea::start().await;
    let approval = service();
    let mcp = server(&fake, Some(Arc::clone(&approval)));
    let bot_token = "synthetic-telegram-bot-token";
    let arguments = json!({"body": {
        "type": "telegram",
        "config": {
            "bot_token": bot_token,
            "token.for.relay": bot_token,
            "chat_id": "42",
            "content_type": "json",
        },
        "active": true,
    }});
    let result = mcp
        .invoke_tool(lane_call("adminCreateHook", &arguments, None))
        .await
        .unwrap();
    approval_request(&approval, &result);
    let views = approval.store().views();
    let shown = serde_json::to_string(&views).unwrap();
    assert!(!shown.contains(bot_token), "{shown}");
    let summary = &views[0].summary;
    assert!(
        summary
            .iter()
            .any(|line| line.label == "body.config.bot_token"
                && line.value == "(hidden credential, 28 characters)")
    );
    // The whole key decides, even when it contains dots.
    assert!(
        summary
            .iter()
            .any(|line| line.label == "body.config.token.for.relay"
                && line.value == "(hidden credential, 28 characters)")
    );
    // Settings that are not credentials, and plain flags, stay visible.
    assert!(
        summary
            .iter()
            .any(|line| line.label == "body.config.chat_id" && line.value == "\"42\"")
    );
    assert!(fake.requests().is_empty());
}
