//! Cancels a queued Gitea Actions run through the MCP server against a
//! disposable Gitea started by `scripts/test_actions_cancel.sh`.
//!
//! The container has no runner, so a dispatched run stays queued until it is
//! cancelled. The smoke checks that a cancel through `api_mutate` leaves the
//! run cancelled and that a second cancel comes back as a clear 409 error
//! rather than a false success.

use std::{env, process::ExitCode, sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use gitea_api::{AccessTokenSelector, CreateAccessToken, GiteaClient, TokenLifecycleClient};
use gitea_mcp::GiteaMcp;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use serde_json::{Map, Value, json};

const ADMIN: &str = "scope-admin";
const REPOSITORY: &str = "actions-cancel-smoke";
const WORKFLOW_FILE: &str = "queued.yml";
const WORKFLOW: &str = "\
on: workflow_dispatch
jobs:
  wait:
    runs-on: no-such-runner
    steps:
      - run: echo never runs
";

#[tokio::main]
async fn main() -> ExitCode {
    match verify().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("actions cancel smoke failed: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn verify() -> Result<(), String> {
    let base_url = required("GITEA_ACTIONS_TEST_URL")?;
    let password = required("GITEA_ACTIONS_TEST_PASSWORD")?;
    let token_client = Arc::new(
        TokenLifecycleClient::new(&base_url, ADMIN, &password, Duration::from_secs(10))
            .map_err(|error| error.to_string())?,
    );
    let service = token_client
        .create(&CreateAccessToken {
            name: "actions-cancel-smoke-service".to_string(),
            scopes: vec!["write:user".to_string(), "write:repository".to_string()],
        })
        .await
        .map_err(|error| error.to_string())?;
    let client = Arc::new(
        GiteaClient::new(&base_url, &service.token, Duration::from_secs(10))
            .map_err(|error| error.to_string())?,
    );
    let mcp = GiteaMcp::new(client, Arc::clone(&token_client));

    let verification = verify_cancel(&mcp).await;
    let cleanup = token_client
        .revoke(&AccessTokenSelector::Id(service.id))
        .await
        .map_err(|error| format!("service-token cleanup failed: {error}"));
    verification.and(cleanup)
}

async fn verify_cancel(mcp: &GiteaMcp) -> Result<(), String> {
    invoke_success(
        mcp,
        "createCurrentUserRepo",
        object(json!({
            "body": {"name": REPOSITORY, "private": true, "auto_init": true}
        }))?,
    )
    .await?;
    invoke_success(
        mcp,
        "repoCreateFile",
        object(json!({
            "owner": ADMIN,
            "repo": REPOSITORY,
            "filepath": format!(".gitea/workflows/{WORKFLOW_FILE}"),
            "body": {
                "content": STANDARD.encode(WORKFLOW),
                "message": "Add a workflow that no runner can pick up"
            }
        }))?,
    )
    .await?;

    let dispatched = invoke_success(
        mcp,
        "ActionsDispatchWorkflow",
        object(json!({
            "owner": ADMIN,
            "repo": REPOSITORY,
            "workflow_id": WORKFLOW_FILE,
            "return_run_details": true,
            "body": {"ref": "main"}
        }))?,
    )
    .await?;
    let run_id = dispatched["data"]["workflow_run_id"]
        .as_i64()
        .ok_or_else(|| format!("dispatch returned no run id: {}", dispatched["data"]))?;

    let queued = run_status(mcp, run_id).await?;
    if !matches!(queued.as_str(), "queued" | "waiting" | "pending") {
        return Err(format!("dispatched run is {queued}, not queued"));
    }

    let cancel = object(json!({"owner": ADMIN, "repo": REPOSITORY, "run": run_id}))?;
    let cancelled = invoke_success(mcp, "cancelWorkflowRun", cancel.clone()).await?;
    if cancelled["data"]["status"] != "completed" || cancelled["data"]["conclusion"] != "cancelled"
    {
        return Err(format!(
            "cancel returned status {} and conclusion {}",
            cancelled["data"]["status"], cancelled["data"]["conclusion"]
        ));
    }
    let reread = run_conclusion(mcp, run_id).await?;
    if reread != "cancelled" {
        return Err(format!("run reads back as {reread} after cancel"));
    }

    // Gitea answers a cancel of a finished run with 409 instead of a false
    // success, and the server must pass that on as an error result.
    let second = invoke_raw(mcp, "cancelWorkflowRun", cancel).await?;
    if second.is_error != Some(true) {
        return Err("a second cancel was not reported as an error".to_string());
    }
    let structured = second
        .structured_content
        .ok_or_else(|| "the second cancel returned no structured result".to_string())?;
    if structured["status"] != 409 {
        return Err(format!(
            "the second cancel returned status {}, not 409",
            structured["status"]
        ));
    }
    if !structured.to_string().contains("already completed") {
        return Err(format!(
            "the second cancel's error does not say the run is finished: {structured}"
        ));
    }
    Ok(())
}

async fn run_status(mcp: &GiteaMcp, run_id: i64) -> Result<String, String> {
    run_field(mcp, run_id, "status").await
}

async fn run_conclusion(mcp: &GiteaMcp, run_id: i64) -> Result<String, String> {
    run_field(mcp, run_id, "conclusion").await
}

async fn run_field(mcp: &GiteaMcp, run_id: i64, field: &str) -> Result<String, String> {
    let run = invoke_success(
        mcp,
        "GetWorkflowRun",
        object(json!({"owner": ADMIN, "repo": REPOSITORY, "run": run_id}))?,
    )
    .await?;
    run["data"][field]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| format!("run has no {field}: {}", run["data"]))
}

async fn invoke_success(
    mcp: &GiteaMcp,
    name: &str,
    arguments: Map<String, Value>,
) -> Result<Value, String> {
    let result = invoke_raw(mcp, name, arguments).await?;
    let structured = result
        .structured_content
        .ok_or_else(|| format!("{name} returned no structured result"))?;
    if result.is_error == Some(true) {
        return Err(format!("{name} returned an error: {structured}"));
    }
    Ok(structured)
}

async fn invoke_raw(
    mcp: &GiteaMcp,
    name: &str,
    arguments: Map<String, Value>,
) -> Result<CallToolResult, String> {
    let lane = gitea_mcp::lane_for(name).ok_or_else(|| format!("{name} has no API tool"))?;
    let request = CallToolRequestParams::new(lane.to_string()).with_arguments(Map::from_iter([
        ("operation_id".to_string(), json!(name)),
        ("arguments".to_string(), Value::Object(arguments)),
    ]));
    mcp.invoke_tool(request)
        .await
        .map_err(|error| format!("{name} failed: {}", error.message))
}

fn object(value: Value) -> Result<Map<String, Value>, String> {
    match value {
        Value::Object(arguments) => Ok(arguments),
        _ => Err("tool arguments must be an object".to_string()),
    }
}

fn required(name: &'static str) -> Result<String, String> {
    env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("{name} is required"))
}
