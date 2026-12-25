//! Which calls need human approval, and the check that runs after a call's
//! arguments are validated and before anything is sent to Gitea.
//!
//! The generator marks each catalog operation from a reviewed list: every
//! call of an `always` operation is gated, and a `conditional` operation is
//! gated only when [`conditional_reason`] finds that its arguments ask for
//! something dangerous. The hand-written `access_token_revoke` tool gates
//! every call itself. Risk classes are not changed by any of this.

use gitea_api::catalog::{HumanApproval, OperationSpec};
use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, MetaObject};
use serde_json::{Map, Value, json};

use super::{SummaryLine, approval_unavailable};
use crate::{ACCESS_TOKEN_REVOKE_TOOL, GiteaMcp, OUTCOME_META, lanes};

/// Description of the `approval_token` argument wherever a tool accepts it.
pub(crate) const TOKEN_ARGUMENT_DESCRIPTION: &str = "Single-use token from an approval_required \
     refusal. After a person approves, send it with the same arguments; it admits exactly one \
     attempt. Calls that do not need human approval refuse it.";

/// Argument names whose values are credentials. The approval page shows that
/// such a value is present and how long it is, never the value; the approval
/// still binds the exact value.
const HIDDEN_ARGUMENTS: &[&str] = &[
    "auth_password",
    "auth_token",
    "authorization_header",
    "aws_secret_access_key",
    "client_secret",
    "mirror_password",
    "mirror_token",
    "password",
    "remote_password",
    "secret",
    "token",
];

/// Why a call of a `conditional` operation needs approval, or `None` when its
/// arguments ask for nothing dangerous. A conditional operation this function
/// does not know is always gated, so a new entry in the generator's list can
/// never run unreviewed.
pub(crate) fn conditional_reason(
    operation_id: &str,
    arguments: &Map<String, Value>,
) -> Option<&'static str> {
    let body = arguments.get("body");
    let field = |name: &str| body.and_then(|body| body.get(name));
    match operation_id {
        "repoEdit" => (field("private") == Some(&Value::Bool(false)))
            .then_some("This makes the repository public."),
        "orgEdit" => (field("visibility").and_then(Value::as_str) == Some("public"))
            .then_some("This makes the organization public."),
        "adminEditUser" => (field("admin") == Some(&Value::Bool(true)))
            .then_some("This makes the user a site administrator."),
        _ => Some("This operation needs approval for some arguments."),
    }
}

/// The approval flow, written once for every describe rule below.
macro_rules! approval_flow {
    () => {
        "the call returns approval_required with an approvalUrl to show a person and an \
         approvalToken to keep; after approval, call again with the same arguments and \
         approval_token. One approval admits one attempt, even if it fails. Without human \
         approval configured the call returns approval_unavailable. Nothing is sent to Gitea \
         until then."
    };
}

/// What `catalog_describe` says about an operation that needs approval.
pub(crate) fn describe_rule(operation: &OperationSpec) -> Option<&'static str> {
    Some(
        match (operation.human_approval?, operation.operation_id.as_str()) {
            (HumanApproval::Always, "deleteCurrentToken") => concat!(
                "Every call needs a named person's approval, because it deletes the token this \
             server uses and so disables the server: ",
                approval_flow!()
            ),
            (HumanApproval::Always, _) => {
                concat!(
                    "Every call needs a named person's approval: ",
                    approval_flow!()
                )
            }
            (HumanApproval::Conditional, "repoEdit") => concat!(
                "A call that makes the repository public (body.private false) needs a named \
             person's approval: ",
                approval_flow!()
            ),
            (HumanApproval::Conditional, "orgEdit") => concat!(
                "A call that makes the organization public (body.visibility public) needs a named \
             person's approval: ",
                approval_flow!()
            ),
            (HumanApproval::Conditional, "adminEditUser") => concat!(
                "A call that makes the user a site administrator (body.admin true) needs a named \
             person's approval: ",
                approval_flow!()
            ),
            (HumanApproval::Conditional, _) => {
                concat!(
                    "Some calls need a named person's approval: ",
                    approval_flow!()
                )
            }
        },
    )
}

impl GiteaMcp {
    /// Decide whether a validated lane call may be sent. `Ok(None)` means send
    /// it; `Ok(Some(result))` is the refusal to return instead. A gated call
    /// with a valid approved token uses the approval up here, before sending.
    pub(crate) fn lane_approval(
        &self,
        lane: lanes::Lane,
        operation: &'static OperationSpec,
        arguments: &Map<String, Value>,
        token: Option<&str>,
    ) -> Result<Option<CallToolResult>, McpError> {
        let reason = match operation.human_approval {
            None => None,
            Some(HumanApproval::Always) => Some(None),
            Some(HumanApproval::Conditional) => {
                conditional_reason(&operation.operation_id, arguments).map(Some)
            }
        };
        // Built only for a gated call, so an ordinary call never copies its
        // arguments here.
        let binding = || {
            json!({
                "operation_id": operation.operation_id,
                "arguments": arguments,
            })
        };
        let refusal = self.gate(lane.tool_name(), reason.is_some(), binding, token, || {
            let mut lines = vec![SummaryLine::new("Action", &operation.summary)];
            if operation.operation_id == "deleteCurrentToken" {
                lines.push(SummaryLine::new(
                    "Warning",
                    "This deletes the Gitea token this server uses. The server stops working \
                     until an operator gives it a new token.",
                ));
            }
            if let Some(Some(reason)) = reason {
                lines.push(SummaryLine::new("Why approval is needed", reason));
            }
            lines.push(SummaryLine::new(
                "Operation",
                format!(
                    "{} ({} {})",
                    operation.operation_id, operation.method, operation.path
                ),
            ));
            lines.push(self.requester_line());
            for (name, value) in arguments {
                argument_lines(name, value, &mut lines);
            }
            lines
        })?;
        // A refusal also says which operation it was for.
        Ok(refusal.map(|mut result| {
            result.meta = Some(lanes::identity_meta(operation, lane, result.meta.take()));
            result
        }))
    }

    /// Gate one `access_token_revoke` call. Every call needs approval.
    pub(crate) fn revoke_approval(
        &self,
        id: Option<i64>,
        name: Option<&str>,
        token: Option<&str>,
    ) -> Result<Option<CallToolResult>, McpError> {
        let binding = || json!({ "id": id, "name": name });
        self.gate(ACCESS_TOKEN_REVOKE_TOOL, true, binding, token, || {
            let mut lines = vec![
                SummaryLine::new(
                    "Action",
                    "Revoke one access token of the token-administration account",
                ),
                SummaryLine::new(
                    "Warning",
                    "Anything that uses this token stops working. If it is the token this \
                     server uses, the server stops working until an operator gives it a new \
                     token.",
                ),
                self.requester_line(),
            ];
            if let Some(id) = id {
                lines.push(SummaryLine::new("Token ID", id.to_string()));
            }
            if let Some(name) = name {
                lines.push(SummaryLine::new("Token name", name));
            }
            lines
        })
    }

    /// Gate one `repository_bootstrap` call. `needed` is true when the call
    /// could make an existing repository public; `arguments` are its
    /// arguments without the token, and are only read when `needed` is true.
    pub(crate) fn bootstrap_approval(
        &self,
        needed: bool,
        arguments: &Value,
        token: Option<&str>,
    ) -> Result<Option<CallToolResult>, McpError> {
        let binding = || arguments.clone();
        self.gate(crate::bootstrap::TOOL_NAME, needed, binding, token, || {
            let mut lines = vec![
                SummaryLine::new(
                    "Action",
                    "Set up a repository, adopting it if it already exists",
                ),
                SummaryLine::new(
                    "Why approval is needed",
                    "This can make an existing repository public (if_exists adopt with \
                     settings.private false).",
                ),
                self.requester_line(),
            ];
            for (name, value) in arguments.as_object().into_iter().flatten() {
                argument_lines(name, value, &mut lines);
            }
            lines
        })
    }

    /// The shared decision. The approval is bound to `tool`, `binding`, and
    /// the verified caller, so another caller cannot use it. Every refusal
    /// reports that nothing was sent.
    fn gate(
        &self,
        tool: &'static str,
        needed: bool,
        binding: impl FnOnce() -> Value,
        token: Option<&str>,
        summary: impl FnOnce() -> Vec<SummaryLine>,
    ) -> Result<Option<CallToolResult>, McpError> {
        Ok(self
            .decide_gate(tool, needed, binding, token, summary)?
            .map(|mut result| {
                let mut fields = result.meta.take().map(|meta| meta.0).unwrap_or_default();
                fields.insert(
                    OUTCOME_META.to_string(),
                    crate::outcome_data(gitea_api::CallOutcome::NotSent),
                );
                result.meta = Some(MetaObject(fields));
                result
            }))
    }

    fn decide_gate(
        &self,
        tool: &'static str,
        needed: bool,
        binding: impl FnOnce() -> Value,
        token: Option<&str>,
        summary: impl FnOnce() -> Vec<SummaryLine>,
    ) -> Result<Option<CallToolResult>, McpError> {
        if !needed {
            if token.is_some() {
                return Err(McpError::invalid_params(
                    "this call does not need human approval; call it without approval_token",
                    None,
                ));
            }
            return Ok(None);
        }
        let Some(approval) = self.approval.as_deref() else {
            return Ok(Some(approval_unavailable(tool)));
        };
        let binding = json!({
            "call": binding(),
            "caller": self.caller.as_ref().map(|caller| {
                json!({"issuer": caller.issuer(), "subject": caller.subject()})
            }),
        });
        Ok(match token {
            None => Some(approval.request(tool, &binding, summary())),
            Some(token) => approval
                .admit(tool, &binding, token)
                .err()
                .map(|refusal| *refusal),
        })
    }

    fn requester_line(&self) -> SummaryLine {
        SummaryLine::new(
            "Requested by",
            self.caller.as_ref().map_or_else(
                || "unverified caller holding the shared bearer".to_owned(),
                |caller| format!("{} at {}", caller.subject(), caller.issuer()),
            ),
        )
    }
}

/// Lines showing one argument. An object, and a list of objects, is shown
/// field by field, so each value is short enough to read; any other value is
/// shown as compact JSON.
fn argument_lines(label: &str, value: &Value, lines: &mut Vec<SummaryLine>) {
    field_lines(label, label, value, lines);
}

/// [`argument_lines`] for one field: `label` is its path as shown and `name`
/// its own key, which may itself contain dots.
fn field_lines(label: &str, name: &str, value: &Value, lines: &mut Vec<SummaryLine>) {
    if hidden(label, name, value) && !value.is_null() {
        let shown = match value {
            Value::String(text) => {
                format!("(hidden credential, {} characters)", text.chars().count())
            }
            _ => "(hidden credential)".to_owned(),
        };
        lines.push(SummaryLine::new(label, shown));
        return;
    }
    match value {
        Value::Object(fields) if !fields.is_empty() => {
            for (field, value) in fields {
                field_lines(&format!("{label}.{field}"), field, value, lines);
            }
        }
        Value::Array(items) if items.iter().any(Value::is_object) => {
            for (index, item) in items.iter().enumerate() {
                field_lines(&format!("{label}[{index}]"), name, item, lines);
            }
        }
        _ => lines.push(SummaryLine::new(label, value.to_string())),
    }
}

/// Whether the field `name` at `label` holds a credential: a field named like
/// one, a text field whose whole name looks like a credential by the rule used
/// to redact Gitea's error messages (such as a webhook's free-form `bot_token`
/// setting), or the value of a secret that `repository_bootstrap` stores. A
/// field named `data` is a credential only under `actions_secrets`, so Actions
/// variables stay visible.
fn hidden(label: &str, name: &str, value: &Value) -> bool {
    HIDDEN_ARGUMENTS.contains(&name)
        || (value.is_string() && name != "data" && gitea_api::is_sensitive_name(name))
        || (label.starts_with("actions_secrets[") && name == "data")
}

#[cfg(test)]
mod tests;
