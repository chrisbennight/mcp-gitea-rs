//! Create an access token for another, non-administrator Gitea account and
//! store it straight into repository Actions secrets.
//!
//! The server does not return, log, or retain the token value. Only a reply
//! from Gitea that does not confirm the creation is passed on and logged as it
//! came. This is what lets an automated caller give a workflow its own narrowly scoped
//! identity without the value passing through a model, a transcript, or a file
//! the caller has to upload.

use std::{borrow::Cow, collections::BTreeSet, sync::Arc};

use rmcp::model::{MetaObject, Tool, ToolAnnotations};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub const TOOL_NAME: &str = "access_token_to_secrets";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Arguments {
    pub(crate) username: String,
    pub(crate) name: String,
    pub(crate) scopes: Vec<String>,
    pub(crate) secrets: Vec<SecretTarget>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecretTarget {
    pub(crate) owner: String,
    pub(crate) repo: String,
    pub(crate) name: String,
}

impl Arguments {
    /// Checks that need no upstream call: scope policy, target bounds, and
    /// duplicate targets. Gitea's own token-input rules are checked by the
    /// client before it sends anything.
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if let Some(scope) = self.scopes.iter().find(|scope| !delegable_scope(scope)) {
            return Err(if scope == "all" {
                "the all scope cannot be given to another account"
            } else {
                "admin scopes cannot be given to another account"
            });
        }
        if self.secrets.is_empty() {
            return Err("secrets must name at least one repository secret");
        }
        // Gitea compares owners and repositories without regard to case and
        // stores secret names in upper case, so targets that differ only in
        // case are the same secret written twice.
        let mut seen = BTreeSet::new();
        for target in &self.secrets {
            if [&target.owner, &target.repo, &target.name]
                .into_iter()
                .any(|value| value.is_empty() || value.chars().count() > 255)
            {
                return Err("owner, repo, and name must contain 1 to 255 characters");
            }
            let key = (
                target.owner.to_lowercase(),
                target.repo.to_lowercase(),
                target.name.to_uppercase(),
            );
            if !seen.insert(key) {
                return Err("secrets must not name the same repository secret twice");
            }
        }
        Ok(())
    }
}

/// Whether a scope may be put on a token for another account: anything except
/// `all` and the `admin` domain. Those grant site administration, which this
/// tool exists to keep away from delegated tokens.
pub(crate) fn delegable_scope(scope: &str) -> bool {
    scope != "all" && !scope.ends_with(":admin")
}

/// How one delegated-token call ended, for its single audit event.
pub(crate) struct Audit {
    pub(crate) event: &'static str,
    pub(crate) token_id: Option<i64>,
    pub(crate) secrets_stored: usize,
    pub(crate) revocation: &'static str,
}

impl Default for Audit {
    /// A call that stops before any later stage records itself is a refusal
    /// of its arguments.
    fn default() -> Self {
        Self {
            event: "refused_arguments",
            token_id: None,
            secrets_stored: 0,
            revocation: "not_needed",
        }
    }
}

/// Whether an HTTP status proves the request was not carried out.
///
/// Gitea answers a request it will not perform with a 4xx status. Any other
/// failure status may come from a proxy that forwarded the request and lost
/// the reply, so the request may have run.
fn definitely_refused(status: u16) -> bool {
    (400..500).contains(&status)
}

/// Classify one secret write as `stored`, `refused`, or `unknown`, with the
/// HTTP status when one arrived and Gitea's reply or the reason for a failure.
pub(crate) fn write_outcome(
    result: Result<gitea_api::OperationResponse, gitea_api::ApiError>,
) -> (&'static str, Option<u16>, Option<String>) {
    let reason = match &result {
        Ok(response) => (!response.data.is_null()).then(|| response.data.to_string()),
        Err(error) => {
            crate::log_failure(error);
            Some(error.to_string())
        }
    };
    let (outcome, status) = classify_write(result);
    (outcome, status, reason)
}

fn classify_write(
    result: Result<gitea_api::OperationResponse, gitea_api::ApiError>,
) -> (&'static str, Option<u16>) {
    match result {
        // Gitea documents 201 for a new secret and 204 for a replaced one.
        // Any other success status does not confirm the write.
        Ok(response) if response.success && matches!(response.status, 201 | 204) => {
            ("stored", Some(response.status))
        }
        Ok(response) if definitely_refused(response.status) => ("refused", Some(response.status)),
        Ok(response) => ("unknown", Some(response.status)),
        Err(error) => match error.call_outcome() {
            gitea_api::CallOutcome::NotSent => ("refused", None),
            // The status confirms the write even when its reply is unusable.
            gitea_api::CallOutcome::Completed {
                status: status @ (201 | 204),
            } => ("stored", Some(status)),
            gitea_api::CallOutcome::Completed { status } => ("unknown", Some(status)),
            gitea_api::CallOutcome::Unknown => ("unknown", None),
        },
    }
}

/// Whether a failed token request may still have created the token: true
/// unless it was never sent or Gitea refused it with a 4xx status.
pub(crate) fn token_may_exist(error: &gitea_api::ApiError) -> bool {
    match error.call_outcome() {
        gitea_api::CallOutcome::NotSent => false,
        gitea_api::CallOutcome::Completed { status } => !definitely_refused(status),
        gitea_api::CallOutcome::Unknown => true,
    }
}

/// Classify the cleanup of an unused token: `revoked`, `failed` (it
/// definitely still exists), or `unknown`, with the reason for a failure.
pub(crate) fn revocation_outcome(
    result: Result<(), gitea_api::ApiError>,
) -> (&'static str, Option<String>) {
    match result {
        Ok(()) => ("revoked", None),
        // A 404 means the token is already gone, which is what revocation
        // was for.
        Err(error @ gitea_api::ApiError::Upstream { status: 404, .. }) => {
            ("revoked", Some(error.to_string()))
        }
        Err(error) => {
            crate::log_failure(&error);
            let outcome = if token_may_exist(&error) {
                "unknown"
            } else {
                "failed"
            };
            (outcome, Some(error.to_string()))
        }
    }
}

/// What happened to one requested secret.
#[derive(Serialize)]
pub(crate) struct SecretOutcome {
    pub(crate) owner: String,
    pub(crate) repo: String,
    pub(crate) name: String,
    /// `stored`, `refused` (Gitea refused it with a 4xx status, or the request
    /// was never sent), or `unknown` (any other failure: the secret may or may
    /// not have been written).
    pub(crate) outcome: &'static str,
    pub(crate) status: Option<u16>,
    /// Gitea's own reply, or what went wrong before one arrived.
    pub(crate) reason: Option<String>,
}

pub fn tool() -> Tool {
    let scope_names: Vec<String> = crate::token_scopes()
        .into_iter()
        .filter(|scope| delegable_scope(scope))
        .collect();
    let mut tool = Tool::new(
        Cow::Borrowed(TOOL_NAME),
        Cow::Borrowed(
            "Create a scoped access token for another Gitea account and store it directly as one or more repository Actions secrets. The target must not be a site administrator, prohibited from signing in, or inactive. The all and admin scopes are refused. The token value is not part of the result; if Gitea does not confirm the creation, its reply is returned as it came.",
        ),
        Arc::new(crate::json_object_schema(
            json!({
                "username": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 255,
                    "description": "Gitea login of the account the token is created for."
                },
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 255,
                    "pattern": "^(?![+-]?[0-9]+$).+$",
                    "description": "Token name, unique among that account's tokens."
                },
                "scopes": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 9,
                    "uniqueItems": true,
                    "items": {"type": "string", "enum": scope_names}
                },
                "secrets": {
                    "type": "array",
                    "minItems": 1,
                    "description": "Repository Actions secrets that receive the token.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "owner": {"type": "string", "minLength": 1, "maxLength": 255},
                            "repo": {"type": "string", "minLength": 1, "maxLength": 255},
                            "name": {"type": "string", "minLength": 1, "maxLength": 255}
                        },
                        "required": ["owner", "repo", "name"],
                        "additionalProperties": false
                    }
                }
            }),
            &["username", "name", "scopes", "secrets"],
        )),
    )
    .with_annotations(
        ToolAnnotations::new()
            .read_only(false)
            .destructive(true)
            .idempotent(false)
            .open_world(false),
    );
    tool.output_schema = Some(Arc::new(output_schema()));
    tool.meta = Some(MetaObject(Map::from_iter([
        (
            "org.cacahuate/operationId".to_owned(),
            Value::String("userCreateToken".to_owned()),
        ),
        (
            "org.cacahuate/risk".to_owned(),
            Value::String("destructive".to_owned()),
        ),
        ("org.cacahuate/administrative".to_owned(), Value::Bool(true)),
        (crate::SENSITIVE_RESULT_META.to_owned(), Value::Bool(false)),
    ])));
    tool
}

/// The report: what was created and what happened to each secret.
fn output_schema() -> Map<String, Value> {
    crate::displaceable_output_schema(
        json!({
            "username": {"type": "string"},
            "token": {
                "type": "object",
                "properties": {
                    "id": {"type": "integer"},
                    "name": {"type": "string"},
                    "scopes": {"type": "array", "items": {"type": "string"}}
                },
                "required": ["id", "name", "scopes"],
                "additionalProperties": false
            },
            "secrets": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "owner": {"type": "string"},
                        "repo": {"type": "string"},
                        "name": {"type": "string"},
                        "outcome": {"type": "string", "enum": ["stored", "refused", "unknown"]},
                        "status": {"type": ["integer", "null"]},
                        "reason": {"type": ["string", "null"], "description": "What Gitea replied, or why the write failed."}
                    },
                    "required": ["owner", "repo", "name", "outcome", "status", "reason"],
                    "additionalProperties": false
                }
            },
            "revocation": {
                "type": "string",
                "enum": ["not_needed", "revoked", "failed", "unknown"],
                "description": "Cleanup of a token no secret received: not_needed when any secret may hold it, otherwise revoked, failed (the token still exists), or unknown."
            },
            "revocation_reason": {"type": ["string", "null"], "description": "Why the cleanup failed, or that the token was already gone."}
        }),
        &[
            "username",
            "token",
            "secrets",
            "revocation",
            "revocation_reason",
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arguments(scopes: &[&str], secrets: &[(&str, &str, &str)]) -> Arguments {
        Arguments {
            username: "release-bot".to_owned(),
            name: "release".to_owned(),
            scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            secrets: secrets
                .iter()
                .map(|(owner, repo, name)| SecretTarget {
                    owner: (*owner).to_owned(),
                    repo: (*repo).to_owned(),
                    name: (*name).to_owned(),
                })
                .collect(),
        }
    }

    #[test]
    fn admin_and_all_scopes_are_refused() {
        let target = [("owner", "repo", "TOKEN")];
        assert!(arguments(&["write:repository"], &target).validate().is_ok());
        for scopes in [
            &["all"][..],
            &["write:admin"],
            &["read:admin"],
            &["write:repository", "write:admin"],
        ] {
            assert!(
                arguments(scopes, &target).validate().is_err(),
                "{scopes:?} must be refused"
            );
        }
    }

    #[test]
    fn the_published_scope_list_excludes_admin_and_all() {
        let tool = tool();
        let scopes = &tool.input_schema["properties"]["scopes"]["items"]["enum"];
        let scopes: Vec<&str> = scopes
            .as_array()
            .expect("scope enum")
            .iter()
            .map(|scope| scope.as_str().expect("scope name"))
            .collect();
        assert!(scopes.contains(&"write:repository"));
        assert!(!scopes.iter().any(|scope| !delegable_scope(scope)));
    }

    #[test]
    fn only_documented_success_statuses_confirm_a_secret_write() {
        let response = |status, success| {
            Ok(gitea_api::OperationResponse {
                operation_id: "updateRepoSecret".to_owned(),
                status,
                success,
                content_type: None,
                headers: Map::new(),
                pagination: None,
                data: Value::Null,
            })
        };
        assert_eq!(classify_write(response(201, true)), ("stored", Some(201)));
        assert_eq!(classify_write(response(204, true)), ("stored", Some(204)));
        assert_eq!(classify_write(response(202, true)), ("unknown", Some(202)));
        assert_eq!(classify_write(response(404, false)), ("refused", Some(404)));
        assert_eq!(classify_write(response(502, false)), ("unknown", Some(502)));
        let unusable = gitea_api::ApiError::UnusableResponse {
            cause: "expected value".to_owned(),
            reply: "stored".to_owned(),
        };
        assert_eq!(
            classify_write(Err(unusable.delivered_with(201))),
            ("stored", Some(201))
        );
    }

    #[test]
    fn a_refused_secret_write_reports_the_whole_error() {
        let error = json!({"message": "no access", "url": "https://gitea.example/swagger"});
        let (outcome, _, reason) = write_outcome(Ok(gitea_api::OperationResponse {
            operation_id: "updateRepoSecret".to_owned(),
            status: 403,
            success: false,
            content_type: None,
            headers: Map::new(),
            pagination: None,
            data: error.clone(),
        }));
        assert_eq!(outcome, "refused");
        assert_eq!(reason, Some(error.to_string()));
    }

    #[test]
    fn only_a_clear_refusal_rules_out_a_created_token() {
        let upstream = |status| gitea_api::ApiError::Upstream {
            status,
            message: String::new(),
        };
        assert!(!token_may_exist(&upstream(409)));
        assert!(token_may_exist(&upstream(502)));
        assert!(token_may_exist(
            &gitea_api::ApiError::ResponseTooLarge(1).delivered_with(201)
        ));
    }

    #[test]
    fn a_token_already_gone_counts_as_revoked() {
        let refusal = |status| {
            Err(gitea_api::ApiError::Upstream {
                status,
                message: String::new(),
            })
        };
        assert_eq!(revocation_outcome(Ok(())).0, "revoked");
        assert_eq!(revocation_outcome(refusal(404)).0, "revoked");
        assert_eq!(revocation_outcome(refusal(403)).0, "failed");
        assert_eq!(revocation_outcome(refusal(502)).0, "unknown");
    }

    #[test]
    fn secret_targets_are_present_and_distinct() {
        let scopes = ["write:repository"];
        assert!(arguments(&scopes, &[]).validate().is_err());
        let repos: Vec<String> = (0..50).map(|index| format!("r{index}")).collect();
        let many: Vec<(&str, &str, &str)> =
            repos.iter().map(|repo| ("o", repo.as_str(), "N")).collect();
        assert!(arguments(&scopes, &many).validate().is_ok());
        assert!(
            arguments(
                &scopes,
                &[("Owner", "Repo", "token"), ("owner", "repo", "TOKEN")]
            )
            .validate()
            .is_err(),
            "targets that differ only in case are one secret"
        );
        assert!(
            arguments(&scopes, &[("owner", "a", "TOKEN"), ("owner", "b", "TOKEN")])
                .validate()
                .is_ok()
        );
    }
}
