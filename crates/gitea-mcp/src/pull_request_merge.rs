//! `pull_request_merge`: merge one pull request at the head commit the caller
//! reviewed, with no way to skip or defer Gitea's checks.

use std::{borrow::Cow, sync::Arc};

use rmcp::model::{MetaObject, Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{IntegerRange, MAX_EXACT_JSON_INTEGER, lanes};

pub const TOOL_NAME: &str = "pull_request_merge";

/// The catalog operation this tool sends, so the request path, the response
/// bounds and the failure reports are those of the generic merge.
pub(super) const OPERATION_ID: &str = "repoMergePullRequest";

const INDEX_RANGE: IntegerRange = IntegerRange::new(1, MAX_EXACT_JSON_INTEGER);

/// A whole SHA-1 or SHA-256 commit id. Gitea compares it with the head as
/// text, in lower case, and skips the comparison when it is empty.
const COMMIT_ID_PATTERN: &str = "^(?:[0-9a-f]{40}|[0-9a-f]{64})$";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Arguments {
    owner: String,
    repo: String,
    index: i64,
    head_commit_id: String,
    style: String,
    title: Option<String>,
    message: Option<String>,
    /// Absent means false. Leaving it out of the request would let a
    /// repository default delete a branch the caller did not mention.
    #[serde(default)]
    delete_branch_after_merge: bool,
}

impl Arguments {
    /// What a successful reply reports. Gitea's own reply has no body.
    pub(super) fn merged(&self) -> Value {
        json!({
            "owner": self.owner,
            "repo": self.repo,
            "index": self.index,
            "head_commit_id": self.head_commit_id,
            "style": self.style,
        })
    }

    /// The arguments of the catalog merge operation. Only the fields named here
    /// are ever sent.
    pub(super) fn into_operation_arguments(self) -> Map<String, Value> {
        let mut body = Map::from_iter([
            ("do".to_owned(), Value::String(self.style)),
            (
                "head_commit_id".to_owned(),
                Value::String(self.head_commit_id),
            ),
            (
                "delete_branch_after_merge".to_owned(),
                Value::Bool(self.delete_branch_after_merge),
            ),
        ]);
        for (field, value) in [
            ("merge_title_field", self.title),
            ("merge_message_field", self.message),
        ] {
            if let Some(value) = value {
                body.insert(field.to_owned(), Value::String(value));
            }
        }
        Map::from_iter([
            ("owner".to_owned(), Value::String(self.owner)),
            ("repo".to_owned(), Value::String(self.repo)),
            ("index".to_owned(), Value::from(self.index)),
            ("body".to_owned(), Value::Object(body)),
        ])
    }
}

pub(crate) fn tool() -> Tool {
    let description = format!(
        "Merge a pull request into its base branch. This changes the base branch, and no \
         ordinary call undoes it. style selects merge, rebase, rebase-merge, squash or \
         fast-forward-only. head_commit_id must be the reviewed head commit of the pull \
         request: if the head has moved, Gitea refuses with HTTP 409 and nothing is merged. \
         Branch protection and required checks apply. The request is sent once and never \
         retried. The source branch is kept unless delete_branch_after_merge is true; Gitea \
         does not report whether deleting it succeeded. Forced, scheduled and manually \
         recorded merges are not offered here: use repository.merge_pull_request through {}.",
        lanes::DESTROY_TOOL
    );
    let mut tool = Tool::new(
        Cow::Borrowed(TOOL_NAME),
        Cow::Owned(description),
        Arc::new(
            json!({
                "type": "object",
                "properties": {
                    "owner": {"type": "string", "minLength": 1, "maxLength": 255},
                    "repo": {"type": "string", "minLength": 1, "maxLength": 255},
                    "index": INDEX_RANGE.schema("Pull request number."),
                    "head_commit_id": {
                        "type": "string",
                        "pattern": COMMIT_ID_PATTERN,
                        "description": "Full commit id of the reviewed pull request head, in \
                                        lower case: 40 hexadecimal characters, or 64 in a \
                                        SHA-256 repository."
                    },
                    "style": {
                        "type": "string",
                        "enum": ["merge", "rebase", "rebase-merge", "squash", "fast-forward-only"]
                    },
                    "title": {"type": "string", "description": "Title of the merge commit."},
                    "message": {"type": "string", "description": "Body of the merge commit."},
                    "delete_branch_after_merge": {
                        "type": "boolean",
                        "description": "Delete the source branch after the merge. Defaults to \
                                        false, whatever the repository's own default is."
                    }
                },
                "required": ["owner", "repo", "index", "head_commit_id", "style"],
                "additionalProperties": false
            })
            .as_object()
            .expect("pull request merge schema")
            .clone(),
        ),
    )
    .with_annotations(
        ToolAnnotations::new()
            .read_only(false)
            .destructive(true)
            .idempotent(false)
            .open_world(true),
    );
    tool.output_schema = Some(Arc::new(crate::generated_output_schema()));
    tool.meta = Some(MetaObject(Map::from_iter([
        (
            "org.cacahuate/operationId".to_owned(),
            Value::String(OPERATION_ID.to_owned()),
        ),
        (
            "org.cacahuate/risk".to_owned(),
            Value::String("destructive".to_owned()),
        ),
        (
            "org.cacahuate/administrative".to_owned(),
            Value::Bool(false),
        ),
        (crate::SENSITIVE_RESULT_META.to_owned(), Value::Bool(false)),
    ])));
    tool
}

#[cfg(test)]
mod tests;
