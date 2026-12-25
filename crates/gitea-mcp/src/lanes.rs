//! Execution lanes: five dispatch tools that execute any catalog operation by
//! its identity, one lane per risk class.
//!
//! A lane call names its operation explicitly and is validated against that
//! operation's generated closed schema — exactly the validation the flat tool
//! carries — so collapsing hundreds of names into five tools loses no
//! precision and hides nothing from policy: the executed operation's identity,
//! risk, and flags ride in the call result's metadata channel.
//!
//! Lane routing is an enforced invariant, not advice. An administrative
//! operation executes only through `api_admin`; everything else only through
//! the lane matching its generated risk class, except that a file change with
//! `force_push` set runs on `api_destroy`. A mismatch is refused as an
//! argument error naming the correct lane, never a silent redirect, so
//! neither a caller nor an audit line can launder a destructive call through
//! a read lane.
//!
//! The lanes are the only way to execute a catalog operation: the operation
//! name is not accepted as a tool of its own, so nothing can route around the
//! classification the lanes enforce.

use std::borrow::Cow;
use std::sync::Arc;

use gitea_api::catalog::{
    OperationRisk, OperationSpec, exposed_operation, exposed_operation_by_id, operation_catalog,
};
use rmcp::ErrorData as McpError;
use rmcp::model::{MetaObject, Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::SENSITIVE_RESULT_META;
use crate::discovery::{DESCRIBE_TOOL, MAX_NAME_CHARS, SEARCH_TOOL, exceeds_chars, nearest_names};
use crate::json_object_schema;

pub const READ_TOOL: &str = "api_read";
pub const MUTATE_TOOL: &str = "api_mutate";
pub const UPDATE_TOOL: &str = "api_update";
pub const DESTROY_TOOL: &str = "api_destroy";
pub const ADMIN_TOOL: &str = "api_admin";

/// The five lanes, in the order they are published.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Read,
    Mutate,
    Update,
    Destroy,
    Admin,
}

impl Lane {
    pub const fn tool_name(self) -> &'static str {
        match self {
            Lane::Read => READ_TOOL,
            Lane::Mutate => MUTATE_TOOL,
            Lane::Update => UPDATE_TOOL,
            Lane::Destroy => DESTROY_TOOL,
            Lane::Admin => ADMIN_TOOL,
        }
    }

    pub fn from_tool_name(name: &str) -> Option<Self> {
        match name {
            READ_TOOL => Some(Lane::Read),
            MUTATE_TOOL => Some(Lane::Mutate),
            UPDATE_TOOL => Some(Lane::Update),
            DESTROY_TOOL => Some(Lane::Destroy),
            ADMIN_TOOL => Some(Lane::Admin),
            _ => None,
        }
    }
}

/// The lane an operation belongs to. Administrative wins over risk, so every
/// operation has exactly one lane.
pub fn lane_of(operation: &OperationSpec) -> Lane {
    if operation.administrative {
        return Lane::Admin;
    }
    match operation.risk {
        OperationRisk::Read => Lane::Read,
        OperationRisk::Mutation => Lane::Mutate,
        OperationRisk::Update => Lane::Update,
        OperationRisk::Destructive => Lane::Destroy,
    }
}

/// The lane one call runs on. Gitea's file operations overwrite an existing new
/// branch when the body sets `force_push`, which can lose its commits, so such a
/// call of an update is destructive.
pub fn lane_of_call(operation: &OperationSpec, arguments: &Map<String, Value>) -> Lane {
    let forced = arguments
        .get("body")
        .and_then(|body| body.get("force_push"))
        == Some(&Value::Bool(true));
    match lane_of(operation) {
        Lane::Update if forced && force_push_rule(operation).is_some() => Lane::Destroy,
        lane => lane,
    }
}

/// What `catalog_describe` says about an update that `force_push` can move to
/// another lane.
pub fn force_push_rule(operation: &OperationSpec) -> Option<&'static str> {
    let offered = operation
        .input_schema
        .get("definitions")
        .and_then(Value::as_object)
        .is_some_and(|definitions| {
            definitions
                .values()
                .any(|definition| definition.pointer("/properties/force_push").is_some())
        });
    (offered && lane_of(operation) == Lane::Update).then_some(
        "With force_push true in the body this call can overwrite an existing branch, so it is \
         destructive and runs only on api_destroy.",
    )
}

/// The class one call reports: whatever runs on the destroy lane is destructive.
fn risk_on(operation: &OperationSpec, lane: Lane) -> OperationRisk {
    if lane == Lane::Destroy {
        OperationRisk::Destructive
    } else {
        operation.risk
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaneArguments {
    pub operation_id: String,
    #[serde(default)]
    pub arguments: Map<String, Value>,
    /// Sent back after a person approves a gated call. Published on every
    /// lane except the read lane, which routes no gated operation.
    pub approval_token: Option<String>,
}

/// Field names callers commonly send in place of a lane's published fields,
/// each paired with the field to use instead. These names are refused, and the
/// refusal names the published field.
pub const MISNAMED_FIELDS: &[(&str, &str)] = &[
    ("name", "operation_id"),
    ("operation", "operation_id"),
    ("tool", "operation_id"),
    ("args", "arguments"),
];

/// The refusal of a call made on a lane other than its own.
fn wrong_lane(operation: &OperationSpec, owner: Lane, called: Lane) -> McpError {
    let forced = if owner == lane_of(operation) {
        ""
    } else {
        " with force_push true"
    };
    McpError::invalid_params(
        format!(
            "{}{forced} belongs to {}, not {}; call it there",
            operation.tool_name,
            owner.tool_name(),
            called.tool_name()
        ),
        None,
    )
}

/// Resolve a lane call to its operation, enforcing routing.
///
/// # Errors
///
/// Returns invalid-params for an oversized or unknown identifier — the
/// unknown case carries the nearest registered identifiers — and for an
/// operation that belongs to a different lane, naming the lane it belongs to.
/// Messages name only registered identifiers, never the caller's text: an
/// identifier field can hold a misplaced credential, and a name that matched
/// is reported by its registered spelling.
pub fn resolve(lane: Lane, arguments: &LaneArguments) -> Result<&'static OperationSpec, McpError> {
    if exceeds_chars(&arguments.operation_id, MAX_NAME_CHARS) {
        return Err(McpError::invalid_params(
            format!("operation_id exceeds {MAX_NAME_CHARS} characters"),
            None,
        ));
    }
    let operation = exposed_operation(&arguments.operation_id)
        .or_else(|| exposed_operation_by_id(&arguments.operation_id));
    let Some(operation) = operation else {
        // A lane name is not an operation; self-referential "call it
        // directly" guidance would send the caller in a circle.
        if let Some(named) = Lane::from_tool_name(&arguments.operation_id) {
            return Err(McpError::invalid_params(
                format!(
                    "{} is a lane, not an operation; pass a catalog operation id",
                    named.tool_name()
                ),
                None,
            ));
        }
        // A hand-written tool is called directly in every mode; discovery
        // lists it beside the catalog operations, so a layered caller can
        // reasonably hand its name to a lane, and pointing home is the
        // actionable answer.
        let non_generated = crate::GiteaMcp::list_tools_payload();
        let operation_id_of = |tool: &Tool| {
            tool.meta
                .as_ref()
                .and_then(|meta| meta.0.get("org.cacahuate/operationId"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        if let Some(tool) = non_generated.tools.iter().find(|tool| {
            tool.name == arguments.operation_id
                || operation_id_of(tool).as_deref() == Some(arguments.operation_id.as_str())
        }) {
            // Name the registered spelling that matched: the tool's own name,
            // or the upstream operation id it serves.
            let message = if tool.name == arguments.operation_id {
                format!(
                    "{} is a hand-written tool, not a catalog operation; call it directly in \
                     any mode",
                    tool.name
                )
            } else {
                format!(
                    "{} is served by the hand-written tool {}, not a catalog operation; call \
                     it directly in any mode",
                    operation_id_of(tool).unwrap_or_default(),
                    tool.name
                )
            };
            return Err(McpError::invalid_params(message, None));
        }
        // A ledger-replaced operation is served by a hand-written tool, not
        // the catalog; pointing at the replacement is the actionable answer,
        // where a bare unknown would send the caller hunting.
        if let Some(entry) = operation_catalog()
            .compatibility_ledger
            .iter()
            .find(|entry| {
                entry.operation_id == arguments.operation_id
                    || entry.tool_name == arguments.operation_id
                    || entry.replacement.as_deref() == Some(arguments.operation_id.as_str())
            })
        {
            let replacement = entry
                .replacement
                .as_deref()
                .unwrap_or("a hand-written tool");
            return Err(McpError::invalid_params(
                format!(
                    "{} is served by the hand-written tool {replacement}; call it directly",
                    entry.operation_id
                ),
                None,
            ));
        }
        // Deprecated operations stay exact-name-only: suggesting one would
        // reintroduce the near-duplicate names their exclusion exists to
        // remove.
        let candidates: Vec<&str> = operation_catalog()
            .operations
            .iter()
            .filter(|operation| operation.exposed && !operation.deprecated.is_deprecated())
            .flat_map(|operation| {
                [
                    operation.tool_name.as_str(),
                    operation.operation_id.as_str(),
                ]
            })
            .collect();
        return Err(McpError::invalid_params(
            format!(
                "operation_id matches no catalog operation; nearest: {}",
                nearest_names(&arguments.operation_id, &candidates).join(", ")
            ),
            None,
        ));
    };
    let owner = lane_of_call(operation, &arguments.arguments);
    if owner != lane {
        return Err(wrong_lane(operation, owner, lane));
    }
    Ok(operation)
}

/// The resolved operation's identity, merged into a failed lane call's error
/// data so audit sees which operation may have run even when no result
/// exists to carry metadata.
pub fn identity_error_data(operation: &OperationSpec, lane: Lane, data: Option<Value>) -> Value {
    let mut fields = match data {
        Some(Value::Object(fields)) => fields,
        Some(other) => Map::from_iter([("detail".to_string(), other)]),
        None => Map::new(),
    };
    fields.insert(
        "operation_id".to_string(),
        Value::String(operation.operation_id.clone()),
    );
    fields.insert(
        "risk".to_string(),
        Value::String(risk_on(operation, lane).as_str().to_string()),
    );
    fields.insert(
        "administrative".to_string(),
        Value::Bool(operation.administrative),
    );
    Value::Object(fields)
}

/// The executed operation's identity, merged into a lane result's metadata so
/// audit and policy see the true operation behind the shared lane name.
pub fn identity_meta(
    operation: &OperationSpec,
    lane: Lane,
    meta: Option<MetaObject>,
) -> MetaObject {
    let mut fields = meta.map(|meta| meta.0).unwrap_or_default();
    fields.insert(
        "org.cacahuate/operationId".to_string(),
        Value::String(operation.operation_id.clone()),
    );
    fields.insert(
        "org.cacahuate/risk".to_string(),
        Value::String(risk_on(operation, lane).as_str().to_string()),
    );
    fields.insert(
        "org.cacahuate/administrative".to_string(),
        Value::Bool(operation.administrative),
    );
    MetaObject(fields)
}

pub fn tools() -> [Tool; 5] {
    [
        lane_tool(
            Lane::Read,
            "read-only catalog operation",
            &format!(
                "Read-only operations only; administrative reads run on {ADMIN_TOOL}. A call \
                 on the wrong API tool is refused naming the right one."
            ),
        ),
        lane_tool(
            Lane::Mutate,
            "non-destructive mutating catalog operation",
            "Mutates Gitea.",
        ),
        lane_tool(
            Lane::Update,
            "catalog operation that changes existing state or starts work",
            "Edits or switches existing Gitea state, commits to branches, or starts or repeats \
             work such as workflow runs; another ordinary call can put it back or redo it. A \
             file change with force_push true in its body runs on api_destroy instead. A pull \
             request branch update with style rebase rewrites the branch's commits.",
        ),
        lane_tool(
            Lane::Destroy,
            "destructive catalog operation",
            "Removes data or access, hands over ownership, exposes something private, or \
             otherwise cannot be put back with an ordinary call.",
        ),
        lane_tool(
            Lane::Admin,
            "instance-administration catalog operation, whatever its risk class,",
            "Administrative; may mutate or destroy instance state.",
        ),
    ]
}

/// One lane tool, its hints derived from the operations it actually routes so
/// a specification regeneration cannot leave them stale.
fn lane_tool(lane: Lane, operations: &str, effect: &str) -> Tool {
    let approval = if lane == Lane::Read {
        ""
    } else {
        " A few operations need a named person's approval first; their catalog_describe \
         guidance says when and how."
    };
    let description = format!(
        "Execute one {operations} by operation name or upstream operation id. Find \
         operations with {SEARCH_TOOL} and their exact argument schema with \
         {DESCRIBE_TOOL}; arguments are validated against that schema before anything \
         is sent. {effect}{approval}"
    );
    let members = || {
        operation_catalog()
            .operations
            .iter()
            .filter(move |operation| operation.exposed && lane_of(operation) == lane)
    };
    let open_world = members().any(|operation| operation.open_world.is_enabled());
    let sensitive_capable = members().any(|operation| operation.secret_result);
    let (read_only, destructive, idempotent, risk_name) = match lane {
        Lane::Read => (true, false, true, "read"),
        Lane::Mutate => (false, false, false, "mutation"),
        // The specification reserves a false destructive hint for tools that
        // only add, so changing existing state publishes true.
        Lane::Update => (false, true, false, "update"),
        // The admin lane shares the destroy lane's worst case: it routes
        // destructive administrative operations.
        Lane::Destroy | Lane::Admin => (false, true, false, "destructive"),
    };
    let mut properties = json!({
        "operation_id": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "operation name such as repository.get, or upstream \
                            operation id such as repoGet"
        },
        "arguments": {
            "type": "object",
            "description": format!(
                "the operation's arguments, exactly as {DESCRIBE_TOOL} publishes their schema"
            )
        }
    });
    if lane != Lane::Read {
        properties["approval_token"] = crate::approval_token_schema();
    }
    let mut tool = Tool::new(
        Cow::Borrowed(lane.tool_name()),
        Cow::Owned(description),
        Arc::new(json_object_schema(properties, &["operation_id"])),
    )
    .with_annotations(
        ToolAnnotations::new()
            .read_only(read_only)
            .destructive(destructive)
            .idempotent(idempotent)
            .open_world(open_world),
    );
    // A lane result IS a generated result — same executor, same envelope,
    // same displacement — so it advertises exactly the generated output
    // schema rather than a lane-local restatement that could drift from it.
    tool.output_schema = Some(Arc::new(crate::generated_output_schema()));
    // The metadata channel carries the lane's worst case; the per-call result
    // metadata carries the executed operation's exact identity and the
    // per-result sensitivity marker stays authoritative for handling.
    tool.meta = Some(MetaObject(Map::from_iter([
        (
            "org.cacahuate/risk".to_string(),
            Value::String(risk_name.to_string()),
        ),
        (
            "org.cacahuate/administrative".to_string(),
            Value::Bool(lane == Lane::Admin),
        ),
        (
            SENSITIVE_RESULT_META.to_string(),
            Value::Bool(sensitive_capable),
        ),
    ])));
    tool
}
