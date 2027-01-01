//! Catalog discovery tools: search over the registered surface, and a
//! description of one member of it.
//!
//! The catalog index resource hands a caller the whole operation catalog in
//! one read. These tools answer the narrower question — which operation does
//! X, and what exactly does it take — without the caller holding the index in
//! context. `catalog_search` filters and ranks the same rows the index
//! prints; `catalog_describe` expands one of them to its full contract. All
//! three describe the operation catalog itself, not the session's tool
//! listing: the operations are executed through the lanes rather than
//! published individually, so discovery is how a caller reaches one at all.
//! An operation the specification marks deprecated appears in no discovery
//! view, yet describe still answers for its exact name, because the operation
//! stays executable and a caller holding the name deserves its contract.
//!
//! Neither tool touches the upstream: both read the process-local registry, so
//! results are deterministic for a given build and carry no side effects.

use std::borrow::Cow;
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, OnceLock},
};

use gitea_api::catalog::{
    OperationSpec, ParameterLocation, exposed_operation, exposed_operation_by_id, operation_catalog,
};
use rmcp::ErrorData as McpError;
use rmcp::model::{MetaObject, Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{IndexEntry, SENSITIVE_RESULT_META, json_object_schema, required_arguments};

/// Normalized catalog text shared by searches, never session content.
pub(crate) struct SearchText {
    name: String,
    operation_id: String,
    summary: String,
    guidance: String,
    actions: bool,
}

impl SearchText {
    pub(crate) fn new(
        name: &str,
        operation_id: Option<&str>,
        summary: &str,
        guidance: Option<&str>,
        path: Option<&str>,
    ) -> Self {
        Self {
            name: name.to_lowercase(),
            operation_id: operation_id.unwrap_or_default().to_lowercase(),
            summary: summary.to_lowercase(),
            guidance: guidance.unwrap_or_default().to_lowercase(),
            // Hand-written tools have descriptions but no API path.
            actions: path.map_or_else(
                || summary.split_whitespace().any(|word| word == "Actions"),
                |path| path.split('/').any(|segment| segment == "actions"),
            ),
        }
    }

    fn verb_matches(&self, term: &str) -> bool {
        let prefix = match term {
            "read" | "show" => "get_",
            "remove" => "delete_",
            _ => return false,
        };
        self.name
            .split_once('.')
            .is_some_and(|(_, name)| name.starts_with(prefix))
    }
}

pub const SEARCH_TOOL: &str = "catalog_search";
pub const DESCRIBE_TOOL: &str = "catalog_describe";

/// Default page size when the caller does not choose.
const DEFAULT_SEARCH_LIMIT: usize = 25;

/// How many near-miss names an unknown `catalog_describe` argument reports.
const SUGGESTION_COUNT: usize = 3;

/// Character bounds on the free-text arguments, published as `maxLength` and
/// enforced before any normalization or matching. Every registered identifier
/// fits well inside them, so no legitimate call is refused — what they refuse
/// is a caller-sized string driving the lowercasing, substring, and
/// edit-distance work, which for the suggestion path is quadratic in the
/// input. The transport admits requests far larger than any identifier, so
/// the bound has to live here.
pub(crate) const MAX_NAME_CHARS: usize = 128;
const MAX_QUERY_CHARS: usize = 256;
const MAX_DOMAIN_CHARS: usize = 64;

/// Largest `limit` and `offset` for `catalog_search`. The catalog holds a few
/// hundred operations, so this leaves ample room while staying a small number.
const MAX_SEARCH_COUNT: i64 = 100_000;
const SEARCH_LIMIT_RANGE: crate::IntegerRange = crate::IntegerRange::new(1, MAX_SEARCH_COUNT);
const SEARCH_OFFSET_RANGE: crate::IntegerRange = crate::IntegerRange::new(0, MAX_SEARCH_COUNT);

/// Whether `value` exceeds `max` characters, without scanning an oversized
/// value: a UTF-8 character is at most four bytes, so the byte length alone
/// convicts anything past four times the bound.
pub(crate) fn exceeds_chars(value: &str, max: usize) -> bool {
    value.len() > max * 4 || value.chars().count() > max
}

pub fn tools() -> [Tool; 2] {
    [search_tool(), describe_tool()]
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchArguments {
    pub query: Option<String>,
    pub domain: Option<String>,
    pub risk: Option<String>,
    pub administrative: Option<bool>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescribeArguments {
    #[serde(rename = "operation_id")]
    pub name: String,
    pub detail: Option<DetailLevel>,
}

/// Field names callers commonly send in place of `catalog_describe`'s
/// `operation_id`. These names are refused, and the refusal names
/// `operation_id`.
pub const DESCRIBE_MISNAMED_FIELDS: &[(&str, &str)] = &[
    ("name", "operation_id"),
    ("operation", "operation_id"),
    ("tool", "operation_id"),
];

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DetailLevel {
    Summary,
    #[default]
    Full,
}

/// Filter and rank the index rows.
///
/// Every term must match. Exact names and operation IDs rank first, followed
/// by name matches, summaries and guidance. Ties break on name for stable pages.
///
/// A result with no matches at all names the available domains instead of
/// returning a bare empty list, because the caller's next move is a different
/// query and the domain list is the cheapest way to reorient. It also says the
/// operation may not exist in Gitea's REST API, so that a caller does not
/// improvise one through web-page routes, database edits or other tools. An
/// empty page past the end of a nonzero match set instead names the page math,
/// since the query itself succeeded.
///
/// # Errors
///
/// Returns invalid-params for a filter value outside its published set or a
/// page bound outside its published range.
pub fn search(arguments: &SearchArguments, entries: &[IndexEntry]) -> Result<Value, McpError> {
    let limit = validated_limit(arguments)?;
    let offset = arguments.offset.unwrap_or(0);
    let domains = domain_names(entries);
    let domain = match arguments.domain.as_deref() {
        Some(domain) => {
            let normalized = domain.to_lowercase();
            if !domains.contains(&normalized) {
                return Err(McpError::invalid_params(
                    format!(
                        "{domain:?} matches no known domain; domains: {}",
                        domains.join(", ")
                    ),
                    None,
                ));
            }
            Some(normalized)
        }
        None => None,
    };

    let query = arguments
        .query
        .as_deref()
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let terms: Vec<&str> = query.split_whitespace().collect();

    let mut matches: Vec<(u8, &IndexEntry)> = entries
        .iter()
        .filter_map(|entry| {
            if let Some(domain) = &domain
                && entry.domain != *domain
            {
                return None;
            }
            if let Some(risk) = arguments.risk.as_deref()
                && entry.risk != risk
            {
                return None;
            }
            if let Some(administrative) = arguments.administrative
                && entry.administrative != administrative
            {
                return None;
            }
            let rank = rank(&query, &terms, entry)?;
            Some((rank, entry))
        })
        .collect();
    matches.sort_by(|left, right| (left.0, &left.1.name).cmp(&(right.0, &right.1.name)));

    let total = matches.len();
    let page: Vec<Value> = matches
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(_, entry)| match_row(entry))
        .collect();

    let mut result = Map::from_iter([
        ("total".to_string(), json!(total)),
        ("offset".to_string(), json!(offset)),
        ("limit".to_string(), json!(limit)),
        ("matches".to_string(), Value::Array(page)),
    ]);
    if total == 0 {
        result.insert("domains".to_string(), json!(domains));
        result.insert(
            "hint".to_string(),
            json!(
                "no operation matched; use fewer or broader terms, drop filters, \
                 or read the catalog index resource. The operation may not exist in \
                 Gitea's REST API; if so, do not work around it with web-page routes, \
                 database edits or other tools, and tell the user it is unavailable"
            ),
        );
    } else if offset >= total {
        // Matches exist; the caller merely paged past them. The domain list
        // would be noise here — the useful reorientation is the page math.
        result.insert(
            "hint".to_string(),
            json!(format!(
                "offset {offset} is at or past the last match; {total} matched in total"
            )),
        );
    }
    Ok(Value::Object(result))
}

/// The page and filter arguments a search may proceed with: the page bound in
/// its published range, the risk value in its published set, and the free-text
/// arguments inside the character bounds — checked before any normalization or
/// matching touches them.
fn validated_limit(arguments: &SearchArguments) -> Result<usize, McpError> {
    let limit = arguments.limit.unwrap_or(DEFAULT_SEARCH_LIMIT);
    if limit == 0 {
        return Err(McpError::invalid_params("limit must be positive", None));
    }
    SEARCH_LIMIT_RANGE.reject_above_maximum("limit", Some(limit))?;
    SEARCH_OFFSET_RANGE.reject_above_maximum("offset", arguments.offset)?;
    if let Some(risk) = arguments.risk.as_deref()
        && !matches!(risk, "read" | "mutation" | "update" | "destructive")
    {
        return Err(McpError::invalid_params(
            format!("risk must be one of read, mutation, update, destructive, not {risk:?}"),
            None,
        ));
    }
    if arguments
        .query
        .as_deref()
        .is_some_and(|query| exceeds_chars(query, MAX_QUERY_CHARS))
    {
        return Err(McpError::invalid_params(
            format!("query exceeds {MAX_QUERY_CHARS} characters"),
            None,
        ));
    }
    if arguments
        .domain
        .as_deref()
        .is_some_and(|domain| exceeds_chars(domain, MAX_DOMAIN_CHARS))
    {
        return Err(McpError::invalid_params(
            format!("domain exceeds {MAX_DOMAIN_CHARS} characters"),
            None,
        ));
    }
    Ok(limit)
}

/// One search match, in the index row's vocabulary plus the operation id.
fn match_row(entry: &IndexEntry) -> Value {
    let mut row = Map::from_iter([
        ("name".to_string(), json!(entry.name)),
        (
            "execution_tool".to_string(),
            // Resolved by name: a hand-written tool can share an upstream
            // operation id with a catalog operation, but never its name, and
            // it is called directly.
            json!(
                exposed_operation(&entry.name).map_or(entry.name.as_str(), |operation| {
                    crate::lanes::lane_of(operation).tool_name()
                })
            ),
        ),
        ("risk".to_string(), json!(entry.risk)),
        ("domain".to_string(), json!(entry.domain)),
        ("administrative".to_string(), json!(entry.administrative)),
        ("sensitive_result".to_string(), json!(entry.sensitive)),
        ("required".to_string(), json!(entry.required)),
        ("summary".to_string(), json!(entry.summary)),
    ]);
    if let Some(operation_id) = &entry.operation_id {
        row.insert("operation_id".to_string(), json!(operation_id));
    }
    Value::Object(row)
}

/// Describe one catalog operation or published tool, by operation name, tool
/// name, or upstream operation id.
///
/// `full` returns the exact input schema the named tool validates against;
/// `summary` stops at the contract a caller needs to decide whether to load it.
/// An unknown name reports the nearest registered names, so a misremembered
/// identifier corrects itself in one round trip instead of a fresh search.
///
/// # Errors
///
/// Returns invalid-params for a name matching no registered tool or operation.
/// The message lists the nearest registered names.
pub fn describe(arguments: &DescribeArguments, registered: &[Tool]) -> Result<Value, McpError> {
    if exceeds_chars(&arguments.name, MAX_NAME_CHARS) {
        // Refused before any normalization or matching: the suggestion path is
        // quadratic in this string, and nothing registered is anywhere near
        // this long.
        return Err(McpError::invalid_params(
            format!("operation_id exceeds {MAX_NAME_CHARS} characters"),
            None,
        ));
    }
    let detail = arguments.detail.unwrap_or_default();
    let spec =
        exposed_operation(&arguments.name).or_else(|| exposed_operation_by_id(&arguments.name));
    if let Some(spec) = spec {
        return Ok(describe_generated(spec, detail));
    }
    // Hand-written replacements keep their upstream operation identity in the
    // published metadata channel, so an operation id whose generated entry is
    // unexposed still resolves to the tool that serves it.
    if let Some(tool) = registered.iter().find(|tool| {
        tool.name == arguments.name || meta_operation_id(tool) == Some(arguments.name.as_str())
    }) {
        return Ok(describe_hand_written(tool, detail));
    }
    // Suggestions span what describe can actually answer for: the published
    // tools and the catalog operations they execute. Drawing them from the
    // published list alone would offer eleven names for a mistyped operation.
    let mut candidates: Vec<&str> = registered.iter().map(|tool| tool.name.as_ref()).collect();
    candidates.extend(registered.iter().filter_map(meta_operation_id));
    candidates.extend(
        operation_catalog()
            .operations
            .iter()
            .filter(|operation| operation.exposed && !operation.deprecated.is_deprecated())
            .flat_map(|operation| {
                [
                    operation.tool_name.as_str(),
                    operation.operation_id.as_str(),
                ]
            }),
    );
    Err(McpError::invalid_params(
        format!(
            "{:?} matches no tool or operation; nearest: {}",
            arguments.name,
            nearest_names(&arguments.name, &candidates).join(", ")
        ),
        None,
    ))
}

/// The upstream operation id a registered tool publishes, when it has one.
fn meta_operation_id(tool: &Tool) -> Option<&str> {
    tool.meta
        .as_ref()
        .and_then(|meta| meta.0.get("org.cacahuate/operationId"))
        .and_then(Value::as_str)
}

/// A boolean from a registered tool's published metadata channel; absent means
/// the tool has nothing to declare, which reads as false.
fn meta_bool(tool: &Tool, key: &str) -> bool {
    tool.meta
        .as_ref()
        .and_then(|meta| meta.0.get(key))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn describe_generated(spec: &OperationSpec, detail: DetailLevel) -> Value {
    type Descriptions = OnceLock<(Value, Value)>;
    static CACHE: LazyLock<HashMap<&str, Descriptions>> = LazyLock::new(|| {
        operation_catalog()
            .operations
            .iter()
            .map(|operation| (operation.operation_id.as_str(), OnceLock::new()))
            .collect()
    });
    let (summary, full) = CACHE[spec.operation_id.as_str()].get_or_init(|| {
        (
            build_description(spec, DetailLevel::Summary),
            build_description(spec, DetailLevel::Full),
        )
    });
    match detail {
        DetailLevel::Summary => summary.clone(),
        DetailLevel::Full => full.clone(),
    }
}

fn build_description(spec: &OperationSpec, detail: DetailLevel) -> Value {
    let mut result = Map::from_iter([
        ("name".to_string(), json!(spec.tool_name)),
        (
            "execution_tool".to_string(),
            json!(crate::lanes::lane_of(spec).tool_name()),
        ),
        ("operation_id".to_string(), json!(spec.operation_id)),
        ("risk".to_string(), json!(spec.risk.as_str())),
        (
            "domain".to_string(),
            json!(
                spec.tool_name
                    .split_once('.')
                    .map_or("server", |(domain, _)| domain)
            ),
        ),
        ("administrative".to_string(), json!(spec.administrative)),
        ("sensitive_result".to_string(), json!(spec.secret_result)),
        ("summary".to_string(), json!(spec.summary)),
        (
            "parameters".to_string(),
            Value::Array(
                spec.parameters
                    .iter()
                    .map(|parameter| {
                        json!({
                            "name": parameter.name,
                            "location": location_name(parameter.location),
                            "required": parameter.required,
                        })
                    })
                    .collect(),
            ),
        ),
    ]);
    let guidance: Vec<&str> = spec
        .agent_guidance
        .as_deref()
        .into_iter()
        .chain(crate::lanes::force_push_rule(spec))
        .chain(crate::approval::gate::describe_rule(spec))
        .collect();
    if !guidance.is_empty() {
        result.insert("guidance".to_string(), json!(guidance.join(" ")));
    }
    if detail == DetailLevel::Full {
        result.insert(
            "input_schema".to_string(),
            Value::Object(spec.input_schema.clone()),
        );
        if !spec.response_headers.is_empty() {
            result.insert("response_headers".to_string(), json!(spec.response_headers));
        }
    }
    Value::Object(result)
}

fn describe_hand_written(tool: &Tool, detail: DetailLevel) -> Value {
    let annotations = tool.annotations.as_ref();
    let hinted = if annotations.and_then(|a| a.destructive_hint) == Some(true) {
        "destructive"
    } else if annotations.and_then(|a| a.read_only_hint) == Some(true) {
        "read"
    } else {
        "mutation"
    };
    // A class stated in the tool's metadata wins: the hints cannot tell an
    // update from a destructive change.
    let risk = tool
        .meta
        .as_ref()
        .and_then(|meta| meta.0.get("org.cacahuate/risk"))
        .and_then(Value::as_str)
        .unwrap_or(hinted);
    let mut result = Map::from_iter([
        ("name".to_string(), json!(tool.name)),
        ("execution_tool".to_string(), json!(tool.name)),
        ("risk".to_string(), json!(risk)),
        (
            "domain".to_string(),
            json!(crate::hand_written_domain(&tool.name)),
        ),
        (
            "administrative".to_string(),
            json!(meta_bool(tool, "org.cacahuate/administrative")),
        ),
        (
            "sensitive_result".to_string(),
            json!(meta_bool(tool, SENSITIVE_RESULT_META)),
        ),
        (
            "summary".to_string(),
            json!(tool.description.as_deref().unwrap_or_default()),
        ),
        (
            "required".to_string(),
            json!(required_arguments(&tool.input_schema)),
        ),
    ]);
    if let Some(operation_id) = meta_operation_id(tool) {
        result.insert("operation_id".to_string(), json!(operation_id));
    }
    if detail == DetailLevel::Full {
        result.insert(
            "input_schema".to_string(),
            Value::Object(tool.input_schema.as_ref().clone()),
        );
    }
    Value::Object(result)
}

const GUIDANCE_ONLY: u8 = 4;

/// Rank a filtered row against the query, or reject it.
fn rank(query: &str, terms: &[&str], entry: &IndexEntry) -> Option<u8> {
    if terms.is_empty() {
        return Some(3);
    }
    let text = &entry.search;
    if text.name == query || text.operation_id == query {
        return Some(0);
    }
    // “Run workflow” asks to dispatch one. “Workflow run” names a resource.
    let actions_alias = |word: &str| matches!(word, "ci" | "actions");
    if text.operation_id == "actionsdispatchworkflow"
        && terms
            .iter()
            .copied()
            .filter(|word| !actions_alias(word))
            .eq(["run", "workflow"])
    {
        return Some(1);
    }
    let mut rank = 2;
    for term in terms {
        match *term {
            "ci" | "actions" if text.actions => continue,
            "pr" | "prs"
                if text.name.contains("pull_request") || text.summary.contains("pull request") =>
            {
                continue;
            }
            "actions"
                if text
                    .guidance
                    .split(|c: char| !c.is_alphanumeric())
                    .any(|word| word == "actions") =>
            {
                rank = GUIDANCE_ONLY;
                continue;
            }
            "pr" | "prs" if text.guidance.contains("pull request") => {
                rank = GUIDANCE_ONLY;
                continue;
            }
            "ci" | "actions" | "pr" | "prs" => return None,
            _ => {}
        }
        if !(text.name.contains(term)
            || text.operation_id.contains(term)
            || entry.domain.contains(term)
            || (terms.len() > 1 && text.verb_matches(term)))
        {
            if text.summary.contains(term) {
                rank = rank.max(3);
            } else if text.guidance.contains(term) {
                // A log or cancellation lookup should not suggest deleting a
                // run or disabling a workflow because the guidance mentions it.
                if matches!(*term, "cancel" | "log" | "logs")
                    && entry.risk != "read"
                    && terms.iter().any(|word| actions_alias(word))
                    && !terms
                        .iter()
                        .any(|word| matches!(*word, "delete" | "remove" | "disable"))
                {
                    return None;
                }
                rank = GUIDANCE_ONLY;
            } else {
                return None;
            }
        }
    }
    if rank == GUIDANCE_ONLY {
        return Some(rank);
    }
    // Prefer an operation on the requested object. For example, "read
    // file" should find get_raw_file ahead of get_pull_request_files.
    if let [verb, object] = terms
        && text.verb_matches(verb)
        && text.name.ends_with(object)
    {
        return Some(1);
    }
    if text.name.contains(query) && !matches!(query, "ci" | "actions" | "pr" | "prs") {
        return Some(1);
    }
    Some(rank)
}

fn domain_names(entries: &[IndexEntry]) -> Vec<String> {
    let mut domains: Vec<String> = entries.iter().map(|entry| entry.domain.clone()).collect();
    domains.sort();
    domains.dedup();
    domains
}

fn location_name(location: ParameterLocation) -> &'static str {
    match location {
        ParameterLocation::Path => "path",
        ParameterLocation::Query => "query",
        ParameterLocation::Header => "header",
        ParameterLocation::Body => "body",
        ParameterLocation::FormData => "formData",
    }
}

/// The closest registered names to a miss, nearest first, ties alphabetical.
pub(crate) fn nearest_names(name: &str, candidates: &[&str]) -> Vec<String> {
    let mut scored: Vec<(usize, &str)> = candidates
        .iter()
        .map(|candidate| {
            (
                edit_distance(&name.to_lowercase(), &candidate.to_lowercase()),
                *candidate,
            )
        })
        .collect();
    scored.sort_by(|left, right| (left.0, left.1).cmp(&(right.0, right.1)));
    // A hand-written tool can publish the operation id of a catalog operation,
    // so one name can be offered twice.
    scored.dedup();
    scored
        .into_iter()
        .take(SUGGESTION_COUNT)
        .map(|(_, candidate)| candidate.to_string())
        .collect()
}

/// Levenshtein distance over characters. Names are short and the candidate set
/// is the registry, so the quadratic table stays trivially small.
fn edit_distance(left: &str, right: &str) -> usize {
    let left: Vec<char> = left.chars().collect();
    let right: Vec<char> = right.chars().collect();
    let mut previous: Vec<usize> = (0..=right.len()).collect();
    let mut current = vec![0; right.len() + 1];
    for (row, left_char) in left.iter().enumerate() {
        current[0] = row + 1;
        for (column, right_char) in right.iter().enumerate() {
            let substitution = previous[column] + usize::from(left_char != right_char);
            current[column + 1] = substitution
                .min(previous[column + 1] + 1)
                .min(current[column] + 1);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[right.len()]
}

/// The exact-risk channel for a discovery tool: read risk, not
/// administrative, no sensitive result, and no upstream operation id to name.
/// Published even though every value is the quiet default, so a caller that
/// classifies the surface through this channel sees one uniform vocabulary
/// instead of a gap on exactly these tools.
fn discovery_meta() -> MetaObject {
    MetaObject(Map::from_iter([
        (
            "org.cacahuate/risk".to_string(),
            Value::String("read".to_string()),
        ),
        (
            "org.cacahuate/administrative".to_string(),
            Value::Bool(false),
        ),
        (SENSITIVE_RESULT_META.to_string(), Value::Bool(false)),
    ]))
}

fn search_tool() -> Tool {
    let mut tool = Tool::new(
        Cow::Borrowed(SEARCH_TOOL),
        Cow::Owned(format!(
            "Search the catalog of Gitea operations, and of this server's tools other than \
             the five API tools that run those operations, by keyword, domain, risk, or \
             administrative flag. Every query term must match; results are \
             index rows giving each entry's name, the execution_tool that runs it, its risk, \
             and its required arguments. CI and PR aliases are supported. Follow up with \
             {DESCRIBE_TOOL} for one entry's schema. Read-only, local to the server."
        )),
        Arc::new(json_object_schema(
            json!({
                "query": {
                    "type": "string",
                    "maxLength": MAX_QUERY_CHARS,
                    "description": "whitespace-separated terms matched against name, \
                                    operation id, domain, summary, and guidance. CI means Actions. Actions also finds related settings. PR means pull request."
                },
                "domain": {
                    "type": "string",
                    "maxLength": MAX_DOMAIN_CHARS,
                    "description": "exact domain, as in the index"
                },
                "risk": {"type": "string", "enum": ["read", "mutation", "update", "destructive"]},
                "administrative": {"type": "boolean"},
                "limit": SEARCH_LIMIT_RANGE.schema("Matches per page."),
                "offset": SEARCH_OFFSET_RANGE.schema("Matches to skip before this page.")
            }),
            &[],
        )),
    )
    .with_annotations(
        ToolAnnotations::new()
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(false),
    );
    tool.output_schema = Some(Arc::new(crate::displaceable_output_schema(
        json!({
            "total": {"type": "integer"},
            "offset": {"type": "integer"},
            "limit": {"type": "integer"},
            "matches": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "execution_tool": {"type": "string"},
                        "operation_id": {"type": "string"},
                        "risk": {"type": "string"},
                        "domain": {"type": "string"},
                        "administrative": {"type": "boolean"},
                        "sensitive_result": {"type": "boolean"},
                        "required": {"type": "string"},
                        "summary": {"type": "string"}
                    },
                    "required": [
                        "name", "execution_tool", "risk", "domain", "administrative", "sensitive_result",
                        "required", "summary"
                    ],
                    "additionalProperties": false
                }
            },
            "domains": {"type": "array", "items": {"type": "string"}},
            "hint": {"type": "string"}
        }),
        &["total", "offset", "limit", "matches"],
    )));
    tool.meta = Some(discovery_meta());
    tool
}

fn describe_tool() -> Tool {
    let mut tool = Tool::new(
        Cow::Borrowed(DESCRIBE_TOOL),
        Cow::Borrowed(
            "Describe one catalog operation by operation name or upstream operation id, or \
             one of this server's tools by tool name. Deprecated operations, which no listing \
             carries, remain callable by exact name and can be described. Detail `summary` \
             gives the contract without the schema; `full` (the default) includes the exact \
             input schema the named operation or tool validates against. An unknown name returns the nearest registered names. \
             Read-only, local to the server.",
        ),
        Arc::new(json_object_schema(
            json!({
                "operation_id": {
                    "type": "string",
                    "maxLength": MAX_NAME_CHARS,
                    "description": format!(
                        "operation name such as repository.get, upstream operation id such as \
                         repoGet, or tool name such as {}",
                        crate::ACCESS_TOKEN_CREATE_TOOL
                    )
                },
                "detail": {"type": "string", "enum": ["summary", "full"]}
            }),
            &["operation_id"],
        )),
    )
    .with_annotations(
        ToolAnnotations::new()
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(false),
    );
    tool.output_schema = Some(Arc::new(crate::displaceable_output_schema(
        json!({
            "name": {"type": "string"},
            "execution_tool": {"type": "string"},
            "operation_id": {"type": "string"},
            "risk": {"type": "string"},
            "domain": {"type": "string"},
            "administrative": {"type": "boolean"},
            "sensitive_result": {"type": "boolean"},
            "summary": {"type": "string"},
            "guidance": {"type": "string"},
            "required": {"type": "string"},
            "parameters": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "location": {"type": "string"},
                        "required": {"type": "boolean"}
                    },
                    "required": ["name", "location", "required"],
                    "additionalProperties": false
                }
            },
            "input_schema": {"type": "object"},
            "response_headers": {"type": "array", "items": {"type": "string"}}
        }),
        &["name", "execution_tool", "risk", "domain"],
    )));
    tool.meta = Some(discovery_meta());
    tool
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index_entries;

    #[test]
    fn discovery_preserves_the_published_complete_bootstrap_schema() {
        let tools = crate::GiteaMcp::list_tools_payload().tools;
        let full = describe(
            &DescribeArguments {
                name: "repository_bootstrap".into(),
                detail: None,
            },
            &tools,
        )
        .unwrap();
        assert!(full["input_schema"]["properties"]["branch_protections"].is_object());
        let published = tools
            .iter()
            .find(|tool| tool.name == "repository_bootstrap")
            .unwrap();
        assert_eq!(
            full["input_schema"],
            Value::Object((*published.input_schema).clone())
        );
    }

    #[test]
    fn search_aliases_find_intended_operations_without_substring_noise() {
        let ci = search_value(&SearchArguments {
            query: Some("CI logs".into()),
            ..SearchArguments::default()
        });
        assert!(
            matches(&ci)
                .iter()
                .any(|row| row["operation_id"] == "downloadActionsRunJobLogs")
        );
        assert!(
            matches(&ci)
                .iter()
                .all(|row| row["execution_tool"] == "api_read")
        );
        let prs = search_value(&SearchArguments {
            query: Some("PR".into()),
            limit: Some(100),
            ..SearchArguments::default()
        });
        assert!(!matches(&prs).is_empty());
        for row in matches(&prs) {
            // The alias also matches the curated guidance, which the row does
            // not carry, so look it up for operations.
            let guidance = row["operation_id"]
                .as_str()
                .and_then(gitea_api::catalog::exposed_operation_by_id)
                .and_then(|spec| spec.agent_guidance.as_deref())
                .unwrap_or_default();
            assert!(
                row["summary"]
                    .as_str()
                    .unwrap()
                    .to_lowercase()
                    .contains("pull request")
                    || row["name"].as_str().unwrap().contains("pull_request")
                    || guidance.to_lowercase().contains("pull request")
            );
        }
        // Runs are matched to a pull request by a field on each run, so a PR
        // search must lead to the run list.
        let pr_runs = search_value(&SearchArguments {
            query: Some("PR runs".into()),
            ..SearchArguments::default()
        });
        assert!(
            matches(&pr_runs)
                .iter()
                .any(|row| row["operation_id"] == "getWorkflowRuns")
        );
    }

    #[test]
    fn every_discovery_route_names_a_published_callable_tool() {
        let tools = crate::GiteaMcp::list_tools_payload().tools;
        for entry in index_entries() {
            let row = match_row(entry);
            let execution = row["execution_tool"].as_str().unwrap();
            assert!(tools.iter().any(|tool| tool.name == execution));
            // Catalog rows run on their API tool; hand-written rows run on
            // themselves even when they share an upstream operation id.
            if let Some(operation) = exposed_operation(&entry.name) {
                assert_eq!(execution, crate::lanes::lane_of(operation).tool_name());
                let described = describe(
                    &DescribeArguments {
                        name: operation.operation_id.clone(),
                        detail: None,
                    },
                    &tools,
                )
                .unwrap();
                assert_eq!(described["execution_tool"], execution);
                assert_eq!(described["operation_id"], operation.operation_id);
            }
        }
    }

    fn search_value(arguments: &SearchArguments) -> Value {
        search(arguments, index_entries()).expect("valid search")
    }

    fn matches(value: &Value) -> &Vec<Value> {
        value["matches"].as_array().expect("matches array")
    }

    #[test]
    fn common_queries_find_the_intended_operation_on_the_first_three_rows() {
        for (query, expected) in [
            ("cancel CI", "cancelWorkflowRun"),
            ("force cancel CI", "forceCancelWorkflowRun"),
            ("rerun CI", "rerunWorkflowRun"),
            ("CI logs", "downloadActionsRunJobLogs"),
            ("Actions run logs", "getWorkflowRunLogs"),
            ("actions settings", "repoEdit"),
            ("actions team", "orgCreateTeam"),
            ("actions runs branch", "getWorkflowRuns"),
            ("actions runners online", "getUserRunners"),
            ("actions workflow event", "getWorkflowRuns"),
            ("CI workflow event", "getWorkflowRuns"),
            ("CI run workflow", "ActionsDispatchWorkflow"),
            ("run CI workflow", "ActionsDispatchWorkflow"),
            ("CI delete logs", "deleteActionRun"),
            ("show PR", "repoGetPullRequest"),
            ("read file", "repoGetRawFile"),
            ("remove branch", "repoDeleteBranch"),
        ] {
            let value = search_value(&SearchArguments {
                query: Some(query.into()),
                limit: Some(3),
                ..SearchArguments::default()
            });
            assert!(
                matches(&value)
                    .iter()
                    .any(|row| row["operation_id"] == expected),
                "{query} should find {expected}: {value}"
            );
        }
    }

    #[test]
    fn actions_search_distinguishes_cancellation_from_disabling_and_reactions() {
        let page = search_value(&SearchArguments {
            query: Some("Actions".into()),
            domain: Some("organization".into()),
            limit: Some(3),
            ..SearchArguments::default()
        });
        assert!(
            matches(&page)
                .iter()
                .all(|row| row["operation_id"] != "orgCreateTeam")
        );
        for alias in ["CI", "Actions"] {
            let all = search_value(&SearchArguments {
                query: Some(alias.into()),
                limit: Some(1000),
                ..SearchArguments::default()
            });
            assert!(
                matches(&all)
                    .iter()
                    .all(|row| !row["name"].as_str().unwrap().contains("reactions"))
            );
            let cancel = search_value(&SearchArguments {
                query: Some(format!("cancel {alias}")),
                ..SearchArguments::default()
            });
            assert_eq!(matches(&cancel)[0]["operation_id"], "cancelWorkflowRun");
            assert_eq!(
                matches(&cancel)[1]["operation_id"],
                "forceCancelWorkflowRun"
            );
        }
        for query in [
            "cancel CI",
            "cancel CI workflow",
            "cancel Actions",
            "CI log",
        ] {
            let cancel = search_value(&SearchArguments {
                query: Some(query.into()),
                ..SearchArguments::default()
            });
            if query == "CI log" {
                assert_eq!(matches(&cancel)[0]["execution_tool"], "api_read");
            } else {
                assert_eq!(matches(&cancel)[0]["operation_id"], "cancelWorkflowRun");
            }
            assert!(
                matches(&cancel)
                    .iter()
                    .all(|row| row["operation_id"] != "ActionsDisableWorkflow"
                        && row["operation_id"] != "deleteActionRun")
            );
        }
    }

    #[test]
    fn exact_tool_name_ranks_first() {
        let value = search_value(&SearchArguments {
            query: Some("repository.get".to_string()),
            ..SearchArguments::default()
        });
        assert_eq!(matches(&value)[0]["name"], json!("repository.get"));
    }

    #[test]
    fn exact_operation_id_ranks_its_tool_first() {
        let value = search_value(&SearchArguments {
            query: Some("repoGet".to_string()),
            ..SearchArguments::default()
        });
        assert_eq!(matches(&value)[0]["name"], json!("repository.get"));
        assert_eq!(matches(&value)[0]["operation_id"], json!("repoGet"));
    }

    #[test]
    fn every_term_must_match_somewhere() {
        let broad = search_value(&SearchArguments {
            query: Some("merge".to_string()),
            ..SearchArguments::default()
        });
        let narrow = search_value(&SearchArguments {
            query: Some("merge pull".to_string()),
            ..SearchArguments::default()
        });
        assert!(narrow["total"].as_u64() <= broad["total"].as_u64());
        assert!(
            matches(&narrow)
                .iter()
                .any(|row| row["name"] == json!("repository.merge_pull_request"))
        );
    }

    #[test]
    fn filters_constrain_domain_and_risk() {
        let value = search_value(&SearchArguments {
            domain: Some("issue".to_string()),
            risk: Some("destructive".to_string()),
            limit: Some(100),
            ..SearchArguments::default()
        });
        assert!(value["total"].as_u64().expect("total") > 0);
        for row in matches(&value) {
            assert_eq!(row["domain"], json!("issue"));
            assert_eq!(row["risk"], json!("destructive"));
        }
    }

    #[test]
    fn the_update_class_is_searchable_and_described() {
        let value = search_value(&SearchArguments {
            risk: Some("update".to_string()),
            administrative: Some(false),
            limit: Some(1000),
            ..SearchArguments::default()
        });
        assert!(value["total"].as_u64().expect("total") > 0);
        for row in matches(&value) {
            assert_eq!(row["risk"], json!("update"));
            assert_eq!(row["execution_tool"], json!(crate::lanes::UPDATE_TOOL));
        }

        let described = describe(
            &DescribeArguments {
                name: "issueEditIssue".to_string(),
                detail: Some(DetailLevel::Summary),
            },
            &[],
        )
        .expect("describe");
        assert_eq!(described["risk"], json!("update"));
        assert_eq!(
            described["execution_tool"],
            json!(crate::lanes::UPDATE_TOOL)
        );
    }

    #[test]
    fn every_published_tool_is_described_with_the_class_it_states() {
        let tools = crate::GiteaMcp::list_tools_payload().tools;
        for tool in &tools {
            let Some(stated) = tool
                .meta
                .as_ref()
                .and_then(|meta| meta.0.get("org.cacahuate/risk"))
            else {
                continue;
            };
            let described = describe(
                &DescribeArguments {
                    name: tool.name.to_string(),
                    detail: Some(DetailLevel::Summary),
                },
                &tools,
            )
            .expect("describe");
            assert_eq!(&described["risk"], stated, "{}", tool.name);
        }
        let update = describe(
            &DescribeArguments {
                name: crate::lanes::UPDATE_TOOL.to_string(),
                detail: None,
            },
            &tools,
        )
        .expect("describe");
        assert_eq!(update["risk"], json!("update"));
    }

    #[test]
    fn administrative_filter_selects_admin_operations() {
        let value = search_value(&SearchArguments {
            administrative: Some(true),
            limit: Some(100),
            ..SearchArguments::default()
        });
        assert!(value["total"].as_u64().expect("total") > 0);
        for row in matches(&value) {
            assert_eq!(row["administrative"], json!(true));
        }
    }

    #[test]
    fn empty_result_names_domains_and_a_next_step() {
        let value = search_value(&SearchArguments {
            query: Some("nothing-matches-this-term".to_string()),
            ..SearchArguments::default()
        });
        assert_eq!(value["total"], json!(0));
        assert!(
            value["domains"]
                .as_array()
                .expect("domains")
                .contains(&json!("repository"))
        );
        let hint = value["hint"].as_str().expect("hint");
        assert!(hint.contains("broader"));
        // An empty result must not read as an invitation to improvise.
        assert!(hint.contains("may not exist in Gitea's REST API"));
        for workaround in ["web-page routes", "database edits", "other tools"] {
            assert!(hint.contains(workaround), "hint omits {workaround}");
        }
    }

    #[test]
    fn limits_outside_the_published_range_are_rejected_and_others_honored() {
        let entries = index_entries();
        let error = search(
            &SearchArguments {
                limit: Some(0),
                ..SearchArguments::default()
            },
            entries,
        )
        .expect_err("zero limit");
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        for limit in [1000, usize::try_from(MAX_SEARCH_COUNT).unwrap()] {
            let value = search(
                &SearchArguments {
                    limit: Some(limit),
                    ..SearchArguments::default()
                },
                entries,
            )
            .unwrap();
            assert_eq!(value["matches"].as_array().unwrap().len(), entries.len());
        }
        for limit in [usize::try_from(MAX_SEARCH_COUNT).unwrap() + 1, usize::MAX] {
            let error = search(
                &SearchArguments {
                    limit: Some(limit),
                    ..SearchArguments::default()
                },
                entries,
            )
            .expect_err("limit above the published maximum");
            assert_eq!(
                error.message,
                format!(
                    "arguments do not match the tool schema at /limit: {limit} is greater than the maximum of {MAX_SEARCH_COUNT}"
                )
            );
        }
    }

    #[test]
    fn unknown_domain_and_risk_are_rejected_with_the_valid_sets() {
        let entries = index_entries();
        let error = search(
            &SearchArguments {
                domain: Some("gitlab".to_string()),
                ..SearchArguments::default()
            },
            entries,
        )
        .expect_err("unknown domain");
        assert!(error.message.contains("repository"));
        let error = search(
            &SearchArguments {
                risk: Some("harmless".to_string()),
                ..SearchArguments::default()
            },
            entries,
        )
        .expect_err("unknown risk");
        assert!(
            error
                .message
                .contains("read, mutation, update, destructive")
        );
    }

    #[test]
    fn describe_states_the_force_push_rule_on_file_changes() {
        for operation_id in [
            "repoApplyDiffPatch",
            "repoChangeFiles",
            "repoCreateFile",
            "repoUpdateFile",
        ] {
            let spec = gitea_api::catalog::exposed_operation_by_id(operation_id).expect("spec");
            let described = build_description(spec, DetailLevel::Summary);
            let guidance = described["guidance"].as_str().expect("guidance");
            assert!(
                guidance.contains("force_push") && guidance.contains("api_destroy"),
                "{operation_id}: {guidance}"
            );
        }
    }

    #[test]
    fn describe_accepts_only_its_published_selector() {
        let registered = crate::GiteaMcp::list_tools_payload().tools;
        let arguments: DescribeArguments =
            serde_json::from_value(json!({"operation_id":"repoGet"})).unwrap();
        assert_eq!(
            describe(&arguments, &registered).unwrap()["operation_id"],
            "repoGet"
        );
        for field in ["name", "operation", "tool"] {
            assert!(serde_json::from_value::<DescribeArguments>(json!({field:"repoGet"})).is_err());
        }
        let schema = describe_tool().input_schema;
        assert!(schema["properties"].get("operation_id").is_some());
    }

    #[test]
    fn pages_are_disjoint_stable_and_cover_the_same_order() {
        let both = search_value(&SearchArguments {
            domain: Some("repository".to_string()),
            limit: Some(20),
            ..SearchArguments::default()
        });
        let first = search_value(&SearchArguments {
            domain: Some("repository".to_string()),
            limit: Some(10),
            ..SearchArguments::default()
        });
        let second = search_value(&SearchArguments {
            domain: Some("repository".to_string()),
            limit: Some(10),
            offset: Some(10),
            ..SearchArguments::default()
        });
        let first_again = search_value(&SearchArguments {
            domain: Some("repository".to_string()),
            limit: Some(10),
            ..SearchArguments::default()
        });
        assert_eq!(first, first_again);
        assert_eq!(matches(&first).len(), 10);
        assert_eq!(matches(&second).len(), 10);
        let paged: Vec<&Value> = matches(&first)
            .iter()
            .chain(matches(&second).iter())
            .collect();
        let unpaged: Vec<&Value> = matches(&both).iter().collect();
        assert_eq!(paged, unpaged);
    }

    #[test]
    fn deprecated_operations_are_not_searchable_but_describe_by_name() {
        let value = search_value(&SearchArguments {
            query: Some("delete_comment_deprecated".to_string()),
            ..SearchArguments::default()
        });
        assert_eq!(value["total"], json!(0));
        let described = describe(
            &DescribeArguments {
                name: "issue.delete_comment_deprecated".to_string(),
                detail: Some(DetailLevel::Summary),
            },
            &crate::GiteaMcp::list_tools_payload().tools,
        )
        .expect("exact name still answers for a dispatchable operation");
        assert_eq!(described["name"], json!("issue.delete_comment_deprecated"));
    }

    #[test]
    fn an_overrun_offset_names_the_page_math() {
        let value = search_value(&SearchArguments {
            query: Some("repository.get".to_string()),
            offset: Some(10_000),
            ..SearchArguments::default()
        });
        assert!(value["total"].as_u64().expect("total") > 0);
        assert!(matches(&value).is_empty());
        assert!(value.get("domains").is_none());
        assert!(
            value["hint"]
                .as_str()
                .expect("hint")
                .contains("past the last match")
        );
    }

    #[test]
    fn describe_full_returns_the_exact_generated_schema() {
        let value = describe(
            &DescribeArguments {
                name: "repository.get".to_string(),
                detail: None,
            },
            &[],
        )
        .expect("known tool");
        let spec = exposed_operation("repository.get").expect("spec");
        assert_eq!(
            value["input_schema"],
            Value::Object(spec.input_schema.clone())
        );
        assert_eq!(value["operation_id"], json!("repoGet"));
        assert_eq!(value["risk"], json!("read"));
    }

    #[test]
    fn describe_summary_omits_the_schema_but_keeps_the_contract() {
        let value = describe(
            &DescribeArguments {
                name: "repoGet".to_string(),
                detail: Some(DetailLevel::Summary),
            },
            &[],
        )
        .expect("known operation id");
        assert_eq!(value["name"], json!("repository.get"));
        assert!(value.get("input_schema").is_none());
        assert!(
            value["parameters"]
                .as_array()
                .is_some_and(|p| !p.is_empty())
        );
    }

    #[test]
    fn hand_written_rows_execute_through_themselves() {
        // repository_secret_set shares its upstream operation id with a
        // catalog operation that runs on an API tool; search must still name
        // the tool itself, as describe does.
        for entry in index_entries()
            .iter()
            .filter(|entry| exposed_operation(&entry.name).is_none())
        {
            assert_eq!(
                match_row(entry)["execution_tool"],
                json!(entry.name),
                "{}",
                entry.name
            );
        }
    }

    #[test]
    fn describe_covers_hand_written_tools() {
        let registered = crate::GiteaMcp::list_tools_payload().tools;
        let value = describe(
            &DescribeArguments {
                name: "access_token_create".to_string(),
                detail: None,
            },
            &registered,
        )
        .expect("hand-written tool");
        assert_eq!(value["risk"], json!("mutation"));
        assert_eq!(value["required"], json!("name,scopes"));
        assert!(value["input_schema"].is_object());
        assert_eq!(value["operation_id"], json!("userCreateToken"));
        assert_eq!(value["administrative"], json!(true));
        assert_eq!(value["sensitive_result"], json!(true));
    }

    #[test]
    fn describe_resolves_hand_written_operation_ids() {
        let registered = crate::GiteaMcp::list_tools_payload().tools;
        for (operation_id, tool) in [
            ("userCreateToken", "access_token_create"),
            ("userGetTokens", "access_token_list"),
            ("userDeleteAccessToken", "access_token_revoke"),
            ("repositoryBootstrap", "repository_bootstrap"),
            ("getVersion", "server_version"),
        ] {
            let value = describe(
                &DescribeArguments {
                    name: operation_id.to_string(),
                    detail: Some(DetailLevel::Summary),
                },
                &registered,
            )
            .expect("operation id resolves to its replacement tool");
            assert_eq!(value["name"], json!(tool));
            assert_eq!(value["operation_id"], json!(operation_id));
        }
    }

    #[test]
    fn administrative_filter_covers_hand_written_tools() {
        let value = search_value(&SearchArguments {
            administrative: Some(true),
            limit: Some(100),
            ..SearchArguments::default()
        });
        let tools: Vec<&Value> = matches(&value).iter().map(|row| &row["name"]).collect();
        assert!(tools.contains(&&json!("access_token_create")));
        assert!(tools.contains(&&json!("repository_bootstrap")));
        let negated = search_value(&SearchArguments {
            query: Some("access_token".to_string()),
            administrative: Some(false),
            ..SearchArguments::default()
        });
        for row in matches(&negated) {
            assert_ne!(row["name"], json!("access_token_create"));
        }
    }

    #[test]
    fn search_rows_carry_hand_written_operation_ids() {
        let value = search_value(&SearchArguments {
            query: Some("access_token_list".to_string()),
            ..SearchArguments::default()
        });
        assert_eq!(matches(&value)[0]["operation_id"], json!("userGetTokens"));
    }

    #[test]
    fn oversized_free_text_arguments_are_refused_before_matching() {
        let registered: Vec<Tool> = Vec::new();
        let error = describe(
            &DescribeArguments {
                name: "x".repeat(MAX_NAME_CHARS * 64),
                detail: None,
            },
            &registered,
        )
        .expect_err("oversized name");
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(error.message.contains("exceeds"));

        let entries = index_entries();
        let error = search(
            &SearchArguments {
                query: Some("q".repeat(MAX_QUERY_CHARS * 64)),
                ..SearchArguments::default()
            },
            entries,
        )
        .expect_err("oversized query");
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        let error = search(
            &SearchArguments {
                domain: Some("d".repeat(MAX_DOMAIN_CHARS * 64)),
                ..SearchArguments::default()
            },
            entries,
        )
        .expect_err("oversized domain");
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    }

    #[test]
    fn describe_unknown_name_reports_nearest_names() {
        let registered = crate::GiteaMcp::list_tools_payload().tools;
        let error = describe(
            &DescribeArguments {
                name: "repository.gte".to_string(),
                detail: None,
            },
            &registered,
        )
        .expect_err("unknown name");
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(error.message.contains("repository.get"));
    }

    #[test]
    fn discovery_tools_are_read_only_and_closed() {
        for tool in tools() {
            let annotations = tool.annotations.as_ref().expect("annotations");
            assert_eq!(annotations.read_only_hint, Some(true));
            assert_eq!(annotations.destructive_hint, Some(false));
            assert_eq!(
                tool.input_schema.get("additionalProperties"),
                Some(&Value::Bool(false))
            );
            let meta = tool.meta.as_ref().expect("metadata channel");
            assert_eq!(meta.0.get("org.cacahuate/risk"), Some(&json!("read")));
            assert_eq!(
                meta.0.get("org.cacahuate/administrative"),
                Some(&json!(false))
            );
            assert_eq!(meta.0.get(SENSITIVE_RESULT_META), Some(&json!(false)));
        }
    }
}
