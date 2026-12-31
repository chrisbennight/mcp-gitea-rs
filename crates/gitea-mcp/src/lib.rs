use std::fmt::Write as _;
use std::{
    borrow::Cow,
    sync::{Arc, LazyLock, OnceLock},
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use gitea_api::{
    AccessTokenSelector, ApiError, CallOutcome, CreateAccessToken, GiteaClient,
    TokenLifecycleClient,
    catalog::{OperationSpec, exposed_operation, operation_catalog},
};
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
        ListToolsResult, MetaObject, PaginatedRequestParams, ProtocolVersion, ReadResourceResponse,
        ResultType, ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
    },
    service::RequestContext,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

pub mod approval;
mod bootstrap;
mod client_files;
mod discovery;
pub mod files;
mod lanes;
mod owners;
pub mod package_upload;
mod pull_request_merge;
pub use owners::ResourceOwner;
mod repository_secret;
pub mod resources;
mod schema_portability;
mod selection;
mod token_to_secrets;

/// Marks a result whose body carries credential material, so a gateway can act
/// on it without parsing the payload.
pub const SENSITIVE_RESULT_META: &str = "org.cacahuate/sensitiveResult";

/// Metadata key carrying how far a failed call got.
pub const OUTCOME_META: &str = "org.cacahuate/callOutcome";

/// Metadata key carrying the machine-readable detail of a rejected call, such
/// as the error code of a refused upload reference.
pub const ERROR_DETAIL_META: &str = "org.cacahuate/errorDetail";

/// Appended to a failure explanation cut short to fit the reply limit.
const TRUNCATION_MARKER: &str = " [explanation truncated to fit the reply limit]";

pub const SERVER_VERSION_TOOL: &str = "server_version";
pub const ACCESS_TOKEN_CREATE_TOOL: &str = "access_token_create";
pub const ACCESS_TOKEN_LIST_TOOL: &str = "access_token_list";
pub const ACCESS_TOKEN_REVOKE_TOOL: &str = "access_token_revoke";

/// Orientation sent once at initialisation.
///
/// Deliberately static and free of counts that change with the catalog: it is
/// part of every prompt prefix, so a value that moves with the pinned
/// specification would invalidate the cache on each regeneration for no benefit
/// to the reader. What belongs here is what a caller cannot discover from a
/// single tool definition. Tool names come from their constants, so the text is
/// assembled once per process rather than written as a literal.
#[must_use]
pub fn server_instructions() -> &'static str {
    static INSTRUCTIONS: LazyLock<String> = LazyLock::new(|| {
        format!(
            "\
Typed Gitea administration and repository automation, served as a layered \
surface. Select an operation first, then execute it: `{search}` filters \
the operation index by keyword, domain, risk, and administrative flag, \
`{describe}` returns one operation's contract including its exact input \
schema, and the `{read}`, `{mutate}`, `{update}`, `{destroy}`, and `{admin}` \
tools execute an operation by operation name or upstream operation id with its \
arguments validated against that same schema. Each operation belongs to \
exactly one of them — its risk class, with administrative operations always on \
`{admin}` — and a call on the wrong one is refused naming the right one. A \
file change with `force_push` true is destructive and runs on `{destroy}`. \
There is no raw-request or shell tool, by design.\n\n\
Results of those five tools carry the executed operation's identity, risk, and \
administrative flag in `org.cacahuate/` metadata, and results that mint or \
return credentials carry an `org.cacahuate/sensitiveResult` marker; treat \
that marker as authoritative for handling. Oversized successful payloads are \
not inlined: they become `gitea-response:` handles. Use `{select}` for \
bounded text, literal search, or JSON evidence. `resources/read` preserves whole \
payload compatibility; capable hosts can use `files/authorizeDownload` to save \
the original outside model context. A call to Gitea that got no usable response \
is a tool result marked as an error whose `_meta` `org.cacahuate/callOutcome` \
says how far it got — only `not_sent` is safe to reissue unchanged. An error \
response from Gitea carries its HTTP `status`, which means the call completed. \
`resources/list` also carries `{index}`, the line-per-operation \
index behind `{search}`.\n\n\
`{secret}` is the governed credential-input path: pass \
its `data_file` as an MCP file upload, never as inline model-visible text. The \
uploaded value is bounded, held only in memory, consumed once, and never \
returned.\n\n\
`{package}` publishes one file to Gitea's generic package registry: pass its \
`data_file` as an MCP file upload too. The file is sent once with the server's \
own credential; Gitea refuses a file that already exists in that version.\n\n\
`{merge}` merges a pull request at the reviewed head commit, and Gitea's \
checks apply to it.\n\n\
`{bootstrap}` prepares a repository in one call, and `{version}` reports \
the upstream Gitea version. Access-token lifecycle operations use a separate \
credential lane and are exposed as `{token_create}`, `{token_list}`, and \
`{token_revoke}`. Callers cannot supply upstream credentials. \
`{token_to_secrets}` creates a token for another, non-administrator account \
and stores it straight into repository Actions secrets without returning it.",
            search = discovery::SEARCH_TOOL,
            describe = discovery::DESCRIBE_TOOL,
            read = lanes::READ_TOOL,
            mutate = lanes::MUTATE_TOOL,
            update = lanes::UPDATE_TOOL,
            destroy = lanes::DESTROY_TOOL,
            admin = lanes::ADMIN_TOOL,
            select = selection::TOOL,
            index = CATALOG_INDEX_URI,
            secret = repository_secret::TOOL_NAME,
            package = package_upload::TOOL_NAME,
            merge = pull_request_merge::TOOL_NAME,
            bootstrap = bootstrap::TOOL_NAME,
            version = SERVER_VERSION_TOOL,
            token_create = ACCESS_TOKEN_CREATE_TOOL,
            token_list = ACCESS_TOKEN_LIST_TOOL,
            token_revoke = ACCESS_TOKEN_REVOKE_TOOL,
            token_to_secrets = token_to_secrets::TOOL_NAME,
        )
    });
    &INSTRUCTIONS
}

/// The tool that usually executes a catalog operation, named by operation name
/// or upstream operation id. A file change with `force_push` set runs on
/// `api_destroy` instead, which a name alone cannot show.
///
/// `None` for anything that is not a catalog operation — a hand-written tool,
/// a lane, or an unknown name — all of which are called directly or not at
/// all. This is the mapping a caller holding a name from the retired
/// per-operation surface needs.
#[must_use]
pub fn lane_for(operation: &str) -> Option<&'static str> {
    exposed_operation(operation)
        .or_else(|| gitea_api::catalog::exposed_operation_by_id(operation))
        .map(|operation| lanes::lane_of(operation).tool_name())
}

/// URI of the operation index resource.
pub const CATALOG_INDEX_URI: &str = "gitea-catalog:/index";

/// Largest tool result placed directly in a reply.
///
/// Sized for a context window rather than for process safety. The transport
/// ceiling in `gitea-api` is three orders of magnitude larger and exists to stop
/// the process consuming unbounded memory; between the two, a payload becomes
/// retrievable as a resource instead of being inlined whole or refused.
pub const DEFAULT_CONTEXT_CEILING_BYTES: usize = 64 * 1024;

/// Longest prefix of an oversized text payload returned with its resource link,
/// so a caller can judge whether it wants the rest without a second call.
const RESOURCE_PREVIEW_BYTES: usize = 2 * 1024;

/// Smallest ceiling that can actually be honoured.
///
/// A displaced reply has an irreducible floor: the envelope, the payload handle,
/// and the resource link, all repeated as an escaped text block. Below roughly a
/// kilobyte there is nothing left to shed and the reply would exceed its own
/// ceiling, so a smaller configured value is raised to this one rather than
/// quietly violated.
pub const MINIMUM_CONTEXT_CEILING_BYTES: usize = 4 * 1024;

/// Largest single result the server stores for later reading, by default.
///
/// `result_select` publishes this as the maximum of its offsets and counts. A
/// library caller may configure a larger per-result limit; `result_select`
/// then reaches the first part of a larger payload, and the whole payload stays
/// available through `resources/read` and downloads.
pub const DEFAULT_MAX_STORED_RESULT_BYTES: usize = 16 * 1024 * 1024;

/// How oversized payloads are bounded and retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LargeContentPolicy {
    /// Raised to [`MINIMUM_CONTEXT_CEILING_BYTES`] when a smaller value is
    /// configured, since a smaller one cannot be honoured.
    pub context_ceiling_bytes: usize,
    pub limits: resources::ResourceLimits,
}

impl Default for LargeContentPolicy {
    fn default() -> Self {
        Self {
            context_ceiling_bytes: DEFAULT_CONTEXT_CEILING_BYTES,
            limits: resources::ResourceLimits {
                max_object_bytes: DEFAULT_MAX_STORED_RESULT_BYTES,
                max_total_bytes: 64 * 1024 * 1024,
                time_to_live: std::time::Duration::from_mins(15),
            },
        }
    }
}

#[derive(Clone)]
pub struct GiteaMcp {
    client: Arc<GiteaClient>,
    token_client: Option<Arc<TokenLifecycleClient>>,
    policy: LargeContentPolicy,
    // Tests observe the shared budget through this handle; stores own it in production.
    #[cfg(test)]
    budget: Arc<resources::ResourceBudget>,
    store: Arc<resources::ResourceStore>,
    owners: Arc<owners::OwnerStores>,
    files: Option<Arc<files::FilePlane>>,
    /// The origin clients transfer files with directly, when configured.
    client_file_origin: Option<String>,
    execution_slots: Arc<tokio::sync::Semaphore>,
    /// The verified caller of the current request, recorded in the audit
    /// event of a delegated token. `None` when the transport established no
    /// identity.
    caller: Option<ResourceOwner>,
    /// Present only when the operator enabled human approval. Gated calls
    /// are refused without it.
    approval: Option<Arc<approval::ApprovalService>>,
}

impl GiteaMcp {
    #[must_use]
    pub fn new(
        client: Arc<GiteaClient>,
        token_client: impl Into<Option<Arc<TokenLifecycleClient>>>,
    ) -> Self {
        Self::with_large_content_policy(client, token_client, LargeContentPolicy::default())
    }

    /// The handler for one transport session, or for one request under
    /// protocol 2026-07-28, which has no sessions. Under that revision this
    /// runs on every request, so it must only clone shared handles; anything
    /// that must outlive a request belongs to the authenticated caller.
    /// Retained payloads survive session closure until expiry or eviction.
    #[must_use]
    pub fn new_session(&self) -> Self {
        self.clone()
    }

    fn for_request(&self, ctx: &RequestContext<RoleServer>) -> Result<Self, McpError> {
        let Some(parts) = ctx.extensions.get::<http::request::Parts>() else {
            return Ok(self.clone());
        };
        let Some(owner) = parts.extensions.get::<ResourceOwner>() else {
            return Ok(self.clone());
        };
        self.for_owner(owner.clone())
    }

    fn for_owner(&self, owner: ResourceOwner) -> Result<Self, McpError> {
        let store = self.owners.get(owner.clone()).ok_or_else(|| {
            McpError::internal_error(
                "Retained-result identity capacity is busy; no upstream request was sent",
                Some(json!({"code":"gitea_identity_capacity", "outcome":"not_sent"})),
            )
        })?;
        Ok(Self {
            store,
            caller: Some(owner),
            ..self.clone()
        })
    }

    #[must_use]
    pub fn with_large_content_policy(
        client: Arc<GiteaClient>,
        token_client: impl Into<Option<Arc<TokenLifecycleClient>>>,
        policy: LargeContentPolicy,
    ) -> Self {
        // A ceiling below the floor cannot be honoured, so it is raised here
        // rather than quietly violated on every displaced reply.
        let policy = LargeContentPolicy {
            context_ceiling_bytes: policy
                .context_ceiling_bytes
                .max(MINIMUM_CONTEXT_CEILING_BYTES),
            ..policy
        };
        let budget = Arc::new(resources::ResourceBudget::new(
            policy.limits.max_total_bytes,
        ));
        Self {
            client,
            token_client: token_client.into(),
            policy,
            store: resources::ResourceStore::with_budget(policy.limits, Arc::clone(&budget)),
            owners: Arc::new(owners::OwnerStores::new(policy.limits, Arc::clone(&budget))),
            #[cfg(test)]
            budget,
            files: None,
            client_file_origin: None,
            execution_slots: Arc::new(tokio::sync::Semaphore::new(8)),
            caller: None,
            approval: None,
        }
    }

    /// Enable human approval for gated calls. Without it every gated call is
    /// refused with `approval_unavailable` and nothing is sent.
    #[must_use]
    pub fn with_approval(mut self, approval: Option<Arc<approval::ApprovalService>>) -> Self {
        self.approval = approval;
        self
    }

    #[must_use]
    pub fn with_files(mut self, files: Option<Arc<files::FilePlane>>) -> Self {
        self.files = files;
        self
    }

    /// Publish `prepare_upload` and `prepare_download`, whose links name this
    /// origin.
    #[must_use]
    pub fn with_client_file_origin(mut self, origin: Option<String>) -> Self {
        self.client_file_origin = origin;
        self
    }

    /// The tools this server lists with its current settings.
    #[must_use]
    pub fn published_tools(&self) -> ListToolsResult {
        let mut listed = Self::list_tools_payload();
        if self.client_file_origin.is_some() {
            listed.tools.extend(client_files::tools());
        }
        listed
    }

    /// Set the shared execution capacity before creating client sessions.
    #[must_use]
    pub fn with_execution_limit(mut self, limit: usize) -> Self {
        self.execution_slots = Arc::new(tokio::sync::Semaphore::new(limit.clamp(1, 64)));
        self
    }

    fn execution_permit(&self) -> Result<tokio::sync::SemaphorePermit<'_>, McpError> {
        self.execution_slots.try_acquire().map_err(|_| {
            tracing::debug!(target: "gitea_server::diagnostics", "execution capacity full");
            McpError::internal_error(
                "Server execution capacity is busy; no upstream request was sent",
                Some(json!({"code": "gitea_execution_busy", "outcome": "not_sent"})),
            )
        })
    }

    /// Turn one upstream response into a tool result.
    ///
    /// A failure is returned whole: error bodies are already held to a far
    /// tighter transport bound and carry the recovery detail a caller needs, so
    /// hiding one behind a URI would cost a round trip to learn why the call
    /// failed. Only successful payloads are subject to the context ceiling.
    fn operation_result(
        &self,
        mut response: gitea_api::OperationResponse,
        binary: Option<Vec<u8>>,
        sensitive: bool,
        declared: Option<&str>,
        identity: Option<(&OperationSpec, lanes::Lane)>,
    ) -> Result<CallToolResult, McpError> {
        let meta = result_meta(sensitive, identity);
        if !response.success {
            let mut result =
                CallToolResult::structured(serde_json::to_value(response).map_err(|_| {
                    McpError::internal_error("failed to encode Gitea result", None)
                })?);
            result.is_error = Some(true);
            result.meta = meta;
            return Ok(result);
        }
        if let Some(mut bytes) = binary {
            let effective = response.content_type.as_deref().or(declared).unwrap_or("");
            // Ill-formed text keeps its JSON envelope. Binary files whose
            // base64 alone exceeds the ceiling go straight to storage.
            let encoded = base64::encoded_len(bytes.len(), true).unwrap_or(usize::MAX);
            if encoded > self.policy.context_ceiling_bytes && !is_textual_media_type(effective) {
                let media_type = bounded_media_type(
                    response
                        .content_type
                        .as_deref()
                        .unwrap_or("application/octet-stream"),
                );
                // The store charges by length. Release spare transport capacity.
                bytes.shrink_to_fit();
                return Ok(self.store_response(&response, meta.as_ref(), bytes, &media_type));
            }
            response = response.with_binary(bytes);
        }
        // The success path sets `is_error` and the metadata while fitting, so
        // that both are inside the measurement rather than added to a reply
        // that has already been sized.
        self.bound_response(&response, meta.as_ref(), declared)
    }

    /// Return a successful operation result, displacing its payload into the
    /// resource store when inlining it would flood the caller's context.
    fn bound_response(
        &self,
        response: &gitea_api::OperationResponse,
        meta: Option<&MetaObject>,
        declared: Option<&str>,
    ) -> Result<CallToolResult, McpError> {
        let encode_failed = || McpError::internal_error("failed to encode Gitea result", None);
        let ceiling = self.policy.context_ceiling_bytes;
        // A payload already larger than the ceiling cannot fit inside the
        // envelope. Smaller ones still need the exact check including headers,
        // escaping, metadata and the second copy in the MCP text block.
        if encoded_len_within(&response.data, ceiling).is_some() {
            let mut inline = CallToolResult::structured(
                serde_json::to_value(response).map_err(|_| encode_failed())?,
            );
            inline.is_error = Some(false);
            inline.meta = meta.cloned();
            if encoded_len_within(&inline, ceiling).is_some() {
                return Ok(inline);
            }
        }

        let (payload, media_type) = payload_bytes(response, declared).ok_or_else(encode_failed)?;
        Ok(self.store_response(response, meta, payload, &media_type))
    }

    fn store_response(
        &self,
        response: &gitea_api::OperationResponse,
        meta: Option<&MetaObject>,
        payload: Vec<u8>,
        media_type: &str,
    ) -> CallToolResult {
        let sensitive = meta_is_sensitive(meta);
        let payload_bytes_len = payload.len();
        let preview = text_preview(&response.data, &payload);
        let stored = self
            .store
            .insert(&response.operation_id, media_type, sensitive, payload);

        let retention = self.retention(stored.as_ref(), payload_bytes_len);

        let mut summary = json!({
            "operation_id": response.operation_id,
            "status": response.status,
            "success": response.success,
            "content_type": response.content_type.as_deref().map(bounded_media_type),
            "headers": response.headers,
            "payload": retention,
        });
        if let Some(pagination) = &response.pagination {
            summary["pagination"] = json!(pagination);
        }
        let link = resource_link(stored.as_ref().ok(), payload_bytes_len);
        fit_reply_to_ceiling(
            summary,
            link.as_ref(),
            preview,
            meta,
            self.policy.context_ceiling_bytes,
        )
    }

    /// How a displaced payload is accounted for, whether or not it was kept.
    ///
    /// Shared by every lane so that the two cannot drift: a caller must not be
    /// able to tell which branch produced a reply from the shape of its
    /// accounting.
    ///
    /// A failure to retain must never turn a completed upstream call into an
    /// error. The side effect has already happened, and an error telling the
    /// caller to retry would invite a second submission of a mutation that
    /// already succeeded. The result stays a success and says the body was not
    /// kept.
    fn retention(
        &self,
        stored: Result<&resources::StoredResource, &resources::StoreError>,
        payload_bytes_len: usize,
    ) -> Value {
        match stored {
            Ok(stored) => json!({
                "inlined": false,
                "retained": true,
                "reason": if self.client_file_origin.is_some() {
                    "above the context-scale ceiling; prepare_download with this resource_uri gets the full file"
                } else {
                    "above the context-scale ceiling"
                },
                "bytes": payload_bytes_len,
                "context_ceiling_bytes": self.policy.context_ceiling_bytes,
                "resource_uri": stored.uri,
                "media_type": stored.content_type,
            }),
            Err(error) => {
                let detail = match error {
                    resources::StoreError::ObjectTooLarge { bytes, limit } => {
                        format!("{bytes} bytes exceeds the {limit}-byte resource store limit")
                    }
                    resources::StoreError::BudgetExhausted {
                        required,
                        available,
                    } => format!(
                        "retaining it needs {required} bytes of shared resource storage and \
                         {available} are free"
                    ),
                    resources::StoreError::EntropyUnavailable => {
                        "could not create a retained-result reference".to_string()
                    }
                };
                json!({
                    "inlined": false,
                    "retained": false,
                    "reason": "above the context-scale ceiling and could not be retained",
                    "bytes": payload_bytes_len,
                    "context_ceiling_bytes": self.policy.context_ceiling_bytes,
                    "detail": detail,
                })
            }
        }
    }

    /// Fit a hand-written tool result to the context ceiling.
    ///
    /// The generated lane has its own entry point because it carries an upstream
    /// envelope — status, declared headers — that these results do not have.
    /// Below the ceiling both are identical, and above it both displace the same
    /// way through the same store and the same fitting step, so the ceiling is a
    /// property of the reply rather than of which branch built it.
    fn bound_value(
        &self,
        tool: &str,
        value: &Value,
        sensitive: bool,
    ) -> Result<CallToolResult, McpError> {
        let ceiling = self.policy.context_ceiling_bytes;
        if encoded_len_within(value, ceiling).is_some() {
            let mut inline = CallToolResult::structured(value.clone());
            inline.is_error = Some(false);
            inline.meta = result_meta(sensitive, None);
            if encoded_len_within(&inline, ceiling).is_some() {
                return Ok(inline);
            }
        }

        let payload = serde_json::to_vec(value)
            .map_err(|_| McpError::internal_error("failed to encode result", None))?;
        let payload_bytes_len = payload.len();
        let preview = text_preview(value, &payload);
        let stored = self
            .store
            .insert(tool, "application/json", sensitive, payload);
        let mut summary = json!({
            "tool": tool,
            "payload": self.retention(stored.as_ref(), payload_bytes_len),
        });
        if tool == ACCESS_TOKEN_LIST_TOOL
            && let Some(pagination) = value.get("pagination")
        {
            summary["pagination"] = pagination.clone();
        }
        Ok(fit_reply_to_ceiling(
            summary,
            resource_link(stored.as_ref().ok(), payload_bytes_len).as_ref(),
            preview,
            result_meta(sensitive, None).as_ref(),
            self.policy.context_ceiling_bytes,
        ))
    }

    /// Serve one resource by URI. The trait method is a delegation to this, so
    /// a test can exercise the wiring without constructing a request context.
    ///
    /// # Errors
    ///
    /// Returns a not-found error when the URI names no live payload.
    pub fn read_resource_uri(
        &self,
        uri: &str,
    ) -> Result<rmcp::model::ReadResourceResult, McpError> {
        let _permit = self.execution_permit()?;
        if uri == CATALOG_INDEX_URI {
            return Ok(rmcp::model::ReadResourceResult::new(vec![
                rmcp::model::ResourceContents::TextResourceContents {
                    uri: CATALOG_INDEX_URI.to_string(),
                    mime_type: Some("text/tab-separated-values".to_string()),
                    text: catalog_index(),
                    meta: None,
                },
            ]));
        }
        let stored = self
            .store
            .read(uri)
            .ok_or_else(|| McpError::resource_not_found(MISSING_RESOURCE_MESSAGE, None))?;
        Ok(rmcp::model::ReadResourceResult::new(vec![
            resource_contents(stored),
        ]))
    }

    /// One page of resources, the catalog index included on the cursorless page.
    #[must_use]
    pub fn list_resources_page(&self, cursor: Option<&str>) -> rmcp::model::ListResourcesResult {
        let (page, next_cursor) = self.store.page(cursor, RESOURCE_PAGE_SIZE);
        let mut resources = Vec::with_capacity(page.len() + 1);
        if lists_catalog_index(cursor) {
            resources.push(
                rmcp::model::Resource::new(CATALOG_INDEX_URI, "gitea operation index")
                    .with_description(
                        "every published catalog operation with its risk, domain, required \
                         arguments, and summary, one per line",
                    )
                    .with_mime_type("text/tab-separated-values"),
            );
        }
        resources.extend(page.into_iter().map(|stored| {
            let mut resource = rmcp::model::Resource::new(stored.uri, stored.operation_id.clone())
                .with_description(format!("payload from {}", stored.operation_id))
                .with_mime_type(stored.content_type);
            if stored.sensitive {
                resource.meta = Some(MetaObject(Map::from_iter([(
                    SENSITIVE_RESULT_META.to_string(),
                    Value::Bool(true),
                )])));
            }
            resource
        }));
        rmcp::model::ListResourcesResult {
            result_type: Some(ResultType::COMPLETE),
            resources,
            next_cursor,
            meta: None,
            ttl_ms: None,
            cache_scope: None,
        }
    }

    /// The published surface: the hand-written tools, the discovery pair, and
    /// the five execution lanes. Catalog operations are not published
    /// individually — they are selected through discovery and executed through
    /// a lane, which is what keeps their risk classification enforced rather
    /// than advisory.
    #[must_use]
    pub fn list_tools_payload() -> ListToolsResult {
        static TOOLS: LazyLock<ListToolsResult> = LazyLock::new(|| {
            let mut tools = Vec::with_capacity(17);
            tools.push(server_version_tool());
            tools.extend(access_token_tools());
            tools.push(token_to_secrets::tool());
            tools.push(bootstrap::tool());
            tools.push(repository_secret::tool());
            tools.push(package_upload::tool());
            tools.push(pull_request_merge::tool());
            tools.push(selection::tool());
            tools.extend(discovery::tools());
            tools.extend(lanes::tools());
            let tools = tools
                .into_iter()
                .map(schema_portability::normalize_tool)
                .collect();
            ListToolsResult::with_all_items(tools)
        });
        TOOLS.clone()
    }

    /// Dispatch one registered tool.
    ///
    /// A failure the caller can correct is a tool result marked `is_error`,
    /// because MCP clients should show those to the model, while they only may
    /// show protocol errors. That covers rejected arguments and failed calls to
    /// Gitea. Only an unknown tool, a busy server, and a fault in the server's
    /// own configuration remain protocol errors.
    ///
    /// # Errors
    ///
    /// Returns an MCP error for an unknown tool, a busy server, or a server
    /// fault the caller cannot correct.
    pub async fn invoke_tool(
        &self,
        mut params: CallToolRequestParams,
    ) -> Result<CallToolResult, McpError> {
        let _permit = self.execution_permit()?;
        let client_tool = self
            .client_file_origin
            .as_ref()
            .and_then(|_| client_files::tool_name(&params.name));
        let Some(tool) = client_tool.or_else(|| published_tool_name(&params.name)) else {
            return Err(unknown_tool(&params.name, params.arguments.as_ref()));
        };
        let started = std::time::Instant::now();
        let free_slots = self.execution_slots.available_permits();
        if let Some(arguments) = params.arguments.as_mut() {
            rewrite_whole_numbers(arguments);
        }
        let result = self.run_tool(params).await;
        tracing::debug!(
            target: "gitea_server::diagnostics",
            tool = %tool,
            free_slots,
            elapsed_ms = started.elapsed().as_millis(),
            "tool finished"
        );
        match result {
            Ok(result) => Ok(result),
            Err(error) if is_caller_rejection(&error) => Ok(self.failure_result(
                &error.message,
                "",
                error.data.map(|data| {
                    MetaObject(Map::from_iter([(ERROR_DETAIL_META.to_string(), data)]))
                }),
            )),
            Err(error) => Err(error),
        }
    }

    /// Run a published tool. An error with code `INVALID_PARAMS` or
    /// `RESOURCE_NOT_FOUND` means the caller's arguments were refused, and is
    /// delivered as a tool result by [`Self::invoke_tool`]; a server fault must
    /// use another code.
    async fn run_tool(&self, params: CallToolRequestParams) -> Result<CallToolResult, McpError> {
        if params.name == selection::TOOL {
            return self.selection_result(params.arguments);
        }
        if let Some(tool) = client_files::tool_name(&params.name) {
            return self.client_file_result(tool, params.arguments);
        }
        if params.name == SERVER_VERSION_TOOL {
            if params
                .arguments
                .as_ref()
                .is_some_and(|arguments| !arguments.is_empty())
            {
                return Err(McpError::invalid_params(
                    format!("{SERVER_VERSION_TOOL} does not accept arguments"),
                    None,
                ));
            }
            let result = self.client.version().await;
            let result = match result {
                Ok(version) => version,
                Err(error) => return upstream_failure(self, &error),
            };
            return self.bound_value(
                SERVER_VERSION_TOOL,
                &json!({ "version": result.version }),
                false,
            );
        }
        if params.name == ACCESS_TOKEN_CREATE_TOOL {
            let arguments = parse_arguments::<CreateTokenArguments>(
                ACCESS_TOKEN_CREATE_TOOL,
                params.arguments,
            )?;
            let token = match self
                .token_client()?
                .create(&CreateAccessToken {
                    name: arguments.name,
                    scopes: arguments.scopes,
                })
                .await
            {
                Ok(token) => token,
                Err(error) => return upstream_failure(self, &error),
            };
            let token = serde_json::to_value(token)
                .map_err(|_| McpError::internal_error("failed to encode token result", None))?;
            return self.bound_value(ACCESS_TOKEN_CREATE_TOOL, &token, true);
        }
        if params.name == ACCESS_TOKEN_LIST_TOOL {
            let arguments = ListTokenArguments::parse(params.arguments)?;
            let tokens = match self
                .token_client()?
                .list_page(arguments.page, arguments.limit)
                .await
            {
                Ok(tokens) => tokens,
                Err(error) => return upstream_failure(self, &error),
            };
            return self.bound_value(ACCESS_TOKEN_LIST_TOOL, &json!(tokens), false);
        }
        if params.name == ACCESS_TOKEN_REVOKE_TOOL {
            return self.revoke_token_result(params.arguments).await;
        }
        if params.name == discovery::SEARCH_TOOL || params.name == discovery::DESCRIBE_TOOL {
            return self.discovery_result(params);
        }
        if params.name == bootstrap::TOOL_NAME {
            return self.bootstrap_result(params.arguments).await;
        }
        if params.name == repository_secret::TOOL_NAME {
            return self.repository_secret_result(params.arguments).await;
        }
        if params.name == token_to_secrets::TOOL_NAME {
            return self.token_to_secrets_result(params.arguments).await;
        }
        if params.name == package_upload::TOOL_NAME {
            return self.package_upload_result(params.arguments).await;
        }
        if params.name == pull_request_merge::TOOL_NAME {
            return self.pull_request_merge_result(params.arguments).await;
        }

        if let Some(lane) = lanes::Lane::from_tool_name(&params.name) {
            return self.lane_result(lane, params).await;
        }
        Err(McpError::internal_error(
            "published tool has no handler; no upstream request was sent",
            None,
        ))
    }

    /// A failed call delivered as a tool result the model can read.
    ///
    /// It carries no `structuredContent`, because each tool's declared output
    /// schema describes a successful result and a failure is not one. The
    /// explanation is held to the reply limit like every other result: only
    /// `message` is shortened, so `guidance`, which says whether the call may be
    /// reissued, always survives.
    fn failure_result(
        &self,
        message: &str,
        guidance: &str,
        meta: Option<MetaObject>,
    ) -> CallToolResult {
        let mut result =
            CallToolResult::error(vec![ContentBlock::text(format!("{message}{guidance}"))]);
        result.meta = meta;
        let excess = measured_len(&result).saturating_sub(self.policy.context_ceiling_bytes);
        if excess > 0 {
            let mut keep = message
                .len()
                .saturating_sub(excess + TRUNCATION_MARKER.len());
            while !message.is_char_boundary(keep) {
                keep -= 1;
            }
            result.content = vec![ContentBlock::text(format!(
                "{}{TRUNCATION_MARKER}{guidance}",
                &message[..keep]
            ))];
        }
        result
    }

    /// Revoke one access token. Every call needs a person's approval, which is
    /// checked after the arguments and before anything is sent.
    async fn revoke_token_result(
        &self,
        raw_arguments: Option<Map<String, Value>>,
    ) -> Result<CallToolResult, McpError> {
        let arguments =
            parse_arguments::<RevokeTokenArguments>(ACCESS_TOKEN_REVOKE_TOOL, raw_arguments)?;
        let approval_token = arguments.approval_token.clone();
        let selector = arguments.into_selector()?;
        let token_client = self.token_client()?;
        let (id, name) = match &selector {
            AccessTokenSelector::Id(id) => (Some(*id), None),
            AccessTokenSelector::Name(name) => (None, Some(name.as_str())),
        };
        // A selector that would be refused locally never asks for approval.
        if let Err(error) = gitea_api::validate_selector(&selector) {
            return upstream_failure(self, &error);
        }
        if let Some(refusal) = self.revoke_approval(id, name, approval_token.as_deref())? {
            return Ok(refusal);
        }
        if let Err(error) = token_client.revoke(&selector).await {
            return upstream_failure(self, &error);
        }
        self.bound_value(ACCESS_TOKEN_REVOKE_TOOL, &json!({ "revoked": true }), false)
    }

    fn token_client(&self) -> Result<&TokenLifecycleClient, McpError> {
        self.token_client.as_deref().ok_or_else(|| McpError::internal_error(
            "Token administration is unavailable: configure GITEA_MCP_TOKEN_USERNAME and GITEA_MCP_TOKEN_PASSWORD; no upstream request was sent",
            None,
        ))
    }

    async fn bootstrap_result(
        &self,
        raw_arguments: Option<Map<String, Value>>,
    ) -> Result<CallToolResult, McpError> {
        let mut instance = Value::Object(raw_arguments.unwrap_or_default());
        bootstrap::validate_input(&instance)
            .map_err(|message| McpError::invalid_params(message, None))?;
        // The published schema types the token as a string. The approval binds
        // the arguments without the token.
        let approval_token = instance
            .as_object_mut()
            .and_then(|fields| fields.remove("approval_token"))
            .and_then(|token| token.as_str().map(str::to_owned));
        let needs_approval = bootstrap::may_make_existing_repository_public(&instance);
        let binding = needs_approval.then(|| instance.clone());
        let arguments = bootstrap::parse(instance)
            .map_err(|message| McpError::invalid_params(message, None))?;
        bootstrap::validate(&arguments)
            .map_err(|message| McpError::invalid_params(message, None))?;
        if arguments.requires_token_administration() {
            self.token_client()?;
        }
        // Checked after every other check and before the first request, so an
        // approval is never needed part way through.
        if let Some(refusal) = self.bootstrap_approval(
            needs_approval,
            &binding.unwrap_or_default(),
            approval_token.as_deref(),
        )? {
            return Ok(refusal);
        }
        let result =
            bootstrap::execute(&self.client, self.token_client.as_deref(), arguments).await;
        let is_error = !result.is_complete();
        let result = serde_json::to_value(result).map_err(|_| {
            McpError::internal_error("failed to encode repository bootstrap result", None)
        })?;
        let mut response = self.bound_value(bootstrap::TOOL_NAME, &result, true)?;
        // Set after fitting: a partial bootstrap is still a failure whether or
        // not its report had to be displaced.
        response.is_error = Some(is_error);
        Ok(response)
    }

    async fn repository_secret_result(
        &self,
        raw_arguments: Option<Map<String, Value>>,
    ) -> Result<CallToolResult, McpError> {
        let arguments = parse_arguments::<repository_secret::Arguments>(
            repository_secret::TOOL_NAME,
            raw_arguments,
        )?;
        arguments
            .validate_target()
            .map_err(|message| McpError::invalid_params(message, None))?;
        for (name, value) in [
            ("owner", arguments.owner.as_str()),
            ("repo", arguments.repo.as_str()),
            ("secretname", arguments.name.as_str()),
        ] {
            gitea_api::validate_path_segment(name, value).map_err(|_| {
                McpError::invalid_params(format!("{name} is not a valid path segment"), None)
            })?;
        }
        let operation_arguments = Map::from_iter([
            ("owner".to_owned(), Value::String(arguments.owner)),
            ("repo".to_owned(), Value::String(arguments.repo)),
            ("secretname".to_owned(), Value::String(arguments.name)),
            (
                "body".to_owned(),
                json!({"data": "validated-secret-placeholder"}),
            ),
        ]);
        let operation = gitea_api::catalog::exposed_operation_by_id("updateRepoSecret")
            .ok_or_else(|| {
                McpError::internal_error("repository secret operation is absent", None)
            })?;
        // Validate the durable target before spending the single-use file
        // reference. The placeholder has the same schema shape as the secret,
        // while keeping the credential out of validation errors.
        let operation_arguments = validate_arguments(operation, operation_arguments)?;
        let files = self.files.as_ref().ok_or_else(|| {
            McpError::internal_error("repository secret file uploads are not configured", None)
        })?;
        let secret = files
            .resolve_upload(self.caller.as_ref(), arguments.data_file)
            .and_then(|uri| files.take_secret(&uri))
            .map_err(|error| {
                McpError::invalid_params(error.to_string(), Some(json!({"code": error.code()})))
            })?;
        let response = self
            .client
            .execute_repository_secret(operation, operation_arguments, secret)
            .await;
        let mut response = match response {
            Ok(response) => response,
            Err(error) => {
                let identity = (operation, lanes::lane_of(operation));
                return gitea_failure(self, &error, Some(identity));
            }
        };
        // The workflow contract is status-only. Even an unexpected successful
        // upstream echo must not turn a credential input into output.
        response.data = Value::Null;
        let identity = (operation, lanes::lane_of(operation));
        self.operation_result(response, None, false, None, Some(identity))
    }

    /// Create a token for another account and write it into repository
    /// secrets, returning only what happened to each.
    ///
    /// Every call leaves exactly one audit event, whether it was refused,
    /// failed, or stored the token. A call refused by the published schema,
    /// such as one asking for an `admin` scope, is recorded without its
    /// arguments, because they were never read.
    async fn token_to_secrets_result(
        &self,
        raw_arguments: Option<Map<String, Value>>,
    ) -> Result<CallToolResult, McpError> {
        let mut audit = token_to_secrets::Audit::default();
        let arguments = match parse_arguments::<token_to_secrets::Arguments>(
            token_to_secrets::TOOL_NAME,
            raw_arguments,
        ) {
            Ok(arguments) => arguments,
            Err(error) => {
                self.audit_delegated_token(None, &audit);
                return Err(error);
            }
        };
        let result = self.token_to_secrets_run(&arguments, &mut audit).await;
        self.audit_delegated_token(Some(&arguments), &audit);
        result
    }

    /// Everything that can be checked is checked before the token exists:
    /// arguments, scope policy, every secret target, and the target account.
    /// Once the token exists it is written to each secret in turn and then
    /// dropped. If every write was definitely refused, the token is revoked so
    /// no unused credential is left behind; when any write's outcome is
    /// unknown the token is kept, because that secret may hold it.
    async fn token_to_secrets_run(
        &self,
        arguments: &token_to_secrets::Arguments,
        audit: &mut token_to_secrets::Audit,
    ) -> Result<CallToolResult, McpError> {
        let (request, operation, targets) = validate_token_to_secrets(arguments)?;
        audit.event = "not_configured";
        let token_client = self.token_client()?;
        audit.event = "account_lookup_failed";
        let account = match token_client.target_account(&arguments.username).await {
            Ok(account) => account,
            // Only a read has run, so unlike a failed token request this is
            // always safe to repeat.
            Err(ApiError::InvalidAccessTokenInput(message)) => {
                return Err(McpError::invalid_params(message, None));
            }
            Err(error) => {
                let mut outcome = outcome_data(error.call_outcome());
                outcome["safe_to_retry"] = Value::Bool(true);
                return Ok(self.failure_result(
                    &format!("reading the target account failed: {error}"),
                    "; no token was created, so the call can be retried",
                    Some(MetaObject(Map::from_iter([(
                        OUTCOME_META.to_string(),
                        outcome,
                    )]))),
                ));
            }
        };
        audit.event = "refused_target";
        if !account.login.eq_ignore_ascii_case(&arguments.username) {
            return Err(McpError::invalid_params(
                "Gitea returned a different account than the one named; no token was created",
                None,
            ));
        }
        if let Some(reason) = account.ineligibility() {
            return Err(McpError::invalid_params(
                format!("{reason}; no token was created"),
                None,
            ));
        }
        audit.event = "create_failed";
        let created = match token_client.create_for(&arguments.username, &request).await {
            Ok(created) => created,
            Err(error) => {
                if token_to_secrets::token_may_exist(&error) {
                    audit.event = "create_outcome_unknown";
                }
                return self.token_create_failure(arguments, &error);
            }
        };
        audit.token_id = Some(created.id);
        let secret_value = zeroize::Zeroizing::new(created.token);
        let mut outcomes = Vec::with_capacity(targets.len());
        for (secret, operation_arguments) in arguments.secrets.iter().zip(targets) {
            let result = self
                .client
                .execute_repository_secret(
                    operation,
                    operation_arguments,
                    zeroize::Zeroizing::new(secret_value.to_string()),
                )
                .await;
            let (outcome, status) = token_to_secrets::write_outcome(result);
            outcomes.push(token_to_secrets::SecretOutcome {
                owner: secret.owner.clone(),
                repo: secret.repo.clone(),
                name: secret.name.clone(),
                outcome,
                status,
            });
        }
        drop(secret_value);
        audit.secrets_stored = outcomes.iter().filter(|o| o.outcome == "stored").count();
        let revocation = if outcomes.iter().all(|o| o.outcome == "refused") {
            token_to_secrets::revocation_outcome(
                token_client
                    .revoke_for(&arguments.username, &AccessTokenSelector::Id(created.id))
                    .await,
            )
        } else {
            "not_needed"
        };
        let complete = audit.secrets_stored == outcomes.len();
        audit.event = if complete { "stored" } else { "incomplete" };
        audit.revocation = revocation;
        let value = json!({
            "username": account.login,
            "token": {"id": created.id, "name": created.name, "scopes": created.scopes},
            "secrets": outcomes,
            "revocation": revocation,
        });
        let mut response = self.bound_value(token_to_secrets::TOOL_NAME, &value, false)?;
        response.is_error = Some(!complete);
        Ok(response)
    }

    /// Report a failed token creation.
    ///
    /// Unless Gitea clearly refused, the token may exist with an unknown ID:
    /// its reply could not be read, or a proxy failed after forwarding the
    /// request. It is not revoked by name: by then the name could belong to
    /// another token, one a workflow already uses. The error names the token
    /// instead, so a person can check for it and revoke it.
    fn token_create_failure(
        &self,
        arguments: &token_to_secrets::Arguments,
        error: &ApiError,
    ) -> Result<CallToolResult, McpError> {
        if !token_to_secrets::token_may_exist(error) {
            return upstream_failure(self, error);
        }
        // Whatever the status says, whether a token exists is unknown, so the
        // outcome is reported as unknown rather than settled. The recovery
        // advice goes in the guidance, which the reply limit never shortens.
        let meta = MetaObject(Map::from_iter([(
            OUTCOME_META.to_string(),
            outcome_data(CallOutcome::Unknown),
        )]));
        Ok(self.failure_result(
            &format!("token creation may have succeeded: {error}"),
            &format!(
                "; a token named {:?} may now exist for {:?} with no secret holding it. \
                 Before revoking a token by that name, confirm no other call created it.",
                arguments.name, arguments.username
            ),
            Some(meta),
        ))
    }

    /// Record who asked for a delegated token, for whom, with what authority,
    /// and how the call ended. The token value is never part of this event.
    /// A caller is named only when the transport verified one; otherwise the
    /// event says the caller is unverified rather than leaving it blank.
    fn audit_delegated_token(
        &self,
        arguments: Option<&token_to_secrets::Arguments>,
        audit: &token_to_secrets::Audit,
    ) {
        let (username, token_name, scopes, requested) =
            arguments.map_or(("", "", String::new(), 0), |arguments| {
                (
                    arguments.username.as_str(),
                    arguments.name.as_str(),
                    arguments.scopes.join(","),
                    arguments.secrets.len(),
                )
            });
        let (issuer, subject) = self
            .caller
            .as_ref()
            .map_or(("unverified", "unverified"), |caller| {
                (caller.issuer(), caller.subject())
            });
        tracing::info!(
            target: "gitea_server::diagnostics",
            tool = token_to_secrets::TOOL_NAME,
            event = audit.event,
            actor_issuer = issuer,
            actor_subject = subject,
            target_user = username,
            token_name,
            token_id = ?audit.token_id,
            scopes = %scopes,
            secrets_requested = requested,
            secrets_stored = audit.secrets_stored,
            revocation = audit.revocation,
            "delegated access token"
        );
    }

    async fn package_upload_result(
        &self,
        raw_arguments: Option<Map<String, Value>>,
    ) -> Result<CallToolResult, McpError> {
        let arguments =
            parse_arguments::<package_upload::Arguments>(package_upload::TOOL_NAME, raw_arguments)?;
        // Check the destination before spending the single-use file reference.
        arguments
            .target()
            .validate()
            .map_err(|message| McpError::invalid_params(message, None))?;
        let files = self.files.as_ref().ok_or_else(|| {
            McpError::internal_error(
                "Package uploads are unavailable: configure GITEA_MCP_FILE_PUBLIC_ORIGIN and \
                 GITEA_MCP_PACKAGE_STAGING_DIR; no upstream request was sent",
                None,
            )
        })?;
        let staging = files.package_staging().ok_or_else(|| {
            McpError::internal_error(
                "Package uploads are unavailable: configure GITEA_MCP_PACKAGE_STAGING_DIR; \
                 no upstream request was sent",
                None,
            )
        })?;
        let send_timeout = staging.send_timeout;
        let refused = |error: files::FileError| {
            McpError::invalid_params(error.to_string(), Some(json!({"code": error.code()})))
        };
        let staged = files
            .resolve_upload(self.caller.as_ref(), arguments.data_file.clone())
            .map_err(refused)?;
        let package = files.take_package(&staged).await.map_err(refused)?;
        let (size, sha256) = (package.size, package.sha256);
        // The request owns the staged file until it is finished with it; the
        // file is then closed, deleted, and its share returned in the
        // background.
        let uploaded = self
            .client
            .upload_generic_package(&arguments.target(), package.body, size, send_timeout)
            .await;
        let status = match uploaded {
            Ok(status) => status,
            Err(error) => return self.package_upload_failure(&error),
        };
        self.bound_value(
            package_upload::TOOL_NAME,
            &json!({
                "status": status,
                "owner": arguments.owner,
                "name": arguments.name,
                "version": arguments.version,
                "filename": arguments.filename,
                "size": size,
                "sha256": package_upload::hex(&sha256),
            }),
            false,
        )
    }

    /// Report a failed package upload. When the file may or may not have
    /// arrived, say how to check, because the upload must not be repeated
    /// blindly.
    fn package_upload_failure(&self, error: &ApiError) -> Result<CallToolResult, McpError> {
        let outcome = error.call_outcome();
        if error.is_server_fault() || outcome != CallOutcome::Unknown {
            return gitea_failure(self, error, None);
        }
        let fields = Map::from_iter([(OUTCOME_META.to_string(), outcome_data(outcome))]);
        Ok(self.failure_result(
            &error.to_string(),
            &format!(
                "; {}. To check, call {} with operation_id listPackageFiles, type generic, and \
                 this owner, name, and version, and compare the file's size and sha256",
                retry_guidance(outcome),
                lanes::READ_TOOL
            ),
            Some(MetaObject(fields)),
        ))
    }

    async fn pull_request_merge_result(
        &self,
        raw_arguments: Option<Map<String, Value>>,
    ) -> Result<CallToolResult, McpError> {
        let arguments = parse_arguments::<pull_request_merge::Arguments>(
            pull_request_merge::TOOL_NAME,
            raw_arguments,
        )?;
        let operation =
            gitea_api::catalog::exposed_operation_by_id(pull_request_merge::OPERATION_ID)
                .ok_or_else(|| {
                    McpError::internal_error("pull request merge operation is absent", None)
                })?;
        let merged = arguments.merged();
        let operation_arguments =
            validate_arguments(operation, arguments.into_operation_arguments())?;
        let response = self
            .client
            .execute_operation(operation, operation_arguments)
            .await;
        let identity = (operation, lanes::lane_of(operation));
        let mut response = match response {
            Ok(response) => response,
            Err(error) => return gitea_failure(self, &error, Some(identity)),
        };
        // A refusal keeps Gitea's reason.
        if response.success {
            response.data = merged;
        }
        self.operation_result(response, None, false, None, Some(identity))
    }

    /// Execute one catalog operation through a lane: same schema validation,
    /// same executor, and same ceilings as its flat tool, with the executed
    /// operation's identity inside the measured result metadata.
    async fn lane_result(
        &self,
        lane: lanes::Lane,
        params: CallToolRequestParams,
    ) -> Result<CallToolResult, McpError> {
        refuse_misnamed_fields(params.arguments.as_ref(), lanes::MISNAMED_FIELDS)?;
        let arguments = parse_arguments::<lanes::LaneArguments>(&params.name, params.arguments)?;
        let operation = lanes::resolve(lane, &arguments)?;
        let operation_arguments = validate_arguments(operation, arguments.arguments)?;
        // A call that would be refused locally never asks a person to approve it.
        if operation.human_approval.is_some()
            && let Err(error) = self.client.check_operation(operation, &operation_arguments)
        {
            return gitea_failure(self, &error, Some((operation, lane)));
        }
        if let Some(refusal) = self.lane_approval(
            lane,
            operation,
            &operation_arguments,
            arguments.approval_token.as_deref(),
        )? {
            return Ok(refusal);
        }
        let response = self
            .client
            .execute_operation_with_binary(operation, operation_arguments)
            .await;
        let (response, binary) = match response {
            Ok(response) => response,
            Err(error) => return gitea_failure(self, &error, Some((operation, lane))),
        };
        self.operation_result(
            response,
            binary,
            operation.secret_result,
            operation.produces.first().map(String::as_str),
            Some((operation, lane)),
        )
    }

    fn selection_result(
        &self,
        arguments: Option<Map<String, Value>>,
    ) -> Result<CallToolResult, McpError> {
        let arguments = parse_arguments::<selection::Arguments>(selection::TOOL, arguments)?;
        arguments.validate()?;
        let resource = self
            .store
            .read(&arguments.uri)
            .ok_or_else(|| McpError::resource_not_found(MISSING_RESOURCE_MESSAGE, None))?;
        selection::select(&resource, &arguments, self.policy.context_ceiling_bytes)
    }

    /// Answer a discovery call from the registry, held to the same ceiling as
    /// every other reply.
    fn discovery_result(&self, params: CallToolRequestParams) -> Result<CallToolResult, McpError> {
        if params.name == discovery::SEARCH_TOOL {
            let arguments = parse_arguments::<discovery::SearchArguments>(
                discovery::SEARCH_TOOL,
                params.arguments,
            )?;
            let value = discovery::search(&arguments, index_entries())?;
            return self.bound_value(discovery::SEARCH_TOOL, &value, false);
        }
        refuse_misnamed_fields(
            params.arguments.as_ref(),
            discovery::DESCRIBE_MISNAMED_FIELDS,
        )?;
        let arguments = parse_arguments::<discovery::DescribeArguments>(
            discovery::DESCRIBE_TOOL,
            params.arguments,
        )?;
        let value = discovery::describe(&arguments, &self.published_tools().tools)?;
        self.bound_value(discovery::DESCRIBE_TOOL, &value, false)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateTokenArguments {
    name: String,
    scopes: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListTokenArguments {
    page: Option<u32>,
    limit: Option<u32>,
}

impl ListTokenArguments {
    /// Read the arguments and refuse a page or limit above its published
    /// maximum.
    fn parse(arguments: Option<Map<String, Value>>) -> Result<Self, McpError> {
        let arguments = parse_arguments::<Self>(ACCESS_TOKEN_LIST_TOOL, arguments)?;
        TOKEN_PAGE_RANGE.reject_above_maximum("page", arguments.page)?;
        TOKEN_LIMIT_RANGE.reject_above_maximum("limit", arguments.limit)?;
        Ok(arguments)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeTokenArguments {
    id: Option<i64>,
    name: Option<String>,
    approval_token: Option<String>,
}

impl RevokeTokenArguments {
    /// Pick the single token the caller named.
    ///
    /// `null` and an omitted field both deserialize to `None`, so a call that
    /// names two selectors, one of them `null`, would read here as naming one.
    /// [`parse_arguments`] prevents that: the published schema types both
    /// fields, and a `null` is refused before the arguments reach this type.
    fn into_selector(self) -> Result<AccessTokenSelector, McpError> {
        TOKEN_ID_RANGE.reject_above_maximum("id", self.id)?;
        match (self.id, self.name) {
            (Some(id), None) => Ok(AccessTokenSelector::Id(id)),
            (None, Some(name)) => Ok(AccessTokenSelector::Name(name)),
            _ => Err(McpError::invalid_params(
                "provide exactly one token id or name",
                None,
            )),
        }
    }
}

/// A delegated-token request ready to send: the token request, the secret
/// operation, and each secret's validated operation arguments.
type ValidatedTokenToSecrets = (
    CreateAccessToken,
    &'static OperationSpec,
    Vec<Map<String, Value>>,
);

/// Check everything about a delegated-token request that needs no upstream
/// call, and build the token request and each secret's operation arguments.
fn validate_token_to_secrets(
    arguments: &token_to_secrets::Arguments,
) -> Result<ValidatedTokenToSecrets, McpError> {
    arguments
        .validate()
        .map_err(|message| McpError::invalid_params(message, None))?;
    let request = CreateAccessToken {
        name: arguments.name.clone(),
        scopes: arguments.scopes.clone(),
    };
    gitea_api::validate_create_access_token(&request)
        .and_then(|()| gitea_api::validate_target_username(&arguments.username))
        .map_err(|error| match error {
            ApiError::InvalidAccessTokenInput(message) => McpError::invalid_params(message, None),
            other => McpError::invalid_params(other.to_string(), None),
        })?;
    let operation = gitea_api::catalog::exposed_operation_by_id("updateRepoSecret")
        .ok_or_else(|| McpError::internal_error("repository secret operation is absent", None))?;
    let mut targets = Vec::with_capacity(arguments.secrets.len());
    for secret in &arguments.secrets {
        for (name, value) in [
            ("owner", secret.owner.as_str()),
            ("repo", secret.repo.as_str()),
            ("secretname", secret.name.as_str()),
        ] {
            gitea_api::validate_path_segment(name, value).map_err(|_| {
                McpError::invalid_params(format!("{name} is not a valid path segment"), None)
            })?;
        }
        // The placeholder has the shape of the secret body, so the whole
        // request is schema-checked before any token exists.
        let operation_arguments = Map::from_iter([
            ("owner".to_owned(), Value::String(secret.owner.clone())),
            ("repo".to_owned(), Value::String(secret.repo.clone())),
            ("secretname".to_owned(), Value::String(secret.name.clone())),
            (
                "body".to_owned(),
                json!({"data": "validated-secret-placeholder"}),
            ),
        ]);
        targets.push(validate_arguments(operation, operation_arguments)?);
    }
    Ok((request, operation, targets))
}

/// Refuse commonly misnamed fields and name the published field for each.
///
/// Every misnamed field present is reported at once, so one corrected call
/// succeeds. Only names from `misnamed` are reported, so the message repeats
/// the server's own vocabulary and never a key the caller invented.
fn refuse_misnamed_fields(
    arguments: Option<&Map<String, Value>>,
    misnamed: &[(&str, &str)],
) -> Result<(), McpError> {
    let Some(arguments) = arguments else {
        return Ok(());
    };
    let corrections: Vec<String> = misnamed
        .iter()
        .filter(|(field, _)| arguments.contains_key(*field))
        .map(|(field, published)| format!("`{field}` is not a field; use `{published}`"))
        .collect();
    if corrections.is_empty() {
        return Ok(());
    }
    Err(McpError::invalid_params(
        format!(
            "arguments do not match the tool schema: {}",
            corrections.join("; ")
        ),
        None,
    ))
}

/// Largest integer that every JSON reader holds exactly (2^53 - 1).
const MAX_EXACT_INTEGER: f64 = 9_007_199_254_740_991.0;

/// Rewrite every whole number written with a fraction or an exponent, such as
/// `2.0` or `1e3`, as the same integer.
///
/// JSON Schema 2020-12 counts `2.0` as an integer, so the schema check accepts
/// it, but Gitea does not: it refuses `2.0` in a JSON body, and reads it as
/// `0` in a query or path parameter. The rewrite keeps the value and changes
/// only how it is written, so the schema check and Gitea agree. A number
/// beyond 2^53 - 1 is left as written, because its fraction may already have
/// been lost when it was read.
fn rewrite_whole_numbers(arguments: &mut Map<String, Value>) {
    arguments.values_mut().for_each(rewrite_whole_number);
}

/// Rewrite one value and everything inside it. The recursion is as deep as
/// the arguments are nested, which the JSON parser already limits.
fn rewrite_whole_number(value: &mut Value) {
    match value {
        Value::Number(number) => {
            if let Some(whole) = number
                .as_f64()
                .filter(|_| number.is_f64())
                .filter(|value| value.fract() == 0.0 && value.abs() <= MAX_EXACT_INTEGER)
            {
                // The bound above makes this conversion exact.
                #[allow(clippy::cast_possible_truncation)]
                let whole = whole as i64;
                *number = whole.into();
            }
        }
        Value::Array(items) => items.iter_mut().for_each(rewrite_whole_number),
        Value::Object(members) => members.values_mut().for_each(rewrite_whole_number),
        Value::Null | Value::Bool(_) | Value::String(_) => {}
    }
}

/// Compile an argument schema the way MCP clients read it.
///
/// MCP treats a schema that names no version as JSON Schema 2020-12, so every
/// argument schema is compiled as 2020-12. That version checks `format` only
/// when asked; it is turned on so that dates and email addresses are still
/// refused before Gitea is called. Formats the library does not know, such as
/// Gitea's `int64`, are ignored.
pub(crate) fn compile_schema(
    schema: &Value,
) -> Result<jsonschema::Validator, jsonschema::ValidationError<'static>> {
    #[cfg(test)]
    tests::COMPILATIONS_ON_THIS_THREAD.with(|count| count.set(count.get() + 1));
    jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(schema)
}

/// Check a hand-written tool's arguments against its published input schema,
/// then deserialize them.
///
/// The schema check comes first so that every refusal is explained the same
/// way, by location and kind alone, and so that a `null` is refused as the
/// wrong type rather than read as an omitted field. A deserializer's own
/// message quotes the offending value, which may be a credential or a whole
/// comment body, so it is never surfaced; when the deserializer is stricter
/// than the schema, the refusal is the generic one.
///
/// The arguments are read from the owned value, which moves their strings into
/// `T`; reading from a reference would copy every string, and arguments can be
/// megabytes long.
fn parse_arguments<T>(tool: &str, arguments: Option<Map<String, Value>>) -> Result<T, McpError>
where
    T: for<'de> Deserialize<'de>,
{
    let instance = Value::Object(arguments.unwrap_or_default());
    if let Some(reason) = published_schema_violation(tool, &instance) {
        return Err(McpError::invalid_params(
            format!("arguments do not match the tool schema{reason}"),
            None,
        ));
    }
    T::deserialize(instance)
        .map_err(|_| McpError::invalid_params("arguments do not match the tool schema", None))
}

/// Describe the first way `instance` violates `tool`'s published input schema.
///
/// Returns `None` when the tool is not published or the arguments satisfy its
/// schema.
fn published_schema_violation(tool: &str, instance: &Value) -> Option<String> {
    let error = published_validator(tool)?.iter_errors(instance).next()?;
    Some(describe_schema_error(&error))
}

/// The compiled validator for `tool`'s published input schema, or `None` when
/// no tool of that name is published.
pub(crate) fn published_validator(tool: &str) -> Option<&'static jsonschema::Validator> {
    // Published schemas are immutable per build, so each compiles once, on
    // first use. A schema that does not compile is a defect in this build, not
    // a caller error, and skipping it would silently drop the check that keeps
    // a `null` from reading as an omitted field, so the call panics instead.
    // A test compiles every published schema, so such a build fails CI.
    static VALIDATORS: LazyLock<std::collections::HashMap<String, jsonschema::Validator>> =
        LazyLock::new(|| {
            GiteaMcp::list_tools_payload()
                .tools
                .iter()
                .chain(&client_files::tools())
                .map(|published| {
                    let schema = Value::Object(published.input_schema.as_ref().clone());
                    let validator =
                        compile_schema(&schema).expect("every published input schema compiles");
                    (published.name.to_string(), validator)
                })
                .collect()
        });
    VALIDATORS.get(tool)
}

/// Explain a schema violation by its location and kind, never by its value.
///
/// The result is a suffix for a sentence that already says the arguments do not
/// match: an empty location yields no `at` clause. Expected and received JSON
/// types, required and unexpected property names, and the violated keyword are
/// reported; the offending value is not, because it may be sensitive.
pub(crate) fn describe_schema_error(error: &jsonschema::ValidationError<'_>) -> String {
    let mut message = match schema_named_location(error) {
        Some(location) if !location.is_empty() => format!(" at {location}"),
        _ => String::new(),
    };
    match error.kind() {
        jsonschema::error::ValidationErrorKind::Type { kind } => {
            let expected: Vec<jsonschema::JsonType> = match kind {
                jsonschema::error::TypeKind::Single(single) => vec![*single],
                jsonschema::error::TypeKind::Multiple(set) => set.iter().collect(),
            };
            let expected_names: Vec<&str> = expected.iter().map(|kind| kind.as_str()).collect();
            let received = error.instance();
            let _ = write!(
                message,
                ": expected {}, received {}",
                expected_names.join(" or "),
                json_type_name(received)
            );
            let wants_container = expected.iter().any(|kind| {
                matches!(
                    kind,
                    jsonschema::JsonType::Object | jsonschema::JsonType::Array
                )
            });
            if let (true, Value::String(text)) = (wants_container, received.as_ref()) {
                message.push_str(&describe_encoded_string(text, &expected));
            }
        }
        jsonschema::error::ValidationErrorKind::Required { property } => {
            if let Value::String(property) = property {
                let _ = write!(message, ": missing required property `{property}`");
            } else {
                message.push_str(": missing a required property");
            }
        }
        jsonschema::error::ValidationErrorKind::AdditionalProperties { unexpected } => {
            // A property name is caller data and may itself be a misplaced
            // credential, so only the count is reported.
            let _ = write!(
                message,
                ": {} {} not in the schema",
                unexpected.len(),
                if unexpected.len() == 1 {
                    "property is"
                } else {
                    "properties are"
                }
            );
        }
        _ => {
            if let Some(keyword) = error
                .schema_path()
                .as_str()
                .rsplit('/')
                .next()
                .filter(|keyword| !keyword.is_empty())
            {
                let _ = write!(message, ": violates `{keyword}`");
            }
        }
    }
    message
}

/// The failing location with every caller-chosen key replaced by `*`.
///
/// A property name the schema does not declare (a map key admitted by
/// `additionalProperties` or `patternProperties`) is caller data and may be a
/// misplaced credential. Each step of the evaluation path that descends into
/// the instance is classified, and the instance path is rendered against those
/// steps: declared names and array indexes are kept, caller keys are masked.
/// Returns `None` when the two paths cannot be aligned, so that a location is
/// omitted rather than risked.
fn schema_named_location(error: &jsonschema::ValidationError<'_>) -> Option<String> {
    let schema: Vec<String> = error
        .evaluation_path()
        .iter()
        .map(|segment| segment.to_string())
        .collect();
    // The final segment is the failing keyword itself, evaluated at the
    // instance location rather than descending below it.
    let schema = schema.split_last().map_or(&[][..], |(_, rest)| rest);
    let mut declared = Vec::new();
    let mut position = 0;
    while position < schema.len() {
        // A declared property name is skipped so that a name spelled like a
        // keyword is not read as one. Any other schema text that resembles a
        // keyword can only add a step, which fails the length check below.
        match schema[position].as_str() {
            "properties" => {
                declared.push(true);
                position += 1;
            }
            "items" | "prefixItems" | "additionalItems" | "unevaluatedItems" | "contains" => {
                declared.push(true);
            }
            "additionalProperties" | "unevaluatedProperties" | "patternProperties" => {
                declared.push(false);
            }
            _ => {}
        }
        position += 1;
    }
    let instance: Vec<String> = error
        .instance_path()
        .iter()
        .map(|segment| segment.to_string())
        .collect();
    if instance.len() != declared.len() {
        return None;
    }
    Some(
        instance
            .iter()
            .zip(declared)
            .map(|(segment, declared)| {
                if declared {
                    format!("/{segment}")
                } else {
                    "/*".to_string()
                }
            })
            .collect(),
    )
}

/// Say whether a string that should have been an object or array holds JSON.
///
/// This separates a client that JSON-encoded a valid value twice from one that
/// produced malformed JSON. A parser error names only the failure and its
/// position, so it is safe to repeat.
fn describe_encoded_string(text: &str, expected: &[jsonschema::JsonType]) -> String {
    match serde_json::from_str::<Value>(text) {
        Ok(decoded) => {
            let decoded_type = json_type_name(&decoded);
            let acceptable = expected.iter().any(|kind| kind.as_str() == decoded_type);
            if acceptable {
                format!(
                    "; the string contains a JSON-encoded {decoded_type}, so send that \
                     {decoded_type} itself instead of a string"
                )
            } else {
                format!(
                    "; the string contains a JSON-encoded {decoded_type}, which is not accepted either"
                )
            }
        }
        Err(error) => format!("; the string is not valid JSON either ({error})"),
    }
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Only a name from the published registry can enter diagnostics.
fn published_tool_name(name: &str) -> Option<&'static str> {
    static NAMES: LazyLock<std::collections::HashSet<String>> = LazyLock::new(|| {
        GiteaMcp::list_tools_payload()
            .tools
            .into_iter()
            .map(|tool| tool.name.into_owned())
            .collect()
    });
    NAMES.get(name).map(String::as_str)
}

/// Refuse a tool name this server does not publish.
///
/// An unknown tool stays a protocol error, as MCP requires, with the invalid
/// params code the specification and the MCP SDKs use for it. Method not found
/// would claim that `tools/call` itself is missing. The message does not repeat
/// the name, which is caller-chosen text.
///
/// A catalog operation is executed through its API tool, never as a tool of
/// its own; accepting the operation name here as well would leave that routing
/// bypassable. It is refused with the API tool to call, because a caller holding
/// an operation name deserves the one-line correction rather than a bare miss.
fn unknown_tool(name: &str, arguments: Option<&Map<String, Value>>) -> McpError {
    if let Some(operation) = exposed_operation(name) {
        let lane = arguments.map_or_else(
            || lanes::lane_of(operation),
            |arguments| lanes::lane_of_call(operation, arguments),
        );
        return McpError::invalid_params(
            format!(
                "{} is a catalog operation, not a tool; call {} with operation_id {}",
                operation.tool_name,
                lane.tool_name(),
                operation.tool_name
            ),
            None,
        );
    }
    McpError::invalid_params("unknown tool; tools/list names the published tools", None)
}

/// Whether a published tool's error refuses the caller's arguments rather than
/// reporting a server fault.
fn is_caller_rejection(error: &McpError) -> bool {
    error.code == rmcp::model::ErrorCode::INVALID_PARAMS
        || error.code == rmcp::model::ErrorCode::RESOURCE_NOT_FOUND
}

/// Report a failed Gitea call as a tool result, or as a protocol error when it
/// is a fault in the server's own configuration that the caller cannot fix.
///
/// The text leads with whether the operation happened. The same fact is in
/// `_meta` under [`OUTCOME_META`], beside the operation's identity when there
/// is one, so a caller can tell a safe retry from a dangerous one without
/// parsing prose.
fn gitea_failure(
    mcp: &GiteaMcp,
    error: &ApiError,
    identity: Option<(&OperationSpec, lanes::Lane)>,
) -> Result<CallToolResult, McpError> {
    if error.is_server_fault() {
        let mut mapped = map_operation_error(error);
        if let Some((operation, lane)) = identity {
            mapped.data = Some(lanes::identity_error_data(
                operation,
                lane,
                mapped.data.take(),
            ));
        }
        return Err(mapped);
    }
    let outcome = error.call_outcome();
    let fields = Map::from_iter([(OUTCOME_META.to_string(), outcome_data(outcome))]);
    let meta = match identity {
        Some((operation, lane)) => lanes::identity_meta(operation, lane, Some(MetaObject(fields))),
        None => MetaObject(fields),
    };
    Ok(mcp.failure_result(
        &error.to_string(),
        &format!("; {}", retry_guidance(outcome)),
        Some(meta),
    ))
}

/// Report a failed generated operation with what is known about its outcome.
///
/// A bare failure is an instruction to try again, and for a mutation that is the
/// wrong instruction whenever the request may already have run. The message
/// therefore leads with whether the operation happened, and the same fact is
/// repeated in `data` so a caller can branch on it without parsing prose.
fn map_operation_error(error: &ApiError) -> McpError {
    let outcome = error.call_outcome();
    McpError::internal_error(
        format!("{error}; {}", retry_guidance(outcome)),
        Some(outcome_data(outcome)),
    )
}

/// What a caller should do next, given how far the call got.
///
/// One sentence covers both a refusal and an undeliverable success, because the
/// advice is the same: the call reached Gitea, so reissuing it unchanged either
/// repeats a side effect or earns the same refusal. Only the accompanying
/// detail differs.
const fn retry_guidance(outcome: CallOutcome) -> &'static str {
    match outcome {
        CallOutcome::Completed { .. } => {
            "the call reached Gitea and its outcome is settled, so do not reissue it unchanged"
        }
        CallOutcome::Unknown => {
            "the request was sent and no response arrived, so whether Gitea applied it is \
             unknown; reissuing it may repeat a side effect"
        }
        CallOutcome::NotSent => "the request was never sent, so nothing happened upstream",
    }
}

/// The same facts as [`retry_guidance`], for a caller that branches rather than
/// reads.
fn outcome_data(outcome: CallOutcome) -> Value {
    match outcome {
        CallOutcome::Completed { status } => {
            json!({"outcome": "completed", "status": status, "safe_to_retry": false})
        }
        CallOutcome::Unknown => json!({"outcome": "sent_outcome_unknown", "safe_to_retry": false}),
        CallOutcome::NotSent => json!({"outcome": "not_sent", "safe_to_retry": true}),
    }
}

/// Report a failed hand-written call.
///
/// Gitea refusing a call is not this server malfunctioning, so a refusal is a
/// tool result marked `is_error`, the same form the generated lanes produce.
/// Invalid token input is refused as an argument error, which
/// [`GiteaMcp::invoke_tool`] also delivers as a tool result.
fn upstream_failure(mcp: &GiteaMcp, error: &ApiError) -> Result<CallToolResult, McpError> {
    if let ApiError::InvalidAccessTokenInput(message) = error {
        return Err(McpError::invalid_params((*message).to_string(), None));
    }
    gitea_failure(mcp, error, None)
}

/// The payload an oversized response would have inlined, plus its media type.
///
/// A decoded string is stored as its own bytes rather than as JSON: the point of
/// the resource is that reading it yields the log or diff itself, not a
/// quote-escaped copy of one. Everything else round-trips as JSON.
fn payload_bytes(
    response: &gitea_api::OperationResponse,
    declared: Option<&str>,
) -> Option<(Vec<u8>, String)> {
    // `execute_operation` decodes by the response header when present and falls
    // back to the operation's declared `produces`. Classifying here without that
    // fallback would read a headerless JSON body as binary.
    let effective = response.content_type.as_deref().or(declared).unwrap_or("");
    match &response.data {
        // A decoded string is stored as its own bytes so that reading the
        // resource yields the log or diff itself. That is only right when the
        // media type says text: a JSON body that happens to decode to a string
        // is still JSON, and storing it unquoted would label invalid JSON as
        // `application/json`.
        // Labelled with the same effective type used to decode it. Reading the
        // header alone would file a headerless text/html response as text/plain,
        // discarding the declared type that decoding had already relied on.
        Value::String(text) if !declares_json(effective) => Some((
            text.as_bytes().to_vec(),
            bounded_media_type(if effective.is_empty() {
                "text/plain"
            } else {
                effective
            }),
        )),
        // A declared binary response arrives base64-encoded inside a JSON
        // envelope, which inflates it by a third. Storing that expansion would
        // put an artifact the transport accepted above the store's object cap
        // purely because of the encoding, and would hand back an envelope
        // rather than the file. The original bytes are restored instead.
        //
        // Gated on the declared media type, mirroring the only condition under
        // which `gitea-api` synthesises this wrapper: a body that is neither
        // JSON nor text. Shape alone is not enough — `GitBlobResponse` and
        // `ContentsResponse` both declare `encoding` and `content`, and Gitea
        // omits empty fields, so a blob can serialise to exactly those two keys
        // while being a real JSON response whose other fields matter.
        Value::Object(fields)
            if !is_textual_media_type(effective)
                && fields.len() == 2
                && fields.get("encoding").and_then(Value::as_str) == Some("base64")
                && fields.contains_key("content") =>
        {
            let encoded = fields.get("content").and_then(Value::as_str)?;
            Some((
                BASE64_STANDARD.decode(encoded).ok()?,
                bounded_media_type(
                    response
                        .content_type
                        .as_deref()
                        .unwrap_or("application/octet-stream"),
                ),
            ))
        }
        other => Some((
            serde_json::to_vec(other).ok()?,
            "application/json".to_string(),
        )),
    }
}

/// A leading slice of a textual payload, cut on a character boundary.
fn text_preview(data: &Value, payload: &[u8]) -> Option<String> {
    if !data.is_string() {
        return None;
    }
    let text = std::str::from_utf8(payload).ok()?;
    if text.len() <= RESOURCE_PREVIEW_BYTES {
        return Some(text.to_string());
    }
    let mut end = RESOURCE_PREVIEW_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    Some(text[..end].to_string())
}

/// Render a stored payload as MCP resource contents.
///
/// Text is returned as text and anything else as a blob, so a caller reading a
/// log gets the log rather than an encoded copy of it. The sensitivity
/// classification travels with the payload, not with the reply that displaced
/// it: a gateway inspecting only this response would otherwise see a
/// credential-bearing body with nothing marking it as one.
/// What to say when a handle names no live payload.
///
/// Deliberately does not direct a re-run. Every generated operation can displace
/// a payload, destructive ones included, and the call that produced the handle
/// already completed; telling a caller to repeat it would invite a second side
/// effect in order to recover a copy of the first one's result.
/// The metadata a call result carries: the sensitivity marker when the result
/// is sensitive, plus the executed operation's identity when the call arrived
/// through a lane. Built before any measurement so nothing rides outside the
/// ceiling.
fn result_meta(
    sensitive: bool,
    identity: Option<(&OperationSpec, lanes::Lane)>,
) -> Option<MetaObject> {
    let mut fields = Map::new();
    if sensitive {
        fields.insert(SENSITIVE_RESULT_META.to_string(), Value::Bool(true));
    }
    if let Some((operation, lane)) = identity {
        return Some(lanes::identity_meta(
            operation,
            lane,
            Some(MetaObject(fields)),
        ));
    }
    if fields.is_empty() {
        return None;
    }
    Some(MetaObject(fields))
}

/// Whether metadata carries the sensitivity marker.
fn meta_is_sensitive(meta: Option<&MetaObject>) -> bool {
    meta.and_then(|meta| meta.0.get(SENSITIVE_RESULT_META))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// Count serialized bytes without allocating a second copy. Stop as soon as
/// the value cannot fit. An encoding failure also makes it ineligible.
fn encoded_len_within<T: serde::Serialize + ?Sized>(value: &T, ceiling: usize) -> Option<usize> {
    struct Remaining(usize);

    impl std::io::Write for Remaining {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(bytes.len())
                .ok_or(std::io::ErrorKind::WriteZero)?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut remaining = Remaining(ceiling);
    serde_json::to_writer(&mut remaining, value).ok()?;
    Some(ceiling - remaining.0)
}

/// Serialized size of a value, as the transport will send it.
fn measured_len<T: serde::Serialize>(value: &T) -> usize {
    // An unserializable reply is treated as unboundedly large so that shedding
    // still runs; it cannot be returned to a caller either way.
    encoded_len_within(value, usize::MAX).unwrap_or(usize::MAX)
}

/// Assemble the replacement reply and hold it to `ceiling`.
///
/// Convenience is shed under pressure, largest first: the excerpt, then the
/// declared headers. The handle is never shed, since carrying it is the reply's
/// whole purpose, and `headers_omitted` records the loss so a caller comparing
/// against an inline result does not find headers silently missing.
///
/// Every decision is made by measuring the assembled `CallToolResult`, because
/// that is what the transport serialises: it repeats the whole document as an
/// escaped text block and carries the resource link, so the structured member
/// alone understates it by more than half.
/// The resource link a displaced reply carries, when the payload was kept.
fn resource_link(
    stored: Option<&resources::StoredResource>,
    payload_bytes_len: usize,
) -> Option<rmcp::model::Resource> {
    stored.map(|stored| {
        rmcp::model::Resource::new(stored.uri.clone(), stored.operation_id.clone())
            .with_description(format!(
                "{payload_bytes_len}-byte {} payload from {}, held until it expires",
                stored.content_type, stored.operation_id
            ))
            .with_mime_type(stored.content_type.clone())
    })
}

fn fit_reply_to_ceiling(
    mut summary: Value,
    link: Option<&rmcp::model::Resource>,
    preview: Option<String>,
    meta: Option<&MetaObject>,
    ceiling: usize,
) -> CallToolResult {
    // Every field the caller will actually receive is present before anything is
    // measured. `is_error` and the sensitivity metadata used to be attached by
    // the caller after fitting, which put them outside every size decision — and
    // since the excerpt search consumes exactly the space that remains, anything
    // added afterwards pushed the reply back over the ceiling.
    let assemble = |summary: &Value| {
        let mut result = CallToolResult::structured(summary.clone());
        if let Some(link) = link.cloned() {
            result
                .content
                .push(rmcp::model::ContentBlock::ResourceLink(link));
        }
        result.is_error = Some(false);
        result.meta = meta.cloned();
        result
    };

    // Convenience is shed under pressure, largest first: the excerpt, then the
    // declared headers. The handle is never shed — carrying it is the reply's
    // whole purpose.
    if let Some(preview) = preview
        && summary["payload"]["retained"] == Value::Bool(true)
    {
        // The largest prefix that still fits, found by measuring rather than by
        // estimating. A byte added to the summary costs more than a byte in the
        // reply, since the document is repeated as an escaped text block, and
        // the multiplier depends on the content — so arithmetic here would be a
        // guess.
        // Searched over character boundaries rather than byte offsets. Snapping
        // a byte midpoint backwards onto a boundary can land below the low bound
        // inside a multibyte scalar, leaving the bound unchanged and the search
        // running forever — a non-ASCII log would pin a worker after the
        // upstream call had already succeeded.
        let boundaries: Vec<usize> = preview
            .char_indices()
            .map(|(index, _)| index)
            .chain(std::iter::once(preview.len()))
            .filter(|index| *index > 0 && *index <= RESOURCE_PREVIEW_BYTES)
            .collect();
        let mut low = 0;
        let mut high = boundaries.len();
        let mut best: Option<String> = None;
        while low < high {
            let middle = usize::midpoint(low, high);
            let end = boundaries[middle];
            let mut candidate = summary.clone();
            if let Some(entry) = candidate.get_mut("payload").and_then(Value::as_object_mut) {
                entry.insert(
                    "preview".to_string(),
                    Value::String(preview[..end].to_string()),
                );
            }
            if measured_len(&assemble(&candidate)) <= ceiling {
                best = Some(preview[..end].to_string());
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        if let Some(best) = best
            && let Some(entry) = summary.get_mut("payload").and_then(Value::as_object_mut)
        {
            entry.insert("preview".to_string(), Value::String(best));
        }
    }
    if measured_len(&assemble(&summary)) > ceiling {
        if let Some(headers) = summary.get_mut("headers") {
            *headers = json!({});
        }
        if let Some(entry) = summary.get_mut("payload").and_then(Value::as_object_mut) {
            entry.insert("headers_omitted".to_string(), Value::Bool(true));
        }
    }
    assemble(&summary)
}

/// A line-per-operation index of the exposed catalog.
///
/// Served as a resource that costs nothing until it is asked for, and mirrored
/// by `catalog_search`, which filters the same rows, and `catalog_describe`,
/// which expands one of them. All three derive from the registry; deprecated
/// operations appear in none of them, though exact-name describe and dispatch
/// still answer for one.
///
/// One line per operation: name, risk, domain, required arguments, summary.
/// Tab-separated so it can be split without a parser, summary last because it
/// is the only field that contains spaces.
fn catalog_index() -> String {
    static INDEX: LazyLock<String> = LazyLock::new(|| {
        let mut lines = String::with_capacity(64 * 1024);
        lines.push_str("# name\trisk\tdomain\trequired\tsummary\n");
        for entry in index_entries() {
            let _ = writeln!(
                lines,
                "{}\t{}\t{}\t{}\t{}",
                entry.name, entry.risk, entry.domain, entry.required, entry.summary,
            );
        }
        lines
    });
    INDEX.clone()
}

pub(crate) struct IndexEntry {
    /// Operation name for a catalog operation, tool name for a published tool.
    pub(crate) name: String,
    pub(crate) risk: &'static str,
    pub(crate) domain: String,
    pub(crate) required: String,
    pub(crate) summary: String,
    /// From the published metadata channel, so hand-written replacements keep
    /// their upstream identity. Absent for tools with no upstream operation.
    pub(crate) operation_id: Option<String>,
    pub(crate) administrative: bool,
    pub(crate) sensitive: bool,
    pub(crate) search: discovery::SearchText,
}

/// One entry per registered tool, derived from the registry itself.
///
/// Risk and required arguments come from the published `Tool` — its annotations
/// and its input schema — rather than from a table maintained beside it. A
/// hand-maintained table drifts silently: it labelled `repository_bootstrap` a
/// mutation while the tool it describes is annotated destructive, and omitted
/// required arguments that the schema demands. Deriving from the same object a
/// caller receives makes that disagreement impossible rather than merely
/// tested-for. The operation id, administrative flag, and sensitive-result
/// flag come from the same object's metadata channel for the same reason: a
/// generated-catalog lookup misses the hand-written tools, which are exactly
/// the credential-bearing ones a misclassification matters for.
///
/// The summary still comes from the generated catalog where there is one, since
/// a tool's description carries selection guidance and a risk sentence that
/// would bloat every line.
///
/// The required column names what a caller cannot omit. A schema states that in
/// two ways: unconditionally in `required`, and as a choice in a `oneOf` whose
/// branches each require a different argument. A tool with only the second form
/// is still uncallable without one of them, so reading `required` alone would
/// print an empty column for a call that cannot be made — worse than saying
/// nothing, because the index is what a caller consults instead of the schema.
/// The choice is rendered `a|b` to distinguish it from the comma-joined
/// conjunction.
pub(crate) fn required_arguments(input_schema: &Map<String, Value>) -> String {
    let names = |value: Option<&Value>| -> Vec<String> {
        value
            .and_then(Value::as_array)
            .map(|names| {
                names
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };

    let mut columns = names(input_schema.get("required"));
    if let Some(branches) = input_schema.get("oneOf").and_then(Value::as_array) {
        let choice: Vec<String> = branches
            .iter()
            .filter_map(|branch| {
                let branch_required = names(branch.get("required"));
                (!branch_required.is_empty()).then(|| branch_required.join(","))
            })
            .collect();
        if !choice.is_empty() {
            columns.push(choice.join("|"));
        }
    }
    columns.join(",")
}

pub(crate) fn index_entries() -> &'static [IndexEntry] {
    static ENTRIES: LazyLock<Vec<IndexEntry>> = LazyLock::new(build_index_entries);
    &ENTRIES
}

/// The search domain of a published tool. Stated per tool because tool names
/// carry no domain separator; a catalog operation's domain is the part of its
/// name before the dot.
///
/// # Panics
///
/// Panics for a name that is not a published tool. Every published tool is
/// listed here, which a test checks against the registry.
pub(crate) fn hand_written_domain(tool: &str) -> &'static str {
    match tool {
        SERVER_VERSION_TOOL => "server",
        ACCESS_TOKEN_CREATE_TOOL
        | ACCESS_TOKEN_LIST_TOOL
        | ACCESS_TOKEN_REVOKE_TOOL
        | token_to_secrets::TOOL_NAME => "access_token",
        bootstrap::TOOL_NAME | repository_secret::TOOL_NAME | pull_request_merge::TOOL_NAME => {
            "repository"
        }
        package_upload::TOOL_NAME => "package",
        client_files::UPLOAD_TOOL | client_files::DOWNLOAD_TOOL => "file",
        selection::TOOL => "result",
        discovery::SEARCH_TOOL | discovery::DESCRIBE_TOOL => "catalog",
        lanes::READ_TOOL
        | lanes::MUTATE_TOOL
        | lanes::UPDATE_TOOL
        | lanes::DESTROY_TOOL
        | lanes::ADMIN_TOOL => "api",
        other => panic!("{other} is not a published tool"),
    }
}

fn build_index_entries() -> Vec<IndexEntry> {
    // Two sources, one rule: each row is derived from the object that defines
    // it. A published tool describes itself through its annotations, schema,
    // and metadata; a catalog operation describes itself through the same
    // generated spec the lanes validate against. Nothing is maintained beside
    // them, so no row can disagree with what a call will actually do.
    //
    // The lanes are excluded deliberately: the index is a catalog of
    // operations to execute, and a lane is how one is executed, not one of
    // them.
    let mut entries: Vec<IndexEntry> = GiteaMcp::list_tools_payload()
        .tools
        .into_iter()
        .filter(|tool| lanes::Lane::from_tool_name(&tool.name).is_none())
        .map(|tool| {
            let name = tool.name.to_string();
            let annotations = tool.annotations.as_ref();
            let risk = if annotations.and_then(|a| a.destructive_hint) == Some(true) {
                "destructive"
            } else if annotations.and_then(|a| a.read_only_hint) == Some(true) {
                "read"
            } else {
                "mutation"
            };
            let meta = tool.meta.as_ref();
            let meta_bool = |key: &str| {
                meta.and_then(|meta| meta.0.get(key))
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            };
            IndexEntry {
                search: discovery::SearchText::new(
                    &name,
                    meta.and_then(|meta| meta.0.get("org.cacahuate/operationId"))
                        .and_then(Value::as_str),
                    tool.description.as_deref().unwrap_or_default(),
                    None,
                    None,
                ),
                operation_id: meta
                    .and_then(|meta| meta.0.get("org.cacahuate/operationId"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
                administrative: meta_bool("org.cacahuate/administrative"),
                sensitive: meta_bool(SENSITIVE_RESULT_META),
                domain: hand_written_domain(&name).to_string(),
                required: required_arguments(&tool.input_schema),
                summary: tool.description.as_deref().unwrap_or_default().to_string(),
                name,
                risk,
            }
        })
        .collect();

    entries.extend(
        operation_catalog()
            .operations
            .iter()
            .filter(|operation| operation.exposed && !operation.deprecated.is_deprecated())
            .map(|operation| IndexEntry {
                search: discovery::SearchText::new(
                    &operation.tool_name,
                    Some(&operation.operation_id),
                    &operation.summary,
                    operation.agent_guidance.as_deref(),
                    Some(&operation.path),
                ),
                operation_id: Some(operation.operation_id.clone()),
                administrative: operation.administrative,
                sensitive: operation.secret_result,
                domain: operation
                    .tool_name
                    .split_once('.')
                    .map_or_else(|| "server".to_string(), |(domain, _)| domain.to_string()),
                name: operation.tool_name.clone(),
                risk: operation.risk.as_str(),
                required: required_arguments(&operation.input_schema),
                summary: operation.summary.clone(),
            }),
    );
    entries
}

/// Whether a `resources/list` page carries the catalog index.
///
/// The cursorless page only. Keying on "no next cursor" as well would put it on
/// the terminal page too, repeating it once per traversal.
const fn lists_catalog_index(cursor: Option<&str>) -> bool {
    cursor.is_none()
}

/// The refusal for a URI that names no stored payload. It does not repeat the
/// URI: `resources/read` sets no length limit of its own, and the caller's
/// text could be a misplaced credential.
const MISSING_RESOURCE_MESSAGE: &str = "no stored payload at that URI; retained payloads \
     expire and may be evicted. Repeating the operation that produced it would repeat any side \
     effect it had.";

fn resource_contents(stored: resources::StoredResource) -> rmcp::model::ResourceContents {
    let meta = stored.sensitive.then(|| {
        MetaObject(Map::from_iter([(
            SENSITIVE_RESULT_META.to_string(),
            Value::Bool(true),
        )]))
    });
    // Representation follows the declared media type, not whether the bytes
    // happen to decode. An archive or an image can be accidentally valid UTF-8,
    // and returning one as text would present a caller with mojibake in place of
    // the file it asked for.
    let as_text = is_textual_media_type(&stored.content_type)
        .then(|| String::from_utf8(stored.body.to_vec()).ok())
        .flatten();
    match as_text {
        Some(text) => rmcp::model::ResourceContents::TextResourceContents {
            uri: stored.uri,
            mime_type: Some(stored.content_type),
            text,
            meta,
        },
        None => rmcp::model::ResourceContents::BlobResourceContents {
            uri: stored.uri,
            mime_type: Some(stored.content_type),
            blob: BASE64_STANDARD.encode(stored.body),
            meta,
        },
    }
}

/// Retained payloads named in one `resources/list` page.
const RESOURCE_PAGE_SIZE: usize = 50;

/// Longest media type carried into a reply or a stored resource.
///
/// Upstream copies the response `Content-Type` without a length bound, so a
/// pathological value would otherwise appear in the summary, the resource
/// metadata, and the link description at once, defeating the ceiling from three
/// directions. A media type is a label; anything past this is not one.
const MAX_MEDIA_TYPE_BYTES: usize = 128;

/// Truncate a media type to [`MAX_MEDIA_TYPE_BYTES`] on a character boundary.
fn bounded_media_type(media_type: &str) -> String {
    if media_type.len() <= MAX_MEDIA_TYPE_BYTES {
        return media_type.to_string();
    }
    let mut end = MAX_MEDIA_TYPE_BYTES;
    while end > 0 && !media_type.is_char_boundary(end) {
        end -= 1;
    }
    media_type[..end].to_string()
}

/// Whether a media type denotes JSON, whose serialized form must be preserved.
fn declares_json(media_type: &str) -> bool {
    let normalized = media_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    normalized == "application/json" || normalized.ends_with("+json")
}

/// Whether a media type denotes text a caller should read directly.
fn is_textual_media_type(media_type: &str) -> bool {
    let normalized = media_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    normalized.starts_with("text/")
        || normalized.ends_with("+json")
        || normalized.ends_with("+xml")
        || matches!(
            normalized.as_str(),
            "application/json" | "application/xml" | "application/x-ndjson"
        )
}

fn access_token_tools() -> [Tool; 3] {
    [
        access_token_create_tool(),
        access_token_list_tool(),
        access_token_revoke_tool(),
    ]
}

fn access_token_create_tool() -> Tool {
    let mut tool = Tool::new(
        Cow::Borrowed(ACCESS_TOKEN_CREATE_TOOL),
        Cow::Borrowed(
            "Create a scoped Gitea access token. The token value is returned once as a sensitive result.",
        ),
        Arc::new(json_object_schema(
            json!({
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 255,
                    "pattern": "^(?![+-]?[0-9]+$).+$"
                },
                "scopes": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 9,
                    "uniqueItems": true,
                    "items": {
                        "type": "string",
                        "enum": token_scopes()
                    }
                }
            }),
            &["name", "scopes"],
        )),
    )
    .with_annotations(
        ToolAnnotations::new()
            .read_only(false)
            .destructive(false)
            .idempotent(false)
            .open_world(false),
    );
    tool.output_schema = Some(Arc::new(displaceable_output_schema(
        access_token_created_properties(),
        ACCESS_TOKEN_CREATED_REQUIRED,
    )));
    tool.meta = Some(tool_meta("userCreateToken", "mutation", true));
    tool
}

/// The shape of a created token.
///
/// Used twice, and the two uses must not be conflated: as this tool's own
/// output, where the whole reply can be displaced above the ceiling, and nested
/// inside the bootstrap report, where it cannot — displacement replaces an
/// entire result, never a field within one. Wrapping the nested use in the
/// displaceable union would advertise a shape the runtime never produces there.
pub(crate) const ACCESS_TOKEN_CREATED_REQUIRED: &[&str] = &[
    "id",
    "name",
    "scopes",
    "token",
    "token_last_eight",
    "created_at",
];

pub(crate) fn access_token_created_properties() -> Value {
    json!({
        "id": {"type": "integer"},
        "name": {"type": "string"},
        "scopes": {"type": "array", "items": {"type": "string"}},
        "token": {"type": "string"},
        "token_last_eight": {"type": "string"},
        "created_at": {"type": ["string", "null"]}
    })
}

/// The nested form: no displaced alternative.
pub(crate) fn access_token_created_schema() -> Map<String, Value> {
    json_object_schema(
        access_token_created_properties(),
        ACCESS_TOKEN_CREATED_REQUIRED,
    )
}

fn access_token_list_tool() -> Tool {
    let mut tool = Tool::new(
        Cow::Borrowed(ACCESS_TOKEN_LIST_TOOL),
        Cow::Borrowed("List access-token metadata without returning token values."),
        Arc::new(json_object_schema(
            json!({
                "page": TOKEN_PAGE_RANGE.schema("Page number, starting at 1."),
                "limit": TOKEN_LIMIT_RANGE.schema("Tokens per page.")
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
    tool.output_schema = Some(Arc::new(displaceable_output_schema(
        json!({
            "tokens": {
                "type": "array",
                "maxItems": 100,
                "items": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "integer"},
                        "name": {"type": "string"},
                        "scopes": {"type": "array", "items": {"type": "string"}},
                        "token_last_eight": {"type": "string"},
                        "created_at": {"type": ["string", "null"]},
                        "last_used_at": {"type": ["string", "null"]}
                    },
                    "required": [
                        "id", "name", "scopes", "token_last_eight", "created_at", "last_used_at"
                    ],
                    "additionalProperties": false
                }
            },
            "pagination": pagination_output_schema()
        }),
        &["tokens"],
    )));
    tool.meta = Some(tool_meta("userGetTokens", "read", false));
    tool
}

fn access_token_revoke_tool() -> Tool {
    // Exactly one of `id` or `name` is required, and that choice is enforced by
    // `RevokeTokenArguments::into_selector` rather than stated here as a
    // root-level `oneOf`. A client whose tool definitions must satisfy the
    // Anthropic API rejects an input schema with a root-level combinator and
    // drops the offending tool from its catalog, so declaring the choice in the
    // schema costs the whole revoke capability on those clients. Validating one
    // layer later keeps the tool reachable and still refuses a call that names
    // neither selector or both. Nesting a combinator under a property is
    // accepted, but that would rename the arguments callers already use.
    let input_schema = json_object_schema(
        json!({
            "id": TOKEN_ID_RANGE.schema("Gitea's numeric ID of the token."),
            "name": {
                "type": "string",
                "minLength": 1,
                "maxLength": 255,
                "pattern": "^(?![+-]?[0-9]+$).+$"
            },
            "approval_token": approval_token_schema()
        }),
        &[],
    );
    let mut tool = Tool::new(
        Cow::Borrowed(ACCESS_TOKEN_REVOKE_TOOL),
        Cow::Borrowed(
            "Revoke an access token by exactly one explicit Gitea name or numeric ID. Every call \
             needs a named person's approval: the call returns approval_required with an \
             approvalUrl to show a person and an approvalToken to keep; after approval, call \
             again with the same arguments and approval_token. One approval admits one attempt, \
             even if it fails. Without human approval configured every call returns \
             approval_unavailable and nothing is sent.",
        ),
        Arc::new(input_schema),
    )
    .with_annotations(
        ToolAnnotations::new()
            .read_only(false)
            .destructive(true)
            .idempotent(true)
            .open_world(false),
    );
    tool.output_schema = Some(Arc::new(displaceable_output_schema(
        json!({"revoked": {"type": "boolean"}}),
        &["revoked"],
    )));
    tool.meta = Some(tool_meta("userDeleteAccessToken", "destructive", false));
    tool
}

/// The published form of an `approval_token` argument.
pub(crate) fn approval_token_schema() -> Value {
    json!({
        "type": "string",
        "minLength": approval::ENCODED_TOKEN_LEN,
        "maxLength": approval::ENCODED_TOKEN_LEN,
        "description": approval::gate::TOKEN_ARGUMENT_DESCRIPTION
    })
}

pub(crate) fn json_object_schema(properties: Value, required: &[&str]) -> Map<String, Value> {
    let mut schema = Map::from_iter([
        ("type".to_string(), Value::String("object".to_string())),
        ("properties".to_string(), properties),
        ("additionalProperties".to_string(), Value::Bool(false)),
    ]);
    if !required.is_empty() {
        schema.insert("required".to_string(), json!(required));
    }
    schema
}

/// The largest integer that every JSON client can send and read exactly:
/// 2^53 - 1.
///
/// RFC 7493 (I-JSON), section 2.2, says a receiver cannot be expected to treat
/// an integer outside this range as exact, and JavaScript clients cannot. Some
/// model APIs also refuse a whole tool list when one schema holds a larger
/// number, so no published bound may exceed this one.
pub(crate) const MAX_EXACT_JSON_INTEGER: i64 = (1 << 53) - 1;

/// The allowed range of one whole-number argument of a hand-written tool.
///
/// The same value builds the published schema and the check in code, so the
/// two cannot drift apart. The check is needed because arguments are read into
/// Rust types before anything consults the schema, and these maximums are
/// lower than the Rust types allow.
#[derive(Clone, Copy, Debug)]
pub(crate) struct IntegerRange {
    pub(crate) minimum: i64,
    pub(crate) maximum: i64,
}

impl IntegerRange {
    /// A range. Either end beyond [`MAX_EXACT_JSON_INTEGER`] in size fails to
    /// compile when the range is a constant.
    pub(crate) const fn new(minimum: i64, maximum: i64) -> Self {
        assert!(
            -MAX_EXACT_JSON_INTEGER <= minimum
                && minimum <= maximum
                && maximum <= MAX_EXACT_JSON_INTEGER
        );
        Self { minimum, maximum }
    }

    /// Every integer a JSON client can send exactly, for a field with no
    /// narrower meaningful limit.
    pub(crate) const EXACT_JSON: Self = Self::new(-MAX_EXACT_JSON_INTEGER, MAX_EXACT_JSON_INTEGER);

    /// The JSON Schema for this field. The range is also written in the
    /// description, because some clients remove `minimum` and `maximum` before
    /// the model sees the schema.
    pub(crate) fn schema(self, description: &str) -> Value {
        let range = format!("A whole number from {} to {}.", self.minimum, self.maximum);
        let description = if description.is_empty() {
            range
        } else {
            format!("{description} {range}")
        };
        json!({
            "type": "integer",
            "minimum": self.minimum,
            "maximum": self.maximum,
            "description": description
        })
    }

    /// Refuse a value above the maximum, worded like a published-schema
    /// violation. The value itself is never quoted.
    pub(crate) fn reject_above_maximum<T: TryInto<i128>>(
        self,
        field: &str,
        value: Option<T>,
    ) -> Result<(), McpError> {
        // Every integer type in use fits in i128; one that did not would be
        // above any maximum.
        let above = |value: T| {
            value
                .try_into()
                .map_or(true, |value| value > i128::from(self.maximum))
        };
        if value.is_some_and(above) {
            return Err(McpError::invalid_params(
                format!("arguments do not match the tool schema at /{field}: violates `maximum`"),
                None,
            ));
        }
        Ok(())
    }
}

/// Allowed `page` for `access_token_list`: up to the largest signed 32-bit
/// number, the smallest integer limit seen among model APIs. Gitea never has
/// that many pages of tokens.
const TOKEN_PAGE_RANGE: IntegerRange = IntegerRange::new(1, i32::MAX as i64);

/// Allowed `limit` for `access_token_list`, matching the client's page cap.
const TOKEN_LIMIT_RANGE: IntegerRange = IntegerRange::new(1, gitea_api::MAX_TOKEN_RESULTS as i64);

/// Allowed `id` for `access_token_revoke`. Gitea stores IDs as signed 64-bit
/// numbers, but no JSON client can send one above 2^53 - 1 exactly.
const TOKEN_ID_RANGE: IntegerRange = IntegerRange::new(1, MAX_EXACT_JSON_INTEGER);

/// A hand-written tool's output schema, admitting a displaced reply.
///
/// Every result can be displaced above the context ceiling, so every output
/// schema has to describe both shapes or a large reply would violate the
/// contract its tool advertises. Declared the way the generated schema declares
/// it: one object type, the union of both property sets, and a `oneOf` over
/// which set is required.
///
/// Two of these tools cannot realistically reach the ceiling — a single token, a
/// version string — and are declared alike anyway. A caller should not have to
/// know which tools can displace, and the exception is what would rot.
///
/// Separate from [`json_object_schema`] because that also builds *input*
/// schemas, where there is nothing to displace and an empty `required` would
/// make the `oneOf` invalid.
pub(crate) fn displaceable_output_schema(
    properties: Value,
    required: &[&str],
) -> Map<String, Value> {
    let mut properties = properties;
    if let Some(map) = properties.as_object_mut() {
        map.insert("tool".to_string(), json!({"type": "string"}));
        map.insert("payload".to_string(), displaced_payload_schema());
    }
    Map::from_iter([
        ("type".to_string(), Value::String("object".to_string())),
        ("properties".to_string(), properties),
        ("additionalProperties".to_string(), Value::Bool(false)),
        // Exactly one of the two: the result itself, or an account of where it
        // went. Both optional would let a reply carrying neither pass.
        (
            "oneOf".to_string(),
            json!([
                {"required": required},
                {"required": ["tool", "payload"]}
            ]),
        ),
    ])
}

/// How a displaced payload is described, wherever it appears.
fn displaced_payload_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "inlined": {"type": "boolean"},
            "retained": {"type": "boolean"},
            "reason": {"type": "string"},
            "detail": {"type": "string"},
            "bytes": {"type": "integer"},
            "context_ceiling_bytes": {"type": "integer"},
            "resource_uri": {"type": "string"},
            "media_type": {"type": "string"},
            "preview": {"type": "string"},
            "headers_omitted": {"type": "boolean"}
        },
        "required": [
            "inlined",
            "retained",
            "reason",
            "bytes",
            "context_ceiling_bytes"
        ],
        "additionalProperties": false
    })
}

fn tool_meta(operation_id: &str, risk: &str, sensitive: bool) -> MetaObject {
    MetaObject(Map::from_iter([
        (
            "org.cacahuate/operationId".to_string(),
            Value::String(operation_id.to_string()),
        ),
        (
            "org.cacahuate/administrative".to_string(),
            Value::Bool(true),
        ),
        (
            "org.cacahuate/risk".to_string(),
            Value::String(risk.to_string()),
        ),
        (SENSITIVE_RESULT_META.to_string(), Value::Bool(sensitive)),
    ]))
}

pub(crate) fn token_scopes() -> Vec<String> {
    let mut scopes = vec!["all".to_string()];
    for access in ["read", "write"] {
        for domain in [
            "activitypub",
            "admin",
            "issue",
            "misc",
            "notification",
            "organization",
            "package",
            "repository",
            "user",
        ] {
            scopes.push(format!("{access}:{domain}"));
        }
    }
    scopes
}

fn server_version_tool() -> Tool {
    let input_schema = Map::from_iter([
        ("type".to_string(), Value::String("object".to_string())),
        ("properties".to_string(), Value::Object(Map::new())),
        ("additionalProperties".to_string(), Value::Bool(false)),
    ]);
    let output_schema = server_version_output_schema();
    let mut tool = Tool::new(
        Cow::Borrowed(SERVER_VERSION_TOOL),
        Cow::Borrowed("Return the upstream Gitea version."),
        Arc::new(input_schema),
    )
    .with_annotations(
        ToolAnnotations::new()
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(false),
    );
    tool.output_schema = Some(Arc::new(output_schema));
    // The upstream operation this tool replaces, so discovery resolves the
    // ledger's `getVersion` mapping to it like every other replacement.
    tool.meta = Some(MetaObject(Map::from_iter([
        (
            "org.cacahuate/operationId".to_string(),
            Value::String("getVersion".to_string()),
        ),
        (
            "org.cacahuate/risk".to_string(),
            Value::String("read".to_string()),
        ),
        (
            "org.cacahuate/administrative".to_string(),
            Value::Bool(false),
        ),
        (SENSITIVE_RESULT_META.to_string(), Value::Bool(false)),
    ])));
    tool
}

fn server_version_output_schema() -> Map<String, Value> {
    displaceable_output_schema(json!({"version": {"type": "string"}}), &["version"])
}

fn pagination_output_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "next_page": {"type": ["integer", "null"], "minimum": 1},
            "total_count": {"type": ["integer", "null"], "minimum": 0},
            "complete": {"type": ["boolean", "null"]}
        },
        "required": ["next_page", "total_count", "complete"],
        "additionalProperties": false
    })
}

/// Result shape shared by every generated tool.
///
/// A successful result carries either its payload in `data` or, when the payload
/// was above the context-scale ceiling, a `payload` handle naming where it went.
/// Exactly one of the two is present: declaring both optional would let a result
/// satisfy the schema while carrying neither.
pub(crate) fn generated_output_schema() -> Map<String, Value> {
    Map::from_iter([
        ("type".to_string(), Value::String("object".to_string())),
        (
            "properties".to_string(),
            json!({
                "operation_id": {"type": "string"},
                "status": {"type": "integer"},
                "success": {"type": "boolean"},
                "content_type": {"type": ["string", "null"]},
                "headers": {
                    "type": "object",
                    "additionalProperties": {
                        "oneOf": [
                            {"type": "string"},
                            {"type": "array", "items": {"type": "string"}}
                        ]
                    }
                },
                "data": {},
                "pagination": pagination_output_schema(),
                "payload": {
                    "type": "object",
                    "properties": {
                        "inlined": {"type": "boolean"},
                        "retained": {"type": "boolean"},
                        "reason": {"type": "string"},
                        "detail": {"type": "string"},
                        "bytes": {"type": "integer"},
                        "context_ceiling_bytes": {"type": "integer"},
                        "resource_uri": {"type": "string"},
                        "media_type": {"type": "string"},
                        "preview": {"type": "string"},
                        "headers_omitted": {"type": "boolean"}
                    },
                    "required": [
                        "inlined",
                        "retained",
                        "reason",
                        "bytes",
                        "context_ceiling_bytes"
                    ],
                    "additionalProperties": false
                }
            }),
        ),
        (
            "required".to_string(),
            json!([
                "operation_id",
                "status",
                "success",
                "content_type",
                "headers"
            ]),
        ),
        // Exactly one of the two: a result either carries its payload or says
        // where the payload went. Declaring both optional would let a malformed
        // result satisfy the schema while carrying neither.
        (
            "oneOf".to_string(),
            json!([{"required": ["data"]}, {"required": ["payload"]}]),
        ),
        ("additionalProperties".to_string(), Value::Bool(false)),
    ])
}

/// Check an operation's arguments against its generated schema and hand them
/// back for the request.
///
/// The checker reads a JSON value, so the map is moved into one and back out
/// instead of being cloned: arguments can be megabytes long.
fn validate_arguments(
    operation: &'static OperationSpec,
    arguments: Map<String, Value>,
) -> Result<Map<String, Value>, McpError> {
    let validator = operation_validator(operation)?;
    let instance = Value::Object(arguments);
    validator.validate(&instance).map_err(|error| {
        McpError::invalid_params(
            format!(
                "arguments do not match the generated Gitea schema{}",
                describe_schema_error(&error)
            ),
            None,
        )
    })?;
    match instance {
        Value::Object(arguments) => Ok(arguments),
        _ => Err(McpError::internal_error(
            "validated arguments are no longer an object",
            None,
        )),
    }
}

/// Only generated contracts are cached; validation instances remain request-local.
fn operation_validator(
    operation: &'static OperationSpec,
) -> Result<&'static jsonschema::Validator, McpError> {
    type CachedValidator = OnceLock<Result<jsonschema::Validator, ()>>;
    static VALIDATORS: LazyLock<std::collections::HashMap<&str, CachedValidator>> =
        LazyLock::new(|| {
            operation_catalog()
                .operations
                .iter()
                .map(|operation| (operation.operation_id.as_str(), OnceLock::new()))
                .collect()
        });
    let invalid = || McpError::internal_error("generated operation schema is invalid", None);
    let slot = VALIDATORS
        .get(operation.operation_id.as_str())
        .ok_or_else(invalid)?;
    slot.get_or_init(|| {
        compile_schema(&Value::Object(operation.input_schema.clone())).map_err(|_| ())
    })
    .as_ref()
    .map_err(|()| invalid())
}

impl ServerHandler for GiteaMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .build(),
        )
        .with_protocol_version(ProtocolVersion::V_2025_11_25)
        .with_server_info(Implementation::new(
            "mcp-gitea-rs",
            env!("CARGO_PKG_VERSION"),
        ))
        .with_instructions(server_instructions())
    }

    /// Every protocol version up to and including 2026-07-28.
    ///
    /// Versions through 2025-11-25 open with `initialize` and are served in a
    /// session. 2026-07-28 drops the handshake: each request carries its own
    /// protocol metadata and is served without a session. The ceiling is
    /// explicit so that an SDK upgrade cannot start serving a newer revision
    /// before the server and its client compatibility are verified against it.
    fn supported_protocol_versions(&self) -> std::borrow::Cow<'static, [ProtocolVersion]> {
        std::borrow::Cow::Borrowed(ProtocolVersion::known_up_to(&ProtocolVersion::V_2026_07_28))
    }

    async fn list_tools(
        &self,
        _params: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let _permit = self.execution_permit()?;
        Ok(self.published_tools())
    }

    async fn list_resources(
        &self,
        params: Option<PaginatedRequestParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::ListResourcesResult, McpError> {
        let _permit = self.execution_permit()?;
        Ok(self
            .for_request(&ctx)?
            .list_resources_page(params.as_ref().and_then(|params| params.cursor.as_deref())))
    }

    async fn read_resource(
        &self,
        params: rmcp::model::ReadResourceRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        self.for_request(&ctx)?
            .read_resource_uri(&params.uri)
            .map(ReadResourceResponse::from)
    }

    async fn call_tool(
        &self,
        params: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        self.for_request(&ctx)?
            .invoke_tool(params)
            .await
            .map(CallToolResponse::from)
    }

    async fn on_custom_request(
        &self,
        request: rmcp::model::CustomRequest,
        ctx: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CustomResult, McpError> {
        let _permit = self.execution_permit()?;
        let scoped = self.for_request(&ctx)?;
        if !matches!(
            request.method.as_str(),
            files::AUTHORIZE_UPLOAD | files::AUTHORIZE_DOWNLOAD
        ) {
            return Err(McpError::new(
                rmcp::model::ErrorCode::METHOD_NOT_FOUND,
                request.method,
                None,
            ));
        }
        let files = self.files.as_ref().ok_or_else(|| {
            McpError::new(
                rmcp::model::ErrorCode::METHOD_NOT_FOUND,
                request.method.clone(),
                None,
            )
        })?;
        if request.method == files::AUTHORIZE_DOWNLOAD {
            let params = serde_json::from_value::<files::AuthorizeDownloadParams>(
                request.params.unwrap_or(Value::Null),
            )
            .map_err(|_| McpError::invalid_params("invalid file download authorization", None))?;
            let result = files
                .authorize_download(&scoped.store, params)
                .map_err(|error| file_authorization_error(&error))?;
            let mut value = serde_json::to_value(result).map_err(|_| {
                McpError::internal_error("failed to encode download authorization", None)
            })?;
            value["_meta"] = json!({(SENSITIVE_RESULT_META):true});
            return Ok(rmcp::model::CustomResult::new(value));
        }
        let params = request
            .params
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| McpError::invalid_params("invalid file upload authorization", None))?
            .unwrap_or_default();
        let result = files
            .authorize_upload(params)
            .map_err(|error| file_authorization_error(&error))?;
        Ok(rmcp::model::CustomResult::new(
            serde_json::to_value(result).map_err(|_| {
                McpError::internal_error("failed to encode file authorization", None)
            })?,
        ))
    }
}

fn file_authorization_error(error: &files::FileError) -> McpError {
    let data = Some(json!({"code": error.code()}));
    match error {
        files::FileError::TooManyOutstanding
        | files::FileError::StorageFull
        | files::FileError::EntropyUnavailable => McpError::internal_error(error.to_string(), data),
        _ => McpError::invalid_params(error.to_string(), data),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use gitea_api::catalog::{OperationRisk, exposed_operation_by_id};

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    thread_local! {
        /// How many schemas `compile_schema` has compiled on this thread. Tests
        /// run on many threads at once, so a per-thread count lets one test see
        /// only its own compilations.
        pub(crate) static COMPILATIONS_ON_THIS_THREAD: std::cell::Cell<usize> =
            const { std::cell::Cell::new(0) };
    }

    #[test]
    fn a_large_argument_reaches_the_request_without_being_copied() {
        let body = "x".repeat(1024 * 1024);
        let arguments = Map::from_iter([
            ("operation_id".to_string(), json!("issue.create_issue")),
            (
                "arguments".to_string(),
                json!({"owner": "alice", "repo": "demo", "body": {"title": "t", "body": body}}),
            ),
        ]);
        // `json!` copies what it embeds, so the address is taken from the
        // finished arguments, as the server receives them.
        let address = arguments["arguments"]["body"]["body"]
            .as_str()
            .expect("body text")
            .as_ptr();
        let parsed =
            parse_arguments::<lanes::LaneArguments>(lanes::MUTATE_TOOL, Some(arguments)).unwrap();
        let operation = lanes::resolve(lanes::Lane::Mutate, &parsed).unwrap();
        let request = validate_arguments(operation, parsed.arguments).unwrap();
        let Some(Value::String(sent)) = request["body"].get("body") else {
            panic!("the body text is missing from the request arguments");
        };
        assert_eq!(sent.as_ptr(), address, "the body text was copied");
    }

    fn small_policy(ceiling: usize) -> LargeContentPolicy {
        LargeContentPolicy {
            context_ceiling_bytes: ceiling,
            limits: resources::ResourceLimits {
                max_object_bytes: 1024 * 1024,
                max_total_bytes: 1024 * 1024,
                time_to_live: Duration::from_mins(1),
            },
        }
    }

    fn bounded_mcp(policy: LargeContentPolicy) -> GiteaMcp {
        let client = Arc::new(
            GiteaClient::new("https://gitea.example.test", "t", Duration::from_secs(1))
                .expect("client"),
        );
        let token_client = Arc::new(
            TokenLifecycleClient::new(
                "https://gitea.example.test",
                "token-user",
                "token-password",
                Duration::from_secs(1),
            )
            .expect("token client"),
        );
        GiteaMcp::with_large_content_policy(client, token_client, policy)
    }

    fn response(data: Value, content_type: &str) -> gitea_api::OperationResponse {
        gitea_api::OperationResponse {
            operation_id: "repoDownloadActionsRunJobLogs".to_string(),
            status: 200,
            success: true,
            content_type: Some(content_type.to_string()),
            headers: Map::new(),
            pagination: None,
            data,
        }
    }

    /// A local address with nothing listening, so a request is refused before
    /// anything is sent, without depending on name resolution.
    fn closed_local_url() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("address").port();
        drop(listener);
        format!("http://127.0.0.1:{port}")
    }

    /// A server whose Gitea address refuses every connection.
    fn offline_mcp() -> GiteaMcp {
        test_mcp(Arc::new(
            GiteaClient::new(&closed_local_url(), "test-token", Duration::from_secs(1))
                .expect("client"),
        ))
    }

    /// The explanation in a failed call delivered as a tool result.
    ///
    /// Asserts the delivery form: a tool result marked `is_error`, not a
    /// protocol error, with no `structuredContent` that a tool's declared output
    /// schema would have to describe.
    trait ExpectRejection {
        fn expect_rejection(self, context: &str) -> String;
    }

    impl ExpectRejection for Result<CallToolResult, McpError> {
        fn expect_rejection(self, context: &str) -> String {
            rejection_text(self, context)
        }
    }

    fn rejection_text(outcome: Result<CallToolResult, McpError>, context: &str) -> String {
        let result = outcome.unwrap_or_else(|error| {
            panic!("{context}: expected a tool result, got a protocol error: {error:?}")
        });
        assert_eq!(result.is_error, Some(true), "{result:?}");
        assert!(result.structured_content.is_none(), "{result:?}");
        match result.content.as_slice() {
            [block] => block
                .as_text()
                .expect("the explanation is text")
                .text
                .clone(),
            other => panic!("expected one text block, got {other:?}"),
        }
    }

    fn test_mcp(client: Arc<GiteaClient>) -> GiteaMcp {
        let token_client = Arc::new(
            TokenLifecycleClient::new(
                "https://gitea.example.test",
                "token-user",
                "token-password",
                Duration::from_secs(1),
            )
            .expect("token client"),
        );
        GiteaMcp::new(client, token_client)
    }

    /// One lane call, the way a caller reaches a catalog operation.
    fn lane_call(
        lane: &'static str,
        operation_id: &str,
        arguments: Value,
    ) -> CallToolRequestParams {
        let mut fields = Map::from_iter([("operation_id".to_string(), json!(operation_id))]);
        if arguments
            .as_object()
            .is_some_and(|object| !object.is_empty())
        {
            fields.insert("arguments".to_string(), arguments);
        }
        CallToolRequestParams::new(lane).with_arguments(fields)
    }

    #[test]
    fn every_published_operation_is_reachable_through_exactly_one_lane() {
        // The coverage guarantee, restated for a surface that no longer names
        // each operation: the catalog is exhaustive, so every operation it
        // publishes must route to a lane and appear in the index a caller
        // searches. Nothing may be stranded by the collapse.
        let index = catalog_index();
        let indexed: std::collections::HashSet<&str> = index
            .lines()
            .skip(1)
            .filter_map(|line| line.split('\t').next())
            .collect();

        let mut routed = 0usize;
        for operation in operation_catalog()
            .operations
            .iter()
            .filter(|operation| operation.exposed && !operation.deprecated.is_deprecated())
        {
            let lane = lanes::lane_of(operation);
            let arguments = lanes::LaneArguments {
                operation_id: operation.tool_name.clone(),
                arguments: Map::new(),
                approval_token: None,
            };
            lanes::resolve(lane, &arguments).unwrap_or_else(|error| {
                panic!(
                    "{} does not route to {}: {error:?}",
                    operation.tool_name,
                    lane.tool_name()
                )
            });
            assert!(
                indexed.contains(operation.tool_name.as_str()),
                "{} is unindexed",
                operation.tool_name
            );
            routed += 1;
        }
        assert!(
            routed > 400,
            "the catalog should be exhaustive, routed {routed}"
        );

        let payload = GiteaMcp::list_tools_payload();
        let version = payload
            .tools
            .iter()
            .find(|tool| tool.name == SERVER_VERSION_TOOL)
            .expect("server_version");
        assert_eq!(
            version.input_schema.get("type"),
            Some(&Value::String("object".to_string()))
        );
        assert_eq!(
            version.input_schema.get("additionalProperties"),
            Some(&Value::Bool(false))
        );
    }

    #[test]
    fn curated_operation_names_and_search_guidance_survive_the_collapse() {
        // The disambiguated names and the agent guidance are properties of the
        // catalog, so they must still reach a caller through describe now that
        // no per-operation tool carries them.
        let described = discovery::describe(
            &discovery::DescribeArguments {
                name: "repository.get".to_string(),
                detail: None,
            },
            &GiteaMcp::list_tools_payload().tools,
        )
        .expect("repository.get");
        let guidance = described["guidance"].as_str().expect("agent guidance");
        for term in ["settings", "default branch", "permissions"] {
            assert!(guidance.contains(term), "guidance must include {term}");
        }

        let named = |name: &str| exposed_operation(name).is_some();
        assert!(named("repository.create_deploy_key"));
        assert!(!named("repository.create_key"));
        assert!(named("repository.update_pull_request_branch"));
        assert!(named("user.list_actions_runners"));
        assert!(!named("user.get_user_runners"));
    }

    #[test]
    fn immutable_catalog_state_is_shared_and_validation_keeps_requests_separate() {
        let first = GiteaMcp::list_tools_payload();
        let second = GiteaMcp::list_tools_payload();
        for (first, second) in first.tools.iter().zip(&second.tools) {
            assert!(Arc::ptr_eq(&first.input_schema, &second.input_schema));
            if let (Some(first), Some(second)) = (&first.output_schema, &second.output_schema) {
                assert!(Arc::ptr_eq(first, second));
            }
        }
        assert!(std::ptr::eq(index_entries(), index_entries()));
        let operation = gitea_api::catalog::exposed_operation_by_id("repoGet").unwrap();
        assert!(std::ptr::eq(
            operation_validator(operation).unwrap(),
            operation_validator(operation).unwrap()
        ));
        let valid = json!({"owner":"fixture","repo":"fixture"})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(
            validate_arguments(operation, valid.clone()),
            Ok(valid.clone())
        );
        let invalid = json!({"owner":"fixture","repo":"fixture","unexpected":"synthetic-secret"})
            .as_object()
            .unwrap()
            .clone();
        let error = validate_arguments(operation, invalid).unwrap_err();
        assert!(!error.to_string().contains("synthetic-secret"));
        assert_eq!(validate_arguments(operation, valid.clone()), Ok(valid));
    }

    #[test]
    fn every_registered_schema_compiles_as_json_schema_2020_12() {
        let compiles = |name: &str, schema: &Map<String, Value>| {
            let schema = Value::Object(schema.clone());
            compile_schema(&schema)
                .unwrap_or_else(|error| panic!("invalid schema for {name}: {error}"));
        };

        for tool in GiteaMcp::list_tools_payload().tools {
            for schema in
                std::iter::once(tool.input_schema.as_ref()).chain(tool.output_schema.as_deref())
            {
                compiles(&tool.name, schema);
            }
        }

        // The published listing no longer carries the generated operation
        // schemas, so they are compiled here from the catalog directly. They
        // are the schemas a lane validates against and describe hands out; a
        // malformed one would make its operation unreachable at runtime while
        // every published tool still compiled.
        for operation in &operation_catalog().operations {
            if operation.exposed {
                compiles(&operation.tool_name, &operation.input_schema);
            }
        }
    }

    #[tokio::test]
    async fn version_tool_rejects_unknown_arguments_before_upstream_call() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let request = CallToolRequestParams::new(SERVER_VERSION_TOOL)
            .with_arguments(Map::from_iter([("ignored".to_string(), json!(true))]));
        let error = test_mcp(client)
            .invoke_tool(request)
            .await
            .expect_rejection("unknown arguments must fail");
        assert_eq!(error, "server_version does not accept arguments");
    }

    /// Every integer schema below `schema`, with its JSON Pointer.
    fn integer_schemas<'a>(schema: &'a Value, at: &str, found: &mut Vec<(String, &'a Value)>) {
        match schema {
            Value::Object(object) => {
                let declares_integer = match object.get("type") {
                    Some(Value::String(kind)) => kind == "integer",
                    Some(Value::Array(kinds)) => kinds.contains(&json!("integer")),
                    _ => false,
                };
                if declares_integer {
                    found.push((at.to_string(), schema));
                }
                for (key, child) in object {
                    integer_schemas(child, &format!("{at}/{key}"), found);
                }
            }
            Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    integer_schemas(child, &format!("{at}/{index}"), found);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn every_published_integer_argument_has_both_bounds() {
        let mut checked = 0;
        for tool in GiteaMcp::list_tools_payload().tools {
            let schema = Value::Object(tool.input_schema.as_ref().clone());
            let mut found = Vec::new();
            integer_schemas(&schema, "", &mut found);
            for (at, field) in found {
                let place = format!("{} input schema at {at}", tool.name);
                let minimum = field["minimum"]
                    .as_i64()
                    .unwrap_or_else(|| panic!("{place} has no minimum"));
                let maximum = field["maximum"]
                    .as_i64()
                    .unwrap_or_else(|| panic!("{place} has no maximum"));
                for bound in [minimum, maximum] {
                    assert!(
                        (-MAX_EXACT_JSON_INTEGER..=MAX_EXACT_JSON_INTEGER).contains(&bound),
                        "{place} has a bound beyond 2^53 - 1, which some clients cannot read"
                    );
                }
                assert!(minimum <= maximum, "{place} accepts no value");
                let description = field["description"].as_str().unwrap_or_default();
                assert!(
                    description.contains(&format!("A whole number from {minimum} to {maximum}.")),
                    "{place} must state both bounds in its description"
                );
                checked += 1;
            }
        }
        assert!(checked >= 8, "the walk found only {checked} integer fields");
    }

    #[tokio::test]
    async fn one_above_each_maximum_is_refused_with_its_location() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let mcp = test_mcp(client);
        let tools = GiteaMcp::list_tools_payload().tools;
        let select = json!({"uri": "gitea-response:/missing", "mode": "text"});
        let search = json!({"uri": "gitea-response:/missing", "mode": "search", "text": "x"});
        let cases = [
            (ACCESS_TOKEN_LIST_TOOL, "page", json!({})),
            (ACCESS_TOKEN_LIST_TOOL, "limit", json!({})),
            (ACCESS_TOKEN_REVOKE_TOOL, "id", json!({})),
            (selection::TOOL, "offset", select.clone()),
            (selection::TOOL, "limit", select),
            (selection::TOOL, "context_lines", search),
            (discovery::SEARCH_TOOL, "limit", json!({})),
            (discovery::SEARCH_TOOL, "offset", json!({})),
        ];
        for (name, field, base) in cases {
            let tool = tools.iter().find(|tool| tool.name == name).expect("tool");
            let maximum = tool.input_schema["properties"][field]["maximum"]
                .as_u64()
                .expect("published maximum");
            let expected =
                format!("arguments do not match the tool schema at /{field}: violates `maximum`");
            // Just above the maximum, which the Rust type can hold, and far
            // above anything the Rust type can hold.
            for value in [json!(maximum + 1), json!(1e30)] {
                let mut arguments = base.as_object().expect("object").clone();
                arguments.insert(field.to_string(), value.clone());
                let message = mcp
                    .invoke_tool(CallToolRequestParams::new(name).with_arguments(arguments))
                    .await
                    .expect_rejection("a value above the maximum must be refused");
                assert_eq!(message, expected, "{name} {field} = {value}");
            }
            // The maximum itself is accepted. The token tools would go on to
            // call Gitea, so they are checked where their arguments are read;
            // the others run to a known result with no network access.
            let mut arguments = base.as_object().expect("object").clone();
            arguments.insert(field.to_string(), json!(maximum));
            match name {
                ACCESS_TOKEN_LIST_TOOL => {
                    ListTokenArguments::parse(Some(arguments)).expect("maximum accepted");
                }
                ACCESS_TOKEN_REVOKE_TOOL => {
                    let parsed: RevokeTokenArguments =
                        parse_arguments(name, Some(arguments)).expect("arguments read");
                    parsed.into_selector().expect("maximum accepted");
                }
                selection::TOOL => {
                    // At its maximum the field passes the bounds check and
                    // reaches the payload lookup, which finds nothing.
                    let message = mcp
                        .invoke_tool(CallToolRequestParams::new(name).with_arguments(arguments))
                        .await
                        .expect_rejection("the payload does not exist");
                    assert_eq!(message, MISSING_RESOURCE_MESSAGE, "{field} at its maximum");
                }
                _ => {
                    let result = mcp
                        .invoke_tool(CallToolRequestParams::new(name).with_arguments(arguments))
                        .await
                        .expect("maximum accepted");
                    assert_ne!(result.is_error, Some(true), "{name} {field}: {result:?}");
                }
            }
        }
    }

    #[tokio::test]
    async fn hand_written_tool_names_an_unexpected_property() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let request =
            CallToolRequestParams::new(discovery::SEARCH_TOOL).with_arguments(Map::from_iter([
                ("query".to_string(), json!("repository")),
                ("ignored".to_string(), json!(true)),
            ]));
        let error = test_mcp(client)
            .invoke_tool(request)
            .await
            .expect_rejection("unknown arguments must fail");
        assert_eq!(
            error,
            "arguments do not match the tool schema: 1 property is not in the schema"
        );
    }

    #[test]
    fn schema_error_locations_mask_caller_chosen_keys() {
        let schema = json!({
            "type": "object",
            "properties": {"hooks": {"type": "array", "items": {"$ref": "#/definitions/hook"}}},
            "definitions": {"hook": {
                "type": "object",
                "properties": {"config": {
                    "type": "object",
                    "additionalProperties": {"type": "string"}
                }}
            }}
        });
        let validator = crate::compile_schema(&schema).expect("schema");
        let instance = json!({"hooks": [{"config": {"hunter2-SENSITIVE": 5}}]});
        let error = validator.iter_errors(&instance).next().expect("violation");
        assert_eq!(
            describe_schema_error(&error),
            " at /hooks/0/config/*: expected string, received number"
        );

        let instance = json!({"hooks": [{"config": "SENSITIVE-CONFIG"}]});
        let error = validator.iter_errors(&instance).next().expect("violation");
        assert_eq!(
            describe_schema_error(&error),
            " at /hooks/0/config: expected object, received string; the string is not valid \
             JSON either (expected value at line 1 column 1)"
        );
    }

    #[test]
    fn schema_error_locations_follow_each_descent_keyword() {
        let cases = [
            // A declared property named like a keyword, holding a pattern map.
            (
                json!({"properties": {"items": {"type": "object",
                    "patternProperties": {"^x": {"type": "string"}}}}}),
                json!({"items": {"xSENSITIVE": 1}}),
                " at /items/*: expected string, received number",
            ),
            // A tuple position followed by a caller map.
            (
                json!({"properties": {"pair": {"type": "array", "prefixItems": [
                    {"type": "string"},
                    {"type": "object", "additionalProperties": {"type": "string"}}
                ]}}}),
                json!({"pair": ["a", {"SENSITIVE": 1}]}),
                " at /pair/1/*: expected string, received number",
            ),
            // A definition named like a keyword, reached through `$ref`.
            (
                json!({"properties": {"a": {"$ref": "#/definitions/properties"}},
                    "definitions": {"properties": {"type": "object",
                        "additionalProperties": {"type": "string"}}}}),
                json!({"a": {"SENSITIVE": 1}}),
                " at /a/*: expected string, received number",
            ),
            // A draft 2020-12 tuple position.
            (
                json!({"properties": {"t": {"prefixItems": [
                    {"type": "object", "additionalProperties": {"type": "string"}}
                ]}}}),
                json!({"t": [{"SENSITIVE": 1}]}),
                " at /t/0/*: expected string, received number",
            ),
        ];
        for (schema, instance, expected) in cases {
            let validator = crate::compile_schema(&schema).expect("schema");
            let error = validator.iter_errors(&instance).next().expect("violation");
            assert_eq!(describe_schema_error(&error), expected, "{schema}");
        }
    }

    #[test]
    fn schema_errors_never_quote_caller_property_names() {
        let schema = json!({
            "type": "object",
            "properties": {"title": {"type": "string", "maxLength": 3}},
            "additionalProperties": false,
        });
        let validator = crate::compile_schema(&schema).expect("schema");
        // A credential pasted where a property name belongs.
        let instance = json!({"hunter2-SENSITIVE": 1, "b": 2});
        let error = validator.iter_errors(&instance).next().expect("violation");
        assert_eq!(
            describe_schema_error(&error),
            ": 2 properties are not in the schema"
        );
        let instance = json!({"hunter2-SENSITIVE": 1});
        let error = validator.iter_errors(&instance).next().expect("violation");
        assert_eq!(
            describe_schema_error(&error),
            ": 1 property is not in the schema"
        );

        let instance = json!({"title": "SENSITIVE-TITLE"});
        let error = validator.iter_errors(&instance).next().expect("violation");
        assert_eq!(
            describe_schema_error(&error),
            " at /title: violates `maxLength`"
        );
    }

    #[tokio::test]
    async fn version_tool_returns_structured_upstream_version() {
        let (upstream_url, upstream) = loopback_json(
            "GET /api/v1/version HTTP/1.1\r\n",
            r#"{"version":"28.5.0"}"#,
        )
        .await;
        let client = Arc::new(
            GiteaClient::new(&upstream_url, "test-token", Duration::from_secs(1)).expect("client"),
        );

        let result = test_mcp(client)
            .invoke_tool(CallToolRequestParams::new(SERVER_VERSION_TOOL))
            .await
            .expect("valid version tool call");
        assert_eq!(
            result.structured_content,
            Some(json!({ "version": "28.5.0" }))
        );
        upstream.await.expect("upstream task");
    }

    #[test]
    fn deprecated_operations_are_unlisted_but_described_by_exact_name() {
        let deprecated: Vec<&OperationSpec> = operation_catalog()
            .operations
            .iter()
            .filter(|operation| operation.exposed && operation.deprecated.is_deprecated())
            .collect();
        assert!(!deprecated.is_empty(), "the pinned spec deprecates paths");
        let payload = GiteaMcp::list_tools_payload();
        let index = catalog_index();
        for operation in &deprecated {
            assert!(
                !payload
                    .tools
                    .iter()
                    .any(|tool| tool.name == operation.tool_name),
                "{} must not be published",
                operation.tool_name
            );
            assert!(
                !index.contains(&operation.tool_name),
                "{} must not appear in the index",
                operation.tool_name
            );
            // Exact-name describe still answers, because the operation stays
            // dispatchable and a caller holding its name deserves its contract.
            assert!(exposed_operation(&operation.tool_name).is_some());
        }
    }

    #[tokio::test]
    async fn deprecated_operations_stay_dispatchable() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        // Reaching argument validation through the lane proves the operation
        // is still routed and executable; the upstream is never contacted
        // because the arguments are incomplete. Asserting the validation
        // message rather than the bare code matters here: the direct-name
        // refusal shares that code, so a weaker assertion would pass even if
        // the lane had stopped accepting the name.
        let error = test_mcp(client)
            .invoke_tool(lane_call(
                lanes::DESTROY_TOOL,
                "issue.delete_comment_deprecated",
                json!({}),
            ))
            .await
            .expect_rejection("missing path parameters must fail validation");
        assert!(
            error.contains("generated Gitea schema"),
            "must fail schema validation, not routing: {error}"
        );
    }

    #[test]
    fn the_published_surface_is_the_lanes_and_the_hand_written_tools() {
        let published = GiteaMcp::list_tools_payload().tools;
        let names: Vec<&str> = published.iter().map(|tool| tool.name.as_ref()).collect();

        for expected in [
            "server_version",
            "access_token_create",
            "access_token_list",
            "access_token_revoke",
            "access_token_to_secrets",
            "repository_bootstrap",
            "repository_secret_set",
            "package_upload",
            "pull_request_merge",
            "result_select",
            "catalog_search",
            "catalog_describe",
            "api_read",
            "api_mutate",
            "api_update",
            "api_destroy",
            "api_admin",
        ] {
            assert!(names.contains(&expected), "{expected} is not published");
        }
        // Exactly those: no catalog operation is published as a tool of its
        // own, which is what keeps its risk class enforced by lane routing
        // rather than merely annotated.
        assert_eq!(published.len(), 17, "published surface: {names:?}");
        assert!(!names.contains(&"repository.get"));
    }

    #[test]
    fn every_published_tool_name_fits_the_portable_pattern() {
        // Model APIs accept only these characters, and clients prefix the name
        // with their own server label before applying a 64-character limit.
        for tool in GiteaMcp::list_tools_payload().tools {
            let name = tool.name.as_ref();
            assert!(
                (1..=26).contains(&name.len())
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
                "{name} does not match ^[a-zA-Z0-9_-]{{1,26}}$"
            );
        }
    }

    #[test]
    fn the_instructions_name_every_published_tool() {
        for tool in GiteaMcp::list_tools_payload().tools {
            assert!(
                server_instructions().contains(&format!("`{}`", tool.name)),
                "{} is missing from the server instructions",
                tool.name
            );
        }
    }

    #[test]
    fn each_published_tool_has_its_stated_domain() {
        let expected = [
            (SERVER_VERSION_TOOL, "server"),
            (ACCESS_TOKEN_CREATE_TOOL, "access_token"),
            (ACCESS_TOKEN_LIST_TOOL, "access_token"),
            (ACCESS_TOKEN_REVOKE_TOOL, "access_token"),
            (token_to_secrets::TOOL_NAME, "access_token"),
            (bootstrap::TOOL_NAME, "repository"),
            (repository_secret::TOOL_NAME, "repository"),
            (package_upload::TOOL_NAME, "package"),
            (pull_request_merge::TOOL_NAME, "repository"),
            (selection::TOOL, "result"),
            (discovery::SEARCH_TOOL, "catalog"),
            (discovery::DESCRIBE_TOOL, "catalog"),
            (lanes::READ_TOOL, "api"),
            (lanes::MUTATE_TOOL, "api"),
            (lanes::UPDATE_TOOL, "api"),
            (lanes::DESTROY_TOOL, "api"),
            (lanes::ADMIN_TOOL, "api"),
        ];
        let published = GiteaMcp::list_tools_payload().tools;
        assert_eq!(published.len(), expected.len());
        for (tool, domain) in expected {
            assert_eq!(hand_written_domain(tool), domain, "{tool}");
        }
        // The index and search carry the same domains; the API tools are not
        // index rows because they execute operations rather than being one.
        for (tool, domain) in expected
            .into_iter()
            .filter(|(tool, _)| lanes::Lane::from_tool_name(tool).is_none())
        {
            let entry = index_entries()
                .iter()
                .find(|entry| entry.name == tool)
                .expect("hand-written tool is indexed");
            assert_eq!(entry.domain, domain, "{tool}");
            let found = discovery::search(
                &discovery::SearchArguments {
                    query: Some(tool.to_string()),
                    domain: Some(domain.to_string()),
                    ..discovery::SearchArguments::default()
                },
                index_entries(),
            )
            .expect("search");
            assert!(
                found["matches"]
                    .as_array()
                    .expect("matches")
                    .iter()
                    .any(|row| row["name"] == json!(tool)),
                "{tool} is not found under domain {domain}"
            );
        }
    }

    #[test]
    fn repository_secret_tool_requests_gateway_file_upload() {
        let tool = GiteaMcp::list_tools_payload()
            .tools
            .into_iter()
            .find(|tool| tool.name == repository_secret::TOOL_NAME)
            .expect("repository secret tool");
        assert_eq!(
            tool.input_schema["properties"]["data_file"]["x-mcp-file"]["transferModes"],
            json!(["upload"])
        );
        let schema = Value::Object((*tool.input_schema).clone());
        let validator = crate::compile_schema(&schema).expect("schema compiles");
        assert!(validator.is_valid(&json!({
            "owner": "alice",
            "repo": "demo",
            "name": "CI_SECRET",
            "data_file": "mcp-file://gateway/one-time-upload"
        })));
        assert_eq!(
            tool.annotations
                .and_then(|annotations| annotations.destructive_hint),
            Some(true)
        );
    }

    #[tokio::test]
    async fn invalid_repository_target_does_not_consume_staged_secret() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let files = files::FilePlane::new("https://gitea.example.test", Duration::from_mins(1))
            .expect("file plane");
        let value = b"fixture-value-never-production";
        let authorized = files
            .authorize_upload(files::AuthorizeUploadParams::default())
            .expect("upload authorization");
        let id = authorized.upload.url.rsplit('/').next().expect("upload id");
        let credential = &authorized.upload.headers[files::TRANSFER_CREDENTIAL_HEADER];
        files.receive(id, credential, value).expect("staged file");

        let error = test_mcp(client)
            .with_files(Some(Arc::clone(&files)))
            .invoke_tool(
                CallToolRequestParams::new(repository_secret::TOOL_NAME).with_arguments(
                    Map::from_iter([
                        ("owner".to_owned(), json!("..")),
                        ("repo".to_owned(), json!("demo")),
                        ("name".to_owned(), json!("CI_SECRET")),
                        ("data_file".to_owned(), json!(authorized.file.uri)),
                    ]),
                ),
            )
            .await
            .expect_rejection("invalid target");
        assert!(!error.contains("fixture-value-never-production"), "{error}");
        let secret = files
            .take_secret(&authorized.file.uri)
            .expect("validation leaves the file available");
        assert_eq!(secret.as_str(), "fixture-value-never-production");
    }

    #[tokio::test]
    async fn repository_secret_file_is_consumed_and_sent_once() {
        let (upstream_url, upstream) = loopback_json_with_request_body(
            "PUT /api/v1/repos/alice/demo/actions/secrets/CI_SECRET HTTP/1.1\r\n",
            r#"{"data":"fixture-value-never-production"}"#,
            r#"{"data":"fixture-value-never-production"}"#,
        )
        .await;
        let client = Arc::new(
            GiteaClient::new(&upstream_url, "test-token", Duration::from_secs(1)).expect("client"),
        );
        let files = files::FilePlane::new("https://gitea.example.test", Duration::from_mins(1))
            .expect("file plane");
        let authorized = files
            .authorize_upload(files::AuthorizeUploadParams::default())
            .expect("upload authorization");
        let id = authorized.upload.url.rsplit('/').next().expect("upload id");
        let credential = &authorized.upload.headers[files::TRANSFER_CREDENTIAL_HEADER];
        files
            .receive(id, credential, b"fixture-value-never-production")
            .expect("staged file");

        let result = test_mcp(client)
            .with_files(Some(Arc::clone(&files)))
            .invoke_tool(
                CallToolRequestParams::new(repository_secret::TOOL_NAME).with_arguments(
                    Map::from_iter([
                        ("owner".to_owned(), json!("alice")),
                        ("repo".to_owned(), json!("demo")),
                        ("name".to_owned(), json!("CI_SECRET")),
                        ("data_file".to_owned(), json!(authorized.file.uri)),
                    ]),
                ),
            )
            .await
            .expect("repository secret update");

        let structured = result.structured_content.expect("structured");
        assert_eq!(structured["operation_id"], json!("updateRepoSecret"));
        assert_eq!(structured["data"], Value::Null);
        assert!(
            !structured
                .to_string()
                .contains("fixture-value-never-production")
        );
        assert!(matches!(
            files.take_secret(&authorized.file.uri),
            Err(files::FileError::Unavailable)
        ));
        upstream.await.expect("upstream task");
    }

    #[tokio::test]
    async fn a_catalog_operation_name_is_refused_with_the_lane_that_runs_it() {
        // The migration answer for a caller holding a name from the retired
        // per-operation surface — and the assertion that direct dispatch stays
        // closed, which is the security half of the collapse. Driven through
        // invoke_tool, because restoring direct dispatch is exactly what this
        // must fail on.
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let error = test_mcp(client)
            .invoke_tool(
                CallToolRequestParams::new("repository.delete").with_arguments(Map::from_iter([
                    ("owner".to_string(), json!("alice")),
                    ("repo".to_string(), json!("demo")),
                ])),
            )
            .await
            .expect_err("a catalog operation is not a tool");
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(
            error.message.contains(lanes::DESTROY_TOOL),
            "the refusal must name the lane: {}",
            error.message
        );
        assert_eq!(lane_for("repository.delete"), Some(lanes::DESTROY_TOOL));
        assert_eq!(lane_for("access_token_create"), None);
    }

    #[test]
    fn the_orientation_describes_selection_then_execution() {
        assert!(server_instructions().contains("catalog_search"));
        assert!(server_instructions().contains("api_read"));
        assert!(server_instructions().contains("api_admin"));
        // The superseded flat orientation told callers to call generated tools
        // directly; nothing may say that now.
        assert!(!server_instructions().contains("Call the generated tools"));
    }

    #[tokio::test]
    async fn lane_dispatch_executes_with_identity_metadata() {
        let (upstream_url, upstream) = loopback_json(
            "GET /api/v1/repos/alice/demo HTTP/1.1\r\n",
            r#"{"id":1,"name":"demo"}"#,
        )
        .await;
        let client = Arc::new(
            GiteaClient::new(&upstream_url, "test-token", Duration::from_secs(1)).expect("client"),
        );

        let request =
            CallToolRequestParams::new(lanes::READ_TOOL).with_arguments(Map::from_iter([
                ("operation_id".to_string(), json!("repository.get")),
                (
                    "arguments".to_string(),
                    json!({"owner": "alice", "repo": "demo"}),
                ),
            ]));
        let result = test_mcp(client)
            .invoke_tool(request)
            .await
            .expect("lane call succeeds");
        let structured = result.structured_content.expect("structured envelope");
        assert_eq!(structured["operation_id"], json!("repoGet"));
        assert_eq!(structured["success"], json!(true));
        let meta = result.meta.expect("identity metadata");
        assert_eq!(meta.0["org.cacahuate/operationId"], json!("repoGet"));
        assert_eq!(meta.0["org.cacahuate/risk"], json!("read"));
        assert_eq!(meta.0["org.cacahuate/administrative"], json!(false));
        upstream.await.expect("upstream task");
    }

    #[tokio::test]
    async fn misnamed_selector_fields_are_refused_with_the_published_name() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let mcp = test_mcp(client);
        let cases = [
            (
                lanes::READ_TOOL,
                "name",
                json!("repository.get"),
                "operation_id",
            ),
            (
                lanes::READ_TOOL,
                "operation",
                json!("repository.get"),
                "operation_id",
            ),
            (
                lanes::READ_TOOL,
                "tool",
                json!("repository.get"),
                "operation_id",
            ),
            (lanes::READ_TOOL, "args", json!({}), "arguments"),
            (
                discovery::DESCRIBE_TOOL,
                "name",
                json!("repoGet"),
                "operation_id",
            ),
            (
                discovery::DESCRIBE_TOOL,
                "operation",
                json!("repoGet"),
                "operation_id",
            ),
            (
                discovery::DESCRIBE_TOOL,
                "tool",
                json!("repoGet"),
                "operation_id",
            ),
        ];
        let schemas = GiteaMcp::list_tools_payload().tools;
        for (tool, field, value, published) in cases {
            let schema = &schemas
                .iter()
                .find(|candidate| candidate.name == tool)
                .expect("published tool")
                .input_schema;
            assert!(
                schema["properties"].get(field).is_none(),
                "{tool} must not publish {field}"
            );
            let mut arguments = Map::from_iter([(field.to_string(), value)]);
            if field == "args" {
                arguments.insert("operation_id".to_string(), json!("repository.get"));
            }
            let message = mcp
                .invoke_tool(CallToolRequestParams::new(tool).with_arguments(arguments))
                .await
                .expect_rejection("a misnamed field must be refused");
            assert_eq!(
                message,
                format!(
                    "arguments do not match the tool schema: `{field}` is not a field; \
                     use `{published}`"
                ),
                "{tool} {field}"
            );
        }
    }

    #[tokio::test]
    async fn a_misnamed_field_is_refused_beside_the_published_one() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let mcp = test_mcp(client);
        let message = mcp
            .invoke_tool(
                CallToolRequestParams::new(discovery::DESCRIBE_TOOL).with_arguments(
                    Map::from_iter([
                        ("operation_id".to_string(), json!("repoGet")),
                        ("tool".to_string(), json!("repoGet")),
                    ]),
                ),
            )
            .await
            .expect_rejection("a misnamed field must be refused beside the published one");
        assert!(message.ends_with("use `operation_id`"));

        // Every misnamed field is reported at once, so one corrected call works.
        let message = mcp
            .invoke_tool(CallToolRequestParams::new(lanes::READ_TOOL).with_arguments(
                Map::from_iter([
                    ("tool".to_string(), json!("repository.get")),
                    ("args".to_string(), json!({})),
                ]),
            ))
            .await
            .expect_rejection("misnamed fields must be refused");
        assert_eq!(
            message,
            "arguments do not match the tool schema: `tool` is not a field; \
             use `operation_id`; `args` is not a field; use `arguments`"
        );

        let described = mcp
            .invoke_tool(
                CallToolRequestParams::new(discovery::DESCRIBE_TOOL).with_arguments(
                    Map::from_iter([("operation_id".to_string(), json!("repoGet"))]),
                ),
            )
            .await
            .expect("the published name is accepted");
        assert_eq!(
            described.structured_content.expect("structured")["operation_id"],
            json!("repoGet")
        );
    }

    #[tokio::test]
    async fn lane_routing_refuses_the_wrong_lane_by_name() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let mcp = test_mcp(client);

        let error = mcp
            .invoke_tool(CallToolRequestParams::new(lanes::READ_TOOL).with_arguments(
                Map::from_iter([("operation_id".to_string(), json!("repository.delete"))]),
            ))
            .await
            .expect_rejection("a destructive operation must not run on the read lane");
        assert!(error.contains("api_destroy"));

        let error = mcp
            .invoke_tool(
                CallToolRequestParams::new(lanes::MUTATE_TOOL).with_arguments(Map::from_iter([(
                    "operation_id".to_string(),
                    json!("adminCreateUser"),
                )])),
            )
            .await
            .expect_rejection("an administrative operation must not run on the mutate lane");
        assert!(error.contains("api_admin"));
    }

    #[tokio::test]
    async fn the_wrong_lane_names_the_lane_of_the_operations_class() {
        let mcp = offline_mcp();
        for (called, operation_id, owner) in [
            // Ran on api_destroy before updates had a lane of their own.
            (lanes::DESTROY_TOOL, "issueEditIssue", lanes::UPDATE_TOOL),
            (lanes::MUTATE_TOOL, "repoCreateFile", lanes::UPDATE_TOOL),
            (lanes::MUTATE_TOOL, "repoAddPushMirror", lanes::DESTROY_TOOL),
            (lanes::UPDATE_TOOL, "repoDelete", lanes::DESTROY_TOOL),
            (lanes::UPDATE_TOOL, "issueCreateComment", lanes::MUTATE_TOOL),
            // Administrative operations stay on the admin lane in every class.
            (lanes::UPDATE_TOOL, "adminEditHook", lanes::ADMIN_TOOL),
        ] {
            let error = mcp
                .invoke_tool(lane_call(called, operation_id, json!({})))
                .await
                .expect_rejection("the wrong lane is refused");
            assert!(
                error.contains(&format!("belongs to {owner}, not {called}")),
                "{operation_id}: {error}"
            );
        }
    }

    #[test]
    fn an_update_reports_its_class_in_result_metadata_and_error_data() {
        let operation = exposed_operation_by_id("issueEditIssue").expect("spec");
        let meta = lanes::identity_meta(operation, lanes::Lane::Update, None);
        assert_eq!(meta.0["org.cacahuate/risk"], json!("update"));
        let data = lanes::identity_error_data(operation, lanes::Lane::Update, None);
        assert_eq!(data["risk"], json!("update"));
    }

    /// The updates whose body offers `force_push`, with arguments that satisfy
    /// each one's schema.
    fn file_changes(force_push: Option<bool>) -> Vec<(&'static str, Value)> {
        let target = json!({"owner": "o", "repo": "r"});
        let file = json!({"owner": "o", "repo": "r", "filepath": "README.md"});
        [
            ("repoApplyDiffPatch", &target, json!({"content": "aGk="})),
            ("repoChangeFiles", &target, json!({"files": []})),
            ("repoCreateFile", &file, json!({"content": "aGk="})),
            (
                "repoUpdateFile",
                &file,
                json!({"content": "aGk=", "sha": "abc"}),
            ),
        ]
        .into_iter()
        .map(|(operation_id, path, mut body)| {
            if let Some(force_push) = force_push {
                body["force_push"] = json!(force_push);
            }
            let mut arguments = path.clone();
            arguments["body"] = body;
            (operation_id, arguments)
        })
        .collect()
    }

    #[tokio::test]
    async fn a_forced_file_change_is_refused_on_the_update_lane_before_anything_is_sent() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        listener.set_nonblocking(true).expect("nonblocking");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let mcp = test_mcp(Arc::new(
            GiteaClient::new(&url, "test-token", Duration::from_secs(1)).expect("client"),
        ));
        for (operation_id, arguments) in file_changes(Some(true)) {
            let error = mcp
                .invoke_tool(lane_call(lanes::UPDATE_TOOL, operation_id, arguments))
                .await
                .expect_rejection("a forced change is not an update");
            assert!(
                error.contains("with force_push true belongs to api_destroy, not api_update"),
                "{operation_id}: {error}"
            );
        }
        assert_eq!(
            listener.accept().expect_err("no request").kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn an_unforced_file_change_is_refused_on_the_destroy_lane() {
        let mcp = offline_mcp();
        for force_push in [None, Some(false)] {
            for (operation_id, arguments) in file_changes(force_push) {
                let error = mcp
                    .invoke_tool(lane_call(lanes::DESTROY_TOOL, operation_id, arguments))
                    .await
                    .expect_rejection("an unforced change is an update");
                assert!(
                    error.contains("belongs to api_update, not api_destroy"),
                    "{operation_id}: {error}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_forced_file_change_runs_on_the_destroy_lane_and_reports_destructive() {
        let (upstream_url, upstream) = loopback_json_with_request_body(
            "PUT /api/v1/repos/o/r/contents/README.md HTTP/1.1\r\n",
            r#"{"content":"aGk=","force_push":true,"sha":"abc"}"#,
            "{}",
        )
        .await;
        let mcp = test_mcp(Arc::new(
            GiteaClient::new(&upstream_url, "test-token", Duration::from_secs(1)).expect("client"),
        ));
        let (operation_id, arguments) = file_changes(Some(true)).remove(3);
        let result = mcp
            .invoke_tool(lane_call(lanes::DESTROY_TOOL, operation_id, arguments))
            .await
            .expect("forced change runs");
        assert_eq!(result.is_error, Some(false), "{result:?}");
        let meta = result.meta.expect("identity metadata");
        assert_eq!(meta.0["org.cacahuate/risk"], json!("destructive"));
        upstream.await.expect("upstream task");

        // A call that fails reports the same class.
        let (operation_id, arguments) = file_changes(Some(true)).remove(3);
        let failed = offline_mcp()
            .invoke_tool(lane_call(lanes::DESTROY_TOOL, operation_id, arguments))
            .await
            .expect("tool result");
        assert_eq!(failed.is_error, Some(true), "{failed:?}");
        let meta = failed.meta.expect("identity metadata");
        assert_eq!(meta.0["org.cacahuate/risk"], json!("destructive"));
        let operation = exposed_operation_by_id(operation_id).expect("spec");
        let data = lanes::identity_error_data(operation, lanes::Lane::Destroy, None);
        assert_eq!(data["risk"], json!("destructive"));
    }

    #[tokio::test]
    async fn a_forced_change_called_by_operation_name_is_sent_to_the_destroy_lane() {
        let (_, arguments) = file_changes(Some(true)).remove(3);
        let Value::Object(arguments) = arguments else {
            panic!("arguments are an object");
        };
        let error = offline_mcp()
            .invoke_tool(
                CallToolRequestParams::new("repository.update_file").with_arguments(arguments),
            )
            .await
            .expect_err("an operation name is not a tool");
        assert!(
            error.message.contains("call api_destroy with operation_id"),
            "{}",
            error.message
        );
    }

    #[test]
    fn every_operation_offering_force_push_is_destructive_when_it_is_set() {
        fn offers(value: &Value) -> bool {
            match value {
                Value::Object(fields) => {
                    fields
                        .get("properties")
                        .is_some_and(|properties| properties.get("force_push").is_some())
                        || fields.values().any(offers)
                }
                Value::Array(items) => items.iter().any(offers),
                _ => false,
            }
        }
        let forced = Map::from_iter([("body".to_string(), json!({"force_push": true}))]);
        // An update that does not take the flag stays where it is, so that its
        // schema reports the unknown field.
        let protection = exposed_operation_by_id("repoEditBranchProtection").expect("spec");
        assert!(lanes::lane_of_call(protection, &forced) == lanes::Lane::Update);

        let mut covered = Vec::new();
        for operation in operation_catalog().operations.iter().filter(|operation| {
            operation.exposed && offers(&Value::Object(operation.input_schema.clone()))
        }) {
            assert!(
                lanes::lane_of_call(operation, &forced) == lanes::Lane::Destroy,
                "{} offers force_push but does not move to api_destroy",
                operation.operation_id
            );
            let described = lanes::force_push_rule(operation).is_some();
            assert_eq!(
                described,
                lanes::lane_of(operation) == lanes::Lane::Update,
                "{}",
                operation.operation_id
            );
            covered.push(operation.operation_id.as_str());
        }
        covered.sort_unstable();
        assert_eq!(
            covered,
            [
                "repoApplyDiffPatch",
                "repoChangeFiles",
                "repoCreateFile",
                "repoDeleteFile",
                "repoUpdateFile",
            ]
        );
    }

    #[tokio::test]
    async fn lane_arguments_are_validated_before_the_upstream_call() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let error = test_mcp(client)
            .invoke_tool(CallToolRequestParams::new(lanes::READ_TOOL).with_arguments(
                Map::from_iter([("operation_id".to_string(), json!("repository.get"))]),
            ))
            .await
            .expect_rejection("missing path parameters must fail before any request");
        assert!(error.contains(": missing required property `"), "{}", error);
    }

    /// Call the mutate lane with `arguments` sent as a string, as a client does
    /// when it cannot parse the object it was given and forwards it raw.
    async fn mutate_lane_with_string_arguments(arguments: &str) -> String {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let outcome = test_mcp(client)
            .invoke_tool(
                CallToolRequestParams::new(lanes::MUTATE_TOOL).with_arguments(Map::from_iter([
                    ("operation_id".to_string(), json!("issueCreateComment")),
                    ("arguments".to_string(), json!(arguments)),
                ])),
            )
            .await;
        // A rejection carries no machine-readable detail that could hold part
        // of the submitted body.
        assert!(
            outcome.as_ref().is_ok_and(|result| result.meta.is_none()),
            "{outcome:?}"
        );
        outcome.expect_rejection("string arguments must fail before any request")
    }

    #[tokio::test]
    async fn lane_string_arguments_name_the_type_and_report_malformed_json() {
        // The trailing extra brace is the malformed ending seen in practice.
        let error = mutate_lane_with_string_arguments(
            r#"{"owner": "o", "repo": "r", "index": 1, "body": {"body": "SENSITIVE-BODY-MARKER"}}}"#,
        )
        .await;
        assert!(
            error.contains("at /arguments: expected object, received string"),
            "{error}"
        );
        assert!(
            error.contains("the string is not valid JSON either"),
            "{error}"
        );
        assert!(!error.contains("SENSITIVE-BODY-MARKER"));
    }

    #[tokio::test]
    async fn lane_string_arguments_identify_double_encoded_objects() {
        let error = mutate_lane_with_string_arguments(
            r#"{"owner": "o", "repo": "r", "index": 1, "body": {"body": "SENSITIVE-BODY-MARKER"}}"#,
        )
        .await;
        assert!(
            error.contains("at /arguments: expected object, received string"),
            "{error}"
        );
        assert!(
            error.contains("the string contains a JSON-encoded object"),
            "{error}"
        );
        assert!(!error.contains("SENSITIVE-BODY-MARKER"));
    }

    #[tokio::test]
    async fn lane_string_arguments_do_not_suggest_a_rejected_decoded_type() {
        let error = mutate_lane_with_string_arguments(r#"["SENSITIVE-BODY-MARKER"]"#).await;
        assert!(
            error
                .contains("the string contains a JSON-encoded array, which is not accepted either"),
            "{}",
            error
        );
        assert!(!error.contains("send that"), "{}", error);
        assert!(!error.contains("SENSITIVE-BODY-MARKER"));
    }

    #[tokio::test]
    async fn generated_schema_errors_name_the_type_without_the_value() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let error = test_mcp(client)
            .invoke_tool(
                CallToolRequestParams::new(lanes::MUTATE_TOOL).with_arguments(Map::from_iter([
                    ("operation_id".to_string(), json!("issueCreateComment")),
                    (
                        "arguments".to_string(),
                        json!({
                            "owner": "o",
                            "repo": "r",
                            "index": 1,
                            "body": "SENSITIVE-BODY-MARKER",
                        }),
                    ),
                ])),
            )
            .await
            .expect_rejection("a string body must fail before any request");
        assert!(
            error.contains("generated Gitea schema at /body: expected object, received string"),
            "{error}"
        );
        assert!(!error.contains("SENSITIVE-BODY-MARKER"));
    }

    #[tokio::test]
    async fn lane_replaced_operation_points_at_its_hand_written_tool() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let error = test_mcp(client)
            .invoke_tool(CallToolRequestParams::new(lanes::READ_TOOL).with_arguments(
                Map::from_iter([("operation_id".to_string(), json!("getVersion"))]),
            ))
            .await
            .expect_rejection("a ledger-replaced operation is not catalog-executed");
        assert!(
            error.starts_with("getVersion is served by the hand-written tool server_version"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn lane_suggestions_never_advertise_deprecated_operations() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let error = test_mcp(client)
            .invoke_tool(
                CallToolRequestParams::new(lanes::DESTROY_TOOL).with_arguments(Map::from_iter([(
                    "operation_id".to_string(),
                    json!("issue.delete_comment_deprecatd"),
                )])),
            )
            .await
            .expect_rejection("unknown identifier");
        assert!(
            !error.contains("deprecated"),
            "suggestions leak a deprecated name: {error}"
        );
    }

    #[tokio::test]
    async fn a_failed_lane_call_is_a_tool_result_with_identity_and_outcome() {
        // An unreachable upstream fails the executor after resolution, which
        // exercises the real dispatch path rather than the helper alone. The
        // failure reaches the model as a tool result, and `_meta` still says
        // which operation it was and whether it could have run.
        let outcome = offline_mcp()
            .invoke_tool(CallToolRequestParams::new(lanes::READ_TOOL).with_arguments(
                Map::from_iter([
                    ("operation_id".to_string(), json!("repository.get")),
                    (
                        "arguments".to_string(),
                        json!({"owner": "alice", "repo": "demo"}),
                    ),
                ]),
            ))
            .await;
        let meta = outcome
            .as_ref()
            .ok()
            .and_then(|result| result.meta.clone())
            .expect("failure metadata");
        let text = rejection_text(outcome, "the upstream is unreachable");
        assert!(text.contains("never sent"), "{text}");
        assert_eq!(meta.0["org.cacahuate/operationId"], json!("repoGet"));
        assert_eq!(meta.0["org.cacahuate/risk"], json!("read"));
        assert_eq!(meta.0["org.cacahuate/administrative"], json!(false));
        assert_eq!(meta.0[OUTCOME_META]["outcome"], json!("not_sent"));
        assert_eq!(meta.0[OUTCOME_META]["safe_to_retry"], json!(true));
    }

    #[tokio::test]
    async fn an_unknown_tool_stays_a_protocol_error() {
        // A dotted name gets no special handling: it is unknown like any other.
        for name in ["no_such_tool", "api.read"] {
            let error = offline_mcp()
                .invoke_tool(CallToolRequestParams::new(name))
                .await
                .expect_err("an unknown tool is a protocol error");
            assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert!(!error.message.contains(name), "{}", error.message);
        }
    }

    #[tokio::test]
    async fn an_unreachable_gitea_on_a_token_tool_is_a_tool_result() {
        let unreachable = closed_local_url();
        let token_client = Arc::new(
            TokenLifecycleClient::new(
                &unreachable,
                "token-user",
                "token-password",
                Duration::from_secs(1),
            )
            .expect("token client"),
        );
        let client = Arc::new(
            GiteaClient::new(&unreachable, "test-token", Duration::from_secs(1)).expect("client"),
        );
        let outcome = GiteaMcp::new(client, token_client)
            .invoke_tool(CallToolRequestParams::new(ACCESS_TOKEN_LIST_TOOL))
            .await;
        let meta = outcome
            .as_ref()
            .ok()
            .and_then(|result| result.meta.clone())
            .expect("failure metadata");
        let text = rejection_text(outcome, "Gitea cannot be reached");
        assert!(text.contains("never sent"), "{text}");
        assert_eq!(meta.0[OUTCOME_META]["outcome"], json!("not_sent"));
    }

    #[tokio::test]
    async fn missing_upload_configuration_stays_a_protocol_error() {
        let error = offline_mcp()
            .invoke_tool(
                CallToolRequestParams::new(repository_secret::TOOL_NAME).with_arguments(
                    Map::from_iter([
                        ("owner".to_owned(), json!("alice")),
                        ("repo".to_owned(), json!("demo")),
                        ("name".to_owned(), json!("CI_SECRET")),
                        (
                            "data_file".to_owned(),
                            json!("mcp-file://gateway/one-time-upload"),
                        ),
                    ]),
                ),
            )
            .await
            .expect_err("a server setting the caller cannot change");
        assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert!(error.message.contains("not configured"), "{error:?}");
    }

    #[test]
    fn an_unanswered_change_is_a_tool_result_that_forbids_a_retry() {
        // The request went out and no usable response came back, so Gitea may
        // have applied it. The tool result must say so in both the text and
        // `_meta`, and must name the operation that may have run.
        let operation = exposed_operation("repository.create_branch").expect("spec");
        let identity = (operation, lanes::lane_of(operation));
        let result = gitea_failure(&offline_mcp(), &ApiError::ResponseTooLarge, Some(identity))
            .expect("a transport failure is a tool result");
        let meta = result.meta.clone().expect("failure metadata");
        let text = rejection_text(Ok(result), "an unanswered change");
        assert!(text.contains("may repeat a side effect"), "{text}");
        assert_eq!(
            meta.0[OUTCOME_META]["outcome"],
            json!("sent_outcome_unknown")
        );
        assert_eq!(meta.0[OUTCOME_META]["safe_to_retry"], json!(false));
        assert_eq!(meta.0["org.cacahuate/risk"], json!("mutation"));
    }

    #[test]
    fn a_failure_result_is_held_to_the_reply_limit() {
        let mcp = GiteaMcp::with_large_content_policy(
            Arc::new(
                GiteaClient::new(
                    "https://gitea.invalid.example.test",
                    "test-token",
                    Duration::from_secs(1),
                )
                .expect("client"),
            ),
            None,
            LargeContentPolicy {
                context_ceiling_bytes: MINIMUM_CONTEXT_CEILING_BYTES,
                ..LargeContentPolicy::default()
            },
        );
        let result = mcp.failure_result(&"é".repeat(MINIMUM_CONTEXT_CEILING_BYTES), "", None);
        assert!(measured_len(&result) <= MINIMUM_CONTEXT_CEILING_BYTES);
        let text = rejection_text(Ok(result), "an oversized explanation");
        assert!(text.ends_with(TRUNCATION_MARKER), "{text}");

        // A long Gitea refusal is shortened, but the retry guidance after it
        // is what keeps a completed change from being sent again.
        let guidance = format!(
            "; {}",
            retry_guidance(CallOutcome::Completed { status: 422 })
        );
        let result =
            mcp.failure_result(&"é".repeat(MINIMUM_CONTEXT_CEILING_BYTES), &guidance, None);
        assert!(measured_len(&result) <= MINIMUM_CONTEXT_CEILING_BYTES);
        let text = rejection_text(Ok(result), "an oversized refusal");
        assert!(text.ends_with(&guidance), "{text}");
        assert!(text.contains(TRUNCATION_MARKER), "{text}");

        let short = mcp.failure_result("arguments do not match", "", None);
        assert_eq!(
            rejection_text(Ok(short), "a short explanation"),
            "arguments do not match"
        );
    }

    #[test]
    fn result_meta_carries_sensitivity_and_identity_together() {
        let operation = exposed_operation("repository.get").expect("spec");
        let identity = (operation, lanes::lane_of(operation));
        let meta = result_meta(true, Some(identity)).expect("meta");
        assert_eq!(meta.0[SENSITIVE_RESULT_META], json!(true));
        assert_eq!(meta.0["org.cacahuate/operationId"], json!("repoGet"));
        assert!(result_meta(false, None).is_none());
    }

    #[tokio::test]
    async fn a_lane_name_as_operation_id_is_named_a_lane() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let error = test_mcp(client)
            .invoke_tool(CallToolRequestParams::new(lanes::READ_TOOL).with_arguments(
                Map::from_iter([("operation_id".to_string(), json!("api_read"))]),
            ))
            .await
            .expect_rejection("a lane is not an operation");
        assert!(error.contains("is a lane"));
        assert!(!error.contains("call it directly"));
    }

    #[tokio::test]
    async fn lane_points_a_hand_written_tool_name_home() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let error = test_mcp(client)
            .invoke_tool(
                CallToolRequestParams::new(lanes::DESTROY_TOOL).with_arguments(Map::from_iter([(
                    "operation_id".to_string(),
                    json!("repository_bootstrap"),
                )])),
            )
            .await
            .expect_rejection("a hand-written tool is not a catalog operation");
        assert!(error.contains("call it directly"));
    }

    #[tokio::test]
    async fn lane_unknown_operation_reports_nearest_names() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let error = test_mcp(client)
            .invoke_tool(CallToolRequestParams::new(lanes::READ_TOOL).with_arguments(
                Map::from_iter([("operation_id".to_string(), json!("repository.gte"))]),
            ))
            .await
            .expect_rejection("unknown identifier");
        assert!(error.contains("repository.get"));
    }

    #[tokio::test]
    async fn unrecognized_identifiers_are_never_repeated_in_errors() {
        // An identifier field can hold a misplaced credential, so text that
        // matched nothing registered must not come back in the message or
        // the error data. The nearest registered names still do.
        const MARKER: &str = "repository.gte-MARKER7f3a";
        let mcp = bounded_mcp(small_policy(4096));
        let uri = format!("gitea-response:/{MARKER}/0");
        let calls = [
            (
                lanes::READ_TOOL,
                json!({"operation_id": MARKER}),
                Some("nearest: "),
            ),
            (
                discovery::DESCRIBE_TOOL,
                json!({"operation_id": MARKER}),
                Some("nearest: "),
            ),
            (
                discovery::SEARCH_TOOL,
                json!({"domain": "markerdomain7f3a"}),
                Some("domains: "),
            ),
            (selection::TOOL, json!({"uri": uri, "mode": "text"}), None),
        ];
        // `detail` is a protocol error's data or a tool result's `_meta`.
        let assert_clean = |message: &str, detail: Option<String>, marker: &str, what: &str| {
            assert!(
                !message.contains(marker),
                "{what} repeated the caller's text: {message}"
            );
            if let Some(detail) = detail {
                assert!(
                    !detail.contains(marker),
                    "{what} repeated the caller's text in its detail: {detail}"
                );
            }
        };
        for (tool, arguments, nearest) in calls {
            let Value::Object(arguments) = arguments else {
                unreachable!("arguments are objects")
            };
            let outcome = mcp
                .invoke_tool(CallToolRequestParams::new(tool).with_arguments(arguments))
                .await;
            let meta = outcome
                .as_ref()
                .ok()
                .and_then(|result| result.meta.as_ref())
                .map(|meta| json!(meta).to_string());
            let message = outcome.expect_rejection("an unrecognized identifier is refused");
            assert_clean(&message, meta.clone(), "MARKER7f3a", tool);
            assert_clean(&message, meta, "markerdomain7f3a", tool);
            if let Some(label) = nearest {
                // Every suggestion must be something the server registered.
                let (_, list) = message
                    .split_once(label)
                    .unwrap_or_else(|| panic!("{tool} must still suggest: {message}"));
                let suggestions: Vec<&str> = list.split(", ").collect();
                assert!(!suggestions.is_empty() && !suggestions[0].is_empty());
                for name in suggestions {
                    let registered = if label == "domains: " {
                        index_entries()
                            .iter()
                            .any(|entry| entry.domain.eq_ignore_ascii_case(name))
                    } else {
                        exposed_operation(name).is_some()
                            || gitea_api::catalog::exposed_operation_by_id(name).is_some()
                            || GiteaMcp::list_tools_payload()
                                .tools
                                .iter()
                                .any(|tool| tool.name == name)
                    };
                    assert!(registered, "{tool} suggested an unregistered name: {name}");
                }
            }
        }

        let error = mcp
            .read_resource_uri(&uri)
            .expect_err("an unknown resource is refused");
        let data = error.data.as_ref().map(Value::to_string);
        assert_clean(&error.message, data, "MARKER7f3a", "resources/read");
        let oversized = format!("gitea-response:/{}", "MARKER7f3a".repeat(100_000));
        let error = mcp
            .read_resource_uri(&oversized)
            .expect_err("an unknown resource is refused");
        let data = error.data.as_ref().map(Value::to_string);
        assert_clean(&error.message, data, "MARKER7f3a", "resources/read");
        assert!(error.message.len() < 512, "the refusal stays small");
    }

    #[tokio::test]
    async fn matched_identifiers_are_reported_by_their_registered_names() {
        let mcp = bounded_mcp(small_policy(4096));
        let refuse = |tool: &'static str, arguments: Value| {
            let Value::Object(arguments) = arguments else {
                unreachable!("arguments are objects")
            };
            let mcp = &mcp;
            async move {
                mcp.invoke_tool(CallToolRequestParams::new(tool).with_arguments(arguments))
                    .await
                    .expect_rejection("refused")
            }
        };
        let message = refuse(lanes::READ_TOOL, json!({"operation_id": lanes::ADMIN_TOOL})).await;
        assert!(message.starts_with("api_admin is a lane"), "{message}");
        let message = refuse(lanes::READ_TOOL, json!({"operation_id": selection::TOOL})).await;
        assert!(
            message.starts_with("result_select is a hand-written tool"),
            "{message}"
        );
    }

    #[test]
    fn lane_tools_publish_derived_worst_case_hints() {
        for tool in lanes::tools() {
            let annotations = tool.annotations.as_ref().expect("annotations");
            let meta = tool.meta.as_ref().expect("metadata channel");
            match tool.name.as_ref() {
                "api_read" => {
                    assert_eq!(annotations.read_only_hint, Some(true));
                    assert_eq!(annotations.destructive_hint, Some(false));
                }
                "api_admin" => {
                    assert_eq!(meta.0["org.cacahuate/administrative"], json!(true));
                    assert_eq!(annotations.destructive_hint, Some(true));
                }
                "api_update" => {
                    assert_eq!(annotations.read_only_hint, Some(false));
                    assert_eq!(annotations.destructive_hint, Some(true));
                    assert_eq!(annotations.idempotent_hint, Some(false));
                    assert_eq!(meta.0["org.cacahuate/risk"], json!("update"));
                }
                "api_destroy" => assert_eq!(annotations.destructive_hint, Some(true)),
                "api_mutate" => {
                    assert_eq!(annotations.read_only_hint, Some(false));
                    assert_eq!(annotations.destructive_hint, Some(false));
                }
                other => panic!("unexpected lane {other}"),
            }
            assert_eq!(
                tool.input_schema.get("additionalProperties"),
                Some(&Value::Bool(false))
            );
        }
    }

    #[tokio::test]
    async fn discovery_tools_dispatch_without_an_upstream() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let mcp = test_mcp(client);

        let search = mcp
            .invoke_tool(CallToolRequestParams::new("catalog_search").with_arguments(
                Map::from_iter([("query".to_string(), json!("repository.get"))]),
            ))
            .await
            .expect("search dispatches");
        let structured = search.structured_content.expect("structured search result");
        assert_eq!(structured["matches"][0]["name"], json!("repository.get"));

        let described = mcp
            .invoke_tool(
                CallToolRequestParams::new("catalog_describe").with_arguments(Map::from_iter([(
                    "operation_id".to_string(),
                    json!("repository.get"),
                )])),
            )
            .await
            .expect("describe dispatches");
        let structured = described
            .structured_content
            .expect("structured describe result");
        assert_eq!(structured["operation_id"], json!("repoGet"));
        assert!(structured["input_schema"].is_object());
    }

    #[test]
    fn whole_numbers_written_with_a_fraction_become_integers() {
        let mut arguments = json!({
            "index": 2.0,
            "limit": 1e3,
            "negative": -4.0,
            "fraction": 1.5,
            "integer": 7,
            "text": "2.0",
            "nested": {"items": [3.0, {"page": 5.0}]},
            "beyond_exact": 9_007_199_254_740_994.0
        })
        .as_object()
        .expect("object")
        .clone();
        rewrite_whole_numbers(&mut arguments);
        // `Number` equality compares representation, so `2` here does not
        // match a `2.0` left in place.
        assert_eq!(
            Value::Object(arguments),
            json!({
                "index": 2,
                "limit": 1000,
                "negative": -4,
                "fraction": 1.5,
                "integer": 7,
                "text": "2.0",
                "nested": {"items": [3, {"page": 5}]},
                "beyond_exact": 9_007_199_254_740_994.0
            })
        );
    }

    #[tokio::test]
    async fn a_hand_written_tool_accepts_a_whole_number_written_with_a_fraction() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let search = test_mcp(client)
            .invoke_tool(
                CallToolRequestParams::new(discovery::SEARCH_TOOL).with_arguments(Map::from_iter(
                    [
                        ("query".to_string(), json!("repository")),
                        ("limit".to_string(), json!(2.0)),
                        ("offset".to_string(), json!(0.0)),
                    ],
                )),
            )
            .await
            .expect("search dispatches");
        assert_ne!(search.is_error, Some(true), "{search:?}");
        let structured = search.structured_content.expect("structured search result");
        assert_eq!(structured["limit"], json!(2));
    }

    #[tokio::test]
    async fn a_whole_number_with_a_fraction_reaches_gitea_as_an_integer_in_a_path() {
        let (upstream_url, upstream) = loopback_json(
            "GET /api/v1/repos/alice/demo/issues/2 HTTP/1.1\r\n",
            r#"{"number":2}"#,
        )
        .await;
        let client = Arc::new(
            GiteaClient::new(&upstream_url, "test-token", Duration::from_secs(1)).expect("client"),
        );
        let result = test_mcp(client)
            .invoke_tool(CallToolRequestParams::new(lanes::READ_TOOL).with_arguments(
                Map::from_iter([
                    ("operation_id".to_string(), json!("issue.get_issue")),
                    (
                        "arguments".to_string(),
                        json!({"owner": "alice", "repo": "demo", "index": 2.0}),
                    ),
                ]),
            ))
            .await
            .expect("lane call succeeds");
        assert_ne!(result.is_error, Some(true), "{result:?}");
        upstream.await.expect("upstream task");
    }

    #[tokio::test]
    async fn a_whole_number_with_a_fraction_reaches_gitea_as_an_integer_in_a_query() {
        let (upstream_url, upstream) = loopback_json(
            "GET /api/v1/repos/alice/demo/issues?limit=1 HTTP/1.1\r\n",
            "[]",
        )
        .await;
        let client = Arc::new(
            GiteaClient::new(&upstream_url, "test-token", Duration::from_secs(1)).expect("client"),
        );
        let result = test_mcp(client)
            .invoke_tool(CallToolRequestParams::new(lanes::READ_TOOL).with_arguments(
                Map::from_iter([
                    ("operation_id".to_string(), json!("issue.list_issues")),
                    (
                        "arguments".to_string(),
                        json!({"owner": "alice", "repo": "demo", "limit": 1.0}),
                    ),
                ]),
            ))
            .await
            .expect("lane call succeeds");
        assert_ne!(result.is_error, Some(true), "{result:?}");
        upstream.await.expect("upstream task");
    }

    #[tokio::test]
    async fn a_whole_number_with_a_fraction_reaches_gitea_as_an_integer_in_a_body() {
        let (upstream_url, upstream) = loopback_json_with_request_body(
            "POST /api/v1/repos/alice/demo/issues HTTP/1.1\r\n",
            r#"{"milestone":1,"title":"one"}"#,
            r#"{"number":1}"#,
        )
        .await;
        let client = Arc::new(
            GiteaClient::new(&upstream_url, "test-token", Duration::from_secs(1)).expect("client"),
        );
        let result = test_mcp(client)
            .invoke_tool(
                CallToolRequestParams::new(lanes::MUTATE_TOOL).with_arguments(Map::from_iter([
                    ("operation_id".to_string(), json!("issue.create_issue")),
                    (
                        "arguments".to_string(),
                        json!({
                            "owner": "alice",
                            "repo": "demo",
                            "body": {"milestone": 1.0, "title": "one"}
                        }),
                    ),
                ])),
            )
            .await
            .expect("lane call succeeds");
        assert_ne!(result.is_error, Some(true), "{result:?}");
        upstream.await.expect("upstream task");
    }

    #[tokio::test]
    async fn invalid_dates_and_email_addresses_are_refused_before_gitea_is_called() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let client = Arc::new(
            GiteaClient::new(
                &format!("http://{}", listener.local_addr().expect("address")),
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let mcp = test_mcp(client);
        for (lane, operation, arguments, location, invalid) in [
            (
                lanes::READ_TOOL,
                "issue.list_issues",
                json!({"owner": "alice", "repo": "demo", "since": "yesterday"}),
                "/since",
                "yesterday",
            ),
            (
                lanes::READ_TOOL,
                "repository.list_activity_feeds",
                json!({"owner": "alice", "repo": "demo", "date": "last-tuesday"}),
                "/date",
                "last-tuesday",
            ),
            (
                lanes::ADMIN_TOOL,
                "admin.edit_user",
                json!({"username": "alice", "body": {
                    "login_name": "alice", "source_id": 0, "email": "not-an-address"
                }}),
                "/body/email",
                "not-an-address",
            ),
        ] {
            let error = mcp
                .invoke_tool(
                    CallToolRequestParams::new(lane).with_arguments(Map::from_iter([
                        ("operation_id".to_string(), json!(operation)),
                        ("arguments".to_string(), arguments),
                    ])),
                )
                .await
                .expect_rejection("an invalid format must fail before any request");
            assert!(
                error.contains(&format!("at {location}: violates `format`")),
                "{error}"
            );
            assert!(!error.contains(invalid), "{error}");
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_lane_validates_arguments_before_the_upstream_call() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );

        let error = test_mcp(client)
            .invoke_tool(lane_call(lanes::READ_TOOL, "repository.get", json!({})))
            .await
            .expect_rejection("missing path parameters must fail");
        assert!(
            error.contains("generated Gitea schema"),
            "must fail schema validation: {error}"
        );
    }

    #[tokio::test]
    async fn a_lane_rejects_unknown_nested_body_fields() {
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let error = test_mcp(client)
            .invoke_tool(lane_call(
                lanes::MUTATE_TOOL,
                "repository.create_branch",
                json!({
                    "owner": "alice",
                    "repo": "demo",
                    "body": {
                        "new_branch_name": "feature",
                        "unexpected": "must not reach Gitea"
                    }
                }),
            ))
            .await
            .expect_rejection("unknown nested fields must fail");
        assert!(error.contains("generated Gitea schema"), "{error}");
    }

    #[tokio::test]
    async fn a_lane_dispatches_a_typed_path_and_structured_result() {
        let (upstream_url, upstream) = loopback_json(
            "GET /api/v1/repos/alice/demo HTTP/1.1\r\n",
            r#"{"id":1,"name":"demo"}"#,
        )
        .await;
        let client = Arc::new(
            GiteaClient::new(&upstream_url, "test-token", Duration::from_secs(1)).expect("client"),
        );
        let result = test_mcp(client)
            .invoke_tool(lane_call(
                lanes::READ_TOOL,
                "repository.get",
                json!({"owner": "alice", "repo": "demo"}),
            ))
            .await
            .expect("lane call");
        assert_eq!(
            result.structured_content,
            Some(json!({
                "operation_id": "repoGet",
                "status": 200,
                "success": true,
                "content_type": "application/json",
                "headers": {},
                "data": {"id": 1, "name": "demo"}
            }))
        );
        assert_eq!(result.is_error, Some(false));
        upstream.await.expect("upstream task");
    }

    #[tokio::test]
    async fn generated_sensitive_header_result_survives_mcp_dispatch() {
        let (upstream_url, upstream) = loopback_json_with_headers(
            "POST /api/v1/admin/actions/runners/registration-token HTTP/1.1\r\n",
            "",
            "token: runner-registration-secret\r\n",
        )
        .await;
        let client = Arc::new(
            GiteaClient::new(&upstream_url, "test-token", Duration::from_secs(1)).expect("client"),
        );

        let result = test_mcp(client)
            .invoke_tool(lane_call(
                lanes::ADMIN_TOOL,
                "admin.create_runner_registration_token",
                json!({}),
            ))
            .await
            .expect("runner registration token");

        assert_eq!(
            result.structured_content,
            Some(json!({
                "operation_id": "adminCreateRunnerRegistrationToken",
                "status": 200,
                "success": true,
                "content_type": "application/json",
                "headers": {"token": "runner-registration-secret"},
                "data": null
            }))
        );
        assert_eq!(
            result
                .meta
                .as_ref()
                .and_then(|meta| meta.0.get("org.cacahuate/sensitiveResult")),
            Some(&Value::Bool(true))
        );
        upstream.await.expect("upstream task");
    }

    #[tokio::test]
    async fn pat_only_sessions_refuse_token_work_before_any_upstream_request() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let client = Arc::new(
            GiteaClient::new(
                &format!("http://{}", listener.local_addr().expect("address")),
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let mcp = GiteaMcp::new(client, None).new_session();
        for (name, arguments) in [
            (
                ACCESS_TOKEN_CREATE_TOOL,
                json!({"name":"agent","scopes":["read:user"]}),
            ),
            (ACCESS_TOKEN_LIST_TOOL, json!({})),
            (ACCESS_TOKEN_REVOKE_TOOL, json!({"id":7})),
            (
                bootstrap::TOOL_NAME,
                json!({"owner":"operator", "owner_kind":"current_user",
                "repository":{"name":"demo"}, "access_token":{"name":"agent","scopes":["read:user"]}}),
            ),
        ] {
            let error = mcp
                .invoke_tool(
                    CallToolRequestParams::new(name)
                        .with_arguments(arguments.as_object().expect("object").clone()),
                )
                .await
                .expect_err("token administration requires configuration");
            assert!(
                error.message.contains("GITEA_MCP_TOKEN_USERNAME"),
                "{error}"
            );
            assert!(
                error.message.contains("no upstream request was sent"),
                "{error}"
            );
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
        let discovery = mcp
            .invoke_tool(
                CallToolRequestParams::new(discovery::SEARCH_TOOL).with_arguments(Map::new()),
            )
            .await
            .expect("discovery without token credentials");
        assert_ne!(discovery.is_error, Some(true));
    }

    #[tokio::test]
    async fn a_refused_token_create_reaches_the_caller_as_a_tool_error() {
        // Driven through `invoke_tool`, because the routing is what changed.
        // The three `upstream_failure` unit tests below cover the shape of the
        // value it returns; none of them notice if the dispatch stops calling
        // it, which is the defect this guards.
        let (upstream_url, upstream) = loopback_basic(
            "POST /api/v1/users/token-user/tokens HTTP/1.1\r\n",
            "422 Unprocessable Entity",
            r#"{"message":"access token name has already been used"}"#,
        )
        .await;
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let token_client = Arc::new(
            TokenLifecycleClient::new(
                &upstream_url,
                "token-user",
                "token-password",
                Duration::from_secs(1),
            )
            .expect("token client"),
        );
        let request =
            CallToolRequestParams::new(ACCESS_TOKEN_CREATE_TOOL).with_arguments(Map::from_iter([
                ("name".to_string(), json!("repo-agent")),
                ("scopes".to_string(), json!(["write:repository"])),
            ]));

        let mcp = GiteaMcp::new(client, token_client);
        let result = mcp
            .invoke_tool(request)
            .await
            .expect("a refusal is a tool result, not a protocol error");

        assert_eq!(result.is_error, Some(true));
        let rendered = format!("{:?}", result.content);
        assert!(
            rendered.contains("already been used"),
            "the reason reaches the caller: {rendered}"
        );
        assert!(
            result.structured_content.is_none(),
            "a refusal is not the token shape the output schema declares"
        );
        let meta = result.meta.expect("outcome metadata");
        assert_eq!(meta.0[OUTCOME_META]["status"], json!(422));
        upstream.await.expect("upstream task");
    }

    #[tokio::test]
    async fn access_token_create_returns_one_time_secret_with_sensitive_metadata() {
        let (upstream_url, upstream) = loopback_basic(
            "POST /api/v1/users/token-user/tokens HTTP/1.1\r\n",
            "201 Created",
            r#"{"id":9,"name":"repo-agent","scopes":["write:repository"],"sha1":"one-time-token","token_last_eight":"me-token","created_at":null}"#,
        )
        .await;
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let token_client = Arc::new(
            TokenLifecycleClient::new(
                &upstream_url,
                "token-user",
                "token-password",
                Duration::from_secs(1),
            )
            .expect("token client"),
        );
        let request =
            CallToolRequestParams::new(ACCESS_TOKEN_CREATE_TOOL).with_arguments(Map::from_iter([
                ("name".to_string(), json!("repo-agent")),
                ("scopes".to_string(), json!(["write:repository"])),
            ]));

        let mcp = GiteaMcp::new(client, token_client);
        let result = mcp.invoke_tool(request).await.expect("token creation");

        assert_eq!(
            result.structured_content,
            Some(json!({
                "id": 9,
                "name": "repo-agent",
                "scopes": ["write:repository"],
                "token": "one-time-token",
                "token_last_eight": "me-token",
                "created_at": null
            }))
        );
        assert_eq!(
            result
                .meta
                .as_ref()
                .and_then(|meta| meta.0.get("org.cacahuate/sensitiveResult")),
            Some(&Value::Bool(true))
        );
        upstream.await.expect("upstream task");

        let invalid =
            CallToolRequestParams::new(ACCESS_TOKEN_CREATE_TOOL).with_arguments(Map::from_iter([
                ("name".to_string(), json!("repo-agent")),
                ("scopes".to_string(), json!(["all", "read:user"])),
            ]));
        let error = mcp
            .invoke_tool(invalid)
            .await
            .expect_rejection("invalid scope combination");
        assert_eq!(error, "the all scope cannot be combined with other scopes");

        for name in ["7", "0007", "+7", "-7"] {
            let numeric_name = CallToolRequestParams::new(ACCESS_TOKEN_CREATE_TOOL).with_arguments(
                Map::from_iter([
                    ("name".to_string(), json!(name)),
                    ("scopes".to_string(), json!(["read:user"])),
                ]),
            );
            let error = mcp
                .invoke_tool(numeric_name)
                .await
                .expect_rejection("decimal token name is ambiguous with a token ID");
            assert!(!error.is_empty());
        }
    }

    /// An approval service for tests that grant approval themselves.
    fn approving_service() -> Arc<approval::ApprovalService> {
        Arc::new(approval::ApprovalService::new(
            &url::Url::parse("https://approvals.example.test").expect("approval origin"),
            approval::ApprovalLimits {
                pending_ttl: Duration::from_mins(15),
                once_ttl: Duration::from_mins(5),
            },
        ))
    }

    /// Approve the request an `approval_required` result names; returns its
    /// token.
    fn approve_the_request(approval: &approval::ApprovalService, asked: &CallToolResult) -> String {
        let asked: Value =
            serde_json::from_str(&asked.content[0].as_text().expect("text").text).expect("JSON");
        let request_id = approval.store().views()[0].request_id.clone();
        approval
            .store()
            .decide(&request_id, "alice", approval::Decision::Approve)
            .expect("approve");
        asked["approval"]["approvalToken"]
            .as_str()
            .expect("token")
            .to_owned()
    }

    #[tokio::test]
    async fn access_token_list_and_revoke_dispatch_to_basic_lane() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("listener address");
        let upstream = tokio::spawn(async move {
            for (request_line, status, body) in [
                (
                    "GET /api/v1/users/token-user/tokens?page=2&limit=25 HTTP/1.1\r\n",
                    "200 OK",
                    r#"[{"id":9,"name":"repo-agent","scopes":["write:repository"],"sha1":"must-not-return","token_last_eight":"me-token","created_at":null,"last_used_at":null}]"#,
                ),
                (
                    "DELETE /api/v1/users/token-user/tokens/repo-agent HTTP/1.1\r\n",
                    "204 No Content",
                    "",
                ),
            ] {
                let (mut socket, _) = listener.accept().await.expect("request");
                let mut request = vec![0_u8; 8_192];
                let length = socket.read(&mut request).await.expect("read request");
                let request = String::from_utf8_lossy(&request[..length]);
                assert!(request.starts_with(request_line));
                assert!(
                    request.to_ascii_lowercase().contains(
                        "authorization: basic dG9rZW4tdXNlcjp0b2tlbi1wYXNzd29yZA=="
                            .to_ascii_lowercase()
                            .as_str()
                    )
                );
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket
                    .write_all(response.as_bytes())
                    .await
                    .expect("write response");
            }
        });
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let token_client = Arc::new(
            TokenLifecycleClient::new(
                &format!("http://{address}"),
                "token-user",
                "token-password",
                Duration::from_secs(1),
            )
            .expect("token client"),
        );
        // Revoking needs a person's approval, which this test grants.
        let approval = approving_service();
        let mcp = GiteaMcp::new(client, token_client).with_approval(Some(Arc::clone(&approval)));

        let listed = mcp
            .invoke_tool(
                CallToolRequestParams::new(ACCESS_TOKEN_LIST_TOOL).with_arguments(Map::from_iter(
                    [
                        ("page".to_string(), json!(2)),
                        ("limit".to_string(), json!(25)),
                    ],
                )),
            )
            .await
            .expect("list");
        assert_eq!(
            listed.structured_content,
            Some(json!({
                "tokens": [{
                    "id": 9,
                    "name": "repo-agent",
                    "scopes": ["write:repository"],
                    "token_last_eight": "me-token",
                    "created_at": null,
                    "last_used_at": null
                }],
                "pagination": {"next_page": null, "total_count": null, "complete": null}
            }))
        );

        let revoke = |token: Option<String>| {
            let mut fields = Map::from_iter([("name".to_string(), json!("repo-agent"))]);
            if let Some(token) = token {
                fields.insert("approval_token".to_string(), json!(token));
            }
            CallToolRequestParams::new(ACCESS_TOKEN_REVOKE_TOOL).with_arguments(fields)
        };
        let asked = mcp
            .invoke_tool(revoke(None))
            .await
            .expect("approval request");
        let token = approve_the_request(&approval, &asked);
        let revoked = mcp.invoke_tool(revoke(Some(token))).await.expect("revoke");
        assert_eq!(revoked.structured_content, Some(json!({"revoked": true})));

        upstream.await.expect("upstream task");
    }

    #[tokio::test]
    async fn revoking_without_exactly_one_selector_is_refused() {
        // The published schema names `id` and `name` as optional and does not
        // state the choice between them, so a call carrying both or neither is
        // refused in code. A `null` is refused by the schema check as the wrong
        // type: read into the Rust type it would be the same `None` an omitted
        // field produces, and a two-selector call would execute as a
        // one-selector call. Each refusal is the server's own explanation, not
        // a failed request: the Gitea host here does not exist.
        let exactly_one = "provide exactly one token id or name";
        let null_id =
            "arguments do not match the tool schema at /id: expected integer, received null";
        let null_name =
            "arguments do not match the tool schema at /name: expected string, received null";
        for (arguments, expected) in [
            (json!({"id": 9, "name": "repo-agent"}), exactly_one),
            (json!({}), exactly_one),
            (json!({"id": null, "name": "repo-agent"}), null_id),
            (json!({"id": 9, "name": null}), null_name),
            (json!({"id": null}), null_id),
        ] {
            let Value::Object(arguments) = arguments else {
                unreachable!("object literal")
            };
            let error = offline_mcp()
                .invoke_tool(
                    CallToolRequestParams::new(ACCESS_TOKEN_REVOKE_TOOL).with_arguments(arguments),
                )
                .await
                .expect_rejection("an ambiguous selection is refused");
            assert_eq!(error, expected);
        }
    }

    #[tokio::test]
    async fn hand_written_arguments_are_checked_against_the_schema_first() {
        // A null on a field the tool does not have is an unknown field, and a
        // null on a field it has is the wrong type; neither is a special
        // null-value refusal.
        for (arguments, expected) in [
            (
                json!({"uri": "gitea-result:/x", "mode": "text", "unexpected": null}),
                "arguments do not match the tool schema: 1 property is not in the schema",
            ),
            (
                json!({"uri": "gitea-result:/x", "mode": "text", "limit": null}),
                "arguments do not match the tool schema at /limit: expected integer, received null",
            ),
        ] {
            let Value::Object(arguments) = arguments else {
                unreachable!("object literal")
            };
            let error = offline_mcp()
                .invoke_tool(CallToolRequestParams::new(selection::TOOL).with_arguments(arguments))
                .await
                .expect_rejection("selection arguments are refused by the schema");
            assert_eq!(error, expected);
        }

        // The Rust type accepts page 0; the published minimum is 1. Checking
        // the schema first refuses it before any request to Gitea is built.
        let error = offline_mcp()
            .invoke_tool(
                CallToolRequestParams::new(ACCESS_TOKEN_LIST_TOOL)
                    .with_arguments(Map::from_iter([("page".to_string(), json!(0))])),
            )
            .await
            .expect_rejection("page 0 is below the published minimum");
        assert_eq!(
            error,
            "arguments do not match the tool schema at /page: violates `minimum`"
        );
    }

    #[test]
    fn every_published_tool_refuses_unknown_and_null_arguments() {
        // The schema check is what keeps a null from reading as an omitted
        // field, so every published tool must have a schema that runs.
        let unknown_null = json!({"unexpected": null});
        for tool in GiteaMcp::list_tools_payload().tools {
            assert!(
                published_schema_violation(&tool.name, &unknown_null).is_some(),
                "{}",
                tool.name
            );
        }
    }

    async fn loopback_status(
        status: &'static str,
        body: &'static str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("listener address");
        let upstream = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("request");
            let mut request = vec![0_u8; 8_192];
            let _length = socket.read(&mut request).await.expect("read request");
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            socket
                .write_all(response.as_bytes())
                .await
                .expect("write response");
        });
        (format!("http://{address}"), upstream)
    }

    async fn loopback_json(
        expected_request_line: &'static str,
        body: &'static str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        loopback_json_with_headers(expected_request_line, body, "").await
    }

    async fn loopback_json_with_request_body(
        expected_request_line: &'static str,
        expected_request_body: &'static str,
        response_body: &'static str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("listener address");
        let upstream = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("request");
            let mut request = Vec::with_capacity(8_192);
            let body_start = loop {
                let mut chunk = [0_u8; 4_096];
                let length = socket.read(&mut chunk).await.expect("read request");
                assert_ne!(length, 0, "request ended before the body arrived");
                request.extend_from_slice(&chunk[..length]);
                assert!(request.len() <= 65_536, "request exceeded test bound");
                if let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                    let body_start = header_end + 4;
                    if request.len() >= body_start + expected_request_body.len() {
                        break body_start;
                    }
                }
            };
            let request_text = String::from_utf8_lossy(&request);
            assert!(request_text.starts_with(expected_request_line));
            assert!(
                request_text
                    .to_ascii_lowercase()
                    .contains("authorization: token test-token\r\n")
            );
            let request_body =
                std::str::from_utf8(&request[body_start..body_start + expected_request_body.len()])
                    .expect("request body");
            assert_eq!(request_body, expected_request_body);
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{response_body}",
                response_body.len()
            );
            socket
                .write_all(response.as_bytes())
                .await
                .expect("write response");
        });
        (format!("http://{address}"), upstream)
    }

    async fn loopback_json_with_headers(
        expected_request_line: &'static str,
        body: &'static str,
        extra_headers: &'static str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("listener address");
        let upstream = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("request");
            let mut request = vec![0_u8; 65536];
            let length = socket.read(&mut request).await.expect("read request");
            let request = String::from_utf8_lossy(&request[..length]);
            assert!(request.starts_with(expected_request_line));
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("authorization: token test-token\r\n")
            );
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n{extra_headers}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            socket
                .write_all(response.as_bytes())
                .await
                .expect("write response");
        });
        (format!("http://{address}"), upstream)
    }

    /// One scripted exchange: the request line the server expects, whether
    /// it must arrive on the Basic Auth lane (`true`) or the service token
    /// lane, and the response to send.
    type Exchange = (&'static str, bool, &'static str, &'static str);

    /// Serve `script` in order on one loopback listener and hand back every
    /// request body, so a test can see exactly what reached Gitea.
    async fn loopback_script(
        script: Vec<Exchange>,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("listener address");
        let upstream = tokio::spawn(async move {
            let mut bodies = Vec::new();
            for (request_line, basic, status, body) in script {
                // A request the code skipped fails the test instead of
                // hanging it.
                let (mut socket, _) =
                    tokio::time::timeout(Duration::from_secs(5), listener.accept())
                        .await
                        .unwrap_or_else(|_| panic!("expected request never came: {request_line}"))
                        .expect("request");
                let mut request = Vec::new();
                let (header_end, length) = loop {
                    let mut chunk = [0_u8; 4_096];
                    let read = socket.read(&mut chunk).await.expect("read request");
                    assert_ne!(read, 0, "request ended early");
                    request.extend_from_slice(&chunk[..read]);
                    if let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                        let length = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length: "))
                            .map_or(0, |value| value.trim().parse::<usize>().expect("length"));
                        if request.len() >= end + 4 + length {
                            break (end, length);
                        }
                    }
                };
                let head = String::from_utf8_lossy(&request[..header_end]).to_string();
                assert!(head.starts_with(request_line), "{head}");
                let expected_auth = if basic {
                    "authorization: basic dG9rZW4tdXNlcjp0b2tlbi1wYXNzd29yZA=="
                } else {
                    "authorization: token test-token"
                };
                assert!(
                    head.to_ascii_lowercase()
                        .contains(expected_auth.to_ascii_lowercase().as_str()),
                    "{head}"
                );
                bodies.push(
                    String::from_utf8_lossy(&request[header_end + 4..header_end + 4 + length])
                        .to_string(),
                );
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket
                    .write_all(response.as_bytes())
                    .await
                    .expect("write response");
            }
            // Anything beyond the script is a request the code under test
            // should not have made, such as an unwanted revocation.
            assert!(
                tokio::time::timeout(Duration::from_millis(500), listener.accept())
                    .await
                    .is_err(),
                "a request arrived after the scripted exchanges"
            );
            bodies
        });
        (format!("http://{address}"), upstream)
    }

    fn token_to_secrets_server(upstream_url: &str) -> GiteaMcp {
        let client = Arc::new(
            GiteaClient::new(upstream_url, "test-token", Duration::from_secs(1)).expect("client"),
        );
        let token_client = Arc::new(
            TokenLifecycleClient::new(
                upstream_url,
                "token-user",
                "token-password",
                Duration::from_secs(1),
            )
            .expect("token client"),
        );
        GiteaMcp::new(client, token_client)
    }

    fn token_to_secrets_request(scopes: Value, secrets: Value) -> CallToolRequestParams {
        CallToolRequestParams::new(token_to_secrets::TOOL_NAME).with_arguments(Map::from_iter([
            ("username".to_owned(), json!("release-bot")),
            ("name".to_owned(), json!("release-tags")),
            ("scopes".to_owned(), scopes),
            ("secrets".to_owned(), secrets),
        ]))
    }

    const ELIGIBLE_ACCOUNT: &str =
        r#"{"id":15,"login":"release-bot","is_admin":false,"prohibit_login":false,"active":true}"#;
    const CREATED_TOKEN: &str = r#"{"id":31,"name":"release-tags","scopes":["write:repository"],"sha1":"delegated-secret-value","token_last_eight":"et-value","created_at":null}"#;

    #[tokio::test]
    async fn token_to_secrets_stores_the_token_without_returning_it() {
        let (url, upstream) = loopback_script(vec![
            (
                "GET /api/v1/users/release-bot HTTP/1.1",
                true,
                "200 OK",
                ELIGIBLE_ACCOUNT,
            ),
            (
                "POST /api/v1/users/release-bot/tokens HTTP/1.1",
                true,
                "201 Created",
                CREATED_TOKEN,
            ),
            (
                "PUT /api/v1/repos/owner/one/actions/secrets/RELEASE_TOKEN HTTP/1.1",
                false,
                "201 Created",
                "",
            ),
            (
                "PUT /api/v1/repos/owner/two/actions/secrets/RELEASE_TOKEN HTTP/1.1",
                false,
                "204 No Content",
                "",
            ),
        ])
        .await;
        let result = token_to_secrets_server(&url)
            .invoke_tool(token_to_secrets_request(
                json!(["write:repository"]),
                json!([
                    {"owner": "owner", "repo": "one", "name": "RELEASE_TOKEN"},
                    {"owner": "owner", "repo": "two", "name": "RELEASE_TOKEN"}
                ]),
            ))
            .await
            .expect("delegated token");
        let bodies = upstream.await.expect("upstream task");

        assert_eq!(result.is_error, Some(false));
        assert_eq!(
            result.structured_content,
            Some(json!({
                "username": "release-bot",
                "token": {"id": 31, "name": "release-tags", "scopes": ["write:repository"]},
                "secrets": [
                    {"owner": "owner", "repo": "one", "name": "RELEASE_TOKEN", "outcome": "stored", "status": 201},
                    {"owner": "owner", "repo": "two", "name": "RELEASE_TOKEN", "outcome": "stored", "status": 204}
                ],
                "revocation": "not_needed"
            }))
        );
        let rendered = format!("{result:?}");
        assert!(!rendered.contains("delegated-secret-value"), "{rendered}");
        assert!(!rendered.contains("et-value"), "{rendered}");
        assert_eq!(
            bodies[1],
            r#"{"name":"release-tags","scopes":["write:repository"]}"#
        );
        for body in &bodies[2..] {
            assert_eq!(body, r#"{"data":"delegated-secret-value"}"#);
        }
    }

    /// Collects formatted log output for assertions.
    #[derive(Clone, Default)]
    pub(super) struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log buffer").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl LogBuffer {
        pub(super) fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().expect("log buffer")).into_owned()
        }
    }

    /// One process-wide log buffer. A thread-local subscriber is not enough
    /// here: tests on other threads reach the same call sites without one,
    /// and tracing's shared call-site cache can then disable the event for
    /// every thread. Readers filter for their own lines.
    pub(super) fn process_logs() -> &'static LogBuffer {
        static LOGS: LazyLock<LogBuffer> = LazyLock::new(|| {
            let logs = LogBuffer::default();
            let writer = logs.clone();
            tracing::subscriber::set_global_default(
                tracing_subscriber::fmt()
                    .with_env_filter("gitea_server::diagnostics=debug")
                    .with_ansi(false)
                    .with_writer(move || writer.clone())
                    .finish(),
            )
            .expect("no other test installs a global subscriber");
            logs
        });
        &LOGS
    }

    #[tokio::test]
    async fn execution_diagnostics_use_only_known_tools_and_capacity() {
        let logs = process_logs();
        let mcp = offline_mcp().with_execution_limit(1);
        let request = CallToolRequestParams::new(discovery::SEARCH_TOOL).with_arguments(
            Map::from_iter([("query".into(), json!("private-query-marker"))]),
        );
        let slot = mcp.execution_permit().unwrap();
        assert!(mcp.invoke_tool(request.clone()).await.is_err());
        drop(slot);
        mcp.invoke_tool(request).await.unwrap();
        let output = logs.text();
        assert!(output.contains("execution capacity full"));
        assert!(
            output
                .lines()
                .any(|line| line.contains("tool=catalog_search")
                    && line.contains("free_slots=0")
                    && line.contains("elapsed_ms="))
        );
        assert!(!output.contains("private-query-marker"));
    }

    #[tokio::test]
    async fn token_to_secrets_audits_the_caller_and_never_the_value() {
        let logs = process_logs();
        let (url, upstream) = loopback_script(vec![
            (
                "GET /api/v1/users/release-bot HTTP/1.1",
                true,
                "200 OK",
                ELIGIBLE_ACCOUNT,
            ),
            (
                "POST /api/v1/users/release-bot/tokens HTTP/1.1",
                true,
                "201 Created",
                CREATED_TOKEN,
            ),
            (
                "PUT /api/v1/repos/owner/one/actions/secrets/RELEASE_TOKEN HTTP/1.1",
                false,
                "201 Created",
                "",
            ),
        ])
        .await;
        let mcp = token_to_secrets_server(&url)
            .for_owner(ResourceOwner::verified("https://gateway.test", "audit-caller").unwrap())
            .expect("caller");
        mcp.invoke_tool(token_to_secrets_request(
            json!(["write:repository"]),
            json!([{"owner": "owner", "repo": "one", "name": "RELEASE_TOKEN"}]),
        ))
        .await
        .expect("delegated token");
        upstream.await.expect("upstream task");
        // A schema refusal is audited too, without its arguments.
        mcp.invoke_tool(token_to_secrets_request(
            json!(["write:admin"]),
            json!([{"owner": "owner", "repo": "one", "name": "RELEASE_TOKEN"}]),
        ))
        .await
        .expect_rejection("admin scope");

        let text = logs.text();
        // Only this test calls as "audit-caller".
        let events: Vec<&str> = text
            .lines()
            .filter(|line| {
                line.contains("delegated access token") && line.contains("\"audit-caller\"")
            })
            .collect();
        assert_eq!(events.len(), 2, "{text}");
        for expected in [
            "gitea_server::diagnostics",
            "event=\"stored\"",
            "actor_subject=\"audit-caller\"",
            "target_user=\"release-bot\"",
            "token_name=\"release-tags\"",
            "token_id=Some(31)",
            "scopes=write:repository",
            "secrets_stored=1",
        ] {
            assert!(
                events[0].contains(expected),
                "{expected} missing: {}",
                events[0]
            );
        }
        assert!(
            events[1].contains("event=\"refused_arguments\""),
            "{}",
            events[1]
        );
        assert!(
            events[1].contains("actor_subject=\"audit-caller\""),
            "{}",
            events[1]
        );
        assert!(!text.contains("delegated-secret-value"), "{text}");
    }

    #[tokio::test]
    async fn token_to_secrets_refuses_ineligible_accounts_before_creating_a_token() {
        for account in [
            r#"{"login":"release-bot","is_admin":true,"prohibit_login":false,"active":true}"#,
            r#"{"login":"release-bot","is_admin":false,"prohibit_login":true,"active":true}"#,
            // What Gitea shows a caller that may not see the account's status.
            r#"{"login":"release-bot","is_admin":false,"prohibit_login":false,"active":false}"#,
            r#"{"login":"release-bot"}"#,
            r#"{"login":"release-bot","prohibit_login":false,"active":true}"#,
            r#"{"login":"release-bot","is_admin":false,"active":true}"#,
            r#"{"login":"someone-else","is_admin":false,"prohibit_login":false,"active":true}"#,
        ] {
            let (url, upstream) = loopback_script(vec![(
                "GET /api/v1/users/release-bot HTTP/1.1",
                true,
                "200 OK",
                account,
            )])
            .await;
            let error = token_to_secrets_server(&url)
                .invoke_tool(token_to_secrets_request(
                    json!(["write:repository"]),
                    json!([{"owner": "owner", "repo": "one", "name": "RELEASE_TOKEN"}]),
                ))
                .await
                .expect_rejection("ineligible account");
            assert!(error.contains("no token was created"), "{account}: {error}");
            // The script has one exchange, so any token request would fail it.
            upstream.await.expect("upstream task");
        }
    }

    #[tokio::test]
    async fn token_to_secrets_refuses_admin_scopes_without_contacting_gitea() {
        // Nothing listens here; a request would fail as a transport error
        // rather than the policy refusal asserted below.
        let mcp = token_to_secrets_server("http://127.0.0.1:9");
        for scopes in [
            json!(["all"]),
            json!(["write:admin"]),
            json!(["read:admin", "read:user"]),
        ] {
            let error = mcp
                .invoke_tool(token_to_secrets_request(
                    scopes,
                    json!([{"owner": "owner", "repo": "one", "name": "RELEASE_TOKEN"}]),
                ))
                .await
                .expect_rejection("administrative scope");
            assert!(
                error.contains("cannot be given") || error.contains("tool schema"),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn token_to_secrets_says_a_failed_account_lookup_created_nothing() {
        let error = token_to_secrets_server("http://127.0.0.1:9")
            .invoke_tool(token_to_secrets_request(
                json!(["write:repository"]),
                json!([{"owner": "owner", "repo": "one", "name": "RELEASE_TOKEN"}]),
            ))
            .await
            .expect_rejection("unreachable Gitea");
        assert!(error.contains("no token was created"), "{error}");

        let result = token_to_secrets_server("http://127.0.0.1:9")
            .invoke_tool(token_to_secrets_request(
                json!(["write:repository"]),
                json!([{"owner": "owner", "repo": "one", "name": "RELEASE_TOKEN"}]),
            ))
            .await
            .expect("tool result");
        let meta = result.meta.expect("outcome metadata");
        assert_eq!(meta.0[OUTCOME_META]["safe_to_retry"], json!(true));
    }

    #[tokio::test]
    async fn token_to_secrets_names_a_created_token_whose_reply_was_unreadable() {
        let (url, upstream) = loopback_script(vec![
            (
                "GET /api/v1/users/release-bot HTTP/1.1",
                true,
                "200 OK",
                ELIGIBLE_ACCOUNT,
            ),
            (
                "POST /api/v1/users/release-bot/tokens HTTP/1.1",
                true,
                "201 Created",
                "{}",
            ),
        ])
        .await;
        let error = token_to_secrets_server(&url)
            .invoke_tool(token_to_secrets_request(
                json!(["write:repository"]),
                json!([{"owner": "owner", "repo": "one", "name": "RELEASE_TOKEN"}]),
            ))
            .await
            .expect_rejection("unreadable creation reply");
        upstream.await.expect("upstream task");
        // No revocation by name: the script has no DELETE and fails on one.
        assert!(error.contains("\"release-tags\" may now exist"), "{error}");
        assert!(
            error.contains("confirm no other call created it"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn token_to_secrets_revokes_a_token_no_secret_received() {
        let (url, upstream) = loopback_script(vec![
            (
                "GET /api/v1/users/release-bot HTTP/1.1",
                true,
                "200 OK",
                ELIGIBLE_ACCOUNT,
            ),
            (
                "POST /api/v1/users/release-bot/tokens HTTP/1.1",
                true,
                "201 Created",
                CREATED_TOKEN,
            ),
            (
                "PUT /api/v1/repos/owner/one/actions/secrets/RELEASE_TOKEN HTTP/1.1",
                false,
                "404 Not Found",
                r#"{"message":"repository does not exist"}"#,
            ),
            (
                "DELETE /api/v1/users/release-bot/tokens/31 HTTP/1.1",
                true,
                "204 No Content",
                "",
            ),
        ])
        .await;
        let result = token_to_secrets_server(&url)
            .invoke_tool(token_to_secrets_request(
                json!(["write:repository"]),
                json!([{"owner": "owner", "repo": "one", "name": "RELEASE_TOKEN"}]),
            ))
            .await
            .expect("tool result");
        upstream.await.expect("upstream task");

        assert_eq!(result.is_error, Some(true));
        let content = result.structured_content.expect("report");
        assert_eq!(content["revocation"], json!("revoked"));
        assert_eq!(content["secrets"][0]["outcome"], json!("refused"));
        assert_eq!(content["secrets"][0]["status"], json!(404));
    }

    #[tokio::test]
    async fn token_to_secrets_keeps_a_token_some_secret_received() {
        let (url, upstream) = loopback_script(vec![
            (
                "GET /api/v1/users/release-bot HTTP/1.1",
                true,
                "200 OK",
                ELIGIBLE_ACCOUNT,
            ),
            (
                "POST /api/v1/users/release-bot/tokens HTTP/1.1",
                true,
                "201 Created",
                CREATED_TOKEN,
            ),
            (
                "PUT /api/v1/repos/owner/one/actions/secrets/RELEASE_TOKEN HTTP/1.1",
                false,
                "201 Created",
                "",
            ),
            (
                "PUT /api/v1/repos/owner/two/actions/secrets/RELEASE_TOKEN HTTP/1.1",
                false,
                "403 Forbidden",
                r#"{"message":"forbidden"}"#,
            ),
        ])
        .await;
        let result = token_to_secrets_server(&url)
            .invoke_tool(token_to_secrets_request(
                json!(["write:repository"]),
                json!([
                    {"owner": "owner", "repo": "one", "name": "RELEASE_TOKEN"},
                    {"owner": "owner", "repo": "two", "name": "RELEASE_TOKEN"}
                ]),
            ))
            .await
            .expect("tool result");
        // A revoke request would arrive after the script and fail it.
        upstream.await.expect("upstream task");

        assert_eq!(result.is_error, Some(true));
        let content = result.structured_content.expect("report");
        assert_eq!(content["revocation"], json!("not_needed"));
        assert_eq!(content["secrets"][0]["outcome"], json!("stored"));
        assert_eq!(content["secrets"][1]["outcome"], json!("refused"));
    }

    #[tokio::test]
    async fn token_to_secrets_keeps_a_token_when_a_write_may_have_landed() {
        // A proxy's 502 can follow a request Gitea carried out, so the secret
        // may hold the token and it must not be revoked.
        let (url, upstream) = loopback_script(vec![
            (
                "GET /api/v1/users/release-bot HTTP/1.1",
                true,
                "200 OK",
                ELIGIBLE_ACCOUNT,
            ),
            (
                "POST /api/v1/users/release-bot/tokens HTTP/1.1",
                true,
                "201 Created",
                CREATED_TOKEN,
            ),
            (
                "PUT /api/v1/repos/owner/one/actions/secrets/RELEASE_TOKEN HTTP/1.1",
                false,
                "502 Bad Gateway",
                r#"{"message":"bad gateway"}"#,
            ),
        ])
        .await;
        let result = token_to_secrets_server(&url)
            .invoke_tool(token_to_secrets_request(
                json!(["write:repository"]),
                json!([{"owner": "owner", "repo": "one", "name": "RELEASE_TOKEN"}]),
            ))
            .await
            .expect("tool result");
        upstream.await.expect("upstream task");

        assert_eq!(result.is_error, Some(true));
        let content = result.structured_content.expect("report");
        assert_eq!(content["secrets"][0]["outcome"], json!("unknown"));
        assert_eq!(content["secrets"][0]["status"], json!(502));
        assert_eq!(content["revocation"], json!("not_needed"));
    }

    #[tokio::test]
    async fn token_to_secrets_reports_a_refused_revocation() {
        let (url, upstream) = loopback_script(vec![
            (
                "GET /api/v1/users/release-bot HTTP/1.1",
                true,
                "200 OK",
                ELIGIBLE_ACCOUNT,
            ),
            (
                "POST /api/v1/users/release-bot/tokens HTTP/1.1",
                true,
                "201 Created",
                CREATED_TOKEN,
            ),
            (
                "PUT /api/v1/repos/owner/one/actions/secrets/RELEASE_TOKEN HTTP/1.1",
                false,
                "404 Not Found",
                r#"{"message":"repository does not exist"}"#,
            ),
            (
                "DELETE /api/v1/users/release-bot/tokens/31 HTTP/1.1",
                true,
                "403 Forbidden",
                r#"{"message":"forbidden"}"#,
            ),
        ])
        .await;
        let result = token_to_secrets_server(&url)
            .invoke_tool(token_to_secrets_request(
                json!(["write:repository"]),
                json!([{"owner": "owner", "repo": "one", "name": "RELEASE_TOKEN"}]),
            ))
            .await
            .expect("tool result");
        upstream.await.expect("upstream task");

        let content = result.structured_content.expect("report");
        assert_eq!(content["revocation"], json!("failed"));
    }

    async fn loopback_basic(
        expected_request_line: &'static str,
        status: &'static str,
        body: &'static str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("listener address");
        let upstream = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("request");
            let mut request = vec![0_u8; 8_192];
            let length = socket.read(&mut request).await.expect("read request");
            let request = String::from_utf8_lossy(&request[..length]);
            assert!(request.starts_with(expected_request_line));
            assert!(
                request.to_ascii_lowercase().contains(
                    "authorization: basic dG9rZW4tdXNlcjp0b2tlbi1wYXNzd29yZA=="
                        .to_ascii_lowercase()
                        .as_str()
                )
            );
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            socket
                .write_all(response.as_bytes())
                .await
                .expect("write response");
        });
        (format!("http://{address}"), upstream)
    }

    #[test]
    fn a_payload_under_the_ceiling_is_returned_inline() {
        let mcp = bounded_mcp(small_policy(1024));
        let result = mcp
            .bound_response(&response(json!("short log"), "text/plain"), None, None)
            .expect("bounded");
        let structured = result.structured_content.expect("structured");
        assert_eq!(structured["data"], json!("short log"));
        assert!(mcp.store.list().is_empty(), "nothing should be stored");
    }

    #[test]
    fn a_payload_over_the_ceiling_becomes_a_resource_instead_of_being_inlined() {
        // The whole point of the tier: the caller gets an actionable handle and
        // a preview, and the megabyte never reaches its context.
        let mcp = bounded_mcp(small_policy(1024));
        let log = "x".repeat(65536);
        let result = mcp
            .bound_response(&response(json!(log.clone()), "text/plain"), None, None)
            .expect("bounded");
        let structured = result.structured_content.expect("structured");

        assert_eq!(structured["payload"]["inlined"], json!(false));
        assert_eq!(structured["payload"]["bytes"], json!(65536));
        assert!(
            structured.get("data").is_none(),
            "payload must not be inlined"
        );

        let uri = structured["payload"]["resource_uri"]
            .as_str()
            .expect("resource uri");
        assert_eq!(
            mcp.store.read(uri).map(|stored| stored.body),
            Some(log.into_bytes().into()),
            "the stored payload must be the whole original"
        );
    }

    #[test]
    fn an_oversized_response_carries_a_resource_link_a_client_can_follow() {
        let mcp = bounded_mcp(small_policy(1024));
        let result = mcp
            .bound_response(
                &response(json!("x".repeat(65536)), "text/plain"),
                None,
                None,
            )
            .expect("bounded");
        let uri = result
            .structured_content
            .as_ref()
            .and_then(|value| value["payload"]["resource_uri"].as_str())
            .expect("resource uri")
            .to_string();
        let linked = result.content.iter().any(|block| {
            matches!(block, rmcp::model::ContentBlock::ResourceLink(link) if link.uri == uri)
        });
        assert!(linked, "structured uri and resource link must agree");
    }

    #[test]
    fn a_text_payload_is_previewed_so_the_caller_can_triage_without_a_second_call() {
        // The ceiling has to leave room for an excerpt. A reply repeats its
        // document as an escaped text block, so a 1 KiB ceiling is consumed by
        // the envelope and handle alone and the excerpt is correctly shed.
        let ceiling = 8192;
        let mcp = bounded_mcp(small_policy(ceiling));
        let log = format!("ERROR failed to compile\n{}", "x".repeat(65536));
        let result = mcp
            .bound_response(&response(json!(log), "text/plain"), None, None)
            .expect("bounded");
        let structured = result.structured_content.clone().expect("structured");
        let preview = structured["payload"]["preview"].as_str().expect("preview");
        assert!(preview.starts_with("ERROR failed to compile"));
        assert!(preview.len() <= RESOURCE_PREVIEW_BYTES);
        assert!(
            measured_len(&result) <= ceiling,
            "the excerpt must not push the reply past the ceiling"
        );
    }

    #[test]
    fn a_stored_json_payload_round_trips_as_json_not_as_a_quoted_string() {
        // Reading the resource must yield the document itself; a caller that
        // asked for JSON and received an escaped copy of it has to unwrap it.
        let mcp = bounded_mcp(small_policy(64));
        let document = json!({"entries": vec!["value"; 4000]});
        let result = mcp
            .bound_response(&response(document.clone(), "application/json"), None, None)
            .expect("bounded");
        let uri = result
            .structured_content
            .and_then(|value| {
                value["payload"]["resource_uri"]
                    .as_str()
                    .map(str::to_string)
            })
            .expect("resource uri");
        let stored = mcp.store.read(&uri).expect("stored");
        assert_eq!(stored.content_type, "application/json");
        assert_eq!(
            serde_json::from_slice::<Value>(&stored.body).expect("json"),
            document
        );
    }

    #[test]
    fn a_failure_after_the_call_ran_tells_the_caller_not_to_repeat_it() {
        // What the model actually reads. A displaced or undecodable response on
        // a mutation must not arrive looking like a request that never left,
        // because the standing instruction for that is to send it again.
        let error = map_operation_error(&ApiError::ResponseNotDelivered {
            status: 200,
            source: Box::new(ApiError::ResponseTooLarge),
        });
        assert!(
            error.message.contains("HTTP 200") && error.message.contains("do not reissue"),
            "message must name the status and discourage a repeat: {}",
            error.message
        );
        let data = error.data.expect("machine-readable outcome");
        assert_eq!(data["outcome"], json!("completed"));
        assert_eq!(data["status"], json!(200));
        assert_eq!(
            data["safe_to_retry"],
            json!(false),
            "a completed call is never safe to repeat"
        );
    }

    #[test]
    fn a_refused_token_call_is_a_tool_error_not_a_protocol_error() {
        // Gitea saying no is not this server malfunctioning. A protocol error
        // tells a client the request could not be processed at all, which hides
        // a status that was delivered perfectly well and sends a caller looking
        // for a fault in the wrong place.
        let result = upstream_failure(
            &offline_mcp(),
            &ApiError::Upstream {
                status: 422,
                message: "access token name has already been used".to_string(),
            },
        )
        .expect("a refusal is a tool result");
        assert_eq!(result.is_error, Some(true));
        let rendered = format!("{:?}", result.content);
        assert!(
            rendered.contains("already been used"),
            "the reason reaches the caller: {rendered}"
        );
        assert!(
            result.structured_content.is_none(),
            "a refusal is not the token shape the output schema declares"
        );
        let meta = result.meta.expect("outcome metadata");
        assert_eq!(meta.0[OUTCOME_META]["outcome"], json!("completed"));
        assert_eq!(meta.0[OUTCOME_META]["status"], json!(422));
        assert_eq!(meta.0[OUTCOME_META]["safe_to_retry"], json!(false));
    }

    #[test]
    fn a_refused_version_call_is_also_a_tool_error() {
        // server_version is the third hand-written tool and had the same
        // protocol-error framing. Reachability matters more than the tool does:
        // a client that special-cases protocol failures would treat a Gitea
        // refusal here differently from the identical refusal on any other tool.
        let result = upstream_failure(
            &offline_mcp(),
            &ApiError::Upstream {
                status: 503,
                message: "server is in maintenance mode".to_string(),
            },
        )
        .expect("a refusal is a tool result");
        assert_eq!(result.is_error, Some(true));
        let rendered = format!("{:?}", result.content);
        assert!(
            rendered.contains("maintenance mode"),
            "the reason reaches the caller: {rendered}"
        );
    }

    #[test]
    fn invalid_token_input_is_refused_as_an_argument_error() {
        // The counterpart: a call that was never valid to make is a fault in
        // the request, not an answer from Gitea. It is refused as an argument
        // error, which `invoke_tool` delivers as a tool result.
        let error = upstream_failure(
            &offline_mcp(),
            &ApiError::InvalidAccessTokenInput("token identifier must be positive"),
        )
        .expect_err("bad input is an argument error");
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(error.message.contains("must be positive"));
    }

    #[test]
    fn a_failure_that_could_not_have_run_stays_safe_to_retry() {
        // The other half of the contract. If every failure warned against
        // retrying, the warning would carry no information and a caller would
        // learn to ignore it — including on the mutation that matters.
        let error = map_operation_error(&ApiError::InvalidArguments("owner".to_string()));
        let data = error.data.expect("machine-readable outcome");
        assert_eq!(data["outcome"], json!("not_sent"));
        assert_eq!(data["safe_to_retry"], json!(true));
        assert!(
            error.message.contains("never sent"),
            "message must say nothing happened: {}",
            error.message
        );
    }

    #[test]
    fn an_unanswered_request_is_reported_as_an_unknown_outcome() {
        // Distinct from both: something went out, nothing came back. Claiming
        // either "it ran" or "it did not" would be an invention.
        let error = map_operation_error(&ApiError::ResponseTooLarge);
        let data = error.data.expect("machine-readable outcome");
        assert_eq!(data["outcome"], json!("sent_outcome_unknown"));
        assert_eq!(data["safe_to_retry"], json!(false));
        assert!(
            error.message.contains("unknown"),
            "message must not resolve what is unresolved: {}",
            error.message
        );
    }

    #[test]
    fn pagination_remains_inline_when_a_generated_payload_is_retained() {
        let mcp = bounded_mcp(small_policy(8_192));
        let mut page = response(json!(["x".repeat(10_000)]), "application/json");
        page.pagination = Some(gitea_api::Pagination {
            next_page: Some(2),
            total_count: Some(125),
            complete: Some(false),
        });
        let result = mcp.operation_result(page, None, false, None, None).unwrap();
        let value = result.structured_content.as_ref().unwrap();
        assert_eq!(value["payload"]["retained"], true);
        assert_eq!(
            value["pagination"],
            json!({"next_page":2,"total_count":125,"complete":false})
        );
        let schema = Value::Object(generated_output_schema());
        assert!(crate::compile_schema(&schema).unwrap().is_valid(value));
        assert!(measured_len(&result) <= 8_192);
    }

    #[test]
    fn an_error_response_is_never_displaced_into_a_resource() {
        // Error bodies are already tightly bounded upstream and carry the
        // recovery detail; hiding one behind a URI would cost a round trip to
        // learn why the call failed.
        let mcp = bounded_mcp(small_policy(8));
        let mut failure = response(json!("boom".repeat(100)), "text/plain");
        failure.success = false;
        failure.status = 500;
        let result = mcp
            .operation_result(failure, None, false, None, None)
            .expect("result");
        assert!(result.structured_content.expect("structured")["data"].is_string());
        assert!(mcp.store.list().is_empty());
    }

    #[tokio::test]
    async fn a_large_token_list_displaces_through_the_dispatch() {
        // Driven through `invoke_tool`, because the gap was the dispatch
        // returning its own result rather than the fitting step being wrong. A
        // test that calls `bound_value` directly stays green when the branch
        // stops calling it — which is precisely how this defect survived.
        let tokens: Vec<Value> = (0..100)
            .map(|id| {
                json!({
                    "id": id + 1,
                    "name": format!("{id}-{}", "n".repeat(200)),
                    "scopes": ["read:user"],
                    "token_last_eight": "eightchr",
                    "created_at": null,
                    "last_used_at": null
                })
            })
            .collect();
        let body: &'static str = Box::leak(
            serde_json::to_string(&tokens)
                .expect("token list")
                .into_boxed_str(),
        );
        let (upstream_url, upstream) = loopback_basic(
            "GET /api/v1/users/token-user/tokens?page=1&limit=100 HTTP/1.1\r\n",
            "200 OK",
            body,
        )
        .await;
        let client = Arc::new(
            GiteaClient::new(
                "https://gitea.example.test",
                "test-token",
                Duration::from_secs(1),
            )
            .expect("client"),
        );
        let token_client = Arc::new(
            TokenLifecycleClient::new(
                &upstream_url,
                "token-user",
                "token-password",
                Duration::from_secs(1),
            )
            .expect("token client"),
        );
        let mcp = GiteaMcp::with_large_content_policy(client, token_client, small_policy(8_192));
        let request =
            CallToolRequestParams::new(ACCESS_TOKEN_LIST_TOOL).with_arguments(Map::from_iter([
                ("page".to_string(), json!(1)),
                ("limit".to_string(), json!(100)),
            ]));

        let result = mcp.invoke_tool(request).await.expect("token list");
        let structured = result.structured_content.clone().expect("structured");
        assert!(
            structured.get("payload").is_some(),
            "a list this size must not be inlined: {structured}"
        );
        assert_eq!(structured["payload"]["retained"], json!(true));
        assert_eq!(
            structured["payload"]["reason"],
            "above the context-scale ceiling"
        );
        assert_eq!(
            structured["pagination"],
            json!({"next_page":null,"total_count":null,"complete":null})
        );
        assert!(
            measured_len(&result) <= 8_192,
            "the reply itself must be under the ceiling"
        );
        upstream.await.expect("upstream task");
    }

    #[tokio::test]
    async fn a_large_bootstrap_report_displaces_through_the_dispatch() {
        // The other hand-written branch whose result grows with its input. The
        // all-five test below calls `bound_value` directly, so reverting this
        // branch's fitting call leaves it green — the same gap that let the
        // defect exist. Driven through `invoke_tool` for that reason.
        //
        // One upstream call: the repository lookup is refused with a long
        // reason, which the step detail carries, so a single failed step is
        // enough to cross a 4 KiB ceiling once the reply repeats its document.
        let refusal: &'static str =
            Box::leak(format!(r#"{{"message":"{}"}}"#, "d".repeat(2_000)).into_boxed_str());
        let (upstream_url, upstream) = loopback_status("422 Unprocessable Entity", refusal).await;
        let client = Arc::new(
            GiteaClient::new(&upstream_url, "test-token", Duration::from_secs(1)).expect("client"),
        );
        let token_client = Arc::new(
            TokenLifecycleClient::new(
                "https://gitea.example.test",
                "token-user",
                "token-password",
                Duration::from_secs(1),
            )
            .expect("token client"),
        );
        let mcp = GiteaMcp::with_large_content_policy(client, token_client, small_policy(4_096))
            .with_execution_limit(1);
        let request =
            CallToolRequestParams::new(bootstrap::TOOL_NAME).with_arguments(Map::from_iter([
                ("owner".to_string(), json!("acme")),
                ("owner_kind".to_string(), json!("organization")),
                ("repository".to_string(), json!({"name": "widget"})),
            ]));

        let result = mcp.invoke_tool(request).await.expect("bootstrap runs");
        let structured = result.structured_content.clone().expect("structured");
        assert!(
            structured.get("payload").is_some(),
            "a report this size must not be inlined: {structured}"
        );
        assert!(
            measured_len(&result) <= 4_096,
            "the reply itself must be under the ceiling"
        );
        assert_eq!(
            result.is_error,
            Some(true),
            "a failed bootstrap is still a failure once displaced"
        );
        upstream.await.expect("upstream task");
    }

    #[test]
    fn a_nested_token_shape_does_not_advertise_displacement() {
        // Displacement replaces a whole result, never a field inside one. The
        // created-token shape is used in both places, and sharing one definition
        // made the bootstrap report advertise `{tool, payload}` for its
        // `access_token` field — a shape nothing can produce there.
        let bootstrap_tool = GiteaMcp::list_tools_payload()
            .tools
            .into_iter()
            .find(|tool| tool.name == bootstrap::TOOL_NAME)
            .expect("bootstrap tool");
        let schema = Value::Object((*bootstrap_tool.output_schema.expect("output schema")).clone());
        let nested = &schema["properties"]["access_token"];
        let rendered = nested.to_string();
        assert!(
            !rendered.contains("\"payload\""),
            "the nested token shape must not offer a displaced alternative: {rendered}"
        );

        // The tool's own output still does, because that reply can be displaced.
        let create_tool = GiteaMcp::list_tools_payload()
            .tools
            .into_iter()
            .find(|tool| tool.name == ACCESS_TOKEN_CREATE_TOOL)
            .expect("create tool");
        let create_schema =
            Value::Object((*create_tool.output_schema.expect("output schema")).clone());
        assert!(
            create_schema["properties"].get("payload").is_some(),
            "the tool's own reply can be displaced: {create_schema}"
        );
    }

    #[test]
    fn every_hand_written_tool_displaces_and_still_satisfies_its_schema() {
        // The gap this closes: these five built their own results and returned
        // them whatever the size, so the ceiling was a property of which branch
        // ran rather than of the reply. Checked for the original five rather than the two
        // that can realistically reach the ceiling, because "this one cannot get
        // big" is the assumption that stops being true quietly.
        let mcp = bounded_mcp(small_policy(1024));
        let tools = GiteaMcp::list_tools_payload().tools;

        for (name, value) in [
            (SERVER_VERSION_TOOL, json!({"version": "x".repeat(65_536)})),
            (
                ACCESS_TOKEN_CREATE_TOOL,
                json!({"id": 1, "name": "x".repeat(65_536), "scopes": [], "token": "t",
                       "token_last_eight": "eight", "created_at": null}),
            ),
            (
                ACCESS_TOKEN_LIST_TOOL,
                json!({"tokens": [{"id": 1, "name": "x".repeat(65_536), "scopes": [],
                                   "token_last_eight": "eight", "created_at": null,
                                   "last_used_at": null}]}),
            ),
            (ACCESS_TOKEN_REVOKE_TOOL, json!({"revoked": true})),
            (
                bootstrap::TOOL_NAME,
                json!({"complete": false, "repository_created": false,
                                          "steps": [], "compensations": [],
                                          "detail": "x".repeat(65_536)}),
            ),
        ] {
            let tool = tools
                .iter()
                .find(|tool| tool.name == name)
                .unwrap_or_else(|| panic!("{name} is registered"));
            let schema =
                Value::Object((**tool.output_schema.as_ref().expect("output schema")).clone());
            let validator = crate::compile_schema(&schema).expect("schema compiles");

            let structured = mcp
                .bound_value(name, &value, false)
                .unwrap_or_else(|_| panic!("{name} bounds"))
                .structured_content
                .unwrap_or_else(|| panic!("{name} is structured"));

            // `revoked: true` is far under the ceiling and must stay inline;
            // everything else here is over it and must have been displaced.
            let displaced = structured.get("payload").is_some();
            assert_eq!(
                displaced,
                name != ACCESS_TOKEN_REVOKE_TOOL,
                "{name} displacement: {structured}"
            );
            assert!(
                validator.is_valid(&structured),
                "{name} reply must satisfy its own schema: {structured}"
            );
        }
    }

    #[test]
    fn a_displaced_token_result_keeps_its_sensitivity_when_read_back() {
        // The marker travels with the payload, not with the reply. Asserting it
        // on the CallToolResult alone proves only half the path: storing the
        // payload as ordinary would leave that assertion green while the later
        // resources/read hands the credential over unclassified.
        let mcp = bounded_mcp(small_policy(1024));
        let result = mcp
            .bound_value(
                ACCESS_TOKEN_CREATE_TOOL,
                &json!({"id": 1, "name": "x".repeat(65_536), "scopes": [], "token": "secret",
                        "token_last_eight": "eight", "created_at": null}),
                true,
            )
            .expect("bounded");
        assert_eq!(
            result.meta.as_ref().expect("sensitivity metadata").0[SENSITIVE_RESULT_META],
            json!(true)
        );

        let uri =
            result.structured_content.as_ref().expect("structured")["payload"]["resource_uri"]
                .as_str()
                .expect("a retained payload has a URI")
                .to_string();
        let read = mcp.read_resource_uri(&uri).expect("the payload reads back");
        let meta = resource_meta(&read.contents[0]);
        assert_eq!(
            meta.expect("the stored payload is classified")
                .get(SENSITIVE_RESULT_META),
            Some(&Value::Bool(true)),
            "the store was told what it was holding"
        );
    }

    #[test]
    fn a_displaced_result_satisfies_the_advertised_output_schema() {
        // The schema is what a validating client checks the reply against, so a
        // displaced payload that violates it would be rejected — losing exactly
        // the resource handle this feature exists to deliver.
        let mcp = bounded_mcp(small_policy(1024));
        let displaced = mcp
            .bound_response(
                &response(json!("x".repeat(65536)), "text/plain"),
                None,
                None,
            )
            .expect("bounded")
            .structured_content
            .expect("structured");
        let inlined = mcp
            .bound_response(&response(json!("short"), "text/plain"), None, None)
            .expect("bounded")
            .structured_content
            .expect("structured");

        // The lane advertises the contract every catalog result answers to.
        let tool = GiteaMcp::list_tools_payload()
            .tools
            .into_iter()
            .find(|tool| tool.name == lanes::READ_TOOL)
            .expect("api_read");
        let schema = Value::Object((*tool.output_schema.expect("output schema")).clone());
        let validator = crate::compile_schema(&schema).expect("schema compiles");

        assert!(
            validator.is_valid(&displaced),
            "displaced result must validate"
        );
        assert!(validator.is_valid(&inlined), "inlined result must validate");
    }

    #[test]
    fn a_binary_payload_is_stored_as_bytes_not_as_its_base64_envelope() {
        let mcp = bounded_mcp(small_policy(64));
        let raw = vec![0_u8; 65536];
        let address = raw.as_ptr();
        let result = mcp
            .operation_result(
                response(Value::Null, "application/zip"),
                Some(raw),
                true,
                None,
                None,
            )
            .expect("bounded");
        let structured = result.structured_content.expect("structured");

        assert_eq!(structured["payload"]["bytes"], json!(65536));
        let uri = structured["payload"]["resource_uri"].as_str().expect("uri");
        let stored = mcp.store.read(uri).expect("stored");
        assert_eq!(stored.body.as_ptr(), address, "the body was copied");
        assert!(stored.body.iter().all(|byte| *byte == 0));
        assert!(stored.sensitive);
        assert_eq!(stored.content_type, "application/zip");
    }

    #[test]
    fn one_identity_cannot_read_another_identity_payloads() {
        // Authentication does not grant access to another identity's retained data.
        let first = bounded_mcp(small_policy(64));
        let second = first
            .for_owner(ResourceOwner::verified("https://gateway.test", "other").unwrap())
            .unwrap();

        let uri = first
            .bound_response(
                &response(json!("x".repeat(65536)), "text/plain"),
                None,
                None,
            )
            .expect("bounded")
            .structured_content
            .and_then(|value| {
                value["payload"]["resource_uri"]
                    .as_str()
                    .map(str::to_string)
            })
            .expect("uri");

        assert!(
            first.store.read(&uri).is_some(),
            "its owning identity can read it"
        );
        assert!(second.store.read(&uri).is_none(), "another identity cannot");
        assert!(second.store.list().is_empty());
    }

    #[tokio::test]
    async fn selection_and_download_authorization_keep_identity_ownership_over_the_protocol() {
        use rmcp::service::ServiceExt as _;
        let files = files::FilePlane::new("https://example.test", Duration::from_secs(30)).unwrap();
        let first = bounded_mcp(small_policy(8_192)).with_files(Some(files));
        let uri = first
            .store
            .insert(
                "fixture",
                "text/plain",
                true,
                b"before\nFAILURE: fixture\nafter\n".to_vec(),
            )
            .unwrap()
            .uri;
        let second = first
            .for_owner(ResourceOwner::verified("https://gateway.test", "other").unwrap())
            .unwrap();
        let reconnect = first.new_session();
        for (handler, owns) in [(first, true), (reconnect, true), (second, false)] {
            let (server_io, client_io) = tokio::io::duplex(64 * 1024);
            let serving = tokio::spawn(handler.serve(server_io));
            let peer = ().serve(client_io).await.unwrap();
            let server = serving.await.unwrap().unwrap();
            let selected = peer
                .call_tool(
                    CallToolRequestParams::new(selection::TOOL).with_arguments(
                        json!({"uri":uri,"mode":"search","text":"FAILURE:"})
                            .as_object()
                            .unwrap()
                            .clone(),
                    ),
                )
                .await
                .expect("a selection is answered with a tool result");
            // Another caller's stored result reads as missing, delivered as a
            // tool result the model can see rather than as a protocol error.
            assert_eq!(selected.is_error, Some(!owns));
            if owns {
                assert_eq!(selected.meta.unwrap().0[SENSITIVE_RESULT_META], true);
                assert!(
                    selected.structured_content.unwrap()["selection"]["data"]
                        .as_str()
                        .unwrap()
                        .contains("FAILURE:")
                );
            } else {
                assert!(selected.structured_content.is_none());
            }
            let grant = peer
                .send_request(rmcp::model::ClientRequest::CustomRequest(
                    rmcp::model::CustomRequest::new(
                        files::AUTHORIZE_DOWNLOAD,
                        Some(json!({"uri":uri})),
                    ),
                ))
                .await;
            assert_eq!(grant.is_ok(), owns);
            if let Ok(rmcp::model::ServerResult::CustomResult(grant)) = grant {
                assert_eq!(grant.0["_meta"][SENSITIVE_RESULT_META], true);
                assert_eq!(grant.0["file"]["uri"], uri);
                assert_eq!(grant.0["download"]["method"], "GET");
            }
            peer.cancel().await.unwrap();
            server.cancel().await.unwrap();
        }
    }

    #[test]
    fn a_clone_within_one_session_still_shares_its_payloads() {
        // Cloning a handler preserves its authenticated resource owner.
        let mcp = bounded_mcp(small_policy(64));
        let uri = mcp
            .bound_response(
                &response(json!("x".repeat(65536)), "text/plain"),
                None,
                None,
            )
            .expect("bounded")
            .structured_content
            .and_then(|value| {
                value["payload"]["resource_uri"]
                    .as_str()
                    .map(str::to_string)
            })
            .expect("uri");
        assert!(mcp.clone().store.read(&uri).is_some());
    }

    #[test]
    fn a_sensitive_payload_keeps_its_classification_when_read_back() {
        // The reply that displaced it is not the reply a gateway inspects.
        let mcp = bounded_mcp(small_policy(64));
        let uri = mcp
            .bound_response(
                &response(json!("t".repeat(65536)), "text/plain"),
                result_meta(true, None).as_ref(),
                None,
            )
            .expect("bounded")
            .structured_content
            .and_then(|value| {
                value["payload"]["resource_uri"]
                    .as_str()
                    .map(str::to_string)
            })
            .expect("uri");
        let stored = mcp.store.read(&uri).expect("stored");
        assert!(stored.sensitive, "classification travels with the payload");
    }

    fn resource_meta(contents: &rmcp::model::ResourceContents) -> Option<MetaObject> {
        match contents {
            rmcp::model::ResourceContents::TextResourceContents { meta, .. }
            | rmcp::model::ResourceContents::BlobResourceContents { meta, .. } => meta.clone(),
            _ => None,
        }
    }

    fn stored(sensitive: bool, body: Vec<u8>) -> resources::StoredResource {
        resources::StoredResource {
            uri: "gitea-response:/x/0".to_string(),
            operation_id: "x".to_string(),
            content_type: "text/plain".to_string(),
            sensitive,
            body: body.into(),
        }
    }

    #[test]
    fn reading_a_sensitive_payload_carries_the_classification_meta() {
        let contents = resource_contents(stored(true, b"secret".to_vec()));
        let meta = resource_meta(&contents);
        assert_eq!(
            meta.expect("meta").get(SENSITIVE_RESULT_META),
            Some(&Value::Bool(true))
        );
    }

    #[test]
    fn reading_an_ordinary_payload_carries_no_classification_meta() {
        let contents = resource_contents(stored(false, b"plain".to_vec()));
        let meta = resource_meta(&contents);
        assert!(meta.is_none());
    }

    #[test]
    fn non_utf8_payloads_are_read_back_as_blobs() {
        let contents = resource_contents(stored(false, vec![0xff, 0xfe, 0x00]));
        assert!(matches!(
            contents,
            rmcp::model::ResourceContents::BlobResourceContents { .. }
        ));
    }

    #[tokio::test]
    async fn a_sensitive_operation_marks_the_payload_it_displaces() {
        // Covers the wiring from the generated classification through dispatch
        // into the store. Asserting on bound_response alone would pass even if
        // the call site stopped passing the operation's classification, which
        // is precisely the value a gateway depends on.
        let body: &'static str =
            Box::leak(format!(r#"{{"token":"{}"}}"#, "s".repeat(80_000)).into_boxed_str());
        let (upstream_url, upstream) = loopback_json(
            "POST /api/v1/admin/actions/runners/registration-token HTTP/1.1\r\n",
            body,
        )
        .await;
        let client = Arc::new(
            GiteaClient::new(&upstream_url, "test-token", Duration::from_secs(5)).expect("client"),
        );
        let mcp = test_mcp(client);

        let result = mcp
            .invoke_tool(lane_call(
                lanes::ADMIN_TOOL,
                "admin.create_runner_registration_token",
                json!({}),
            ))
            .await
            .expect("registration token");

        let uri = result
            .structured_content
            .and_then(|value| {
                value["payload"]["resource_uri"]
                    .as_str()
                    .map(str::to_string)
            })
            .expect("the oversized payload was displaced");
        let stored = mcp.store.read(&uri).expect("stored");
        assert!(
            stored.sensitive,
            "a credential-bearing payload must stay classified once displaced"
        );
        upstream.await.expect("upstream task");
    }

    #[test]
    fn a_json_body_that_merely_contains_encoding_and_content_is_kept_whole() {
        // Gitea's own ContentsResponse carries encoding and content alongside
        // the name, SHA, size, and links a caller needs. Treating it as the
        // transport's base64 envelope would store the file bytes and silently
        // discard everything else.
        let mcp = bounded_mcp(small_policy(64));
        let contents = json!({
            "name": "README.md",
            "sha": "abc123",
            "size": 4096,
            "encoding": "base64",
            "content": BASE64_STANDARD.encode(vec![b'r'; 4096]),
            "download_url": "https://gitea.example.test/raw/README.md",
        });
        let uri = mcp
            .bound_response(&response(contents.clone(), "application/json"), None, None)
            .expect("bounded")
            .structured_content
            .and_then(|value| {
                value["payload"]["resource_uri"]
                    .as_str()
                    .map(str::to_string)
            })
            .expect("uri");
        let stored = mcp.store.read(&uri).expect("stored");

        assert_eq!(stored.content_type, "application/json");
        assert_eq!(
            serde_json::from_slice::<Value>(&stored.body).expect("json"),
            contents,
            "the whole response, not just the decoded file"
        );
    }

    #[test]
    fn binary_media_types_are_read_back_as_blobs_even_when_the_bytes_decode() {
        // A zip or image can be accidentally valid UTF-8. Choosing text on that
        // basis would hand the caller mojibake instead of the file.
        let contents = resource_contents(resources::StoredResource {
            uri: "gitea-response:/x/0".to_string(),
            operation_id: "x".to_string(),
            content_type: "application/zip".to_string(),
            sensitive: false,
            body: b"PK-but-valid-utf8".to_vec().into(),
        });
        assert!(matches!(
            contents,
            rmcp::model::ResourceContents::BlobResourceContents { .. }
        ));
    }

    #[test]
    fn textual_media_types_are_read_back_as_text() {
        for media_type in [
            "text/plain",
            "application/json",
            "text/x-diff; charset=utf-8",
        ] {
            let contents = resource_contents(resources::StoredResource {
                uri: "gitea-response:/x/0".to_string(),
                operation_id: "x".to_string(),
                content_type: media_type.to_string(),
                sensitive: false,
                body: b"readable".to_vec().into(),
            });
            assert!(
                matches!(
                    contents,
                    rmcp::model::ResourceContents::TextResourceContents { .. }
                ),
                "{media_type} should read back as text"
            );
        }
    }

    #[test]
    fn identities_share_one_retained_byte_budget() {
        // Per-identity stores keep one identity from reading another's
        // payloads, but they all occupy one process. Without a shared account
        // every identity would be entitled to the full aggregate cap and total
        // retention would grow without bound in the number of identities.
        let policy = LargeContentPolicy {
            context_ceiling_bytes: 64,
            limits: resources::ResourceLimits {
                max_object_bytes: 131_072,
                max_total_bytes: 100_000,
                time_to_live: Duration::from_mins(1),
            },
        };
        let first = bounded_mcp(policy);
        let second = first
            .for_owner(ResourceOwner::verified("https://gateway.test", "other").unwrap())
            .unwrap();

        let retained = first
            .bound_response(
                &response(json!("a".repeat(65536)), "text/plain"),
                None,
                None,
            )
            .expect("bounded")
            .structured_content
            .expect("structured");
        assert_eq!(retained["payload"]["retained"], json!(true));

        // The second identity's call still succeeds — the upstream read happened
        // — but the shared account is full, so its body is not kept.
        let refused = second
            .bound_response(
                &response(json!("b".repeat(65536)), "text/plain"),
                None,
                None,
            )
            .expect("a completed call must not become an error")
            .structured_content
            .expect("structured");

        assert_eq!(refused["success"], json!(true));
        assert_eq!(
            refused["payload"]["retained"],
            json!(false),
            "the budget is shared, so the second identity cannot retain its payload"
        );
        let detail = refused["payload"]["detail"].as_str().expect("detail");
        assert!(
            detail.contains("shared resource storage"),
            "the detail should name the shared budget: {detail}"
        );
    }

    #[test]
    fn releasing_a_payload_returns_its_bytes_to_the_shared_budget() {
        // The payload must be small enough to be retained and large enough to be
        // displaced, or nothing is stored and the assertion below passes against
        // an untouched budget — which is what an earlier revision of this test
        // did after its payload size was raised without revisiting its limits.
        let body = 8192;
        let total = body + 2048;
        let policy = LargeContentPolicy {
            context_ceiling_bytes: 64,
            limits: resources::ResourceLimits {
                max_object_bytes: body * 2,
                max_total_bytes: total,
                time_to_live: Duration::from_mins(1),
            },
        };
        let mcp = bounded_mcp(policy);
        for round in 0..5 {
            let structured = mcp
                .bound_response(&response(json!("a".repeat(body)), "text/plain"), None, None)
                .expect("bounded")
                .structured_content
                .expect("structured");
            assert_eq!(
                structured["payload"]["retained"],
                json!(true),
                "round {round} must actually store a payload for release to be exercised"
            );
            assert!(
                mcp.budget.used_bytes() > 0,
                "a retained payload holds budget"
            );
        }
        assert!(
            mcp.budget.used_bytes() <= total,
            "five rounds recycle the same space rather than accumulating"
        );
    }

    #[test]
    fn a_completed_call_stays_successful_when_its_payload_cannot_be_retained() {
        // The upstream side effect has already happened. Turning a completed
        // mutation into an error that says "retry" invites a second submission
        // of something that already succeeded, which the repository's mutation
        // policy forbids.
        let policy = LargeContentPolicy {
            context_ceiling_bytes: 16,
            limits: resources::ResourceLimits {
                max_object_bytes: 32,
                max_total_bytes: 32,
                time_to_live: Duration::from_mins(1),
            },
        };
        let mcp = bounded_mcp(policy);
        let result = mcp
            .bound_response(
                &response(json!("x".repeat(65536)), "text/plain"),
                None,
                None,
            )
            .expect("a completed call must not become an error");
        let structured = result.structured_content.expect("structured");

        assert_eq!(structured["success"], json!(true));
        assert_eq!(structured["status"], json!(200));
        assert_eq!(structured["payload"]["retained"], json!(false));
        assert!(
            structured["payload"]["detail"].is_string(),
            "the reply should say why the body was not kept"
        );
        assert!(
            structured["payload"].get("resource_uri").is_none(),
            "there is no resource to follow"
        );
        assert!(
            !result
                .content
                .iter()
                .any(|block| matches!(block, rmcp::model::ContentBlock::ResourceLink(_))),
            "no link when nothing was retained"
        );
    }

    #[test]
    fn an_unretained_result_still_satisfies_the_output_schema() {
        let policy = LargeContentPolicy {
            context_ceiling_bytes: 16,
            limits: resources::ResourceLimits {
                max_object_bytes: 32,
                max_total_bytes: 32,
                time_to_live: Duration::from_mins(1),
            },
        };
        let structured = bounded_mcp(policy)
            .bound_response(
                &response(json!("x".repeat(65536)), "text/plain"),
                None,
                None,
            )
            .expect("bounded")
            .structured_content
            .expect("structured");
        // The lane advertises the contract every catalog result answers to.
        let tool = GiteaMcp::list_tools_payload()
            .tools
            .into_iter()
            .find(|tool| tool.name == lanes::READ_TOOL)
            .expect("api_read");
        let schema = Value::Object((*tool.output_schema.expect("output schema")).clone());
        let validator = crate::compile_schema(&schema).expect("schema compiles");
        assert!(validator.is_valid(&structured));
    }

    #[test]
    fn the_ceiling_bounds_the_reply_not_the_decoded_payload() {
        // Base64 inflates binary by a third inside JSON. Measuring the decoded
        // bytes would inline a payload that sits at the ceiling as roughly a
        // third more than the ceiling allows.
        let ceiling = 4096;
        let mcp = bounded_mcp(small_policy(ceiling));
        // Decodes to just under the ceiling, serializes to well over it.
        let raw = vec![0_u8; 3600];
        let envelope = json!({"encoding": "base64", "content": BASE64_STANDARD.encode(&raw)});
        let structured = mcp
            .bound_response(&response(envelope, "application/zip"), None, None)
            .expect("bounded")
            .structured_content
            .expect("structured");

        assert_eq!(
            structured["payload"]["inlined"],
            json!(false),
            "its inline form exceeds the ceiling, so it must be displaced"
        );
        assert!(structured.get("data").is_none());
    }

    #[test]
    fn a_json_blob_response_shaped_like_the_envelope_is_kept_whole() {
        // GitBlobResponse declares encoding and content among seven fields, and
        // Gitea omits empty ones, so a blob can serialise to exactly the two
        // keys the transport wrapper uses. The media type is what separates
        // them: the wrapper is only ever synthesised for a non-JSON body.
        let mcp = bounded_mcp(small_policy(64));
        let blob = json!({
            "encoding": "base64",
            "content": BASE64_STANDARD.encode(vec![b'z'; 65536]),
        });
        let uri = mcp
            .bound_response(&response(blob.clone(), "application/json"), None, None)
            .expect("bounded")
            .structured_content
            .and_then(|value| {
                value["payload"]["resource_uri"]
                    .as_str()
                    .map(str::to_string)
            })
            .expect("uri");
        let stored = mcp.store.read(&uri).expect("stored");

        assert_eq!(stored.content_type, "application/json");
        assert_eq!(
            serde_json::from_slice::<Value>(&stored.body).expect("json"),
            blob,
            "a JSON response keeps its own shape"
        );
    }

    #[test]
    fn a_binary_body_of_the_same_shape_is_still_decoded() {
        let mcp = bounded_mcp(small_policy(64));
        let raw = vec![7_u8; 65536];
        let envelope = json!({"encoding": "base64", "content": BASE64_STANDARD.encode(&raw)});
        let uri = mcp
            .bound_response(&response(envelope, "application/octet-stream"), None, None)
            .expect("bounded")
            .structured_content
            .and_then(|value| {
                value["payload"]["resource_uri"]
                    .as_str()
                    .map(str::to_string)
            })
            .expect("uri");
        assert_eq!(
            mcp.store.read(&uri).expect("stored").body.as_ref(),
            raw.as_slice()
        );
    }

    #[test]
    fn no_recovery_message_directs_a_second_upstream_call() {
        // Every generated operation can displace a payload, destructive ones
        // included, and the call that produced a handle already completed.
        let policy = LargeContentPolicy {
            context_ceiling_bytes: 16,
            limits: resources::ResourceLimits {
                max_object_bytes: 32,
                max_total_bytes: 32,
                time_to_live: Duration::from_mins(1),
            },
        };
        let detail = bounded_mcp(policy)
            .bound_response(
                &response(json!("x".repeat(65536)), "text/plain"),
                None,
                None,
            )
            .expect("bounded")
            .structured_content
            .expect("structured")["payload"]["detail"]
            .as_str()
            .expect("detail")
            .to_string();
        assert_no_retry_directive(&detail, "object-too-large detail");

        // The other retention failure, reached only when another identity has
        // taken the shared budget.
        let shared = LargeContentPolicy {
            context_ceiling_bytes: 16,
            limits: resources::ResourceLimits {
                max_object_bytes: 131_072,
                max_total_bytes: 100_000,
                time_to_live: Duration::from_mins(1),
            },
        };
        let first = bounded_mcp(shared);
        let second = first
            .for_owner(ResourceOwner::verified("https://gateway.test", "other").unwrap())
            .unwrap();
        first
            .bound_response(
                &response(json!("a".repeat(65536)), "text/plain"),
                None,
                None,
            )
            .expect("bounded");
        let exhausted = second
            .bound_response(
                &response(json!("b".repeat(65536)), "text/plain"),
                None,
                None,
            )
            .expect("bounded")
            .structured_content
            .expect("structured")["payload"]["detail"]
            .as_str()
            .expect("detail")
            .to_string();
        assert_no_retry_directive(&exhausted, "budget-exhausted detail");

        // And the message a caller sees when the handle has already gone.
        assert_no_retry_directive(MISSING_RESOURCE_MESSAGE, "missing-resource message");
    }

    fn assert_no_retry_directive(message: &str, what: &str) {
        let lowered = message.to_ascii_lowercase();
        for directive in ["retry", "re-run", "rerun", "run it again", "try again"] {
            assert!(
                !lowered.contains(directive),
                "{what} must not direct another call: {message}"
            );
        }
    }

    #[test]
    fn the_ceiling_measures_the_whole_reply_including_its_envelope() {
        // The envelope carries operation id, status, and declared headers. A
        // payload admitted on its own size can push the reply past the ceiling
        // once those are added.
        let mcp = bounded_mcp(small_policy(512));
        let ceiling = mcp.policy.context_ceiling_bytes;
        let mut wide = response(json!("x".repeat(ceiling / 2)), "text/plain");
        for index in 0..120 {
            wide.headers.insert(
                format!("x-declared-header-{index}"),
                Value::String("padding-value-for-the-envelope".to_string()),
            );
        }
        let structured = mcp
            .bound_response(&wide, None, None)
            .expect("bounded")
            .structured_content
            .expect("structured");
        assert_eq!(
            structured["payload"]["inlined"],
            json!(false),
            "the envelope pushes this reply above the ceiling"
        );
    }

    #[test]
    fn a_displaced_reply_is_itself_within_the_ceiling() {
        // The reply that replaces a payload carries every declared header and
        // an excerpt. Checking only the inline candidate would let the
        // replacement exceed the very limit that caused the displacement.
        let mcp = bounded_mcp(small_policy(512));
        let ceiling = mcp.policy.context_ceiling_bytes;
        let mut wide = response(json!("E".repeat(262_144)), "text/plain");
        for index in 0..120 {
            wide.headers.insert(
                format!("x-declared-header-{index}"),
                Value::String("padding-value-for-the-envelope".to_string()),
            );
        }
        let structured = mcp
            .bound_response(&wide, None, None)
            .expect("bounded")
            .structured_content
            .expect("structured");

        let serialized = serde_json::to_vec(&structured).expect("serialize").len();
        assert!(
            serialized <= ceiling,
            "displaced reply is {serialized} bytes, above the {ceiling}-byte ceiling"
        );
        assert_eq!(structured["payload"]["retained"], json!(true));
        assert!(
            structured["payload"]["resource_uri"].is_string(),
            "the handle survives shedding"
        );
    }

    #[test]
    fn shedding_headers_is_recorded_rather_than_silent() {
        let mcp = bounded_mcp(small_policy(512));
        let ceiling = mcp.policy.context_ceiling_bytes;
        let mut wide = response(json!("E".repeat(262_144)), "text/plain");
        for index in 0..120 {
            wide.headers.insert(
                format!("x-declared-header-{index}"),
                Value::String("padding-value-for-the-envelope".to_string()),
            );
        }
        let result = mcp.bound_response(&wide, None, None).expect("bounded");
        let structured = result.structured_content.clone().expect("structured");
        assert_eq!(structured["payload"]["headers_omitted"], json!(true));
        assert_eq!(structured["headers"], json!({}));
        assert!(
            measured_len(&result) <= ceiling,
            "shedding must bring the reply under the ceiling, not merely record a loss"
        );
    }

    #[test]
    fn a_narrow_displaced_reply_keeps_its_headers_and_preview() {
        // Shedding is a response to pressure, not the normal path.
        let mcp = bounded_mcp(small_policy(4096));
        let mut narrow = response(json!("D".repeat(262_144)), "text/plain");
        narrow
            .headers
            .insert("x-one".to_string(), Value::String("kept".to_string()));
        let structured = mcp
            .bound_response(&narrow, None, None)
            .expect("bounded")
            .structured_content
            .expect("structured");

        assert_eq!(structured["headers"]["x-one"], json!("kept"));
        assert!(structured["payload"].get("headers_omitted").is_none());
        assert!(
            structured["payload"]["preview"]
                .as_str()
                .is_some_and(|p| !p.is_empty())
        );
    }

    #[test]
    fn a_headerless_json_response_shaped_like_the_envelope_is_kept_whole() {
        // execute_operation decodes by the response header when present and
        // falls back to the operation's declared produces. Classifying here
        // without that fallback would read a headerless JSON body as binary.
        let mcp = bounded_mcp(small_policy(64));
        let blob = json!({
            "encoding": "base64",
            "content": BASE64_STANDARD.encode(vec![b'q'; 65536]),
        });
        let mut headerless = response(blob.clone(), "text/plain");
        headerless.content_type = None;

        let uri = mcp
            .bound_response(&headerless, None, Some("application/json"))
            .expect("bounded")
            .structured_content
            .and_then(|value| {
                value["payload"]["resource_uri"]
                    .as_str()
                    .map(str::to_string)
            })
            .expect("uri");
        let stored = mcp.store.read(&uri).expect("stored");
        assert_eq!(
            serde_json::from_slice::<Value>(&stored.body).expect("json"),
            blob,
            "a declared-JSON response keeps its own shape without a header"
        );
    }

    #[test]
    fn a_headerless_binary_response_is_still_decoded() {
        let mcp = bounded_mcp(small_policy(64));
        let raw = vec![3_u8; 65536];
        let envelope = json!({"encoding": "base64", "content": BASE64_STANDARD.encode(&raw)});
        let mut headerless = response(envelope, "text/plain");
        headerless.content_type = None;
        let uri = mcp
            .bound_response(&headerless, None, Some("application/octet-stream"))
            .expect("bounded")
            .structured_content
            .and_then(|value| {
                value["payload"]["resource_uri"]
                    .as_str()
                    .map(str::to_string)
            })
            .expect("uri");
        assert_eq!(
            mcp.store.read(&uri).expect("stored").body.as_ref(),
            raw.as_slice()
        );
    }

    #[test]
    fn every_displaced_reply_is_measured_as_the_transport_sends_it() {
        // The assembled result repeats its document as an escaped text block and
        // carries the resource link, so measuring structured_content alone
        // understates it by more than half.
        for requested in [512_usize, 2048, 8192, 65536] {
            let mcp = bounded_mcp(small_policy(requested));
            let ceiling = mcp.policy.context_ceiling_bytes;
            assert!(ceiling >= MINIMUM_CONTEXT_CEILING_BYTES);
            let mut wide = response(json!("\"quoted\"\n\t".repeat(4096)), "text/plain");
            for index in 0..20 {
                wide.headers.insert(
                    format!("x-declared-header-{index}"),
                    Value::String("padding-value-for-the-envelope".to_string()),
                );
            }
            let result = mcp.bound_response(&wide, None, None).expect("bounded");
            let serialized = measured_len(&result);
            assert!(
                serialized <= ceiling,
                "reply is {serialized} bytes against a {ceiling}-byte ceiling"
            );
        }
    }

    #[test]
    fn the_measured_reply_is_the_reply_the_caller_receives() {
        // is_error and the sensitivity metadata were once attached after the
        // fit, which put them outside every size decision. Since the excerpt
        // search consumes exactly the space left, anything added afterwards
        // pushed the reply back over the ceiling.
        let mcp = bounded_mcp(small_policy(4096));
        let mut wide = response(json!("S".repeat(262_144)), "text/plain");
        for index in 0..40 {
            wide.headers.insert(
                format!("x-declared-header-{index}"),
                Value::String("padding-value-for-the-envelope".to_string()),
            );
        }
        let ceiling = mcp.policy.context_ceiling_bytes;
        let result = mcp
            .bound_response(&wide, result_meta(true, None).as_ref(), None)
            .expect("bounded");

        assert_eq!(result.is_error, Some(false), "set inside the fit");
        assert_eq!(
            result
                .meta
                .as_ref()
                .and_then(|meta| meta.0.get(SENSITIVE_RESULT_META)),
            Some(&Value::Bool(true)),
            "sensitivity is inside the fit too"
        );
        assert!(
            measured_len(&result) <= ceiling,
            "reply is {} bytes against a {ceiling}-byte ceiling",
            measured_len(&result)
        );
    }

    #[test]
    fn a_pathological_content_type_cannot_push_the_reply_over() {
        // gitea-api copies the response Content-Type without a length bound, so
        // it is shed last rather than allowed to defeat the ceiling.
        let mcp = bounded_mcp(small_policy(4096));
        let ceiling = mcp.policy.context_ceiling_bytes;
        let absurd = format!("text/plain; charset={}", "x".repeat(8192));
        let result = mcp
            .bound_response(&response(json!("P".repeat(262_144)), &absurd), None, None)
            .expect("bounded");

        assert!(
            measured_len(&result) <= ceiling,
            "reply is {} bytes against a {ceiling}-byte ceiling",
            measured_len(&result)
        );
        let structured = result.structured_content.clone().expect("structured");
        assert!(
            structured["payload"]["resource_uri"].is_string(),
            "the handle survives even that"
        );
    }

    #[test]
    fn a_multibyte_preview_does_not_hang_the_fit() {
        // Snapping a byte midpoint back onto a character boundary can land below
        // the low bound inside a multibyte scalar, leaving the bound unchanged.
        // The upstream call has already succeeded at this point, so a hang here
        // costs a worker and loses the handle.
        for text in ["日本語のログ", "emoji 🚀 log", "mixed ascii and ünïcödé"] {
            let mcp = bounded_mcp(small_policy(4096));
            let payload = text.repeat(20_000);
            let result = mcp
                .bound_response(&response(json!(payload), "text/plain"), None, None)
                .expect("bounded");
            let structured = result.structured_content.clone().expect("structured");
            assert!(structured["payload"]["resource_uri"].is_string());
            assert!(measured_len(&result) <= mcp.policy.context_ceiling_bytes);
            if let Some(preview) = structured["payload"]["preview"].as_str() {
                assert!(
                    payload.starts_with(preview),
                    "preview must be a real prefix"
                );
            }
        }
    }

    #[test]
    fn resource_listings_are_paged_and_every_entry_is_reachable() {
        let mcp = bounded_mcp(small_policy(4096));
        let total = RESOURCE_PAGE_SIZE + 20;
        for index in 0..total {
            mcp.store
                .insert(&format!("op{index}"), "text/plain", false, vec![b'x'; 8])
                .expect("stored");
        }

        let (first, cursor) = mcp.store.page(None, RESOURCE_PAGE_SIZE);
        assert_eq!(first.len(), RESOURCE_PAGE_SIZE, "a page is bounded");
        let cursor = cursor.expect("more remains");

        let (second, done) = mcp.store.page(Some(&cursor), RESOURCE_PAGE_SIZE);
        assert_eq!(second.len(), 20);
        assert!(done.is_none(), "the walk terminates");

        let seen: std::collections::HashSet<_> = first
            .iter()
            .chain(second.iter())
            .map(|stored| stored.uri.clone())
            .collect();
        assert_eq!(seen.len(), total, "every entry is reachable exactly once");
        assert!(
            first.iter().all(|stored| stored.body.is_empty()),
            "a listing carries no bodies"
        );
    }

    #[test]
    fn a_json_string_payload_is_stored_as_json_not_as_bare_characters() {
        // Stripping the quoting is right for a log or a diff and wrong for a
        // JSON body that happens to decode to a string: the resource would be
        // labelled application/json while holding something that is not JSON.
        let mcp = bounded_mcp(small_policy(4096));
        let document = json!("a quoted \"string\" body with \\ escapes");
        let long = json!(format!(
            "{}{}",
            document.as_str().unwrap(),
            "x".repeat(262_144)
        ));
        let uri = mcp
            .bound_response(&response(long.clone(), "application/json"), None, None)
            .expect("bounded")
            .structured_content
            .and_then(|value| {
                value["payload"]["resource_uri"]
                    .as_str()
                    .map(str::to_string)
            })
            .expect("uri");
        let stored = mcp.store.read(&uri).expect("stored");

        assert_eq!(stored.content_type, "application/json");
        assert_eq!(
            serde_json::from_slice::<Value>(&stored.body).expect("valid json"),
            long,
            "a resource labelled JSON must parse as JSON"
        );
    }

    #[test]
    fn a_text_string_payload_is_still_stored_unquoted() {
        let mcp = bounded_mcp(small_policy(4096));
        let log = "ERROR\n".to_string() + &"x".repeat(262_144);
        let uri = mcp
            .bound_response(&response(json!(log.clone()), "text/plain"), None, None)
            .expect("bounded")
            .structured_content
            .and_then(|value| {
                value["payload"]["resource_uri"]
                    .as_str()
                    .map(str::to_string)
            })
            .expect("uri");
        let stored = mcp.store.read(&uri).expect("stored");
        assert_eq!(
            String::from_utf8(stored.body.to_vec()).expect("utf8"),
            log,
            "a log is the log, not a quoted copy of one"
        );
    }

    #[test]
    fn a_headerless_payload_keeps_the_media_type_used_to_decode_it() {
        // The declared type already decided how the body was decoded; labelling
        // the resource text/plain would discard it at the last step.
        let mcp = bounded_mcp(small_policy(4096));
        let mut headerless = response(
            json!("<html>".to_string() + &"x".repeat(262_144)),
            "text/plain",
        );
        headerless.content_type = None;
        let uri = mcp
            .bound_response(&headerless, None, Some("text/html"))
            .expect("bounded")
            .structured_content
            .and_then(|value| {
                value["payload"]["resource_uri"]
                    .as_str()
                    .map(str::to_string)
            })
            .expect("uri");
        assert_eq!(
            mcp.store.read(&uri).expect("stored").content_type,
            "text/html"
        );
    }

    #[test]
    fn the_index_names_every_exposed_tool_once() {
        let index = catalog_index();
        let names: Vec<&str> = index
            .lines()
            .skip(1)
            .filter_map(|line| line.split('\t').next())
            .collect();
        // Every name a caller can execute: the published tools that are not
        // lanes, plus the catalog operations the lanes run. Comparing catalog
        // to catalog could not notice a hand-written tool with no line, and
        // comparing to `tools/list` alone would now miss the operations.
        let mut registered: Vec<String> = GiteaMcp::list_tools_payload()
            .tools
            .into_iter()
            .filter(|tool| lanes::Lane::from_tool_name(&tool.name).is_none())
            .map(|tool| tool.name.to_string())
            .collect();
        registered.extend(
            operation_catalog()
                .operations
                .iter()
                .filter(|operation| operation.exposed && !operation.deprecated.is_deprecated())
                .map(|operation| operation.tool_name.clone()),
        );

        assert_eq!(
            names.len(),
            registered.len(),
            "one line per executable name"
        );
        assert_eq!(
            names.iter().collect::<std::collections::HashSet<_>>().len(),
            registered.len(),
            "and no duplicates"
        );
        for name in &registered {
            assert!(
                names.contains(&name.as_str()),
                "{name} is callable but absent from the index"
            );
        }
        for hand_written in [
            SERVER_VERSION_TOOL,
            ACCESS_TOKEN_CREATE_TOOL,
            ACCESS_TOKEN_LIST_TOOL,
            ACCESS_TOKEN_REVOKE_TOOL,
            bootstrap::TOOL_NAME,
            repository_secret::TOOL_NAME,
        ] {
            assert!(names.contains(&hand_written), "{hand_written} missing");
        }
    }

    #[test]
    fn every_index_line_carries_the_fields_a_caller_selects_on() {
        // The index exists so a tool can be chosen without loading schemas, so
        // a line missing its risk or its summary defeats the purpose.
        let index = catalog_index();
        for line in index.lines().skip(1) {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields.len(), 5, "malformed line: {line}");
            assert!(!fields[0].is_empty(), "tool name: {line}");
            assert!(
                matches!(fields[1], "read" | "mutation" | "update" | "destructive"),
                "risk: {line} — an unrecognised tool yields the placeholder \"unknown\""
            );
            assert!(!fields[2].is_empty(), "domain: {line}");
            assert!(!fields[4].is_empty(), "summary: {line}");
        }
    }

    #[test]
    fn index_risk_and_required_match_the_catalog_for_every_operation_row() {
        // The other half of the index's contract. Operation rows no longer
        // have a published tool to be compared against, so they are held to
        // the spec the lanes validate and execute against — the only other
        // reader of the same fields.
        let index = catalog_index();
        let mut rows = std::collections::HashMap::new();
        for line in index.lines().skip(1) {
            let fields: Vec<&str> = line.split('\t').collect();
            rows.insert(
                fields[0].to_string(),
                (fields[1].to_string(), fields[3].to_string()),
            );
        }

        for operation in operation_catalog()
            .operations
            .iter()
            .filter(|operation| operation.exposed && !operation.deprecated.is_deprecated())
        {
            let (risk, required) = rows
                .get(&operation.tool_name)
                .unwrap_or_else(|| panic!("{} unindexed", operation.tool_name));
            let expected_risk = match operation.risk {
                OperationRisk::Read => "read",
                OperationRisk::Mutation => "mutation",
                OperationRisk::Update => "update",
                OperationRisk::Destructive => "destructive",
            };
            assert_eq!(
                risk, expected_risk,
                "index misreports the risk of {}",
                operation.tool_name
            );
            for mandatory in operation
                .input_schema
                .get("required")
                .and_then(Value::as_array)
                .map(|names| names.iter().filter_map(Value::as_str).collect::<Vec<_>>())
                .unwrap_or_default()
            {
                assert!(
                    required.contains(mandatory),
                    "index omits {mandatory}, required by {}",
                    operation.tool_name
                );
            }
        }
    }

    #[test]
    fn index_summaries_match_the_published_tool_summaries() {
        // Two views of one catalog. If they drift, the index sends a caller to a
        // tool whose description says something else.
        let index = catalog_index();
        let mut indexed = std::collections::HashMap::new();
        for line in index.lines().skip(1) {
            let fields: Vec<&str> = line.split('\t').collect();
            indexed.insert(fields[0].to_string(), fields[4].to_string());
        }
        for operation in operation_catalog()
            .operations
            .iter()
            .filter(|op| op.exposed && !op.deprecated.is_deprecated())
        {
            assert_eq!(
                indexed.get(&operation.tool_name),
                Some(&operation.summary),
                "index and catalog disagree for {}",
                operation.tool_name
            );
        }
    }

    #[test]
    fn the_instructions_stay_free_of_counts_that_move_with_the_catalog() {
        // They are part of every prompt prefix. A number that changes when the
        // pinned specification is regenerated would invalidate that cache for
        // no benefit to the reader.
        for moving in ["533", "537", "263", "165", "63", "25", "32"] {
            assert!(
                !server_instructions().contains(moving),
                "instructions cite {moving}, which moves with the catalog"
            );
        }
        assert!(server_instructions().contains(CATALOG_INDEX_URI));
        assert!(server_instructions().contains("catalog_search"));
        assert!(server_instructions().contains("catalog_describe"));
        assert!(server_instructions().contains("gitea-response:"));
        assert!(server_instructions().contains(SENSITIVE_RESULT_META));
    }

    #[test]
    fn index_risk_and_required_match_the_published_tool_for_every_entry() {
        // Compared against the registry a caller actually receives, not against
        // the generated catalog. A hand-maintained table disagreed with the
        // tools it described — bootstrap indexed as a mutation while its
        // annotations say destructive — and a catalog-to-catalog comparison
        // could not see it.
        let index = catalog_index();
        let mut rows = std::collections::HashMap::new();
        for line in index.lines().skip(1) {
            let fields: Vec<&str> = line.split('\t').collect();
            rows.insert(
                fields[0].to_string(),
                (fields[1].to_string(), fields[3].to_string()),
            );
        }

        for tool in GiteaMcp::list_tools_payload()
            .tools
            .into_iter()
            .filter(|tool| lanes::Lane::from_tool_name(&tool.name).is_none())
        {
            let name = tool.name.to_string();
            let annotations = tool.annotations.as_ref();
            let expected_risk = if annotations.and_then(|a| a.destructive_hint) == Some(true) {
                "destructive"
            } else if annotations.and_then(|a| a.read_only_hint) == Some(true) {
                "read"
            } else {
                "mutation"
            };
            let (risk, required) = rows
                .get(&name)
                .unwrap_or_else(|| panic!("{name} unindexed"));
            assert_eq!(risk, expected_risk, "index misreports the risk of {name}");

            // Asserted as a property rather than by recomputing the column the
            // way the index builds it, which would pass against any rule they
            // happened to share. The contract is that an argument the tool
            // cannot be called without is named, whether the schema states that
            // unconditionally or as a choice between branches.
            let mut mandatory: Vec<&str> = tool
                .input_schema
                .get("required")
                .and_then(Value::as_array)
                .map(|names| names.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if let Some(branches) = tool.input_schema.get("oneOf").and_then(Value::as_array) {
                for branch in branches {
                    mandatory.extend(
                        branch
                            .get("required")
                            .and_then(Value::as_array)
                            .map(|names| names.iter().filter_map(Value::as_str).collect::<Vec<_>>())
                            .unwrap_or_default(),
                    );
                }
            }
            for argument in &mandatory {
                assert!(
                    required.split([',', '|']).any(|column| column == *argument),
                    "index omits the required argument {argument} of {name}: {required:?}"
                );
            }
            if mandatory.is_empty() {
                assert!(
                    required.is_empty(),
                    "index invents required arguments for {name}: {required:?}"
                );
            }
        }
    }

    #[test]
    fn the_destructive_bootstrap_workflow_is_indexed_as_destructive() {
        // Named separately because the instructions tell a caller to select on
        // the index, and this is the registered tool with the largest gap
        // between what it is called and what it does.
        let index = catalog_index();
        let line = index
            .lines()
            .find(|line| line.starts_with(bootstrap::TOOL_NAME))
            .expect("bootstrap is indexed");
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields[1], "destructive");
        assert!(
            fields[3].contains("owner") && fields[3].contains("repository"),
            "required arguments: {line}"
        );
    }

    #[test]
    fn reading_the_index_uri_serves_the_index() {
        // Covers the helper only. Whether `resources/read` still reaches it is
        // measured over a real session in `tests/protocol_surface.rs`: a test
        // that calls the helper directly stays green when the entry point stops
        // delegating to it.
        let mcp = bounded_mcp(small_policy(4096));
        let result = mcp
            .read_resource_uri(CATALOG_INDEX_URI)
            .expect("the advertised URI serves");
        match &result.contents[0] {
            rmcp::model::ResourceContents::TextResourceContents {
                text, mime_type, ..
            } => {
                assert!(text.starts_with("# name"));
                assert_eq!(mime_type.as_deref(), Some("text/tab-separated-values"));
            }
            other => panic!("unexpected contents: {other:?}"),
        }
    }

    #[test]
    fn an_unknown_resource_uri_is_a_not_found() {
        let mcp = bounded_mcp(small_policy(4096));
        assert!(mcp.read_resource_uri("gitea-response:/nothing/0").is_err());
    }

    #[test]
    fn the_index_is_listed_once_across_a_full_traversal() {
        let mcp = bounded_mcp(small_policy(4096));
        for index in 0..(RESOURCE_PAGE_SIZE + 10) {
            mcp.store
                .insert(&format!("op{index}"), "text/plain", false, vec![b'x'; 8])
                .expect("stored");
        }

        let first = mcp.list_resources_page(None);
        let cursor = first.next_cursor.clone().expect("more remains");
        let second = mcp.list_resources_page(Some(&cursor));

        let count = |page: &rmcp::model::ListResourcesResult| {
            page.resources
                .iter()
                .filter(|resource| resource.uri == CATALOG_INDEX_URI)
                .count()
        };
        assert_eq!(count(&first), 1, "the cursorless page carries it");
        assert_eq!(count(&second), 0, "the terminal page does not repeat it");
        assert!(second.next_cursor.is_none());
    }
}
