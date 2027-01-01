use std::{sync::Arc, time::Duration};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use bytes::{Bytes, BytesMut};
use futures_util::StreamExt as _;
use gitea_api::{GiteaClient, TokenLifecycleClient};
use gitea_mcp::{
    GiteaMcp, LargeContentPolicy,
    approval::{ApprovalLimits, ApprovalService},
    files::{FileError, FilePlane, MAX_SECRET_BYTES, TRANSFER_CREDENTIAL_HEADER, UploadKind},
    resources::ResourceLimits,
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde::Serialize;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

use crate::{approval_page::ApprovalSite, auth::BearerLayer, config::Settings};

#[derive(Clone, Serialize)]
struct Health {
    status: &'static str,
    tool_count: usize,
}

#[derive(Clone)]
struct UploadState {
    files: Arc<FilePlane>,
    body_slots: Arc<Semaphore>,
    body_timeout: Duration,
}

#[derive(Clone)]
struct IngressState {
    slots: Arc<Semaphore>,
    max_bytes: usize,
    body_timeout: Duration,
    allowed_origins: Vec<String>,
}

enum ZeroizingUploadBody {
    Owned(BytesMut),
    Copied(Zeroizing<Vec<u8>>),
}

impl From<Bytes> for ZeroizingUploadBody {
    fn from(bytes: Bytes) -> Self {
        match bytes.try_into_mut() {
            Ok(bytes) => Self::Owned(bytes),
            // Shared transport storage cannot be mutated without violating its
            // other owners. Keep no clone of it and put the application-owned
            // copy under zeroization for validation and staging.
            Err(bytes) => Self::Copied(Zeroizing::new(bytes.to_vec())),
        }
    }
}

impl AsRef<[u8]> for ZeroizingUploadBody {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes,
            Self::Copied(bytes) => bytes,
        }
    }
}

impl Drop for ZeroizingUploadBody {
    fn drop(&mut self) {
        if let Self::Owned(bytes) = self {
            bytes.as_mut().zeroize();
        }
    }
}

/// Build the HTTP routes.
///
/// # Errors
///
/// Fails when human approval is enabled and the approval page cannot get
/// random bytes for its anti-forgery tokens.
pub fn router(
    settings: &Settings,
    client: Arc<GiteaClient>,
    token_client: impl Into<Option<Arc<TokenLifecycleClient>>>,
    files: Option<Arc<FilePlane>>,
    cancellation: &CancellationToken,
) -> anyhow::Result<Router> {
    let approval = settings.approval.as_ref().map(|approval| {
        Arc::new(ApprovalService::new(
            &approval.public_url,
            ApprovalLimits {
                pending_ttl: approval.pending_ttl,
                once_ttl: approval.once_ttl,
                max_held_bytes: approval.max_held_bytes,
            },
        ))
    });
    let defaults = LargeContentPolicy::default();
    let policy = LargeContentPolicy {
        context_ceiling_bytes: settings.max_reply_bytes,
        limits: ResourceLimits {
            max_object_bytes: settings.max_response_bytes,
            max_total_bytes: settings.max_stored_bytes,
            ..defaults.limits
        },
    };
    let mcp = GiteaMcp::with_large_content_policy(client, token_client, policy)
        .with_files(files.clone())
        .with_client_file_origin(settings.file_client_origin.clone())
        .with_approval(approval.clone())
        .with_execution_limit(settings.max_concurrent_requests);
    let tool_count = mcp.published_tools().tools.len();
    let service = StreamableHttpService::new(
        move || Ok(mcp.new_session()),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_cancellation_token(cancellation.child_token())
            .with_allowed_hosts(settings.allowed_hosts.clone())
            // The ingress layer already enforces the operator's limit; the
            // transport's own default must not impose a smaller one.
            .with_max_request_body_bytes(
                settings
                    .max_request_bytes
                    .saturating_add(APPROVAL_TOKEN_ALLOWANCE),
            ),
    );
    let health = Health {
        status: "ok",
        tool_count,
    };
    let protected = apply_ingress_controls(Router::new().nest_service("/mcp", service), settings);
    let mut router = Router::new()
        .route(
            "/healthz",
            get(move || {
                let health = health.clone();
                async move { (StatusCode::OK, Json(health)) }
            }),
        )
        .merge(protected);
    if let Some(files) = files {
        let upload_state = UploadState {
            files,
            body_slots: Arc::new(Semaphore::new(settings.max_concurrent_requests)),
            body_timeout: settings.timeout,
        };
        router = router.merge(
            Router::new()
                .route("/files/upload/{id}", axum::routing::put(receive_file))
                .route("/files/download/{id}", get(send_download))
                .with_state(upload_state),
        );
    }
    if let (Some(service), Some(approval)) = (approval, settings.approval.as_ref()) {
        let site = ApprovalSite::new(service, approval).map_err(|error| {
            anyhow::anyhow!("the approval page could not get random bytes: {error}")
        })?;
        router = router.merge(site.router());
    }
    Ok(router)
}

async fn receive_file(
    State(state): State<UploadState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    body: Body,
) -> Response {
    let credential = headers
        .get(TRANSFER_CREDENTIAL_HEADER)
        .and_then(|value| value.to_str().ok());
    let Some(credential) = credential else {
        return file_refusal(
            StatusCode::FORBIDDEN,
            "gitea_file_unauthorized",
            MISSING_CREDENTIAL,
        );
    };
    if id.len() > 64 {
        return file_refusal(
            StatusCode::FORBIDDEN,
            "gitea_file_unauthorized",
            "the upload ID is longer than 64 bytes",
        );
    }
    let kind = match state.files.verify_upload(&id, credential) {
        Ok(kind) => kind,
        // This route deliberately has no gateway bearer. Authentication
        // failures are ordinary Internet noise and must not amplify into log
        // storage before the bounded request-body path is entered.
        Err(error) => return file_refusal(StatusCode::FORBIDDEN, error.code(), &error.to_string()),
    };
    let _permit = match Arc::clone(&state.body_slots).acquire_owned().await {
        Ok(permit) => permit,
        Err(error) => {
            return file_refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "gitea_file_busy",
                &error.to_string(),
            );
        }
    };
    if kind == UploadKind::Package {
        return receive_package(&state, &id, credential, &headers, body).await;
    }
    let bytes = match tokio::time::timeout(state.body_timeout, to_bytes(body, MAX_SECRET_BYTES + 1))
        .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(error)) => return body_failure("gitea_file", &error),
        Err(error) => {
            return file_refusal(
                StatusCode::REQUEST_TIMEOUT,
                "gitea_file_body_timeout",
                &error.to_string(),
            );
        }
    };
    let bytes = ZeroizingUploadBody::from(bytes);
    match state.files.receive(&id, credential, bytes.as_ref()) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refused_upload(&error),
    }
}

/// Stream a package file to its staged file on disk.
///
/// The body has its own, longer deadline, because a file of several hundred
/// megabytes takes longer than an MCP request. The file is published only when
/// the whole body matches the grant; on any failure, including the deadline,
/// the receiver is dropped and the partial file is deleted.
async fn receive_package(
    state: &UploadState,
    id: &str,
    credential: &str,
    headers: &axum::http::HeaderMap,
    body: Body,
) -> Response {
    let Some(receive_timeout) = state
        .files
        .package_staging()
        .map(|staging| staging.receive_timeout)
    else {
        return file_refusal(
            StatusCode::FORBIDDEN,
            "gitea_file_unauthorized",
            "package uploads are not enabled",
        );
    };
    let content_length = match headers.get(axum::http::header::CONTENT_LENGTH) {
        None => None,
        Some(value) => match value.to_str().ok().and_then(|value| value.parse().ok()) {
            Some(length) => Some(length),
            None => {
                return file_refusal(
                    StatusCode::BAD_REQUEST,
                    "gitea_file_invalid_length",
                    &format!("Content-Length is {value:?}, not a whole number"),
                );
            }
        },
    };
    let mut receiver = match state
        .files
        .begin_package_upload(id, credential, content_length)
    {
        Ok(receiver) => receiver,
        Err(error) => return refused_upload(&error),
    };
    let mut chunks = body.into_data_stream();
    let outcome = tokio::time::timeout(receive_timeout, async move {
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk.map_err(|error| body_failure("gitea_file", &error))?;
            receiver
                .write(&chunk)
                .await
                .map_err(|error| refused_upload(&error))?;
        }
        receiver
            .finish()
            .await
            .map_err(|error| refused_upload(&error))
    })
    .await;
    match outcome {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(refusal)) => refusal,
        Err(error) => file_refusal(
            StatusCode::REQUEST_TIMEOUT,
            "gitea_file_body_timeout",
            &error.to_string(),
        ),
    }
}

fn refused_upload(error: &FileError) -> Response {
    let status = match error {
        FileError::Unauthorized
        | FileError::Expired
        | FileError::Unavailable
        | FileError::MissingResult
        | FileError::WrongTool => StatusCode::FORBIDDEN,
        FileError::TooManyOutstanding => StatusCode::SERVICE_UNAVAILABLE,
        FileError::StorageFull | FileError::MemoryFull(_) => StatusCode::INSUFFICIENT_STORAGE,
        FileError::EntropyUnavailable(_) | FileError::StorageFailed(_) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
        FileError::TooLarge(_) | FileError::SizeMismatch => StatusCode::PAYLOAD_TOO_LARGE,
        FileError::DigestMismatch
        | FileError::UnsupportedDigest(_)
        | FileError::InvalidMetadata
        | FileError::InvalidSecret(_)
        | FileError::DigestRequired
        | FileError::PackagesDisabled => StatusCode::BAD_REQUEST,
    };
    tracing::warn!(target: "gitea_server::diagnostics", code = error.code(), %error, "refused a file upload");
    (
        status,
        Json(serde_json::json!({"error": error.code(), "message": error.to_string()})),
    )
        .into_response()
}

/// Report why a request body could not be read: it is over the limit, or the
/// connection failed.
fn body_failure(prefix: &str, error: &axum::Error) -> Response {
    let message = error.to_string();
    let (status, code) = if message.contains("length limit exceeded") {
        (StatusCode::PAYLOAD_TOO_LARGE, "too_large")
    } else {
        (StatusCode::BAD_REQUEST, "body_failed")
    };
    tracing::warn!(target: "gitea_server::diagnostics", %error, "could not read a request body");
    (
        status,
        Json(serde_json::json!({"error": format!("{prefix}_{code}"), "message": message})),
    )
        .into_response()
}

const MISSING_CREDENTIAL: &str = "the Gitea-Transfer-Credential header is missing or not text";

fn file_refusal(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(serde_json::json!({"error": code, "message": message})),
    )
        .into_response()
}

async fn send_download(
    State(state): State<UploadState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    let Some(credential) = headers
        .get(TRANSFER_CREDENTIAL_HEADER)
        .and_then(|value| value.to_str().ok())
    else {
        return file_refusal(
            StatusCode::FORBIDDEN,
            "gitea_file_unauthorized",
            MISSING_CREDENTIAL,
        );
    };
    // Check the credential first, so that only valid downloads wait for a slot.
    let resource = match state.files.read_download(&id, credential) {
        Ok(resource) => resource,
        Err(error) => return file_refusal(StatusCode::FORBIDDEN, error.code(), &error.to_string()),
    };
    let permit = match state.body_slots.clone().acquire_owned().await {
        Ok(permit) => permit,
        Err(error) => {
            return file_refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "gitea_file_busy",
                &error.to_string(),
            );
        }
    };
    let length = resource.body.len();
    let media_type = axum::http::HeaderValue::from_str(&resource.content_type)
        .unwrap_or_else(|_| axum::http::HeaderValue::from_static("application/octet-stream"));
    let stream = DownloadStream {
        bytes: Bytes::from_owner(resource.body),
        _permit: permit,
        deadline: Box::pin(tokio::time::sleep(state.body_timeout)),
        failed: false,
    };
    let mut response = Body::from_stream(stream).into_response();
    let headers = response.headers_mut();
    headers.insert(axum::http::header::CONTENT_TYPE, media_type);
    headers.insert(axum::http::header::CONTENT_LENGTH, length.into());
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        axum::http::header::CONTENT_DISPOSITION,
        axum::http::HeaderValue::from_static("attachment; filename=\"gitea-result\""),
    );
    headers.insert(
        "x-content-type-options",
        axum::http::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "gitea-sensitive-result",
        axum::http::HeaderValue::from_static(if resource.sensitive { "true" } else { "false" }),
    );
    response
}

struct DownloadStream {
    bytes: Bytes,
    _permit: tokio::sync::OwnedSemaphorePermit,
    deadline: std::pin::Pin<Box<tokio::time::Sleep>>,
    failed: bool,
}

impl futures_util::Stream for DownloadStream {
    type Item = Result<Bytes, std::io::Error>;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use std::{future::Future, task::Poll};
        if self.failed || self.bytes.is_empty() {
            return Poll::Ready(None);
        }
        if self.deadline.as_mut().poll(context).is_ready() {
            self.failed = true;
            self.bytes = Bytes::new();
            return Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "download deadline exceeded",
            ))));
        }
        let length = self.bytes.len().min(64 * 1024);
        Poll::Ready(Some(Ok(self.bytes.split_to(length))))
    }
}

fn apply_ingress_controls(router: Router, settings: &Settings) -> Router {
    router
        .layer(middleware::from_fn_with_state(
            settings.identity.clone(),
            crate::identity::authenticate,
        ))
        .layer(middleware::from_fn_with_state(
            IngressState {
                slots: Arc::new(Semaphore::new(settings.max_concurrent_requests)),
                max_bytes: settings.max_request_bytes,
                body_timeout: settings.body_timeout,
                allowed_origins: settings.allowed_origins.clone(),
            },
            enforce_body_limit,
        ))
        .layer(BearerLayer::new(
            settings.gateway_bearer_current.clone(),
            settings.gateway_bearer_previous.clone(),
            settings.authentik.clone(),
        ))
}

async fn enforce_body_limit(
    State(state): State<IngressState>,
    request: Request,
    next: Next,
) -> Response {
    let mut origins = request.headers().get_all(axum::http::header::ORIGIN).iter();
    if let Some(origin) = origins.next() {
        let allowed = origin
            .to_str()
            .ok()
            .and_then(crate::config::normalize_origin)
            .is_some_and(|origin| state.allowed_origins.contains(&origin));
        if !allowed || origins.next().is_some() {
            return file_refusal(
                StatusCode::FORBIDDEN,
                "gitea_origin_forbidden",
                &format!(
                    "the request needs exactly one Origin header that GITEA_MCP_ALLOWED_ORIGINS lists; the first is {origin:?}"
                ),
            );
        }
    }
    // Wait for a slot before the body is read, so that requests waiting here do
    // not hold bodies in memory.
    let _permit = match state.slots.acquire().await {
        Ok(permit) => permit,
        Err(error) => {
            return file_refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "gitea_ingress_busy",
                &error.to_string(),
            );
        }
    };
    let method = match *request.method() {
        axum::http::Method::POST => "POST",
        axum::http::Method::GET => "GET",
        axum::http::Method::DELETE => "DELETE",
        _ => "other",
    };
    let (parts, body) = request.into_parts();
    let max_bytes = state.max_bytes.saturating_add(APPROVAL_TOKEN_ALLOWANCE);
    let response = match tokio::time::timeout(state.body_timeout, to_bytes(body, max_bytes)).await {
        Ok(Ok(bytes)) if bytes.len() > state.max_bytes && !has_approval_token(&bytes) => {
            body_failure("gitea", &axum::Error::new("length limit exceeded"))
        }
        Ok(Ok(bytes)) => {
            next.run(Request::from_parts(parts, Body::from(bytes)))
                .await
        }
        Ok(Err(error)) => body_failure("gitea", &error),
        Err(error) => file_refusal(
            StatusCode::REQUEST_TIMEOUT,
            "gitea_body_timeout",
            &error.to_string(),
        ),
    };
    tracing::debug!(target: "gitea_server::diagnostics", %method,
        status = response.status().as_u16(), "MCP HTTP request completed");
    response
}

/// Probe the local health endpoint.
///
/// # Errors
///
/// Returns an error when the endpoint cannot be reached or is not healthy.
pub async fn healthcheck(host: &str, port: u16) -> anyhow::Result<()> {
    let host = if host == "0.0.0.0" { "127.0.0.1" } else { host };
    let response = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .build()?
        .get(format!("http://{host}:{port}/healthz"))
        .send()
        .await?;
    if response.status().is_success() {
        Ok(())
    } else {
        anyhow::bail!("health endpoint returned {}", response.status())
    }
}

/// Room for the `approval_token` argument above the request size limit, so that
/// a request that was approved also fits when it is repeated with its token.
const APPROVAL_TOKEN_ALLOWANCE: usize = 128;

fn has_approval_token(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .is_ok_and(|call| call["params"]["arguments"]["approval_token"].is_string())
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use axum::{http::Request, routing::post};
    use tokio::sync::{Notify, Semaphore};
    use tower::ServiceExt;

    use super::*;

    fn test_settings(previous: Option<&str>) -> Settings {
        Settings {
            upstream_url: "https://gitea.example.test".to_string(),
            service_token: "test-service-token".to_string(),
            token_credentials: None,
            gateway_bearer_current: "0123456789abcdef0123456789abcdef".to_string(),
            gateway_bearer_previous: previous.map(str::to_string),
            host: "127.0.0.1".to_string(),
            port: 8000,
            allowed_hosts: vec!["localhost".to_string()],
            allowed_origins: Vec::new(),
            timeout: Duration::from_secs(1),
            body_timeout: Duration::from_secs(1),
            max_request_bytes: 1024,
            max_concurrent_requests: 1,
            max_response_bytes: gitea_api::DEFAULT_MAX_RESPONSE_BYTES,
            max_stored_bytes: gitea_mcp::DEFAULT_MAX_STORED_BYTES,
            max_reply_bytes: 64 * 1024,
            file_public_origin: None,
            file_client_origin: None,
            package_uploads: crate::config::PackageUploadSettings::default(),
            identity: None,
            authentik: None,
            approval: None,
            log_level: "info".to_string(),
        }
    }

    fn test_app(settings: &Settings) -> Router {
        let client = Arc::new(
            GiteaClient::new(
                &settings.upstream_url,
                &settings.service_token,
                settings.timeout,
            )
            .expect("client"),
        );
        let token_client = Arc::new(
            TokenLifecycleClient::new(
                &settings.upstream_url,
                "token-user",
                "token-password",
                settings.timeout,
            )
            .expect("token client"),
        );
        router(
            settings,
            client,
            token_client,
            None,
            &CancellationToken::new(),
        )
        .expect("router")
    }

    fn test_app_with_files(settings: &Settings, files: Arc<FilePlane>) -> Router {
        let client = Arc::new(
            GiteaClient::new(
                &settings.upstream_url,
                &settings.service_token,
                settings.timeout,
            )
            .expect("client"),
        );
        let token_client = Arc::new(
            TokenLifecycleClient::new(
                &settings.upstream_url,
                "token-user",
                "token-password",
                settings.timeout,
            )
            .expect("token client"),
        );
        router(
            settings,
            client,
            token_client,
            Some(files),
            &CancellationToken::new(),
        )
        .expect("router")
    }

    fn authenticated_request() -> Request<Body> {
        Request::post("/mcp")
            .header("host", "localhost")
            .header("authorization", "Bearer 0123456789abcdef0123456789abcdef")
            .body(Body::empty())
            .expect("request")
    }

    async fn mcp_status(bearer: Option<&str>, previous: Option<&str>) -> StatusCode {
        let settings = test_settings(previous);
        let app = test_app(&settings);
        let mut request = Request::post("/mcp").header("host", "localhost");
        if let Some(bearer) = bearer {
            request = request.header("authorization", format!("Bearer {bearer}"));
        }
        app.oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("response")
            .status()
    }

    #[tokio::test]
    async fn downloads_require_the_transfer_credential_and_preserve_all_bytes() {
        let settings = test_settings(None);
        let files = FilePlane::new("http://localhost", Duration::from_secs(30)).unwrap();
        let store =
            gitea_mcp::resources::ResourceStore::new(gitea_mcp::resources::ResourceLimits {
                max_object_bytes: 16 * 1024 * 1024,
                max_total_bytes: 32 * 1024 * 1024,
                time_to_live: Duration::from_mins(1),
            });
        let resource = store
            .insert("logs", "text/plain", true, vec![b'x'; 10 * 1024 * 1024])
            .unwrap();
        let grant = files
            .authorize_download(
                &store,
                gitea_mcp::files::AuthorizeDownloadParams { uri: resource.uri },
            )
            .unwrap();
        let path = grant.download.url.strip_prefix("http://localhost").unwrap();
        let app = test_app_with_files(&settings, files);
        let refused = app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        let downloaded = app
            .oneshot(
                Request::get(path)
                    .header(
                        TRANSFER_CREDENTIAL_HEADER,
                        &grant.download.headers[TRANSFER_CREDENTIAL_HEADER],
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(downloaded.status(), StatusCode::OK);
        assert_eq!(downloaded.headers()["gitea-sensitive-result"], "true");
        assert_eq!(downloaded.headers()["cache-control"], "private, no-store");
        let bytes = to_bytes(downloaded.into_body(), 16 * 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(bytes.as_ref(), resource.body.as_ref());
    }

    #[tokio::test]
    async fn download_capacity_is_held_until_body_completion_or_cancellation() {
        let slots = Arc::new(Semaphore::new(1));
        let stream = DownloadStream {
            bytes: Bytes::from_static(b"fixture"),
            _permit: slots.clone().try_acquire_owned().unwrap(),
            deadline: Box::pin(tokio::time::sleep(Duration::from_secs(1))),
            failed: false,
        };
        let body = Body::from_stream(stream);
        assert!(slots.try_acquire().is_err());
        drop(body);
        assert_eq!(slots.available_permits(), 1);
        let stream = DownloadStream {
            bytes: Bytes::from_static(b"fixture"),
            _permit: slots.clone().try_acquire_owned().unwrap(),
            deadline: Box::pin(tokio::time::sleep(Duration::from_millis(1))),
            failed: false,
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(to_bytes(Body::from_stream(stream), 100).await.is_err());
        assert_eq!(slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn one_time_transfer_credential_authorizes_upload_without_gateway_bearer() {
        let settings = test_settings(None);
        let files = FilePlane::new("https://gitea.example.test", Duration::from_mins(1))
            .expect("file plane");
        let authorized = files
            .authorize_upload(gitea_mcp::files::AuthorizeUploadParams::default())
            .expect("authorization");
        let id = authorized.upload.url.rsplit('/').next().expect("upload id");
        let credential = &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER];
        let request = Request::put(format!("/files/upload/{id}"))
            .header(TRANSFER_CREDENTIAL_HEADER, credential)
            .body(Body::from("fixture-value-never-production"))
            .expect("request");

        let response = test_app_with_files(&settings, Arc::clone(&files))
            .oneshot(request)
            .await
            .expect("upload response");

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let secret = files
            .take_secret(&authorized.file.uri)
            .expect("staged secret");
        assert_eq!(secret.as_str(), "fixture-value-never-production");
    }

    #[tokio::test]
    async fn upload_authentication_precedes_body_read_and_concurrency() {
        let settings = test_settings(None);
        let files = FilePlane::new("https://gitea.example.test", Duration::from_mins(1))
            .expect("file plane");
        let authorized = files
            .authorize_upload(gitea_mcp::files::AuthorizeUploadParams::default())
            .expect("authorization");
        let id = authorized.upload.url.rsplit('/').next().expect("upload id");
        let pending = futures_util::stream::pending::<Result<axum::body::Bytes, Infallible>>();
        let request = Request::put(format!("/files/upload/{id}"))
            .header(TRANSFER_CREDENTIAL_HEADER, "wrong")
            .body(Body::from_stream(pending))
            .expect("request");

        let response = tokio::time::timeout(
            Duration::from_millis(50),
            test_app_with_files(&settings, Arc::clone(&files)).oneshot(request),
        )
        .await
        .expect("bogus credential was rejected before reading its body")
        .expect("response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let credential = &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER];
        let retry = Request::put(format!("/files/upload/{id}"))
            .header(TRANSFER_CREDENTIAL_HEADER, credential)
            .body(Body::from("fixture-value-never-production"))
            .expect("request");
        let response = test_app_with_files(&settings, Arc::clone(&files))
            .oneshot(retry)
            .await
            .expect("upload response");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    struct PackageStagingFixture {
        directory: std::path::PathBuf,
        files: Arc<FilePlane>,
    }

    impl Drop for PackageStagingFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    impl PackageStagingFixture {
        fn new(label: &str, receive_timeout: Duration) -> Self {
            let directory = std::env::temp_dir().join(format!(
                "mcp-gitea-rs-server-test-{label}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&directory);
            let files = FilePlane::with_package_staging(
                "https://gitea.example.test",
                Duration::from_mins(1),
                gitea_mcp::DEFAULT_MAX_STORED_BYTES,
                Some(gitea_mcp::files::PackageStaging {
                    directory: directory.clone(),
                    max_file_bytes: 512 * 1024 * 1024,
                    max_pending: 4,
                    max_disk_bytes: 1024 * 1024 * 1024,
                    receive_timeout,
                    send_timeout: Duration::from_mins(1),
                }),
            )
            .expect("file plane");
            Self { directory, files }
        }

        /// Entries deleted while they are being listed are skipped.
        fn staged(&self) -> Vec<std::fs::Metadata> {
            std::fs::read_dir(&self.directory)
                .unwrap()
                .filter_map(|entry| entry.ok()?.metadata().ok())
                .collect()
        }

        /// Deletion runs on a blocking thread, so wait for it to finish.
        async fn staged_after_cleanup(&self) -> usize {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !self.staged().is_empty() && std::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            self.staged().len()
        }

        fn authorize(
            &self,
            size: u64,
            digest: [u8; 32],
        ) -> gitea_mcp::files::AuthorizeUploadResult {
            use base64::Engine as _;
            self.files
                .authorize_upload(gitea_mcp::files::AuthorizeUploadParams {
                    size: Some(size),
                    digest: Some(gitea_mcp::files::FileDigest {
                        algorithm: "sha-256".to_owned(),
                        value: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest),
                    }),
                    ..gitea_mcp::files::AuthorizeUploadParams::default()
                })
                .expect("authorization")
        }
    }

    const PACKAGE_CHUNK: usize = 64 * 1024;

    fn package_chunk(index: usize) -> Bytes {
        #[allow(clippy::cast_possible_truncation)]
        Bytes::from(vec![(index % 241) as u8; PACKAGE_CHUNK])
    }

    /// A body produced one chunk at a time, so the test never holds the file.
    fn package_body(chunks: usize) -> Body {
        Body::from_stream(futures_util::stream::iter(
            (0..chunks).map(|index| Ok::<_, Infallible>(package_chunk(index))),
        ))
    }

    fn package_digest(chunks: usize) -> [u8; 32] {
        use sha2::Digest as _;
        let mut hasher = sha2::Sha256::new();
        for index in 0..chunks {
            hasher.update(package_chunk(index));
        }
        hasher.finalize().into()
    }

    fn package_request(
        authorized: &gitea_mcp::files::AuthorizeUploadResult,
        length: Option<u64>,
        body: Body,
    ) -> Request<Body> {
        let id = authorized.upload.url.rsplit('/').next().expect("upload id");
        let mut request = Request::put(format!("/files/upload/{id}"))
            .header(
                TRANSFER_CREDENTIAL_HEADER,
                &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER],
            )
            // The gateway sends the file's own media type.
            .header("content-type", "application/x-safetensors");
        if let Some(length) = length {
            request = request.header("content-length", length);
        }
        request.body(body).expect("request")
    }

    #[tokio::test]
    async fn a_large_package_upload_streams_to_the_staging_directory() {
        // 96 MiB arrives in 64 KiB chunks and is staged on disk rather than in
        // memory. The ordinary upload deadline is one millisecond here, so
        // only the package receive limit can admit a body this long.
        const CHUNKS: usize = 1536;
        let mut settings = test_settings(None);
        settings.timeout = Duration::from_millis(1);
        let fixture = PackageStagingFixture::new("large", Duration::from_mins(2));
        let size = (CHUNKS * PACKAGE_CHUNK) as u64;
        let authorized = fixture.authorize(size, package_digest(CHUNKS));
        assert!(
            authorized
                .file
                .uri
                .starts_with(gitea_mcp::files::PACKAGE_STAGED_PREFIX)
        );

        let response = test_app_with_files(&settings, Arc::clone(&fixture.files))
            .oneshot(package_request(
                &authorized,
                Some(size),
                package_body(CHUNKS),
            ))
            .await
            .expect("upload response");

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let staged = fixture.staged();
        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0].len(), size);
        let package = fixture
            .files
            .take_package(&authorized.file.uri)
            .await
            .expect("staged package");
        assert_eq!(package.sha256, package_digest(CHUNKS));
    }

    #[tokio::test]
    async fn a_package_upload_with_the_wrong_digest_or_length_is_not_staged() {
        let settings = test_settings(None);
        let fixture = PackageStagingFixture::new("mismatch", Duration::from_secs(30));
        let size = (4 * PACKAGE_CHUNK) as u64;
        let authorized = fixture.authorize(size, package_digest(3));
        let app = test_app_with_files(&settings, Arc::clone(&fixture.files));

        let wrong_length = app
            .clone()
            .oneshot(package_request(
                &authorized,
                Some(size + 1),
                package_body(4),
            ))
            .await
            .unwrap();
        assert_eq!(wrong_length.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let wrong_digest = app
            .clone()
            .oneshot(package_request(&authorized, Some(size), package_body(4)))
            .await
            .unwrap();
        assert_eq!(wrong_digest.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            fixture.staged_after_cleanup().await,
            0,
            "the partial file was deleted"
        );
        let replay = app
            .oneshot(package_request(&authorized, Some(size), package_body(4)))
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::FORBIDDEN, "the grant is spent");

        let short = fixture.authorize(size, package_digest(4));
        let response = test_app_with_files(&settings, Arc::clone(&fixture.files))
            .oneshot(package_request(&short, None, package_body(3)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(fixture.staged_after_cleanup().await, 0);
    }

    #[tokio::test]
    async fn a_stalled_package_upload_times_out_and_is_deleted() {
        let settings = test_settings(None);
        let fixture = PackageStagingFixture::new("stalled", Duration::from_millis(50));
        let size = (2 * PACKAGE_CHUNK) as u64;
        let authorized = fixture.authorize(size, package_digest(2));
        let stalled = futures_util::stream::iter([Ok::<_, Infallible>(package_chunk(0))])
            .chain(futures_util::stream::pending());
        let response = test_app_with_files(&settings, Arc::clone(&fixture.files))
            .oneshot(package_request(
                &authorized,
                Some(size),
                Body::from_stream(stalled),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(fixture.staged_after_cleanup().await, 0);
    }

    #[tokio::test]
    async fn without_a_staging_directory_large_uploads_are_refused() {
        let files = FilePlane::new("https://gitea.example.test", Duration::from_mins(1)).unwrap();
        let refused = files.authorize_upload(gitea_mcp::files::AuthorizeUploadParams {
            size: Some((MAX_SECRET_BYTES + 1) as u64),
            ..gitea_mcp::files::AuthorizeUploadParams::default()
        });
        assert!(matches!(refused, Err(FileError::PackagesDisabled)));
    }

    #[tokio::test]
    async fn authorized_upload_body_has_a_read_deadline() {
        let mut settings = test_settings(None);
        settings.timeout = Duration::from_millis(20);
        let files = FilePlane::new("https://gitea.example.test", Duration::from_mins(1))
            .expect("file plane");
        let authorized = files
            .authorize_upload(gitea_mcp::files::AuthorizeUploadParams::default())
            .expect("authorization");
        let id = authorized.upload.url.rsplit('/').next().expect("upload id");
        let credential = &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER];
        let pending = futures_util::stream::pending::<Result<axum::body::Bytes, Infallible>>();
        let request = Request::put(format!("/files/upload/{id}"))
            .header(TRANSFER_CREDENTIAL_HEADER, credential)
            .body(Body::from_stream(pending))
            .expect("request");

        let response = test_app_with_files(&settings, files)
            .oneshot(request)
            .await
            .expect("upload response");
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    }

    #[tokio::test]
    async fn mcp_rejects_requests_without_gateway_bearer() {
        assert_eq!(mcp_status(None, None).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn mcp_accepts_current_gateway_bearer() {
        assert_ne!(
            mcp_status(Some("0123456789abcdef0123456789abcdef"), None).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn mcp_accepts_previous_gateway_bearer() {
        assert_ne!(
            mcp_status(
                Some("fedcba9876543210fedcba9876543210"),
                Some("fedcba9876543210fedcba9876543210"),
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn mcp_rejects_oversized_authenticated_request_before_parsing() {
        let settings = test_settings(None);
        let app = test_app(&settings);
        let response = app
            .oneshot(
                Request::post("/mcp")
                    .header("host", "localhost")
                    .header("authorization", "Bearer 0123456789abcdef0123456789abcdef")
                    .header("accept", "application/json, text/event-stream")
                    .header("content-type", "application/json")
                    .body(Body::from(vec![b'x'; settings.max_request_bytes + 1]))
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn mcp_accepts_requests_up_to_the_configured_limit() {
        // Larger than the MCP transport's built-in default, so only the
        // configured limit can admit it.
        const BODY_BYTES: usize = 5 * 1024 * 1024;
        let mut settings = test_settings(None);
        settings.max_request_bytes = 6 * 1024 * 1024;
        let app = test_app(&settings);
        let mut body = serde_json::to_vec(&serde_json::json!({"jsonrpc":"2.0", "id":1, "method":"initialize", "params":{"protocolVersion":"2025-11-25", "capabilities":{}, "clientInfo":{"name":"runtime-test", "version":"1"}}})).unwrap();
        body.resize(BODY_BYTES, b' ');
        let mut request = rpc_request(&serde_json::json!({}), None);
        *request.body_mut() = Body::from(body);
        let response = app.oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
    }

    const SUPPORTED_VERSIONS: [&str; 5] = [
        "2024-11-05",
        "2025-03-26",
        "2025-06-18",
        "2025-11-25",
        "2026-07-28",
    ];

    /// A sessionless request that must be refused: the case, the request
    /// body, header changes (`None` removes a header), and the expected HTTP
    /// status and JSON-RPC error code.
    type RefusalCase = (
        &'static str,
        serde_json::Value,
        &'static [(&'static str, Option<&'static str>)],
        StatusCode,
        i64,
    );

    /// Sessionless requests that break the 2026-07-28 rules, built from a
    /// valid `tools/call` request.
    fn refusal_cases(call: &serde_json::Value) -> Vec<RefusalCase> {
        let mut without_capabilities = sessionless_body(call);
        without_capabilities["params"]["_meta"]
            .as_object_mut()
            .unwrap()
            .remove("io.modelcontextprotocol/clientCapabilities");
        let mut without_version = sessionless_body(call);
        without_version["params"]["_meta"]
            .as_object_mut()
            .unwrap()
            .remove("io.modelcontextprotocol/protocolVersion");
        let mut unsupported = sessionless_body(call);
        unsupported["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] =
            "2099-01-01".into();
        let unknown_tool = serde_json::json!({"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"no_such_tool", "arguments":{}}});
        let ping = serde_json::json!({"jsonrpc":"2.0", "id":1, "method":"ping", "params":{}});
        vec![
            (
                "Mcp-Name differs from the tool",
                sessionless_body(call),
                &[("mcp-name", Some("api_admin"))],
                StatusCode::BAD_REQUEST,
                -32020,
            ),
            (
                "Mcp-Name missing",
                sessionless_body(call),
                &[("mcp-name", None)],
                StatusCode::BAD_REQUEST,
                -32020,
            ),
            (
                "Mcp-Method differs from the method",
                sessionless_body(call),
                &[("mcp-method", Some("tools/list"))],
                StatusCode::BAD_REQUEST,
                -32020,
            ),
            (
                "Mcp-Method missing",
                sessionless_body(call),
                &[("mcp-method", None)],
                StatusCode::BAD_REQUEST,
                -32020,
            ),
            (
                "protocol version header differs from the metadata",
                sessionless_body(call),
                &[("mcp-protocol-version", Some("2025-11-25"))],
                StatusCode::BAD_REQUEST,
                -32020,
            ),
            (
                "protocol version header missing",
                sessionless_body(call),
                &[("mcp-protocol-version", None)],
                StatusCode::BAD_REQUEST,
                -32020,
            ),
            (
                "protocol version missing from the metadata",
                without_version,
                &[],
                StatusCode::BAD_REQUEST,
                -32602,
            ),
            (
                "client capabilities missing",
                without_capabilities,
                &[],
                StatusCode::BAD_REQUEST,
                -32602,
            ),
            (
                "unsupported revision",
                unsupported,
                &[("mcp-protocol-version", Some("2099-01-01"))],
                StatusCode::BAD_REQUEST,
                -32022,
            ),
            // An unknown tool is an ordinary error, not a missing method.
            (
                "unknown tool",
                sessionless_body(&unknown_tool),
                &[],
                StatusCode::OK,
                -32602,
            ),
            (
                "method removed in 2026-07-28",
                sessionless_body(&ping),
                &[],
                StatusCode::NOT_FOUND,
                -32601,
            ),
        ]
    }

    #[tokio::test]
    async fn handshake_and_sessionless_protocol_versions_share_one_endpoint() {
        let settings = test_settings(None);
        let app = test_app(&settings);
        for version in &SUPPORTED_VERSIONS[..4] {
            let initialize = serde_json::json!({"jsonrpc":"2.0", "id":1, "method":"initialize", "params":{"protocolVersion":version, "capabilities":{}, "clientInfo":{"name":"runtime-test", "version":"1"}}});
            // Clients send no protocol version header with `initialize`.
            let mut request = rpc_request(&initialize, None);
            request.headers_mut().remove("mcp-protocol-version");
            let response = app.clone().oneshot(request).await.unwrap();
            assert!(response.headers().contains_key("mcp-session-id"));
            assert_eq!(
                rpc_json(response).await["result"]["protocolVersion"],
                *version
            );
        }

        let discover =
            serde_json::json!({"jsonrpc":"2.0", "id":1, "method":"server/discover", "params":{}});
        let response = app
            .clone()
            .oneshot(sessionless_request(&discover))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key("mcp-session-id"));
        let discovered = rpc_json(response).await["result"].clone();
        assert_eq!(
            discovered["supportedVersions"],
            serde_json::json!(SUPPORTED_VERSIONS)
        );
        let capabilities = discovered["capabilities"].as_object().unwrap();
        assert!(capabilities.contains_key("tools") && capabilities.contains_key("resources"));
        assert!(!capabilities.contains_key("logging"), "{discovered}");

        // List results carry the cache hints the revision requires, and only
        // on the sessionless path.
        let list = serde_json::json!({"jsonrpc":"2.0", "id":2, "method":"tools/list", "params":{}});
        let response = app
            .clone()
            .oneshot(sessionless_request(&list))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let listed = rpc_json(response).await["result"].clone();
        assert_eq!(listed["ttlMs"], 0);
        assert_eq!(listed["cacheScope"], "private");
        assert!(listed["tools"].as_array().unwrap().len() > 1);
        let session = initialize_session(&app).await;
        let response = app
            .oneshot(rpc_request(&list, Some(&session)))
            .await
            .unwrap();
        let listed = rpc_json(response).await["result"].clone();
        assert!(listed.get("ttlMs").is_none() && listed["tools"].is_array());
    }

    #[tokio::test]
    async fn sessionless_requests_are_refused_as_the_revision_requires() {
        let settings = test_settings(None);
        let app = test_app(&settings);
        let call = serde_json::json!({"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"catalog_search", "arguments":{"query":"repository"}}});
        let response = app
            .clone()
            .oneshot(sessionless_request(&call))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(rpc_json(response).await["result"]["isError"], false);

        for (case, body, changes, status, code) in refusal_cases(&call) {
            let mut request = sessionless_request_from_body(&body);
            for (name, value) in changes {
                match value {
                    Some(value) => request.headers_mut().insert(*name, value.parse().unwrap()),
                    None => request.headers_mut().remove(*name),
                };
            }
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), status, "{case}");
            let reply = rpc_json(response).await;
            assert_eq!(reply["error"]["code"], code, "{case}: {reply}");
            if code == -32022 {
                assert_eq!(
                    reply["error"]["data"]["supported"],
                    serde_json::json!(SUPPORTED_VERSIONS)
                );
            }
        }
    }

    #[tokio::test]
    async fn requests_without_any_protocol_version_need_a_session() {
        // With no version in the header or the body, a request is taken to
        // be from a handshake client and needs a session.
        let settings = test_settings(None);
        let app = test_app(&settings);
        let call = serde_json::json!({"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"catalog_search", "arguments":{"query":"repository"}}});
        let mut request = rpc_request(&call, None);
        request.headers_mut().remove("mcp-protocol-version");
        let response = app.oneshot(request).await.unwrap();
        assert!(response.status().is_client_error());
        assert!(!response.headers().contains_key("mcp-session-id"));
    }

    #[tokio::test]
    async fn rejected_arguments_are_a_tool_result_and_unknown_tools_a_protocol_error() {
        let settings = test_settings(None);
        let app = test_app(&settings);
        let session = initialize_session(&app).await;

        let rejected = serde_json::json!({"jsonrpc":"2.0", "id":2, "method":"tools/call",
            "params":{"name":"server_version", "arguments":{"unexpected":true}}});
        let response = app
            .clone()
            .oneshot(rpc_request(&rejected, Some(&session)))
            .await
            .unwrap();
        let body = rpc_json(response).await;
        assert!(body.get("error").is_none(), "{body}");
        assert_eq!(body["result"]["isError"], true, "{body}");
        assert!(body["result"].get("structuredContent").is_none(), "{body}");
        assert_eq!(
            body["result"]["content"][0]["text"],
            "server_version does not accept arguments; received `unexpected`"
        );

        let unknown = serde_json::json!({"jsonrpc":"2.0", "id":3, "method":"tools/call",
            "params":{"name":"no.such.tool", "arguments":{}}});
        let response = app
            .clone()
            .oneshot(rpc_request(&unknown, Some(&session)))
            .await
            .unwrap();
        let body = rpc_json(response).await;
        assert!(body.get("result").is_none(), "{body}");
        assert_eq!(body["error"]["code"], -32602, "{body}");

        // Arguments that are not an object do not match the MCP call shape. The
        // MCP library chooses the error code; the contract is only that this is
        // a protocol error, not a tool result.
        let malformed = serde_json::json!({"jsonrpc":"2.0", "id":4, "method":"tools/call",
            "params":{"name":"server_version", "arguments":"not-an-object"}});
        let response = app
            .clone()
            .oneshot(rpc_request(&malformed, Some(&session)))
            .await
            .unwrap();
        let body = rpc_json(response).await;
        assert!(body.get("result").is_none(), "{body}");
        assert!(body["error"]["code"].is_i64(), "{body}");
    }

    #[tokio::test]
    async fn mcp_authenticates_before_buffering_request_body() {
        let settings = test_settings(None);
        let app = test_app(&settings);
        let response = app
            .oneshot(
                Request::post("/mcp")
                    .header("host", "localhost")
                    .header("accept", "application/json, text/event-stream")
                    .header("content-type", "application/json")
                    .body(Body::from(vec![b'x'; settings.max_request_bytes + 1]))
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    struct ConcurrencyProbe {
        entered: AtomicUsize,
        entered_notify: Notify,
        release: Semaphore,
    }

    #[tokio::test]
    async fn an_approval_token_does_not_count_against_the_request_limit() {
        let settings = test_settings(None);
        let app = apply_ingress_controls(
            Router::new().route("/mcp", post(|| async { StatusCode::OK })),
            &settings,
        );
        let token = "0123456789012345678901234567890123456789012";
        for (name, expected) in [
            ("approval_token", StatusCode::OK),
            (r"approval\u005ftoken", StatusCode::OK),
            ("mentions approval_token", StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            let call = |padding: &str| {
                format!(r#"{{"params":{{"arguments":{{"{name}":"{token}","text":"{padding}"}}}}}}"#)
            };
            let padding = settings.max_request_bytes + 100 - call("").len();
            let mut request = authenticated_request();
            *request.body_mut() = Body::from(call(&"x".repeat(padding)));
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected);
        }
    }

    async fn blocking_handler(State(probe): State<Arc<ConcurrencyProbe>>) -> StatusCode {
        probe.entered.fetch_add(1, Ordering::SeqCst);
        probe.entered_notify.notify_one();
        probe.release.acquire().await.expect("probe open").forget();
        StatusCode::OK
    }

    #[tokio::test]
    async fn a_request_above_the_concurrency_limit_waits() {
        let probe = Arc::new(ConcurrencyProbe {
            entered: AtomicUsize::new(0),
            entered_notify: Notify::new(),
            release: Semaphore::new(0),
        });
        let settings = test_settings(None);
        let app = apply_ingress_controls(
            Router::new()
                .route("/mcp", post(blocking_handler))
                .with_state(probe.clone()),
            &settings,
        );

        let first = tokio::spawn(app.clone().oneshot(authenticated_request()));
        while probe.entered.load(Ordering::SeqCst) < 1 {
            probe.entered_notify.notified().await;
        }
        let second = tokio::spawn(app.oneshot(authenticated_request()));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!second.is_finished());
        assert_eq!(probe.entered.load(Ordering::SeqCst), 1);
        probe.release.add_permits(1);
        assert_eq!(
            first
                .await
                .expect("first task")
                .expect("first response")
                .status(),
            StatusCode::OK
        );
        probe.release.add_permits(1);
        assert_eq!(
            second
                .await
                .expect("second task")
                .expect("second response")
                .status(),
            StatusCode::OK
        );
        assert_eq!(probe.entered.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn origin_policy_applies_to_every_mcp_method_before_body_read() {
        let mut settings = test_settings(None);
        settings.allowed_origins = vec!["https://client.example.test".to_string()];
        let app = apply_ingress_controls(
            Router::new().route("/mcp", axum::routing::any(|| async { StatusCode::OK })),
            &settings,
        );
        for method in ["POST", "GET", "DELETE"] {
            for (origin, expected) in [
                (None, StatusCode::OK),
                (Some("https://client.example.test"), StatusCode::OK),
                (Some("https://other.example.test"), StatusCode::FORBIDDEN),
                (Some("null"), StatusCode::FORBIDDEN),
                (Some("malformed"), StatusCode::FORBIDDEN),
                (
                    Some("https://client.example.test/path"),
                    StatusCode::FORBIDDEN,
                ),
            ] {
                let mut request = Request::builder()
                    .method(method)
                    .uri("/mcp")
                    .header("authorization", "Bearer 0123456789abcdef0123456789abcdef");
                if let Some(origin) = origin {
                    request = request.header("origin", origin);
                }
                let response = app
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected);
            }
        }
        for origins in [
            vec!["https://client.example.test", "https://other.example.test"],
            vec!["https://client.example.test", "https://client.example.test"],
        ] {
            let mut request = authenticated_request();
            for origin in origins {
                request
                    .headers_mut()
                    .append("origin", origin.parse().unwrap());
            }
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                StatusCode::FORBIDDEN
            );
        }
        let app = apply_ingress_controls(
            Router::new().route("/mcp", post(|| async { StatusCode::OK })),
            &test_settings(None),
        );
        let mut request = authenticated_request();
        request
            .headers_mut()
            .insert("origin", "https://client.example.test".parse().unwrap());
        assert_eq!(
            app.oneshot(request).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn stalled_body_releases_admission_on_deadline_and_cancellation() {
        let mut settings = test_settings(None);
        settings.body_timeout = Duration::from_millis(30);
        let app = apply_ingress_controls(
            Router::new().route("/mcp", post(|| async { StatusCode::OK })),
            &settings,
        );
        let entered = Arc::new(Notify::new());
        let pending_request = |entered: Arc<Notify>| {
            let mut request = authenticated_request();
            *request.body_mut() = Body::from_stream(futures_util::stream::poll_fn(move |_| {
                entered.notify_one();
                std::task::Poll::Pending::<Option<Result<Bytes, Infallible>>>
            }));
            request
        };
        let first = tokio::spawn(app.clone().oneshot(pending_request(Arc::clone(&entered))));
        entered.notified().await;
        let waiting = tokio::spawn(app.clone().oneshot(authenticated_request()));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), first)
                .await
                .expect("body read deadline")
                .unwrap()
                .unwrap()
                .status(),
            StatusCode::REQUEST_TIMEOUT
        );
        assert_eq!(waiting.await.unwrap().unwrap().status(), StatusCode::OK);
        let abandoned = tokio::spawn(app.clone().oneshot(pending_request(Arc::clone(&entered))));
        entered.notified().await;
        abandoned.abort();
        assert!(abandoned.await.unwrap_err().is_cancelled());
        assert_eq!(
            app.oneshot(authenticated_request()).await.unwrap().status(),
            StatusCode::OK
        );
    }

    fn rpc_request(value: &serde_json::Value, session: Option<&str>) -> Request<Body> {
        let mut request = authenticated_request();
        for (name, value) in [
            ("content-type", "application/json"),
            ("accept", "application/json, text/event-stream"),
            ("mcp-protocol-version", "2025-11-25"),
        ] {
            request.headers_mut().insert(name, value.parse().unwrap());
        }
        if let Some(session) = session {
            request
                .headers_mut()
                .insert("mcp-session-id", session.parse().unwrap());
        }
        *request.body_mut() = Body::from(serde_json::to_vec(value).unwrap());
        request
    }

    /// `value` with the protocol 2026-07-28 metadata added to its params.
    fn sessionless_body(value: &serde_json::Value) -> serde_json::Value {
        let mut value = value.clone();
        value["params"]["_meta"] = serde_json::json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        });
        value
    }

    /// A protocol 2026-07-28 request for `value`: no session, the protocol
    /// metadata in `_meta`, and the standard routing headers.
    fn sessionless_request(value: &serde_json::Value) -> Request<Body> {
        sessionless_request_from_body(&sessionless_body(value))
    }

    fn sessionless_request_from_body(value: &serde_json::Value) -> Request<Body> {
        let mut request = rpc_request(value, None);
        request
            .headers_mut()
            .insert("mcp-protocol-version", "2026-07-28".parse().unwrap());
        let method = value["method"].as_str().unwrap();
        request
            .headers_mut()
            .insert("mcp-method", method.parse().unwrap());
        let name = match method {
            "tools/call" => value["params"]["name"].as_str(),
            "resources/read" => value["params"]["uri"].as_str(),
            _ => None,
        };
        if let Some(name) = name {
            request
                .headers_mut()
                .insert("mcp-name", name.parse().unwrap());
        }
        request
    }

    async fn rpc_json(response: Response) -> serde_json::Value {
        let body = tokio::time::timeout(
            Duration::from_secs(5),
            to_bytes(response.into_body(), 256 * 1024),
        )
        .await
        .expect("bounded MCP response")
        .unwrap();
        if let Ok(value) = serde_json::from_slice(&body) {
            return value;
        }
        std::str::from_utf8(&body)
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .find_map(|line| serde_json::from_str(line).ok())
            .expect("SSE response")
    }

    async fn initialize_session(app: &Router) -> String {
        let response = app.clone().oneshot(rpc_request(&serde_json::json!({"jsonrpc":"2.0", "id":1, "method":"initialize", "params":{"protocolVersion":"2025-11-25", "capabilities":{}, "clientInfo":{"name":"runtime-test", "version":"1"}}}), None)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let session = response.headers()["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_owned();
        let _ = rpc_json(response).await;
        let response = app
            .clone()
            .oneshot(rpc_request(
                &serde_json::json!({"jsonrpc":"2.0", "method":"notifications/initialized"}),
                Some(&session),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        session
    }

    #[tokio::test]
    async fn a_call_above_the_limit_waits_and_a_cancelled_one_is_never_sent() {
        let probe = Arc::new(ConcurrencyProbe {
            entered: AtomicUsize::new(0),
            entered_notify: Notify::new(),
            release: Semaphore::new(0),
        });
        let upstream = Router::new()
            .route(
                "/api/v1/version",
                get(|State(probe): State<Arc<ConcurrencyProbe>>| async move {
                    blocking_handler(State(probe)).await;
                    Json(serde_json::json!({"version":"28.5.0"}))
                }),
            )
            .with_state(Arc::clone(&probe));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut settings = test_settings(None);
        settings.upstream_url = format!("http://{}", listener.local_addr().unwrap());
        let upstream_task = tokio::spawn(async move {
            axum::serve(listener, upstream).await.unwrap();
        });
        let app = test_app(&settings);
        let session = initialize_session(&app).await;
        let other = initialize_session(&app).await;
        let version = serde_json::json!({"jsonrpc":"2.0", "id":2, "method":"tools/call", "params":{"name":"server_version", "arguments":{}}});
        let first = app
            .clone()
            .oneshot(rpc_request(&version, Some(&session)))
            .await
            .unwrap();
        // The HTTP response is already available, while the tool is still active.
        tokio::time::timeout(Duration::from_secs(2), probe.entered_notify.notified())
            .await
            .expect("upstream work started");
        let mut cancelled = version.clone();
        cancelled["id"] = serde_json::json!(10);
        let cancelled = app
            .clone()
            .oneshot(rpc_request(&cancelled, Some(&session)))
            .await
            .unwrap();
        let waiting = app
            .clone()
            .oneshot(rpc_request(&version, Some(&other)))
            .await
            .unwrap();
        app.clone().oneshot(rpc_request(&serde_json::json!({"jsonrpc":"2.0", "method":"notifications/cancelled", "params":{"requestId":10}}), Some(&session))).await.unwrap();
        drop(cancelled);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(probe.entered.load(Ordering::SeqCst), 1);
        probe.release.add_permits(2);
        assert!(rpc_json(first).await.get("result").is_some());
        assert!(rpc_json(waiting).await.get("result").is_some());
        // The cancelled call would have been next in line.
        assert_eq!(probe.entered.load(Ordering::SeqCst), 2);
        upstream_task.abort();
    }

    #[tokio::test]
    async fn authentication_and_origin_refusals_never_poll_the_body() {
        let app = test_app(&test_settings(None));
        for authenticated in [false, true] {
            let mut request = authenticated_request();
            if !authenticated {
                request.headers_mut().remove("authorization");
            }
            request.headers_mut().insert(
                "origin",
                axum::http::HeaderValue::from_bytes(b"\xff").unwrap(),
            );
            *request.body_mut() =
                Body::from_stream(futures_util::stream::pending::<Result<Bytes, Infallible>>());
            let response =
                tokio::time::timeout(Duration::from_millis(50), app.clone().oneshot(request))
                    .await
                    .expect("refused before buffering")
                    .unwrap();
            assert_eq!(
                response.status(),
                if authenticated {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::UNAUTHORIZED
                }
            );
        }
    }
}
