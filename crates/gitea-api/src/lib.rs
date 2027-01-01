use std::{fmt, time::Duration};

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

pub mod catalog;
mod execute;
mod packages;
mod pagination;
mod token;

pub use execute::{OperationResponse, validate_path_segment};
pub use packages::{GenericPackageFile, MAX_PACKAGE_PART_CHARACTERS};
pub use pagination::Pagination;
pub use token::{
    AccessTokenCreated, AccessTokenMetadata, AccessTokenPage, AccessTokenSelector,
    CreateAccessToken, MAX_TOKEN_RESULTS, TargetAccount, TokenLifecycleClient,
    validate_create_access_token, validate_selector, validate_target_username,
};

const API_PREFIX: &str = "api/v1/";
/// Default of [`GiteaClient::with_max_response_bytes`].
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Read the body of a response that is not the expected success, and log it.
/// A body that was not read to its end is followed by a note saying why.
///
/// At most `limit` bytes are read, because the process holds the body in memory.
pub(crate) async fn read_error_message(mut response: reqwest::Response, limit: usize) -> String {
    let status = response.status().as_u16();
    let path = response.url().path().to_owned();
    let mut body = Vec::new();
    let mut interrupted = String::new();
    while body.len() <= limit {
        match response.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(error) => {
                interrupted = format!(" (reading the response failed: {})", with_causes(&error));
                break;
            }
        }
    }
    if body.len() > limit {
        body.truncate(limit);
        interrupted = format!(" (the response is longer than the {limit} bytes read)");
    }
    let reply = if body.is_empty() {
        format!("the response has no body{interrupted}")
    } else {
        format!("{}{interrupted}", String::from_utf8_lossy(&body))
    };
    tracing::warn!(target: "gitea_server::diagnostics", status, path, reply, "Gitea did not answer with the expected success");
    reply
}

/// Read a successful response's body of at most `limit` bytes.
pub(crate) async fn read_body(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, ApiError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(ApiError::ResponseTooLarge(limit));
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if body.len().saturating_add(chunk.len()) > limit => {
                return Err(ApiError::ResponseTooLarge(limit));
            }
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            Ok(None) => return Ok(body),
            Err(error) => return Err(ApiError::unusable(with_causes(&error), &body)),
        }
    }
}

/// An error followed by everything that caused it.
fn with_causes(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text = format!("{text}: {cause}");
        source = cause.source();
    }
    text
}

#[derive(Clone)]
pub struct GiteaClient {
    base_url: Url,
    http: reqwest::Client,
    max_response_bytes: usize,
}

impl fmt::Debug for GiteaClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GiteaClient")
            .field("base_url", &self.base_url)
            .field("http", &"[configured]")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GiteaVersion {
    pub version: String,
}

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("invalid Gitea base URL: {0}")]
    InvalidBaseUrl(String),
    #[error("invalid service token: {0}")]
    InvalidToken(#[source] reqwest::header::InvalidHeaderValue),
    #[error("invalid token-lifecycle credentials: {0}")]
    InvalidTokenCredentials(String),
    #[error("invalid access-token input: {0}")]
    InvalidAccessTokenInput(String),
    #[error("failed to build HTTP client: {}", with_causes(.0))]
    ClientBuild(#[source] reqwest::Error),
    #[error("Gitea request failed: {}", with_causes(.0))]
    Transport(#[source] reqwest::Error),
    #[error("Gitea returned HTTP {status}: {message}")]
    Upstream { status: u16, message: String },
    #[error("Gitea's response could not be used: {cause}; the response was: {reply}")]
    UnusableResponse { cause: String, reply: String },
    #[error("Gitea's response is larger than the limit of {0} bytes")]
    ResponseTooLarge(usize),
    #[error(
        "Gitea returned the same entries for page {repeated} as for page {first}, so the list could not be read completely"
    )]
    RepeatedPage { first: usize, repeated: usize },
    #[error("generated Gitea operation is invalid: {0}")]
    InvalidOperation(String),
    #[error("Gitea operation is not available through this authentication lane")]
    UnsupportedOperation,
    #[error("Gitea operation arguments are invalid at {0}")]
    InvalidArguments(String),
    #[error("Gitea operation contains an invalid header: {0}")]
    InvalidHeader(String),
    #[error("Gitea upload is invalid: {0}")]
    InvalidUpload(String),
    #[error(
        "Gitea completed the operation with HTTP {status}, but its response could not be delivered: {source}"
    )]
    ResponseNotDelivered {
        status: u16,
        #[source]
        source: Box<ApiError>,
    },
}

/// What is known about the upstream call when it could not be completed.
///
/// A failed call is not one fact but two: what went wrong, and whether the
/// operation happened anyway. The second is what decides whether retrying is
/// safe, and for a mutation it is the only part that matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallOutcome {
    /// The request was never transmitted. Nothing happened upstream and the
    /// call can be corrected and reissued.
    NotSent,
    /// The request went out and no status came back. Whether Gitea applied it
    /// cannot be determined from here, so reissuing it may repeat a side
    /// effect.
    Unknown,
    /// Gitea answered with this status, so the outcome is settled even though
    /// the response could not be delivered. Reissuing a mutation would perform
    /// it a second time.
    Completed { status: u16 },
}

impl ApiError {
    /// A success whose body could not be used, with the cause and the body.
    pub(crate) fn unusable(cause: impl fmt::Display, body: &[u8]) -> Self {
        Self::UnusableResponse {
            cause: cause.to_string(),
            reply: String::from_utf8_lossy(body).into_owned(),
        }
    }

    /// Whether this failure is a fault in the server's own configuration or
    /// generated catalog, which no change to the caller's request can fix.
    ///
    /// Every other failure either rejects something the caller supplied or
    /// happened while talking to Gitea, and the caller can act on it.
    #[must_use]
    pub const fn is_server_fault(&self) -> bool {
        match self {
            Self::InvalidBaseUrl(_)
            | Self::InvalidToken(_)
            | Self::InvalidTokenCredentials(_)
            | Self::ClientBuild(_)
            | Self::InvalidOperation(_)
            | Self::UnsupportedOperation => true,
            Self::InvalidAccessTokenInput(_)
            | Self::InvalidArguments(_)
            | Self::InvalidHeader(_)
            | Self::InvalidUpload(_)
            | Self::Transport(_)
            | Self::Upstream { .. }
            | Self::UnusableResponse { .. }
            | Self::ResponseTooLarge(_)
            | Self::RepeatedPage { .. }
            | Self::ResponseNotDelivered { .. } => false,
        }
    }

    /// Classify what is known about the upstream call this error ended.
    #[must_use]
    pub fn call_outcome(&self) -> CallOutcome {
        match self {
            // A status came back either way: refused outright, or answered and
            // then lost on the way to the caller.
            Self::Upstream { status, .. } | Self::ResponseNotDelivered { status, .. } => {
                CallOutcome::Completed { status: *status }
            }
            // Only a failure to establish the connection proves nothing was
            // delivered. Everything else — a timeout, a reset, a redirect loop,
            // a body error — can occur after the request was fully written, so
            // the operation may have run. The asymmetry is deliberate: claiming
            // `Unknown` for a call that never left wastes a caller's caution,
            // while claiming `NotSent` for one that ran invites a second
            // deletion. Note that a timeout reports `is_request`, which is why
            // that is not treated as proof of non-delivery.
            Self::Transport(error) => {
                if error.is_connect() {
                    CallOutcome::NotSent
                } else {
                    CallOutcome::Unknown
                }
            }
            // A response was involved, so something was sent. Reached only where
            // the status was not carried into the error; the generated lane
            // wraps these in `ResponseNotDelivered` and reports the status.
            Self::ResponseTooLarge(_)
            | Self::UnusableResponse { .. }
            | Self::RepeatedPage { .. } => CallOutcome::Unknown,
            // Configuration, validation, and construction failures all precede
            // the send.
            Self::InvalidBaseUrl(_)
            | Self::InvalidToken(_)
            | Self::InvalidTokenCredentials(_)
            | Self::InvalidAccessTokenInput(_)
            | Self::ClientBuild(_)
            | Self::InvalidOperation(_)
            | Self::UnsupportedOperation
            | Self::InvalidArguments(_)
            | Self::InvalidHeader(_)
            | Self::InvalidUpload(_) => CallOutcome::NotSent,
        }
    }

    /// Record that Gitea answered with `status` before this failure.
    ///
    /// Applied to every failure raised after a status has arrived, whatever its
    /// kind. The outcome of a call is a property of how far it got, not of what
    /// went wrong afterwards: a malformed response-header declaration in the
    /// generated catalog is a defect in this repository, but the deletion it
    /// interrupted still happened. Exempting a class of error here would report
    /// a completed mutation as never sent, which is the failure this
    /// classification exists to prevent.
    ///
    /// What the error *says* is preserved as the source, so the diagnosis is not
    /// traded away for the outcome.
    /// Public because a caller can also learn something only after the status
    /// has arrived — a workflow whose own bound is exceeded by a page Gitea
    /// returned successfully still needs that call recorded as delivered.
    #[must_use]
    pub fn delivered_with(self, status: u16) -> Self {
        match self {
            // Already carries a status; re-wrapping would bury the first one.
            already @ Self::ResponseNotDelivered { .. } => already,
            error => Self::ResponseNotDelivered {
                status,
                source: Box::new(error),
            },
        }
    }
}

impl GiteaClient {
    /// Construct a bounded client for one Gitea instance.
    ///
    /// # Errors
    ///
    /// Returns an error when the base URL, token header, or HTTP client
    /// configuration is invalid.
    pub fn new(base_url: &str, service_token: &str, timeout: Duration) -> Result<Self, ApiError> {
        let base_url = normalize_base_url(base_url)?;
        let mut headers = HeaderMap::new();
        if !service_token.is_empty() {
            let mut token = HeaderValue::from_str(&format!("token {service_token}"))
                .map_err(ApiError::InvalidToken)?;
            token.set_sensitive(true);
            headers.insert(AUTHORIZATION, token);
        }
        let http = reqwest::Client::builder()
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .map_err(ApiError::ClientBuild)?;
        Ok(Self {
            base_url,
            http,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        })
    }

    /// Set the largest successful response to read. Each running call can hold
    /// one in memory.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    #[must_use]
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Return the upstream Gitea version.
    ///
    /// # Errors
    ///
    /// Returns a normalized transport, status, or response-decoding error.
    pub async fn version(&self) -> Result<GiteaVersion, ApiError> {
        let url = self
            .base_url
            .join("version")
            .map_err(|error| ApiError::InvalidBaseUrl(error.to_string()))?;
        let response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(ApiError::Transport)?;
        let status = response.status();
        if !status.is_success() {
            return Err(ApiError::Upstream {
                status: status.as_u16(),
                message: read_error_message(response, self.max_response_bytes).await,
            });
        }
        // The status arrived, so everything below is a completed call. Left bare
        // these classify as `Unknown` and tell a caller no response came back,
        // which is plainly false once a 2xx has been read.
        let delivered = |error: ApiError| error.delivered_with(status.as_u16());
        let body = read_body(response, self.max_response_bytes)
            .await
            .map_err(delivered)?;
        serde_json::from_slice(&body).map_err(|error| delivered(ApiError::unusable(error, &body)))
    }
}

fn normalize_base_url(raw: &str) -> Result<Url, ApiError> {
    let mut url = Url::parse(raw).map_err(|error| ApiError::InvalidBaseUrl(error.to_string()))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(ApiError::InvalidBaseUrl(format!(
            "the scheme is {:?}, not http or https",
            url.scheme()
        )));
    }
    url.set_query(None);
    url.set_fragment(None);
    let path = url.path().trim_end_matches('/');
    url.set_path(&format!("{path}/{API_PREFIX}"));
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn normalizes_instance_url_to_api_root() {
        let client = GiteaClient::new("https://gitea.example.test/", "", Duration::from_secs(1))
            .expect("client");
        assert_eq!(
            client.base_url().as_str(),
            "https://gitea.example.test/api/v1/"
        );
    }

    #[test]
    fn rejects_non_http_base_url() {
        let error = GiteaClient::new("file:///tmp/gitea", "", Duration::from_secs(1))
            .expect_err("non-HTTP URL must fail");
        assert!(matches!(error, ApiError::InvalidBaseUrl(_)));
    }

    #[tokio::test]
    async fn a_version_body_that_cannot_be_decoded_is_not_an_unanswered_request() {
        // A 200 arrived, so the call is settled. Left bare these classified as
        // Unknown and told the caller no response came back.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("listener address");
        let upstream = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("request");
            let mut request = vec![0_u8; 8_192];
            let _length = socket.read(&mut request).await.expect("read request");
            let body = "not json at all";
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            socket
                .write_all(response.as_bytes())
                .await
                .expect("write response");
        });
        let client = GiteaClient::new(&format!("http://{address}"), "t", Duration::from_secs(1))
            .expect("client");

        let Err(error) = client.version().await else {
            panic!("an undecodable version body is an error")
        };
        assert_eq!(
            error.call_outcome(),
            CallOutcome::Completed { status: 200 },
            "the 200 was read before the body failed: {error:?}"
        );
        assert!(error.to_string().contains("not json at all"), "{error}");
        upstream.await.expect("upstream task");
    }

    #[test]
    fn client_diagnostics_never_render_the_service_token() {
        let client = GiteaClient::new(
            "https://gitea.example.test/",
            "visible-only-if-debug-is-unsafe",
            Duration::from_secs(1),
        )
        .expect("client");

        assert!(!format!("{client:?}").contains("visible-only-if-debug-is-unsafe"));
    }
}
