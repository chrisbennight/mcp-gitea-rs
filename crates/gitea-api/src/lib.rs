use std::{fmt, sync::Arc, time::Duration};

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

pub mod catalog;
mod execute;
mod packages;
mod pagination;
mod token;

pub use execute::{OperationResponse, is_sensitive_name, validate_path_segment};
pub use packages::{GenericPackageFile, MAX_PACKAGE_PART_CHARACTERS};
pub use pagination::Pagination;
pub use token::{
    AccessTokenCreated, AccessTokenMetadata, AccessTokenPage, AccessTokenSelector,
    CreateAccessToken, MAX_TOKEN_RESULTS, TargetAccount, TokenLifecycleClient,
    validate_create_access_token, validate_selector, validate_target_username,
};

const API_PREFIX: &str = "api/v1/";
const MAX_VERSION_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_VERSION_CHARACTERS: usize = 128;
pub(crate) const MAX_ERROR_RESPONSE_BYTES: usize = 64 * 1024;
/// Default of [`GiteaClient::with_max_response_bytes`].
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Shown in an error where the upstream quoted this server's own credential.
const OWN_CREDENTIAL: &str = "[this server's own credential]";

/// Read the reason out of a refusal and log it: the `message` of Gitea's JSON
/// error when that is all it says, or else the body as it is.
///
/// At most [`MAX_ERROR_RESPONSE_BYTES`] are read, because the process holds the
/// body in memory. A body that ends early is reported as far as it arrived.
///
/// Exact copies of `credentials`, which this server sent with the request, are
/// replaced by [`OWN_CREDENTIAL`]. The rest of the text stays as it is.
pub(crate) async fn read_error_message(
    mut response: reqwest::Response,
    credentials: &[&str],
) -> String {
    // Read far enough to recognize a credential that starts before the limit.
    let longest = credentials.iter().map(|value| value.len()).max();
    let read_limit = MAX_ERROR_RESPONSE_BYTES + longest.unwrap_or(0);
    let status = response.status().as_u16();
    let path = response.url().path().to_owned();
    let mut body = Vec::new();
    let mut interrupted = String::new();
    while body.len() < read_limit {
        match response.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(error) => {
                interrupted = format!(" (reading the response failed: {})", with_causes(&error));
                break;
            }
        }
    }
    body.truncate(read_limit);
    // Gitea's usual error is a `message` and the `url` of its API description.
    let mut message = serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&body)
        .ok()
        .filter(|error| error.keys().all(|key| key == "message" || key == "url"))
        .and_then(|error| error.get("message")?.as_str().map(str::to_owned))
        .unwrap_or_else(|| String::from_utf8_lossy(&body).into_owned());
    for credential in credentials.iter().filter(|value| !value.is_empty()) {
        message = message.replace(credential, OWN_CREDENTIAL);
    }
    let mut end = message.len().min(MAX_ERROR_RESPONSE_BYTES);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message.truncate(end);
    let message = if message.trim().is_empty() {
        format!("the response has no message{interrupted}")
    } else {
        format!("{message}{interrupted}")
    };
    tracing::warn!(target: "gitea_server::diagnostics", status, path, message, "Gitea refused a call");
    message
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
    /// Kept to recognize it in an upstream error.
    service_token: Arc<str>,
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
    InvalidBaseUrl(#[from] url::ParseError),
    #[error("invalid service token")]
    InvalidToken,
    #[error("invalid token-lifecycle credentials")]
    InvalidTokenCredentials,
    #[error("invalid access-token input: {0}")]
    InvalidAccessTokenInput(&'static str),
    #[error("failed to build HTTP client: {}", with_causes(.0))]
    ClientBuild(#[source] reqwest::Error),
    #[error("Gitea request failed: {}", with_causes(.0))]
    Transport(#[source] reqwest::Error),
    #[error("Gitea returned HTTP {status}: {message}")]
    Upstream { status: u16, message: String },
    #[error("Gitea returned an invalid response: {}", with_causes(.0))]
    InvalidResponse(#[source] reqwest::Error),
    #[error("Gitea returned invalid JSON: {0}")]
    InvalidJson(#[source] serde_json::Error),
    #[error("Gitea returned a {0} response header that is not text")]
    InvalidResponseHeader(String),
    #[error("Gitea's response is larger than the limit of {0} bytes")]
    ResponseTooLarge(usize),
    #[error("Gitea returned an invalid version")]
    InvalidVersion,
    #[error(
        "Gitea returned the same entries for page {repeated} as for page {first}, so the list could not be read completely"
    )]
    RepeatedPage { first: usize, repeated: usize },
    #[error("generated Gitea operation is invalid")]
    InvalidOperation,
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
    /// Whether this failure is a fault in the server's own configuration or
    /// generated catalog, which no change to the caller's request can fix.
    ///
    /// Every other failure either rejects something the caller supplied or
    /// happened while talking to Gitea, and the caller can act on it.
    #[must_use]
    pub const fn is_server_fault(&self) -> bool {
        match self {
            Self::InvalidBaseUrl(_)
            | Self::InvalidToken
            | Self::InvalidTokenCredentials
            | Self::ClientBuild(_)
            | Self::InvalidOperation
            | Self::UnsupportedOperation => true,
            Self::InvalidAccessTokenInput(_)
            | Self::InvalidArguments(_)
            | Self::InvalidHeader(_)
            | Self::InvalidUpload(_)
            | Self::Transport(_)
            | Self::Upstream { .. }
            | Self::InvalidResponse(_)
            | Self::InvalidJson(_)
            | Self::InvalidResponseHeader(_)
            | Self::ResponseTooLarge(_)
            | Self::InvalidVersion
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
            | Self::InvalidResponse(_)
            | Self::InvalidJson(_)
            | Self::InvalidResponseHeader(_)
            | Self::InvalidVersion
            | Self::RepeatedPage { .. } => CallOutcome::Unknown,
            // Configuration, validation, and construction failures all precede
            // the send.
            Self::InvalidBaseUrl(_)
            | Self::InvalidToken
            | Self::InvalidTokenCredentials
            | Self::InvalidAccessTokenInput(_)
            | Self::ClientBuild(_)
            | Self::InvalidOperation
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
                .map_err(|_| ApiError::InvalidToken)?;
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
            service_token: Arc::from(service_token),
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
        let url = self.base_url.join("version")?;
        let mut response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(ApiError::Transport)?;
        let status = response.status();
        if !status.is_success() {
            return Err(ApiError::Upstream {
                status: status.as_u16(),
                message: read_error_message(response, &[&self.service_token]).await,
            });
        }
        // The status arrived, so everything below is a completed call. Left bare
        // these classify as `Unknown` and tell a caller no response came back,
        // which is plainly false once a 2xx has been read.
        let delivered = |error: ApiError| error.delivered_with(status.as_u16());
        if response
            .content_length()
            .is_some_and(|length| length > MAX_VERSION_RESPONSE_BYTES as u64)
        {
            return Err(delivered(ApiError::ResponseTooLarge(
                MAX_VERSION_RESPONSE_BYTES,
            )));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| delivered(ApiError::InvalidResponse(error)))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_VERSION_RESPONSE_BYTES {
                return Err(delivered(ApiError::ResponseTooLarge(
                    MAX_VERSION_RESPONSE_BYTES,
                )));
            }
            body.extend_from_slice(&chunk);
        }
        let version: GiteaVersion = serde_json::from_slice(&body)
            .map_err(|error| delivered(ApiError::InvalidJson(error)))?;
        if version.version.is_empty() || version.version.chars().count() > MAX_VERSION_CHARACTERS {
            return Err(delivered(ApiError::InvalidVersion));
        }
        Ok(version)
    }
}

fn normalize_base_url(raw: &str) -> Result<Url, ApiError> {
    let mut url = Url::parse(raw)?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(ApiError::InvalidBaseUrl(
            url::ParseError::RelativeUrlWithoutBase,
        ));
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
