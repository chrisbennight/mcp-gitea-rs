use std::{env, fmt, net::IpAddr, path::PathBuf, time::Duration};

use thiserror::Error;

const DEFAULT_HOST: &str = "0.0.0.0";
const DEFAULT_PORT: u16 = 8000;
const DEFAULT_TIMEOUT_SECONDS: u64 = 30;
const MIN_TIMEOUT_SECONDS: u64 = 1;
const MAX_TIMEOUT_SECONDS: u64 = 300;
const DEFAULT_MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;
const MIN_MAX_REQUEST_BYTES: usize = 1024;
const MAX_MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 8;
const MAX_MAX_CONCURRENT_REQUESTS: usize = 64;
const MAX_ALLOWED_HOSTS: usize = 32;
const MAX_HOST_CHARACTERS: usize = 255;
/// Package files at most this size stay in memory like secrets, so a smaller
/// maximum would leave disk staging unused.
const MIN_PACKAGE_MAX_BYTES: u64 = 64 * 1024 + 1;
/// 2^53 - 1: the maximum appears in a published schema, and JSON clients
/// cannot read a larger integer exactly.
const MAX_PACKAGE_BYTES_SETTING: u64 = 9_007_199_254_740_991;
const DEFAULT_PACKAGE_MAX_PENDING: usize = 4;
const MAX_PACKAGE_MAX_PENDING: usize = 64;
const DEFAULT_PACKAGE_TIMEOUT_SECONDS: u64 = 1800;
const MAX_PACKAGE_TIMEOUT_SECONDS: u64 = 24 * 60 * 60;
const MIN_APPROVAL_PROXY_BEARER_BYTES: usize = 32;
const DEFAULT_APPROVAL_TRUSTED_PROXY_IPS: &str = "127.0.0.1,::1";
const DEFAULT_APPROVAL_PENDING_TTL_SECONDS: u64 = 900;
const DEFAULT_APPROVAL_ONCE_TTL_SECONDS: u64 = 300;
const MAX_APPROVAL_PENDING_TTL_SECONDS: u64 = 86_400;
const MAX_APPROVAL_ONCE_TTL_SECONDS: u64 = 3_600;
const MAX_APPROVAL_USER_BYTES: usize = 150;
const MAX_APPROVAL_LIST_ENTRIES: usize = 64;

#[derive(Clone)]
pub struct TokenCredentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for TokenCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TokenCredentials([REDACTED])")
    }
}

#[derive(Clone)]
pub struct Settings {
    pub upstream_url: String,
    pub service_token: String,
    pub token_credentials: Option<TokenCredentials>,
    pub gateway_bearer_current: String,
    pub gateway_bearer_previous: Option<String>,
    pub host: String,
    pub port: u16,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub timeout: Duration,
    pub body_timeout: Duration,
    pub max_request_bytes: usize,
    pub max_concurrent_requests: usize,
    pub file_public_origin: Option<String>,
    /// HTTPS origin for the links of `prepare_upload` and `prepare_download`.
    pub file_client_origin: Option<String>,
    pub package_uploads: PackageUploadSettings,
    pub identity: Option<crate::identity::IdentityVerifier>,
    pub authentik: Option<crate::identity::AuthentikVerifier>,
    /// Present only when human approval is enabled; gated calls are refused
    /// without it.
    pub approval: Option<ApprovalSettings>,
    pub log_level: String,
}

/// Operator settings for the human approval page behind the sign-in proxy.
#[derive(Clone)]
pub struct ApprovalSettings {
    /// Public approval origin, without path, query, or credentials.
    pub public_url: url::Url,
    /// Credential the sign-in proxy adds on approval routes; never an MCP
    /// credential.
    pub proxy_bearer: String,
    /// Exact socket peer addresses allowed to assert an approver's identity.
    pub trusted_proxy_ips: Vec<IpAddr>,
    pub approver_users: Vec<String>,
    pub denied_users: Vec<String>,
    pub pending_ttl: Duration,
    pub once_ttl: Duration,
}

impl fmt::Debug for ApprovalSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApprovalSettings")
            .field("public_url", &self.public_url.as_str())
            .field("proxy_bearer", &"[REDACTED]")
            .field("trusted_proxy_ips", &self.trusted_proxy_ips)
            .field("approver_users", &self.approver_users)
            .field("denied_users", &self.denied_users)
            .field("pending_ttl", &self.pending_ttl)
            .field("once_ttl", &self.once_ttl)
            .finish()
    }
}

impl fmt::Debug for Settings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Settings")
            .field("upstream_url", &self.upstream_url)
            .field("service_token", &"[REDACTED]")
            .field(
                "token_administration_configured",
                &self.token_credentials.is_some(),
            )
            .field("gateway_bearer_current", &"[REDACTED]")
            .field(
                "gateway_bearer_previous_configured",
                &self.gateway_bearer_previous.is_some(),
            )
            .field("host", &self.host)
            .field("identity_verification_configured", &self.identity.is_some())
            .field(
                "authentik_verification_configured",
                &self.authentik.is_some(),
            )
            .field("port", &self.port)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("allowed_origins", &self.allowed_origins)
            .field("timeout", &self.timeout)
            .field("body_timeout", &self.body_timeout)
            .field("max_request_bytes", &self.max_request_bytes)
            .field("max_concurrent_requests", &self.max_concurrent_requests)
            .field(
                "file_public_origin_configured",
                &self.file_public_origin.is_some(),
            )
            .field("file_client_origin", &self.file_client_origin)
            .field("package_uploads", &self.package_uploads)
            .field("approval", &self.approval)
            .field("log_level", &self.log_level)
            .finish()
    }
}

/// Limits for `package_upload`. Package uploads are off until a staging
/// directory is set.
#[derive(Debug, Clone)]
pub struct PackageUploadSettings {
    pub staging_dir: Option<PathBuf>,
    pub max_bytes: u64,
    pub max_pending: usize,
    pub max_disk_bytes: u64,
    pub receive_timeout: Duration,
    pub send_timeout: Duration,
}

impl Default for PackageUploadSettings {
    fn default() -> Self {
        let max_bytes = gitea_mcp::files::DEFAULT_PACKAGE_MAX_BYTES;
        Self {
            staging_dir: None,
            max_bytes,
            max_pending: DEFAULT_PACKAGE_MAX_PENDING,
            max_disk_bytes: default_disk_bytes(max_bytes),
            receive_timeout: Duration::from_secs(DEFAULT_PACKAGE_TIMEOUT_SECONDS),
            send_timeout: Duration::from_secs(DEFAULT_PACKAGE_TIMEOUT_SECONDS),
        }
    }
}

/// Twice the largest file, so one upload can arrive while another is sent,
/// within the range a published integer allows.
fn default_disk_bytes(max_bytes: u64) -> u64 {
    max_bytes.saturating_mul(2).min(MAX_PACKAGE_BYTES_SETTING)
}

impl PackageUploadSettings {
    /// The staging limits, or `None` when no staging directory is set.
    #[must_use]
    pub fn staging(&self) -> Option<gitea_mcp::files::PackageStaging> {
        self.staging_dir
            .clone()
            .map(|directory| gitea_mcp::files::PackageStaging {
                directory,
                max_file_bytes: self.max_bytes,
                max_pending: self.max_pending,
                max_disk_bytes: self.max_disk_bytes,
                receive_timeout: self.receive_timeout,
                send_timeout: self.send_timeout,
            })
    }

    fn from_env() -> Result<Self, SettingsError> {
        let staging_dir = optional("GITEA_MCP_PACKAGE_STAGING_DIR").map(PathBuf::from);
        if staging_dir.as_ref().is_some_and(|path| !path.is_absolute()) {
            return Err(SettingsError::Invalid {
                name: "GITEA_MCP_PACKAGE_STAGING_DIR",
                message: "must be an absolute path".to_string(),
            });
        }
        let max_bytes = parsed_or(
            "GITEA_MCP_PACKAGE_MAX_BYTES",
            gitea_mcp::files::DEFAULT_PACKAGE_MAX_BYTES,
        )?;
        let max_disk_bytes = parsed_or(
            "GITEA_MCP_PACKAGE_MAX_DISK_BYTES",
            default_disk_bytes(max_bytes),
        )?;
        let settings = Self {
            staging_dir,
            max_bytes,
            max_pending: parsed_or("GITEA_MCP_PACKAGE_MAX_PENDING", DEFAULT_PACKAGE_MAX_PENDING)?,
            max_disk_bytes,
            receive_timeout: Duration::from_secs(parsed_or(
                "GITEA_MCP_PACKAGE_RECEIVE_TIMEOUT_SECONDS",
                DEFAULT_PACKAGE_TIMEOUT_SECONDS,
            )?),
            send_timeout: Duration::from_secs(parsed_or(
                "GITEA_MCP_PACKAGE_SEND_TIMEOUT_SECONDS",
                DEFAULT_PACKAGE_TIMEOUT_SECONDS,
            )?),
        };
        settings.validate()?;
        Ok(settings)
    }

    fn validate(&self) -> Result<(), SettingsError> {
        if !(MIN_PACKAGE_MAX_BYTES..=MAX_PACKAGE_BYTES_SETTING).contains(&self.max_bytes) {
            return Err(SettingsError::Invalid {
                name: "GITEA_MCP_PACKAGE_MAX_BYTES",
                message: format!(
                    "must be between {MIN_PACKAGE_MAX_BYTES} and {MAX_PACKAGE_BYTES_SETTING}"
                ),
            });
        }
        if !(self.max_bytes..=MAX_PACKAGE_BYTES_SETTING).contains(&self.max_disk_bytes) {
            return Err(SettingsError::Invalid {
                name: "GITEA_MCP_PACKAGE_MAX_DISK_BYTES",
                message: format!(
                    "must be at least GITEA_MCP_PACKAGE_MAX_BYTES and at most \
                     {MAX_PACKAGE_BYTES_SETTING}"
                ),
            });
        }
        if !(1..=MAX_PACKAGE_MAX_PENDING).contains(&self.max_pending) {
            return Err(SettingsError::Invalid {
                name: "GITEA_MCP_PACKAGE_MAX_PENDING",
                message: format!("must be between 1 and {MAX_PACKAGE_MAX_PENDING}"),
            });
        }
        for (name, timeout) in [
            (
                "GITEA_MCP_PACKAGE_RECEIVE_TIMEOUT_SECONDS",
                self.receive_timeout,
            ),
            ("GITEA_MCP_PACKAGE_SEND_TIMEOUT_SECONDS", self.send_timeout),
        ] {
            if !(1..=MAX_PACKAGE_TIMEOUT_SECONDS).contains(&timeout.as_secs()) {
                return Err(SettingsError::Invalid {
                    name,
                    message: format!("must be between 1 and {MAX_PACKAGE_TIMEOUT_SECONDS}"),
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("{name} is required")]
    Missing { name: &'static str },
    #[error("{name} is invalid: {message}")]
    Invalid { name: &'static str, message: String },
}

impl Settings {
    /// Load and validate service configuration.
    ///
    /// # Errors
    ///
    /// Returns an error for missing credentials or malformed bounded values.
    pub fn from_env() -> Result<Self, SettingsError> {
        let upstream_url = required("GITEA_MCP_UPSTREAM_URL")?;
        let service_token = required("GITEA_MCP_SERVICE_TOKEN")?;
        let token_credentials = match (
            optional("GITEA_MCP_TOKEN_USERNAME"),
            optional("GITEA_MCP_TOKEN_PASSWORD"),
        ) {
            (None, None) => None,
            (Some(username), Some(password)) => Some(TokenCredentials { username, password }),
            _ => {
                return Err(SettingsError::Invalid {
                    name: "GITEA_MCP_TOKEN_USERNAME/GITEA_MCP_TOKEN_PASSWORD",
                    message: "configure both credentials or omit both".to_string(),
                });
            }
        };
        let gateway_bearer_current = required("GITEA_MCP_GATEWAY_BEARER_CURRENT")?;
        validate_bearer("GITEA_MCP_GATEWAY_BEARER_CURRENT", &gateway_bearer_current)?;
        let gateway_bearer_previous = env::var("GITEA_MCP_GATEWAY_BEARER_PREVIOUS")
            .ok()
            .filter(|value| !value.is_empty());
        if let Some(previous) = gateway_bearer_previous.as_deref() {
            validate_bearer("GITEA_MCP_GATEWAY_BEARER_PREVIOUS", previous)?;
        }
        let timeout_seconds = parsed_or("GITEA_MCP_HTTP_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS)?;
        if !(MIN_TIMEOUT_SECONDS..=MAX_TIMEOUT_SECONDS).contains(&timeout_seconds) {
            return Err(SettingsError::Invalid {
                name: "GITEA_MCP_HTTP_TIMEOUT_SECONDS",
                message: format!("must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}"),
            });
        }
        let max_request_bytes =
            parsed_or("GITEA_MCP_MAX_REQUEST_BYTES", DEFAULT_MAX_REQUEST_BYTES)?;
        validate_max_request_bytes(max_request_bytes)?;
        let max_concurrent_requests = parsed_or(
            "GITEA_MCP_MAX_CONCURRENT_REQUESTS",
            DEFAULT_MAX_CONCURRENT_REQUESTS,
        )?;
        validate_max_concurrent_requests(max_concurrent_requests)?;
        let body_timeout_seconds =
            parsed_or("GITEA_MCP_BODY_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS)?;
        if !(MIN_TIMEOUT_SECONDS..=MAX_TIMEOUT_SECONDS).contains(&body_timeout_seconds) {
            return Err(SettingsError::Invalid {
                name: "GITEA_MCP_BODY_TIMEOUT_SECONDS",
                message: format!("must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}"),
            });
        }
        let file_public_origin = file_origin("GITEA_MCP_FILE_PUBLIC_ORIGIN")?;
        let file_client_origin = file_origin("GITEA_MCP_FILE_CLIENT_ORIGIN")?;
        if file_client_origin
            .as_ref()
            .is_some_and(|origin| file_public_origin.is_none() || !origin.starts_with("https://"))
        {
            return Err(SettingsError::Invalid {
                name: "GITEA_MCP_FILE_CLIENT_ORIGIN",
                message: "must use HTTPS and also needs GITEA_MCP_FILE_PUBLIC_ORIGIN".to_string(),
            });
        }
        let package_uploads = PackageUploadSettings::from_env()?;
        if package_uploads.staging_dir.is_some() && file_public_origin.is_none() {
            return Err(SettingsError::Invalid {
                name: "GITEA_MCP_PACKAGE_STAGING_DIR",
                message: "package uploads also need GITEA_MCP_FILE_PUBLIC_ORIGIN".to_string(),
            });
        }
        let approval = parse_approval(
            &[
                gateway_bearer_current.as_str(),
                gateway_bearer_previous.as_deref().unwrap_or_default(),
            ],
            |name| Ok(optional(name)),
        )?;
        Ok(Self {
            approval,
            identity: identity_from_env()?,
            authentik: authentik_from_env()?,
            upstream_url,
            service_token,
            token_credentials,
            gateway_bearer_current,
            gateway_bearer_previous,
            host: value_or("GITEA_MCP_HOST", DEFAULT_HOST),
            port: parsed_or("GITEA_MCP_PORT", DEFAULT_PORT)?,
            allowed_hosts: allowed_hosts()?,
            allowed_origins: parse_allowed_origins(&value_or("GITEA_MCP_ALLOWED_ORIGINS", ""))?,
            timeout: Duration::from_secs(timeout_seconds),
            body_timeout: Duration::from_secs(body_timeout_seconds),
            max_request_bytes,
            max_concurrent_requests,
            file_public_origin,
            file_client_origin,
            package_uploads,
            log_level: value_or("GITEA_MCP_LOG_LEVEL", "info"),
        })
    }
}

fn file_origin(name: &'static str) -> Result<Option<String>, SettingsError> {
    env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .map(|origin| {
            gitea_mcp::files::validate_public_origin(&origin)
                .map_err(|message| SettingsError::Invalid { name, message })
        })
        .transpose()
}

fn identity_from_env() -> Result<Option<crate::identity::IdentityVerifier>, SettingsError> {
    let identity = match (
        optional("GITEA_MCP_IDENTITY_JWKS_URL"),
        optional("GITEA_MCP_IDENTITY_ISSUER"),
        optional("GITEA_MCP_IDENTITY_ACTOR"),
    ) {
        (None, None, None) => None,
        (Some(url), Some(issuer), Some(actor)) => Some(
            crate::identity::IdentityVerifier::new(&url, issuer, actor).map_err(|message| {
                SettingsError::Invalid {
                    name: "GITEA_MCP_IDENTITY_*",
                    message: message.to_string(),
                }
            })?,
        ),
        _ => {
            return Err(SettingsError::Invalid {
                name: "GITEA_MCP_IDENTITY_*",
                message: "configure JWKS_URL, ISSUER, and ACTOR together or omit all three"
                    .to_string(),
            });
        }
    };
    Ok(identity)
}

const AUTHENTIK_SETTINGS: [&str; 4] = [
    "GITEA_MCP_AUTHENTIK_ISSUER",
    "GITEA_MCP_AUTHENTIK_JWKS_URL",
    "GITEA_MCP_AUTHENTIK_AUDIENCE",
    "GITEA_MCP_AUTHENTIK_ACTOR",
];

fn authentik_from_env() -> Result<Option<crate::identity::AuthentikVerifier>, SettingsError> {
    authentik_from_values(AUTHENTIK_SETTINGS.map(optional))
}

/// Accept Authentik tokens only when all four settings are present; a partial
/// set is a configuration error rather than a silently disabled feature.
fn authentik_from_values(
    values: [Option<String>; 4],
) -> Result<Option<crate::identity::AuthentikVerifier>, SettingsError> {
    match values {
        [None, None, None, None] => Ok(None),
        [Some(issuer), Some(jwks_url), Some(audience), Some(actor)] => {
            crate::identity::AuthentikVerifier::new(&jwks_url, issuer, audience, actor)
                .map(Some)
                .map_err(|message| SettingsError::Invalid {
                    name: "GITEA_MCP_AUTHENTIK_*",
                    message: message.to_string(),
                })
        }
        _ => Err(SettingsError::Invalid {
            name: "GITEA_MCP_AUTHENTIK_*",
            message: "configure ISSUER, JWKS_URL, AUDIENCE, and ACTOR together or omit all four"
                .to_string(),
        }),
    }
}

/// Read the human approval settings. Approval is off unless
/// `GITEA_MCP_HUMAN_APPROVAL_ENABLED` is `true`; an enabled configuration that
/// is incomplete or invalid is a startup error.
fn parse_approval(
    gateway_bearers: &[&str],
    lookup: impl Fn(&'static str) -> Result<Option<String>, SettingsError>,
) -> Result<Option<ApprovalSettings>, SettingsError> {
    const ENABLED: &str = "GITEA_MCP_HUMAN_APPROVAL_ENABLED";
    const PUBLIC_URL: &str = "GITEA_MCP_APPROVAL_PUBLIC_URL";
    const PROXY_BEARER: &str = "GITEA_MCP_APPROVAL_PROXY_BEARER";
    const APPROVERS: &str = "GITEA_MCP_APPROVAL_APPROVER_USERS";
    const DENIED: &str = "GITEA_MCP_APPROVAL_DENIED_USERS";
    let invalid = |name: &'static str, message: &str| SettingsError::Invalid {
        name,
        message: message.to_string(),
    };
    let enabled = match lookup(ENABLED)? {
        None => false,
        Some(raw) => raw
            .parse::<bool>()
            .map_err(|_| invalid(ENABLED, "must be true or false"))?,
    };
    if !enabled {
        return Ok(None);
    }
    let public_url = parse_approval_public_url(
        &lookup(PUBLIC_URL)?
            .ok_or_else(|| invalid(PUBLIC_URL, "is required when human approval is enabled"))?,
    )?;
    let proxy_bearer = lookup(PROXY_BEARER)?
        .ok_or_else(|| invalid(PROXY_BEARER, "is required when human approval is enabled"))?;
    if proxy_bearer.len() < MIN_APPROVAL_PROXY_BEARER_BYTES {
        return Err(invalid(
            PROXY_BEARER,
            &format!("must contain at least {MIN_APPROVAL_PROXY_BEARER_BYTES} bytes"),
        ));
    }
    // The proxy sends the bearer in an HTTP header, which the page compares
    // as visible ASCII, so a value with spaces, line breaks, or other
    // characters could never match and would refuse every approver.
    if !proxy_bearer.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(invalid(
            PROXY_BEARER,
            "must contain only visible ASCII characters",
        ));
    }
    if gateway_bearers.contains(&proxy_bearer.as_str()) {
        return Err(invalid(
            PROXY_BEARER,
            "must differ from the ingress bearers",
        ));
    }
    let trusted_proxy_ips = parse_trusted_proxy_ips(
        &lookup("GITEA_MCP_APPROVAL_TRUSTED_PROXY_IPS")?
            .unwrap_or_else(|| DEFAULT_APPROVAL_TRUSTED_PROXY_IPS.to_string()),
    )?;
    let approver_users = parse_user_list(APPROVERS, lookup(APPROVERS)?)?;
    if approver_users.is_empty() {
        return Err(invalid(
            APPROVERS,
            "must name at least one approver when human approval is enabled",
        ));
    }
    let denied_users = parse_user_list(DENIED, lookup(DENIED)?)?;
    if approver_users
        .iter()
        .all(|approver| denied_users.contains(approver))
    {
        return Err(invalid(
            DENIED,
            "denies every approver; at least one approver must be able to decide",
        ));
    }
    let pending_ttl = parse_ttl(
        "GITEA_MCP_APPROVAL_PENDING_TTL_SECONDS",
        lookup("GITEA_MCP_APPROVAL_PENDING_TTL_SECONDS")?,
        DEFAULT_APPROVAL_PENDING_TTL_SECONDS,
        MAX_APPROVAL_PENDING_TTL_SECONDS,
    )?;
    let once_ttl = parse_ttl(
        "GITEA_MCP_APPROVAL_ONCE_TTL_SECONDS",
        lookup("GITEA_MCP_APPROVAL_ONCE_TTL_SECONDS")?,
        DEFAULT_APPROVAL_ONCE_TTL_SECONDS,
        MAX_APPROVAL_ONCE_TTL_SECONDS,
    )?;
    Ok(Some(ApprovalSettings {
        public_url,
        proxy_bearer,
        trusted_proxy_ips,
        approver_users,
        denied_users,
        pending_ttl,
        once_ttl,
    }))
}

fn parse_approval_public_url(raw: &str) -> Result<url::Url, SettingsError> {
    const NAME: &str = "GITEA_MCP_APPROVAL_PUBLIC_URL";
    let origin = gitea_mcp::files::validate_public_origin(raw).map_err(|message| {
        SettingsError::Invalid {
            name: NAME,
            message,
        }
    })?;
    let url = url::Url::parse(&origin).map_err(|_| SettingsError::Invalid {
        name: NAME,
        message: "must be a bare HTTP(S) origin".to_string(),
    })?;
    // Loopback HTTP is accepted for local testing; every other origin must
    // use HTTPS.
    let loopback = match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    };
    if url.scheme() == "http" && !loopback {
        return Err(SettingsError::Invalid {
            name: NAME,
            message: "must use HTTPS unless the host is loopback".to_string(),
        });
    }
    Ok(url)
}

fn parse_trusted_proxy_ips(raw: &str) -> Result<Vec<IpAddr>, SettingsError> {
    const NAME: &str = "GITEA_MCP_APPROVAL_TRUSTED_PROXY_IPS";
    let addresses = raw
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            entry
                .parse::<IpAddr>()
                .map(|address| address.to_canonical())
                .map_err(|_| SettingsError::Invalid {
                    name: NAME,
                    message: "entries must be exact IP addresses".to_string(),
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if addresses.is_empty() || addresses.len() > MAX_APPROVAL_LIST_ENTRIES {
        return Err(SettingsError::Invalid {
            name: NAME,
            message: format!("must contain between 1 and {MAX_APPROVAL_LIST_ENTRIES} addresses"),
        });
    }
    Ok(addresses)
}

fn parse_user_list(name: &'static str, raw: Option<String>) -> Result<Vec<String>, SettingsError> {
    let users = raw
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    if users.len() > MAX_APPROVAL_LIST_ENTRIES
        || users.iter().any(|user| {
            // The proxy sends the username as an HTTP header, which is
            // compared as visible ASCII; a name outside that range could never
            // match.
            user.len() > MAX_APPROVAL_USER_BYTES
                || !user
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() || byte == b' ')
        })
    {
        return Err(SettingsError::Invalid {
            name,
            message: format!(
                "must list at most {MAX_APPROVAL_LIST_ENTRIES} printable ASCII usernames of at \
                 most {MAX_APPROVAL_USER_BYTES} bytes"
            ),
        });
    }
    Ok(users)
}

fn parse_ttl(
    name: &'static str,
    raw: Option<String>,
    default: u64,
    max: u64,
) -> Result<Duration, SettingsError> {
    let seconds = match raw {
        None => default,
        Some(raw) => raw.parse::<u64>().map_err(|_| SettingsError::Invalid {
            name,
            message: format!("must be a whole number of seconds from 1 to {max}"),
        })?,
    };
    if !(1..=max).contains(&seconds) {
        return Err(SettingsError::Invalid {
            name,
            message: format!("must be between 1 and {max} seconds"),
        });
    }
    Ok(Duration::from_secs(seconds))
}

fn optional(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}

fn required(name: &'static str) -> Result<String, SettingsError> {
    env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or(SettingsError::Missing { name })
}

fn value_or(name: &str, default: &str) -> String {
    env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn parsed_or<T>(name: &'static str, default: T) -> Result<T, SettingsError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    match env::var(name) {
        Ok(value) if !value.is_empty() => {
            value
                .parse()
                .map_err(|error: T::Err| SettingsError::Invalid {
                    name,
                    message: error.to_string(),
                })
        }
        _ => Ok(default),
    }
}

fn allowed_hosts() -> Result<Vec<String>, SettingsError> {
    let raw = value_or("GITEA_MCP_ALLOWED_HOSTS", "localhost,127.0.0.1,::1");
    let hosts: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect();
    if hosts.is_empty()
        || hosts.len() > MAX_ALLOWED_HOSTS
        || hosts
            .iter()
            .any(|host| host.chars().count() > MAX_HOST_CHARACTERS)
    {
        return Err(SettingsError::Invalid {
            name: "GITEA_MCP_ALLOWED_HOSTS",
            message: format!("must contain 1 to {MAX_ALLOWED_HOSTS} bounded entries"),
        });
    }
    Ok(hosts)
}

fn parse_allowed_origins(raw: &str) -> Result<Vec<String>, SettingsError> {
    let invalid = || SettingsError::Invalid {
        name: "GITEA_MCP_ALLOWED_ORIGINS",
        message: "must contain at most 32 bare HTTP(S) origins, each at most 255 bytes".to_string(),
    };
    let entries: Vec<_> = raw
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .collect();
    if entries.len() > MAX_ALLOWED_HOSTS {
        return Err(invalid());
    }
    entries
        .into_iter()
        .map(|entry| {
            if entry.len() > MAX_HOST_CHARACTERS {
                return Err(invalid());
            }
            normalize_origin(entry).ok_or_else(invalid)
        })
        .collect()
}

pub(crate) fn normalize_origin(value: &str) -> Option<String> {
    let uri: axum::http::Uri = value.parse().ok()?;
    if uri
        .path_and_query()
        .is_some_and(|path| !matches!(path.as_str(), "" | "/"))
    {
        return None;
    }
    gitea_mcp::files::validate_public_origin(value).ok()
}

fn validate_bearer(name: &'static str, bearer: &str) -> Result<(), SettingsError> {
    if bearer.len() < 32 {
        return Err(SettingsError::Invalid {
            name,
            message: "must contain at least 32 bytes".to_string(),
        });
    }
    Ok(())
}

fn validate_max_request_bytes(max_request_bytes: usize) -> Result<(), SettingsError> {
    if !(MIN_MAX_REQUEST_BYTES..=MAX_MAX_REQUEST_BYTES).contains(&max_request_bytes) {
        return Err(SettingsError::Invalid {
            name: "GITEA_MCP_MAX_REQUEST_BYTES",
            message: format!("must be between {MIN_MAX_REQUEST_BYTES} and {MAX_MAX_REQUEST_BYTES}"),
        });
    }
    Ok(())
}

fn validate_max_concurrent_requests(max_concurrent_requests: usize) -> Result<(), SettingsError> {
    if !(1..=MAX_MAX_CONCURRENT_REQUESTS).contains(&max_concurrent_requests) {
        return Err(SettingsError::Invalid {
            name: "GITEA_MCP_MAX_CONCURRENT_REQUESTS",
            message: format!("must be between 1 and {MAX_MAX_CONCURRENT_REQUESTS}"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_explicit_bounded_http_origins() {
        assert_eq!(parse_allowed_origins("").unwrap(), Vec::<String>::new());
        assert_eq!(
            parse_allowed_origins("https://EXAMPLE.test:443,http://localhost:8080").unwrap(),
            ["https://example.test", "http://localhost:8080"]
        );
        for invalid in [
            "*",
            "null",
            "file:///tmp",
            "https://user:password@example.test",
            "https://example.test/path",
            "https://example.test/path/..",
            "https://example.test?x=y",
        ] {
            assert!(parse_allowed_origins(invalid).is_err());
        }
        assert!(parse_allowed_origins(&vec!["https://example.test"; 33].join(",")).is_err());
        assert!(parse_allowed_origins(&format!("https://{}.test", "a".repeat(256))).is_err());
    }

    #[test]
    fn authentik_settings_are_all_or_none() {
        let full = [
            "https://auth.example.test/application/o/upstream/",
            "https://auth.example.test/application/o/upstream/jwks/",
            "http://gitea-mcp:8000/mcp",
            "tyk-exchange",
        ];
        assert!(
            authentik_from_values([None, None, None, None])
                .unwrap()
                .is_none()
        );
        assert!(
            authentik_from_values(full.map(|value| Some(value.to_string())))
                .unwrap()
                .is_some()
        );
        for missing in 0..4 {
            let mut values = full.map(|value| Some(value.to_string()));
            values[missing] = None;
            assert!(authentik_from_values(values).is_err(), "missing {missing}");
        }
        let mut invalid_url = full.map(|value| Some(value.to_string()));
        invalid_url[1] = Some("http://auth.example.test/jwks/".to_string());
        assert!(authentik_from_values(invalid_url).is_err());
    }

    #[test]
    fn rotation_bearers_share_the_same_minimum_strength() {
        assert!(validate_bearer("current", "0123456789abcdef0123456789abcdef").is_ok());
        assert!(validate_bearer("previous", "short").is_err());
    }

    #[test]
    fn request_body_limit_rejects_unbounded_configuration() {
        assert!(validate_max_request_bytes(DEFAULT_MAX_REQUEST_BYTES).is_ok());
        assert!(validate_max_request_bytes(MIN_MAX_REQUEST_BYTES - 1).is_err());
        assert!(validate_max_request_bytes(MAX_MAX_REQUEST_BYTES + 1).is_err());
    }

    #[test]
    fn concurrency_limit_rejects_unbounded_configuration() {
        assert!(validate_max_concurrent_requests(DEFAULT_MAX_CONCURRENT_REQUESTS).is_ok());
        assert!(validate_max_concurrent_requests(0).is_err());
        assert!(validate_max_concurrent_requests(MAX_MAX_CONCURRENT_REQUESTS + 1).is_err());
    }

    #[test]
    fn package_upload_limits_are_bounded_and_consistent() {
        let defaults = PackageUploadSettings::default();
        assert!(defaults.validate().is_ok());
        assert_eq!(defaults.max_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(defaults.max_disk_bytes, 4 * 1024 * 1024 * 1024);
        assert!(defaults.staging().is_none(), "off until a directory is set");
        let largest = MAX_PACKAGE_BYTES_SETTING / 2 + 1;
        let settings = PackageUploadSettings {
            max_bytes: largest,
            max_disk_bytes: default_disk_bytes(largest),
            ..PackageUploadSettings::default()
        };
        assert!(
            settings.validate().is_ok(),
            "the default disk total stays in range"
        );
        for invalid in [
            PackageUploadSettings {
                max_bytes: 64 * 1024,
                ..PackageUploadSettings::default()
            },
            PackageUploadSettings {
                max_bytes: MAX_PACKAGE_BYTES_SETTING + 1,
                max_disk_bytes: MAX_PACKAGE_BYTES_SETTING + 1,
                ..PackageUploadSettings::default()
            },
            PackageUploadSettings {
                max_disk_bytes: defaults.max_bytes - 1,
                ..PackageUploadSettings::default()
            },
            PackageUploadSettings {
                max_pending: 0,
                ..PackageUploadSettings::default()
            },
            PackageUploadSettings {
                receive_timeout: Duration::ZERO,
                ..PackageUploadSettings::default()
            },
            PackageUploadSettings {
                send_timeout: Duration::from_secs(MAX_PACKAGE_TIMEOUT_SECONDS + 1),
                ..PackageUploadSettings::default()
            },
        ] {
            assert!(invalid.validate().is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn settings_diagnostics_redact_every_credential() {
        let settings = Settings {
            upstream_url: "https://gitea.example.test".to_string(),
            service_token: "visible-only-if-debug-is-unsafe".to_string(),
            token_credentials: Some(TokenCredentials {
                username: "visible-token-user".to_string(),
                password: "visible-token-password".to_string(),
            }),
            gateway_bearer_current: "current-visible-only-if-debug-is-unsafe".to_string(),
            gateway_bearer_previous: Some("previous-visible-only-if-debug-is-unsafe".to_string()),
            host: DEFAULT_HOST.to_string(),
            port: DEFAULT_PORT,
            allowed_hosts: vec!["localhost".to_string()],
            allowed_origins: Vec::new(),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECONDS),
            body_timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECONDS),
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            file_public_origin: None,
            file_client_origin: None,
            package_uploads: PackageUploadSettings::default(),
            identity: None,
            authentik: None,
            approval: parse_approval(&[], |name| {
                Ok(approval_values()
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_string()))
            })
            .unwrap(),
            log_level: "info".to_string(),
        };

        let diagnostic = format!("{settings:?}");
        assert!(!diagnostic.contains("visible-only-if-debug-is-unsafe"));
        assert!(!diagnostic.contains("visible-token-user"));
        assert!(!diagnostic.contains("visible-token-password"));
        assert!(diagnostic.contains("gateway_bearer_previous_configured: true"));
        assert!(diagnostic.contains("approver_users"));
        assert!(!diagnostic.contains(APPROVAL_PROXY_BEARER));
    }

    const APPROVAL_PROXY_BEARER: &str = "approval-proxy-bearer-0123456789abcdef";

    fn approval_values() -> Vec<(&'static str, &'static str)> {
        vec![
            ("GITEA_MCP_HUMAN_APPROVAL_ENABLED", "true"),
            (
                "GITEA_MCP_APPROVAL_PUBLIC_URL",
                "https://approvals.example.test",
            ),
            ("GITEA_MCP_APPROVAL_PROXY_BEARER", APPROVAL_PROXY_BEARER),
            ("GITEA_MCP_APPROVAL_APPROVER_USERS", "alice, carol"),
        ]
    }

    fn approval_with(
        changes: &[(&'static str, Option<&'static str>)],
    ) -> Result<Option<ApprovalSettings>, SettingsError> {
        let mut values = approval_values();
        for (name, value) in changes {
            values.retain(|(key, _)| key != name);
            if let Some(value) = value {
                values.push((name, value));
            }
        }
        parse_approval(&["0123456789abcdef0123456789abcdef"], move |name| {
            Ok(values
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_string()))
        })
    }

    #[test]
    fn approval_is_off_unless_enabled_and_complete_when_enabled() {
        assert!(
            approval_with(&[("GITEA_MCP_HUMAN_APPROVAL_ENABLED", None)])
                .unwrap()
                .is_none()
        );
        assert!(
            approval_with(&[("GITEA_MCP_HUMAN_APPROVAL_ENABLED", Some("false"))])
                .unwrap()
                .is_none()
        );
        let settings = approval_with(&[]).unwrap().expect("enabled");
        assert_eq!(
            settings.public_url.as_str(),
            "https://approvals.example.test/"
        );
        assert_eq!(settings.approver_users, ["alice", "carol"]);
        assert_eq!(
            settings.trusted_proxy_ips,
            [
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "::1".parse::<IpAddr>().unwrap()
            ]
        );
        assert_eq!(settings.pending_ttl, Duration::from_mins(15));
        assert_eq!(settings.once_ttl, Duration::from_mins(5));
        assert!(
            approval_with(&[(
                "GITEA_MCP_APPROVAL_PUBLIC_URL",
                Some("http://127.0.0.1:8000")
            )])
            .is_ok()
        );
        for (name, value) in [
            ("GITEA_MCP_HUMAN_APPROVAL_ENABLED", Some("yes")),
            ("GITEA_MCP_APPROVAL_PUBLIC_URL", None),
            (
                "GITEA_MCP_APPROVAL_PUBLIC_URL",
                Some("http://approvals.example.test"),
            ),
            (
                "GITEA_MCP_APPROVAL_PUBLIC_URL",
                Some("https://approvals.example.test/path"),
            ),
            ("GITEA_MCP_APPROVAL_PROXY_BEARER", None),
            ("GITEA_MCP_APPROVAL_PROXY_BEARER", Some("short")),
            (
                "GITEA_MCP_APPROVAL_PROXY_BEARER",
                Some("approval-proxy-bearer-0123456789abcdef\n"),
            ),
            (
                "GITEA_MCP_APPROVAL_PROXY_BEARER",
                Some("approval-proxy-bearer-0123456789abcd\u{e9}f"),
            ),
            (
                "GITEA_MCP_APPROVAL_PROXY_BEARER",
                Some("0123456789abcdef0123456789abcdef"),
            ),
            ("GITEA_MCP_APPROVAL_TRUSTED_PROXY_IPS", Some("10.0.0.0/8")),
            ("GITEA_MCP_APPROVAL_TRUSTED_PROXY_IPS", Some(" , ")),
            ("GITEA_MCP_APPROVAL_APPROVER_USERS", None),
            ("GITEA_MCP_APPROVAL_APPROVER_USERS", Some("caf\u{e9}")),
            ("GITEA_MCP_APPROVAL_DENIED_USERS", Some("alice,carol")),
            ("GITEA_MCP_APPROVAL_PENDING_TTL_SECONDS", Some("0")),
            ("GITEA_MCP_APPROVAL_PENDING_TTL_SECONDS", Some("86401")),
            ("GITEA_MCP_APPROVAL_ONCE_TTL_SECONDS", Some("3601")),
            ("GITEA_MCP_APPROVAL_ONCE_TTL_SECONDS", Some("soon")),
        ] {
            let error = approval_with(&[(name, value)]).unwrap_err();
            // Errors name the setting but never quote a bearer.
            assert!(!error.to_string().contains("0123456789abcdef"), "{error}");
            assert!(
                !error.to_string().contains(APPROVAL_PROXY_BEARER),
                "{error}"
            );
        }
    }
}
