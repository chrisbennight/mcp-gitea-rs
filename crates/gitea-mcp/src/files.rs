//! Bounded, single-use file uploads and short-lived result downloads.
//!
//! An upload whose declared size is at most [`MAX_SECRET_BYTES`] is held only
//! in memory and zeroed after use, which is how secret values arrive. A larger
//! declared upload is a package file: it is written to the operator's staging
//! directory and is never held whole in memory; see [`PackageStaging`]. Each
//! kind of reference is refused by the other kind's tool.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    thread,
    time::{Duration, Instant},
};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

mod downloads;
mod packages;
pub use downloads::{AUTHORIZE_DOWNLOAD, AuthorizeDownloadParams, AuthorizeDownloadResult};
pub use packages::{
    DEFAULT_PACKAGE_MAX_BYTES, PACKAGE_STAGED_PREFIX, PackageReceiver, PackageStaging, StagedBody,
    StagedPackage,
};

pub const AUTHORIZE_UPLOAD: &str = "files/authorizeUpload";
pub const STAGED_PREFIX: &str = "gitea-secret://staged/";
pub const TRANSFER_CREDENTIAL_HEADER: &str = "Gitea-Transfer-Credential";
/// Gitea stores at most 65,536 bytes in a secret.
pub const MAX_SECRET_BYTES: usize = 64 * 1024;
const TOKEN_BYTES: usize = 32;
const MAX_METADATA_CHARACTERS: usize = 255;
const ENCODED_TOKEN_CHARACTERS: usize = 43;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FileDigest {
    pub algorithm: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizeUploadParams {
    pub name: Option<String>,
    pub mime_type: Option<String>,
    pub size: Option<u64>,
    pub digest: Option<FileDigest>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileValue {
    pub uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<FileDigest>,
}

#[derive(Debug, Serialize)]
pub struct TransferDescriptor {
    pub transport: &'static str,
    pub method: &'static str,
    pub url: String,
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct AuthorizeUploadResult {
    pub file: FileValue,
    pub upload: TransferDescriptor,
}

struct Ticket {
    credential_hash: [u8; 32],
    staged_id: String,
    size: Option<u64>,
    ceiling: usize,
    digest: Option<[u8; 32]>,
    expires_at: Instant,
}

struct Staged {
    bytes: Vec<u8>,
    expires_at: Instant,
}

impl Drop for Staged {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

#[derive(Debug, Error)]
pub enum FileError {
    #[error("no file transfer authorization is available")]
    Unauthorized,
    #[error("the file transfer window has closed")]
    Expired,
    #[error("too many file transfers are outstanding")]
    TooManyOutstanding,
    #[error("the file exceeds the upload limit of {0} bytes")]
    TooLarge(u64),
    #[error("the uploaded size does not match the declaration")]
    SizeMismatch,
    #[error("the uploaded digest does not match the declaration")]
    DigestMismatch,
    #[error("the declared file digest cannot be used: {0}")]
    UnsupportedDigest(String),
    #[error(
        "a file name or media type is limited to 255 characters, and a result URI to 512 bytes"
    )]
    InvalidMetadata,
    #[error("secure randomness is unavailable: {0}")]
    EntropyUnavailable(getrandom::Error),
    #[error("the uploaded file is unavailable or already consumed")]
    Unavailable,
    #[error("the staged secret must be non-empty UTF-8 text: {0}")]
    InvalidSecret(String),
    #[error(
        "the retained payload is unavailable; do not repeat the original operation to recover it"
    )]
    MissingResult,
    #[error("package file staging is full; retry after pending uploads finish or expire")]
    StorageFull,
    #[error(
        "secret uploads that wait for use would need more than the {0} bytes of memory allowed by GITEA_MCP_MAX_STORED_BYTES; authorize a new upload after pending ones are used or expire"
    )]
    MemoryFull(usize),
    #[error("the staged package file could not be stored or read: {0}")]
    StorageFailed(String),
    #[error(
        "this upload reference is for a different tool: secrets use uploads of at most 64 KiB, package files use larger ones"
    )]
    WrongTool,
    #[error("files larger than 64 KiB need package uploads, which this server has not enabled")]
    PackagesDisabled,
    #[error("a package upload must declare its SHA-256 digest")]
    DigestRequired,
}

impl FileError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized | Self::Expired => "gitea_file_unauthorized",
            Self::TooManyOutstanding => "gitea_file_too_many_outstanding",
            Self::TooLarge(_) => "gitea_file_too_large",
            Self::SizeMismatch => "gitea_file_size_mismatch",
            Self::DigestMismatch => "gitea_file_digest_mismatch",
            Self::UnsupportedDigest(_) => "gitea_file_unsupported_digest",
            Self::InvalidMetadata => "gitea_file_invalid_metadata",
            Self::EntropyUnavailable(_) => "gitea_file_entropy_unavailable",
            Self::Unavailable => "gitea_file_unavailable",
            Self::InvalidSecret(_) => "gitea_file_invalid_secret",
            Self::MissingResult => "gitea_result_unavailable",
            Self::StorageFull | Self::MemoryFull(_) => "gitea_file_storage_full",
            Self::StorageFailed(_) => "gitea_file_storage_failed",
            Self::WrongTool => "gitea_file_wrong_tool",
            Self::PackagesDisabled => "gitea_file_packages_disabled",
            Self::DigestRequired => "gitea_file_digest_required",
        }
    }
}

pub struct FilePlane {
    public_origin: String,
    ttl: Duration,
    max_stored_bytes: usize,
    tickets: Mutex<HashMap<String, Ticket>>,
    staged: Mutex<HashMap<String, Staged>>,
    downloads: Mutex<HashMap<String, downloads::DownloadTicket>>,
    packages: Option<packages::Packages>,
}

/// Which kind of upload a grant is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadKind {
    /// At most [`MAX_SECRET_BYTES`], received whole into memory.
    Memory,
    /// A package file, streamed to the staging directory.
    Package,
}

impl FilePlane {
    /// Create a process-local, memory-only upload plane.
    ///
    /// # Errors
    ///
    /// Returns an error unless `public_origin` is a bare HTTP(S) origin.
    pub fn new(public_origin: &str, ttl: Duration) -> Result<Arc<Self>, String> {
        Self::with_package_staging(public_origin, ttl, crate::DEFAULT_MAX_STORED_BYTES, None)
    }

    /// Create an upload plane that also stages package files on disk.
    ///
    /// The staging directory is prepared first: created if missing, cleared of
    /// files an earlier process left, and checked for writing.
    /// `max_stored_bytes` is the memory that secret uploads may use between
    /// their arrival and their use.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid origin or an unusable staging directory.
    pub fn with_package_staging(
        public_origin: &str,
        ttl: Duration,
        max_stored_bytes: usize,
        staging: Option<PackageStaging>,
    ) -> Result<Arc<Self>, String> {
        let public_origin = validate_public_origin(public_origin)?;
        if let Some(staging) = &staging {
            staging.prepare()?;
        }
        let plane = Arc::new(Self {
            public_origin,
            ttl,
            max_stored_bytes,
            tickets: Mutex::new(HashMap::new()),
            staged: Mutex::new(HashMap::new()),
            downloads: Mutex::new(HashMap::new()),
            packages: staging.map(packages::Packages::new),
        });
        let weak = Arc::downgrade(&plane);
        thread::Builder::new()
            .name("gitea-file-expiry".to_owned())
            .spawn(move || {
                loop {
                    let Some(plane) = weak.upgrade() else {
                        break;
                    };
                    let wait = plane.sweep_and_next_wait();
                    drop(plane);
                    thread::sleep(wait);
                }
            })
            .map_err(|error| format!("failed to start file expiry worker: {error}"))?;
        Ok(plane)
    }

    /// Authorize one bounded upload.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid integrity metadata or exhausted capacity.
    pub fn authorize_upload(
        &self,
        params: AuthorizeUploadParams,
    ) -> Result<AuthorizeUploadResult, FileError> {
        self.sweep();
        if params
            .name
            .as_ref()
            .is_some_and(|value| value.chars().count() > MAX_METADATA_CHARACTERS)
            || params
                .mime_type
                .as_ref()
                .is_some_and(|value| value.chars().count() > MAX_METADATA_CHARACTERS)
        {
            return Err(FileError::InvalidMetadata);
        }
        let digest = params.digest.as_ref().map(decode_digest).transpose()?;
        if let Some(size) = params.size.filter(|size| *size > MAX_SECRET_BYTES as u64) {
            // Only a declared size above the secret limit selects disk
            // staging, so every secret upload keeps the memory-only path.
            let packages = self.packages.as_ref().ok_or(FileError::PackagesDisabled)?;
            // The digest is what lets the server prove, before anything is
            // sent to Gitea, that the staged file is the one the client meant.
            let digest = digest.ok_or(FileError::DigestRequired)?;
            let (upload_id, staged_id, credential) = packages.authorize(size, digest, self.ttl)?;
            return Ok(self.upload_result(
                params,
                format!("{PACKAGE_STAGED_PREFIX}{staged_id}"),
                &upload_id,
                credential,
            ));
        }
        let declared_size = params
            .size
            .map(usize::try_from)
            .transpose()
            .map_err(|_| FileError::TooLarge(MAX_SECRET_BYTES as u64))?;
        let mut tickets = lock(&self.tickets);
        let upload_id = random_token()?;
        let staged_id = random_token()?;
        let credential = random_token()?;
        tickets.insert(
            upload_id.clone(),
            Ticket {
                credential_hash: sha256(credential.as_bytes()),
                staged_id: staged_id.clone(),
                size: params.size,
                ceiling: declared_size.unwrap_or(MAX_SECRET_BYTES),
                digest,
                expires_at: Instant::now() + self.ttl,
            },
        );
        drop(tickets);

        Ok(self.upload_result(
            params,
            format!("{STAGED_PREFIX}{staged_id}"),
            &upload_id,
            credential,
        ))
    }

    fn upload_result(
        &self,
        params: AuthorizeUploadParams,
        uri: String,
        upload_id: &str,
        credential: String,
    ) -> AuthorizeUploadResult {
        AuthorizeUploadResult {
            file: FileValue {
                uri,
                name: params.name,
                mime_type: params.mime_type,
                size: params.size,
                digest: params.digest,
            },
            upload: TransferDescriptor {
                transport: if self.public_origin.starts_with("https://") {
                    "https"
                } else {
                    "http"
                },
                method: "PUT",
                url: format!("{}/files/upload/{upload_id}", self.public_origin),
                headers: HashMap::from([(TRANSFER_CREDENTIAL_HEADER.to_owned(), credential)]),
            },
        }
    }

    /// The package staging limits, or `None` when package uploads are not
    /// configured.
    #[must_use]
    pub fn package_staging(&self) -> Option<&PackageStaging> {
        self.packages.as_ref().map(packages::Packages::config)
    }

    /// Claim a package upload grant and open the file its body is written to.
    ///
    /// `content_length` is the request's declared length, if any; one that
    /// differs from the grant is refused before anything is written, without
    /// consuming the grant.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown, mismatched, or expired grant, or when
    /// the file cannot be created.
    pub fn begin_package_upload(
        &self,
        id: &str,
        credential: &str,
        content_length: Option<u64>,
    ) -> Result<PackageReceiver, FileError> {
        self.packages
            .as_ref()
            .ok_or(FileError::Unauthorized)?
            .begin(id, credential, content_length, self.ttl)
    }

    /// Take a staged package file for `package_upload`, exactly once, open
    /// for reading.
    ///
    /// An upload of at most 64 KiB is held in memory and cannot be told apart
    /// from a secret, because the authorization request does not name the
    /// tool. It is refused without being consumed, so a secret value can never
    /// be published as a package.
    ///
    /// # Errors
    ///
    /// Returns an error for a memory upload or an unknown, expired, or already
    /// used reference.
    pub async fn take_package(&self, uri: &str) -> Result<StagedPackage, FileError> {
        if uri.starts_with(STAGED_PREFIX) {
            return Err(FileError::WrongTool);
        }
        let id = uri
            .strip_prefix(PACKAGE_STAGED_PREFIX)
            .filter(|id| packages::is_token(id))
            .ok_or(FileError::Unavailable)?;
        self.packages
            .as_ref()
            .ok_or(FileError::Unavailable)?
            .take(id)
            .await
    }

    /// Consume one upload ticket and stage its verified bytes in memory.
    ///
    /// # Errors
    ///
    /// Returns a bounded refusal for invalid authority, size, or digest.
    pub fn receive(&self, id: &str, credential: &str, bytes: &[u8]) -> Result<(), FileError> {
        let mut tickets = lock(&self.tickets);
        let ticket = tickets.get(id).ok_or(FileError::Unauthorized)?;
        let presented = sha256(credential.as_bytes());
        let matches: bool =
            subtle::ConstantTimeEq::ct_eq(&presented[..], &ticket.credential_hash[..]).into();
        if !matches {
            return Err(FileError::Unauthorized);
        }
        if Instant::now() > ticket.expires_at {
            tickets.remove(id);
            return Err(FileError::Expired);
        }
        let ticket = tickets.remove(id).ok_or(FileError::Unauthorized)?;
        if bytes.len() > ticket.ceiling || bytes.len() > MAX_SECRET_BYTES {
            return Err(FileError::TooLarge(ticket.ceiling as u64));
        }
        if ticket.size.is_some_and(|size| size != bytes.len() as u64) {
            return Err(FileError::SizeMismatch);
        }
        if ticket.digest.is_some_and(|digest| digest != sha256(bytes)) {
            return Err(FileError::DigestMismatch);
        }
        let now = Instant::now();
        let mut staged = lock(&self.staged);
        staged.retain(|_, upload| upload.expires_at > now);
        let held: usize = staged.values().map(|upload| upload.bytes.len()).sum();
        if held.saturating_add(bytes.len()) > self.max_stored_bytes {
            return Err(FileError::MemoryFull(self.max_stored_bytes));
        }
        staged.insert(
            ticket.staged_id,
            Staged {
                bytes: bytes.to_vec(),
                expires_at: now + self.ttl,
            },
        );
        Ok(())
    }

    /// Verify an upload credential without reading a request body or consuming
    /// the ticket. `receive` repeats this check atomically before consuming it.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown, mismatched, or expired ticket.
    pub fn verify_upload(&self, id: &str, credential: &str) -> Result<UploadKind, FileError> {
        let mut tickets = lock(&self.tickets);
        let Some(ticket) = tickets.get(id) else {
            drop(tickets);
            return match &self.packages {
                Some(packages) => packages
                    .verify(id, credential)
                    .map(|()| UploadKind::Package),
                None => Err(FileError::Unauthorized),
            };
        };
        let presented = sha256(credential.as_bytes());
        let matches: bool =
            subtle::ConstantTimeEq::ct_eq(&presented[..], &ticket.credential_hash[..]).into();
        if !matches {
            return Err(FileError::Unauthorized);
        }
        if Instant::now() > ticket.expires_at {
            tickets.remove(id);
            return Err(FileError::Expired);
        }
        Ok(UploadKind::Memory)
    }

    /// Take a staged secret exactly once.
    ///
    /// A package file reference is refused without being consumed.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown, expired, empty, or non-UTF-8 value.
    pub fn take_secret(&self, uri: &str) -> Result<Zeroizing<String>, FileError> {
        if uri.starts_with(PACKAGE_STAGED_PREFIX) {
            return Err(FileError::WrongTool);
        }
        let mut bytes = self.take_memory(uri)?;
        let bytes = std::mem::take(&mut *bytes);
        let value = match String::from_utf8(bytes) {
            Ok(value) => Zeroizing::new(value),
            Err(error) => {
                let cause = error.utf8_error().to_string();
                let mut bytes = error.into_bytes();
                bytes.zeroize();
                return Err(FileError::InvalidSecret(cause));
            }
        };
        if value.is_empty() {
            return Err(FileError::InvalidSecret("it is empty".to_owned()));
        }
        Ok(value)
    }

    /// Take an upload held in memory exactly once.
    fn take_memory(&self, uri: &str) -> Result<Zeroizing<Vec<u8>>, FileError> {
        let id = uri
            .strip_prefix(STAGED_PREFIX)
            .ok_or(FileError::Unavailable)?;
        if !packages::is_token(id) {
            return Err(FileError::Unavailable);
        }
        let mut staged = lock(&self.staged)
            .remove(id)
            .ok_or(FileError::Unavailable)?;
        if Instant::now() > staged.expires_at {
            return Err(FileError::Unavailable);
        }
        Ok(Zeroizing::new(std::mem::take(&mut staged.bytes)))
    }

    fn sweep(&self) {
        let now = Instant::now();
        lock(&self.tickets).retain(|_, ticket| now <= ticket.expires_at);
        lock(&self.staged).retain(|_, staged| now <= staged.expires_at);
        lock(&self.downloads).retain(|_, ticket| now <= ticket.expires_at);
        if let Some(packages) = &self.packages {
            packages.sweep(now);
        }
    }

    fn sweep_and_next_wait(&self) -> Duration {
        self.sweep();
        let now = Instant::now();
        let next_ticket = lock(&self.tickets)
            .values()
            .map(|ticket| ticket.expires_at)
            .min();
        let next_staged = lock(&self.staged)
            .values()
            .map(|staged| staged.expires_at)
            .min();
        let next_download = lock(&self.downloads)
            .values()
            .map(|ticket| ticket.expires_at)
            .min();
        let next_package = self
            .packages
            .as_ref()
            .and_then(packages::Packages::next_expiry);
        next_ticket
            .into_iter()
            .chain(next_staged)
            .chain(next_download)
            .chain(next_package)
            .min()
            .map_or(self.ttl, |expires_at| {
                expires_at.saturating_duration_since(now)
            })
            .max(Duration::from_millis(1))
    }
}

/// Normalize and validate the origin advertised in upload descriptors.
///
/// # Errors
///
/// Returns an error unless `origin` is a bare HTTP(S) origin without userinfo.
pub fn validate_public_origin(origin: &str) -> Result<String, String> {
    let parsed = url::Url::parse(origin).map_err(|error| format!("invalid URL: {error}"))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none_or(str::is_empty)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || !matches!(parsed.path(), "" | "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("must be a bare HTTP(S) origin without userinfo".to_owned());
    }
    Ok(parsed.origin().ascii_serialization())
}

fn random_token() -> Result<String, FileError> {
    let mut bytes = [0_u8; TOKEN_BYTES];
    getrandom::fill(&mut bytes).map_err(FileError::EntropyUnavailable)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn decode_digest(digest: &FileDigest) -> Result<[u8; 32], FileError> {
    if !digest.algorithm.eq_ignore_ascii_case("sha-256") {
        return Err(FileError::UnsupportedDigest(format!(
            "the algorithm is {:?}, not sha-256",
            digest.algorithm
        )));
    }
    if digest.value.len() != ENCODED_TOKEN_CHARACTERS {
        return Err(FileError::UnsupportedDigest(format!(
            "the value has {} characters, not the {ENCODED_TOKEN_CHARACTERS} of unpadded base64url",
            digest.value.len()
        )));
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&digest.value)
        .map_err(|error| FileError::UnsupportedDigest(error.to_string()))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|error| FileError::UnsupportedDigest(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_is_integrity_checked_and_consumed_once() {
        let plane = FilePlane::new("http://gitea:8000", Duration::from_mins(1)).unwrap();
        let value = b"one-time-secret";
        let authorized = plane
            .authorize_upload(AuthorizeUploadParams {
                size: Some(value.len() as u64),
                digest: Some(FileDigest {
                    algorithm: "sha-256".to_owned(),
                    value: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha256(value)),
                }),
                ..AuthorizeUploadParams::default()
            })
            .unwrap();
        let id = authorized.upload.url.rsplit('/').next().unwrap();
        let credential = &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER];
        plane.receive(id, credential, value).unwrap();
        let secret = plane.take_secret(&authorized.file.uri).unwrap();
        assert_eq!(secret.as_str(), "one-time-secret");
        assert!(matches!(
            plane.take_secret(&authorized.file.uri),
            Err(FileError::Unavailable)
        ));
    }

    #[test]
    fn unused_uploads_share_one_memory_total() {
        let plane = FilePlane::with_package_staging(
            "https://gitea.example",
            Duration::from_mins(1),
            8,
            None,
        )
        .unwrap();
        let upload = |value: &[u8]| {
            let authorized = plane
                .authorize_upload(AuthorizeUploadParams::default())
                .unwrap();
            let id = authorized.upload.url.rsplit('/').next().unwrap();
            let credential = &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER];
            plane
                .receive(id, credential, value)
                .map(|()| authorized.file.uri)
        };
        let first = upload(b"12345").unwrap();
        let error = upload(b"6789").expect_err("nine bytes do not fit in eight");
        assert!(error.to_string().contains("GITEA_MCP_MAX_STORED_BYTES"));
        plane.take_secret(&first).unwrap();
        upload(b"6789").expect("using an upload frees its memory");
    }

    #[test]
    fn wrong_credential_does_not_burn_the_ticket() {
        let plane = FilePlane::new("https://gitea.example", Duration::from_mins(1)).unwrap();
        let authorized = plane
            .authorize_upload(AuthorizeUploadParams::default())
            .unwrap();
        let id = authorized.upload.url.rsplit('/').next().unwrap();
        assert!(matches!(
            plane.receive(id, "wrong", b"secret"),
            Err(FileError::Unauthorized)
        ));
        let credential = &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER];
        plane.receive(id, credential, b"secret").unwrap();
    }

    #[test]
    fn invalid_integrity_metadata_is_bounded_before_decoding() {
        let plane = FilePlane::new("https://gitea.example", Duration::from_mins(1)).unwrap();
        let error = plane
            .authorize_upload(AuthorizeUploadParams {
                digest: Some(FileDigest {
                    algorithm: "sha-256".to_owned(),
                    value: "x".repeat(MAX_SECRET_BYTES),
                }),
                ..AuthorizeUploadParams::default()
            })
            .expect_err("an oversized digest is not decoded");
        assert!(matches!(error, FileError::UnsupportedDigest(_)));
    }

    #[test]
    fn failed_integrity_check_does_not_stage_bytes() {
        let plane = FilePlane::new("https://gitea.example", Duration::from_mins(1)).unwrap();
        let authorized = plane
            .authorize_upload(AuthorizeUploadParams {
                size: Some(6),
                ..AuthorizeUploadParams::default()
            })
            .unwrap();
        let id = authorized.upload.url.rsplit('/').next().unwrap();
        let credential = &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER];
        assert!(matches!(
            plane.receive(id, credential, b"wrong"),
            Err(FileError::SizeMismatch)
        ));
        assert!(matches!(
            plane.take_secret(&authorized.file.uri),
            Err(FileError::Unavailable)
        ));
    }

    #[test]
    fn upload_metadata_is_bounded() {
        let plane = FilePlane::new("https://gitea.example", Duration::from_mins(1)).unwrap();
        assert!(matches!(
            plane.authorize_upload(AuthorizeUploadParams {
                name: Some("x".repeat(MAX_METADATA_CHARACTERS + 1)),
                ..AuthorizeUploadParams::default()
            }),
            Err(FileError::InvalidMetadata)
        ));
    }

    #[test]
    fn expiry_worker_evicts_staged_secret_without_later_file_activity() {
        let plane = FilePlane::new("https://gitea.example", Duration::from_millis(5)).unwrap();
        let authorized = plane
            .authorize_upload(AuthorizeUploadParams::default())
            .unwrap();
        let id = authorized.upload.url.rsplit('/').next().unwrap();
        let credential = &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER];
        plane
            .receive(id, credential, b"short-lived-secret")
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(1);
        while !lock(&plane.staged).is_empty() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }

        assert!(lock(&plane.staged).is_empty());
    }

    #[test]
    fn public_origin_refuses_paths_and_credentials() {
        assert_eq!(
            validate_public_origin("http://gitea:8000/").unwrap(),
            "http://gitea:8000"
        );
        assert_eq!(
            validate_public_origin("http://[::1]:8000/").unwrap(),
            "http://[::1]:8000"
        );
        for invalid in [
            "file:///tmp/upload",
            "https://gitea.example/path",
            "https://user@gitea.example",
        ] {
            assert!(
                validate_public_origin(invalid).is_err(),
                "accepted {invalid}"
            );
        }
    }
}
