//! Disk staging for package files, which can be far larger than memory allows.
//!
//! An upload whose declared size is above the secret limit is written to a file
//! in the operator's staging directory while it arrives, and is sent from that
//! file to Gitea. It is never held whole in memory. Secret uploads never come
//! here: they are at most 64 KiB and stay in memory.
//!
//! The directory may be a network file system, so this module uses only plain
//! files with unique random names: no anonymous temporary files, locks, or
//! change notifications. A staged file is deleted when it is used, when it
//! expires, when its upload fails, and at startup.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use tokio::io::AsyncWriteExt as _;

use super::*;

/// Scheme of a reference to a staged package file.
pub const PACKAGE_STAGED_PREFIX: &str = "gitea-package://staged/";

/// Default largest package file, used when the operator sets no maximum.
pub const DEFAULT_PACKAGE_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

const FILE_PREFIX: &str = "upload-";
const FILE_SUFFIX: &str = ".part";
const PROBE_PREFIX: &str = "probe-";

/// Operator limits for staged package files.
#[derive(Debug, Clone)]
pub struct PackageStaging {
    /// Directory that holds staged files. Nothing else should be stored there.
    pub directory: PathBuf,
    /// Largest single file.
    pub max_file_bytes: u64,
    /// Uploads that are authorized, arriving, staged, or being sent.
    pub max_pending: usize,
    /// Total declared size of all pending uploads.
    pub max_disk_bytes: u64,
    /// Longest time to receive one file's body.
    pub receive_timeout: Duration,
    /// Longest time to send one file to Gitea.
    pub send_timeout: Duration,
}

impl PackageStaging {
    /// Create the directory if needed, delete files left by an earlier
    /// process, and check that a file can be created and deleted there.
    ///
    /// Only names in this server's own pattern are deleted: `upload-` or
    /// `probe-`, an exact 32-byte token, and `.part`. Other files are left
    /// alone, but the directory should still belong to this server alone.
    ///
    /// # Errors
    ///
    /// Returns a description of the failure that names no file.
    pub fn prepare(&self) -> Result<(), String> {
        self.prepare_directory()
            .map_err(|reason| format!("GITEA_MCP_PACKAGE_STAGING_DIR is unusable: {reason}"))
    }

    fn prepare_directory(&self) -> Result<(), String> {
        create_directory(&self.directory)
            .map_err(|error| format!("cannot create the directory ({})", error.kind()))?;
        let entries = fs::read_dir(&self.directory)
            .map_err(|error| format!("cannot list the directory ({})", error.kind()))?;
        // A leftover file that stays would use disk the limits do not count,
        // so failing to list or delete one stops startup.
        for entry in entries {
            let entry =
                entry.map_err(|error| format!("cannot list the directory ({})", error.kind()))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if (is_staged_name(name) || is_probe_name(name)) && !remove_staged_file(&entry.path()) {
                return Err("a file left by an earlier run cannot be deleted".to_owned());
            }
        }
        let probe = self.directory.join(format!(
            "{PROBE_PREFIX}{}{FILE_SUFFIX}",
            random_token().map_err(|_| "secure randomness is unavailable".to_owned())?
        ));
        create_private_file(&probe)
            .map_err(|error| format!("the directory is not writable ({})", error.kind()))?;
        fs::remove_file(&probe).map_err(|error| {
            format!(
                "a file in the directory cannot be deleted ({})",
                error.kind()
            )
        })?;
        Ok(())
    }

    fn path_for(&self, staged_id: &str) -> PathBuf {
        self.directory
            .join(format!("{FILE_PREFIX}{staged_id}{FILE_SUFFIX}"))
    }
}

fn is_staged_name(name: &str) -> bool {
    name.strip_prefix(FILE_PREFIX)
        .and_then(|rest| rest.strip_suffix(FILE_SUFFIX))
        .is_some_and(is_token)
}

fn is_probe_name(name: &str) -> bool {
    name.strip_prefix(PROBE_PREFIX)
        .and_then(|rest| rest.strip_suffix(FILE_SUFFIX))
        .is_some_and(is_token)
}

/// Whether `value` is exactly how [`random_token`] encodes 32 bytes. The
/// decoder refuses an unused low bit that is set, so only the canonical form
/// of each token matches, and a file named by someone else is left alone.
pub(super) fn is_token(value: &str) -> bool {
    value.len() == ENCODED_TOKEN_CHARACTERS
        && base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == TOKEN_BYTES)
}

#[cfg(unix)]
fn create_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    if path.is_dir() {
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

#[cfg(not(unix))]
fn create_directory(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

fn create_private_file(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

/// Delete a staged file and report whether it is gone. A file that is
/// already gone is fine; any other failure is logged without the file's name,
/// because the name contains the upload reference, and startup deletes what
/// is left.
fn remove_staged_file(path: &Path) -> bool {
    match fs::remove_file(path) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => true,
        Err(error) => {
            tracing::warn!(
                target: "gitea_server::diagnostics",
                %error,
                "could not delete a staged package file"
            );
            false
        }
    }
}

#[derive(Default)]
struct Usage {
    pending: usize,
    bytes: u64,
}

/// One pending upload's share of the staging limits, and its file.
///
/// Dropping it deletes the file, if one was created, and returns the share,
/// whatever stage the upload reached. It moves from the grant to the upload,
/// to the staged file, and finally to the call that sends the file to Gitea.
///
/// File work that can stall on a network file system runs on the runtime's
/// blocking threads and owns the reservation while it runs. A deletion
/// therefore always comes after the creation or opening it follows, even when
/// the request that started that work has given up waiting.
pub(super) struct Reservation {
    usage: Arc<Mutex<Usage>>,
    bytes: u64,
    path: PathBuf,
    created: bool,
    runtime: Option<tokio::runtime::Handle>,
}

impl Reservation {
    fn release(usage: &Mutex<Usage>, bytes: u64, path: Option<&Path>) {
        // A file that could not be deleted still occupies the disk, so its
        // share of the disk total stays counted until the next startup
        // deletes it.
        let deleted = path.is_none_or(remove_staged_file);
        let mut usage = lock(usage);
        usage.pending = usage.pending.saturating_sub(1);
        if deleted {
            usage.bytes = usage.bytes.saturating_sub(bytes);
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let usage = Arc::clone(&self.usage);
        let bytes = self.bytes;
        if !self.created {
            // Nothing was written, so there is nothing to delete.
            Self::release(&usage, bytes, None);
            return;
        }
        let path = std::mem::take(&mut self.path);
        // Deleting runs on a blocking thread, so a stalled network file system
        // holds up neither request handling nor the expiry thread, which also
        // evicts secrets.
        match self
            .runtime
            .clone()
            .or_else(|| tokio::runtime::Handle::try_current().ok())
        {
            Some(runtime) => {
                runtime.spawn_blocking(move || Self::release(&usage, bytes, Some(&path)));
            }
            None => Self::release(&usage, bytes, Some(&path)),
        }
    }
}

pub(super) struct PackageTicket {
    credential_hash: [u8; 32],
    staged_id: String,
    size: u64,
    digest: [u8; 32],
    pub(super) expires_at: Instant,
    reservation: Reservation,
}

pub(super) struct StagedPackageFile {
    size: u64,
    digest: [u8; 32],
    pub(super) expires_at: Instant,
    reservation: Reservation,
}

pub(super) struct Packages {
    config: PackageStaging,
    runtime: Option<tokio::runtime::Handle>,
    usage: Arc<Mutex<Usage>>,
    pub(super) tickets: Mutex<HashMap<String, PackageTicket>>,
    pub(super) staged: Arc<Mutex<HashMap<String, StagedPackageFile>>>,
}

impl Packages {
    pub(super) fn new(config: PackageStaging) -> Self {
        Self {
            config,
            runtime: tokio::runtime::Handle::try_current().ok(),
            usage: Arc::new(Mutex::new(Usage::default())),
            tickets: Mutex::new(HashMap::new()),
            staged: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(super) fn config(&self) -> &PackageStaging {
        &self.config
    }

    /// Remove expired grants and staged files. They are dropped, which deletes
    /// their files, only after the map locks are released.
    pub(super) fn sweep(&self, now: Instant) {
        let expired_tickets: Vec<_> = lock(&self.tickets)
            .extract_if(|_, ticket| now > ticket.expires_at)
            .collect();
        let expired_files: Vec<_> = lock(&self.staged)
            .extract_if(|_, staged| now > staged.expires_at)
            .collect();
        drop(expired_tickets);
        drop(expired_files);
    }

    pub(super) fn next_expiry(&self) -> Option<Instant> {
        let ticket = lock(&self.tickets)
            .values()
            .map(|ticket| ticket.expires_at)
            .min();
        let staged = lock(&self.staged)
            .values()
            .map(|staged| staged.expires_at)
            .min();
        ticket.into_iter().chain(staged).min()
    }

    pub(super) fn authorize(
        &self,
        size: u64,
        digest: [u8; 32],
        ttl: Duration,
    ) -> Result<(String, String, String), FileError> {
        if size > self.config.max_file_bytes {
            return Err(FileError::TooLarge);
        }
        let upload_id = random_token()?;
        let staged_id = random_token()?;
        let credential = random_token()?;
        let reservation = {
            let mut usage = lock(&self.usage);
            if usage.pending >= self.config.max_pending {
                return Err(FileError::TooManyOutstanding);
            }
            if usage.bytes.saturating_add(size) > self.config.max_disk_bytes {
                return Err(FileError::StorageFull);
            }
            usage.pending += 1;
            usage.bytes += size;
            Reservation {
                usage: Arc::clone(&self.usage),
                bytes: size,
                path: self.config.path_for(&staged_id),
                created: false,
                runtime: self.runtime.clone(),
            }
        };
        lock(&self.tickets).insert(
            upload_id.clone(),
            PackageTicket {
                credential_hash: sha256(credential.as_bytes()),
                staged_id: staged_id.clone(),
                size,
                digest,
                expires_at: Instant::now() + ttl,
                reservation,
            },
        );
        Ok((upload_id, staged_id, credential))
    }

    /// Check a grant's credential without consuming it.
    pub(super) fn verify(&self, id: &str, credential: &str) -> Result<(), FileError> {
        let mut tickets = lock(&self.tickets);
        let ticket = tickets.get(id).ok_or(FileError::Unauthorized)?;
        if !credential_matches(&ticket.credential_hash, credential) {
            return Err(FileError::Unauthorized);
        }
        if Instant::now() > ticket.expires_at {
            let expired = tickets.remove(id);
            drop(tickets);
            drop(expired);
            return Err(FileError::Expired);
        }
        Ok(())
    }

    /// Claim a grant for its body. The file is created by the first write.
    ///
    /// A wrong credential, or a declared length that differs from the grant,
    /// is refused without consuming the grant. Once claimed, the grant cannot
    /// be used again, even if the body then fails.
    pub(super) fn begin(
        &self,
        id: &str,
        credential: &str,
        content_length: Option<u64>,
        ttl: Duration,
    ) -> Result<PackageReceiver, FileError> {
        let ticket = {
            let mut tickets = lock(&self.tickets);
            let ticket = tickets.get(id).ok_or(FileError::Unauthorized)?;
            if !credential_matches(&ticket.credential_hash, credential) {
                return Err(FileError::Unauthorized);
            }
            if Instant::now() > ticket.expires_at {
                let expired = tickets.remove(id);
                drop(tickets);
                drop(expired);
                return Err(FileError::Expired);
            }
            if content_length.is_some_and(|length| length != ticket.size) {
                return Err(FileError::SizeMismatch);
            }
            tickets.remove(id).ok_or(FileError::Unauthorized)?
        };
        Ok(PackageReceiver {
            file: None,
            hasher: Sha256::new(),
            written: 0,
            size: ticket.size,
            digest: ticket.digest,
            staged_id: ticket.staged_id,
            reservation: Some(ticket.reservation),
            staged: Arc::clone(&self.staged),
            ttl,
        })
    }

    /// Take a staged file once, open for reading. Opening it is limited by
    /// the send time limit, so a stalled file system cannot hold the call.
    pub(super) async fn take(&self, id: &str) -> Result<StagedPackage, FileError> {
        let staged = lock(&self.staged)
            .remove(id)
            .ok_or(FileError::Unavailable)?;
        if Instant::now() > staged.expires_at {
            return Err(FileError::Unavailable);
        }
        let StagedPackageFile {
            size,
            digest,
            reservation,
            ..
        } = staged;
        let opening = tokio::task::spawn_blocking(move || {
            // The open file goes straight into a body that owns the
            // reservation, so wherever it is dropped, including a result
            // nobody waits for and a file of the wrong size, it is closed in
            // the background before it is deleted.
            let (file, length) = fs::File::open(&reservation.path)
                .and_then(|file| file.metadata().map(|metadata| (file, metadata.len())))?;
            let body = StagedBody {
                file: Some(tokio::fs::File::from_std(file)),
                reservation: Some(reservation),
            };
            io::Result::Ok((body, length))
        });
        let (body, length) = tokio::time::timeout(self.config.send_timeout, opening)
            .await
            .map_err(|error| FileError::StorageFailed(error.to_string()))?
            .map_err(|error| FileError::StorageFailed(error.to_string()))?
            .map_err(|error| FileError::StorageFailed(error.to_string()))?;
        if length != size {
            return Err(FileError::SizeMismatch);
        }
        Ok(StagedPackage {
            size,
            sha256: digest,
            body,
        })
    }
}

fn credential_matches(hash: &[u8; 32], credential: &str) -> bool {
    let presented = sha256(credential.as_bytes());
    subtle::ConstantTimeEq::ct_eq(&presented[..], &hash[..]).into()
}

/// Writes one package upload to its staged file while it arrives.
///
/// The file is published for use only after the whole body matches the
/// declared size and any declared digest. Dropping the receiver before then,
/// for example when the body fails or times out, deletes the file.
pub struct PackageReceiver {
    file: Option<tokio::fs::File>,
    hasher: Sha256,
    written: u64,
    size: u64,
    digest: [u8; 32],
    staged_id: String,
    /// `None` only while the file is being created, or after that was
    /// abandoned; the creating task then owns it.
    reservation: Option<Reservation>,
    staged: Arc<Mutex<HashMap<String, StagedPackageFile>>>,
    ttl: Duration,
}

impl PackageReceiver {
    async fn create_file(&mut self) -> Result<tokio::fs::File, FileError> {
        let mut reservation = self
            .reservation
            .take()
            .ok_or_else(|| FileError::StorageFailed("the upload already ended".to_owned()))?;
        let created = tokio::task::spawn_blocking(move || {
            let created = create_private_file(&reservation.path);
            // Only a file that exists needs deleting; a failed create must not
            // leave its share counted because a deletion then also failed.
            reservation.created = created.is_ok();
            (reservation, created)
        })
        .await;
        let (reservation, created) =
            created.map_err(|error| FileError::StorageFailed(error.to_string()))?;
        self.reservation = Some(reservation);
        let file = created.map_err(|error| {
            tracing::warn!(
                target: "gitea_server::diagnostics",
                %error,
                "could not create a staged package file"
            );
            FileError::StorageFailed(error.to_string())
        })?;
        Ok(tokio::fs::File::from_std(file))
    }

    /// Append one chunk of the body.
    ///
    /// # Errors
    ///
    /// Refuses a body longer than declared, or a write that fails.
    pub async fn write(&mut self, chunk: &[u8]) -> Result<(), FileError> {
        let length = chunk.len() as u64;
        if self.written.saturating_add(length) > self.size {
            return Err(FileError::SizeMismatch);
        }
        self.hasher.update(chunk);
        if self.file.is_none() {
            let file = self.create_file().await?;
            self.file = Some(file);
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| FileError::StorageFailed("the upload already ended".to_owned()))?;
        file.write_all(chunk).await.map_err(|error| {
            tracing::warn!(
                target: "gitea_server::diagnostics",
                %error,
                "could not write a staged package file"
            );
            FileError::StorageFailed(error.to_string())
        })?;
        self.written += length;
        Ok(())
    }

    /// Check the completed body and make the file available to `package_upload`.
    ///
    /// # Errors
    ///
    /// Refuses a short body, a digest mismatch, or a write that fails.
    pub async fn finish(mut self) -> Result<(), FileError> {
        if self.written != self.size {
            return Err(FileError::SizeMismatch);
        }
        self.file
            .as_mut()
            .ok_or(FileError::SizeMismatch)?
            .flush()
            .await
            .map_err(|error| FileError::StorageFailed(error.to_string()))?;
        let digest: [u8; 32] = std::mem::take(&mut self.hasher).finalize().into();
        if digest != self.digest {
            return Err(FileError::DigestMismatch);
        }
        let file = self
            .file
            .take()
            .ok_or_else(|| FileError::StorageFailed("the upload already ended".to_owned()))?;
        let reservation = self
            .reservation
            .take()
            .ok_or_else(|| FileError::StorageFailed("the upload already ended".to_owned()))?;
        let reservation = close_then_return(file, reservation)
            .await
            .map_err(|error| FileError::StorageFailed(error.to_string()))?
            .map_err(|error| FileError::StorageFailed(error.to_string()))?;
        lock(&self.staged).insert(
            std::mem::take(&mut self.staged_id),
            StagedPackageFile {
                size: self.size,
                digest,
                expires_at: Instant::now() + self.ttl,
                reservation,
            },
        );
        Ok(())
    }
}

impl Drop for PackageReceiver {
    /// An unfinished upload's file is closed, after any write still in
    /// progress, before its reservation deletes it. An unlinked file that is
    /// still open keeps its disk space, so releasing the share earlier would
    /// let another upload claim space that is still in use.
    fn drop(&mut self) {
        let (Some(file), Some(reservation)) = (self.file.take(), self.reservation.take()) else {
            return;
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            drop(close_then_return(file, reservation));
        } else {
            drop(file);
            drop(reservation);
        }
    }
}

/// Close `file` in the background, waiting for any write in progress and
/// closing on a blocking thread, because closing can wait for a network file
/// system to write back. The task owns the reservation and returns it once the
/// file is closed; if nobody waits for it, the reservation is dropped then,
/// which deletes the file.
fn close_then_return(
    file: tokio::fs::File,
    reservation: Reservation,
) -> tokio::task::JoinHandle<Result<Reservation, tokio::task::JoinError>> {
    tokio::spawn(async move {
        let file = file.into_std().await;
        tokio::task::spawn_blocking(move || {
            close_staged_file(file);
            reservation
        })
        .await
    })
}

/// Close a staged file. Call it only on a blocking thread, because closing
/// can wait for a network file system to write back.
fn close_staged_file(file: fs::File) {
    #[cfg(test)]
    tests::record_close(&file);
    drop(file);
}

/// A file taken for `package_upload`, with the size and SHA-256 checked when it
/// arrived.
pub struct StagedPackage {
    pub size: u64,
    pub sha256: [u8; 32],
    pub body: StagedBody,
}

/// A taken package file, open at its start, that owns its share of the
/// staging limits.
///
/// Dropping it closes the file in the background, after any read still in
/// progress, and only then deletes the file and returns its share. An
/// unlinked file that is still open keeps its disk space, so returning the
/// share earlier would let another upload claim space that is still in use.
pub struct StagedBody {
    /// Both are `None` only after the body has been dropped.
    file: Option<tokio::fs::File>,
    reservation: Option<Reservation>,
}

impl tokio::io::AsyncRead for StagedBody {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut().file.as_mut() {
            Some(file) => std::pin::Pin::new(file).poll_read(context, buffer),
            None => std::task::Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}

impl Drop for StagedBody {
    fn drop(&mut self) {
        let (Some(file), Some(reservation)) = (self.file.take(), self.reservation.take()) else {
            return;
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            drop(close_then_return(file, reservation));
        } else {
            drop(file);
            drop(reservation);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each staged file closed through [`close_staged_file`]: its inode and
    /// the thread that closed it.
    static CLOSES: Mutex<Vec<(u64, std::thread::ThreadId)>> = Mutex::new(Vec::new());

    pub(super) fn record_close(file: &fs::File) {
        #[cfg(unix)]
        if let Ok(metadata) = file.metadata() {
            use std::os::unix::fs::MetadataExt as _;
            lock(&CLOSES).push((metadata.ino(), std::thread::current().id()));
        }
        #[cfg(not(unix))]
        let _ = file;
    }

    /// How many closes are recorded so far. A test passes this to
    /// [`closing_thread`] so that an earlier file with a reused inode does not
    /// count.
    #[cfg(unix)]
    fn closes_so_far() -> usize {
        lock(&CLOSES).len()
    }

    #[cfg(unix)]
    fn closing_thread(inode: u64, since: usize) -> Option<std::thread::ThreadId> {
        lock(&CLOSES)
            .iter()
            .skip(since)
            .find(|(closed, _)| *closed == inode)
            .map(|(_, thread)| *thread)
    }

    /// Writes to a named pipe once, at the latest when dropped, so a read
    /// stalled on it always ends, even when an assertion fails first.
    #[cfg(unix)]
    struct Unblock(Option<fs::File>);

    #[cfg(unix)]
    impl Unblock {
        fn now(&mut self) {
            if let Some(mut writer) = self.0.take() {
                io::Write::write_all(&mut writer, b"unblock").unwrap();
            }
        }
    }

    #[cfg(unix)]
    impl Drop for Unblock {
        fn drop(&mut self) {
            if let Some(mut writer) = self.0.take() {
                let _ = io::Write::write_all(&mut writer, b"unblock");
            }
        }
    }

    fn usage_of(plane: &FilePlane) -> (usize, u64) {
        let usage = lock(&plane.packages.as_ref().unwrap().usage);
        (usage.pending, usage.bytes)
    }

    pub(crate) fn staging_directory(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "mcp-gitea-rs-test-{label}-{}",
            random_token().expect("random")
        ))
    }

    fn staging(directory: PathBuf) -> PackageStaging {
        PackageStaging {
            directory,
            max_file_bytes: 1024 * 1024,
            max_pending: 2,
            max_disk_bytes: 1536 * 1024,
            receive_timeout: Duration::from_secs(5),
            send_timeout: Duration::from_secs(5),
        }
    }

    fn plane(directory: &Path) -> Arc<FilePlane> {
        FilePlane::with_package_staging(
            "https://gitea.example.test",
            Duration::from_mins(1),
            crate::DEFAULT_MAX_STORED_BYTES,
            Some(staging(directory.to_path_buf())),
        )
        .expect("file plane")
    }

    fn digest_of(bytes: &[u8]) -> FileDigest {
        FileDigest {
            algorithm: "sha-256".to_owned(),
            value: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha256(bytes)),
        }
    }

    fn staged_names(directory: &Path) -> Vec<String> {
        fs::read_dir(directory)
            .expect("directory")
            .map(|entry| entry.expect("entry").file_name().into_string().unwrap())
            .collect()
    }

    /// Deletion runs on a blocking thread inside the runtime, so wait for it.
    async fn wait_until_empty(directory: &Path) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !staged_names(directory).is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        staged_names(directory)
    }

    async fn stage(plane: &FilePlane, bytes: &[u8]) -> String {
        let authorized = plane
            .authorize_upload(AuthorizeUploadParams {
                size: Some(bytes.len() as u64),
                digest: Some(digest_of(bytes)),
                ..AuthorizeUploadParams::default()
            })
            .expect("authorization");
        let id = authorized.upload.url.rsplit('/').next().unwrap();
        let credential = &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER];
        let mut receiver = plane
            .begin_package_upload(id, credential, Some(bytes.len() as u64))
            .expect("claim");
        for chunk in bytes.chunks(64 * 1024) {
            receiver.write(chunk).await.expect("write");
        }
        receiver.finish().await.expect("finish");
        authorized.file.uri
    }

    #[tokio::test]
    async fn startup_deletes_only_files_this_module_created() {
        let directory = staging_directory("startup");
        fs::create_dir_all(&directory).unwrap();
        let leftover = format!("{FILE_PREFIX}{}{FILE_SUFFIX}", random_token().unwrap());
        fs::write(directory.join(&leftover), b"left by a stopped process").unwrap();
        fs::write(directory.join("operator-notes.txt"), b"keep").unwrap();
        // 43 characters that no 32-byte token encodes to: its last symbol
        // would leave unused bits set.
        let lookalike = "upload-release-weights-2026-12-20-amd64-archive-v1.part";
        fs::write(directory.join(lookalike), b"keep").unwrap();

        let _plane = plane(&directory);

        let mut kept = staged_names(&directory);
        kept.sort();
        assert_eq!(kept, ["operator-notes.txt", lookalike]);
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn an_unwritable_directory_is_refused_at_startup() {
        let file = staging_directory("not-a-directory");
        fs::write(&file, b"a file where the directory should be").unwrap();
        let error = staging(file.clone())
            .prepare()
            .expect_err("not a directory");
        assert!(!error.contains(file.to_str().unwrap()), "{error}");
        fs::remove_file(&file).unwrap();
    }

    #[tokio::test]
    async fn a_large_upload_is_staged_on_disk_and_deleted_when_taken() {
        let directory = staging_directory("take");
        let plane = plane(&directory);
        let bytes = vec![7_u8; 200 * 1024];
        let uri = stage(&plane, &bytes).await;
        assert!(uri.starts_with(PACKAGE_STAGED_PREFIX));
        assert_eq!(staged_names(&directory).len(), 1);

        let package = plane.take_package(&uri).await.expect("take");
        assert_eq!(package.size, bytes.len() as u64);
        assert_eq!(package.sha256, sha256(&bytes));
        assert!(matches!(
            plane.take_package(&uri).await,
            Err(FileError::Unavailable)
        ));
        let body = package.body;
        assert_eq!(staged_names(&directory).len(), 1, "kept while sending");
        drop(body);
        assert!(wait_until_empty(&directory).await.is_empty());
        fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn digest_and_size_mismatches_never_publish_a_file() {
        let directory = staging_directory("mismatch");
        let plane = plane(&directory);
        let bytes = vec![1_u8; 100 * 1024];
        let authorized = plane
            .authorize_upload(AuthorizeUploadParams {
                size: Some(bytes.len() as u64),
                digest: Some(digest_of(b"different content")),
                ..AuthorizeUploadParams::default()
            })
            .unwrap();
        let id = authorized.upload.url.rsplit('/').next().unwrap();
        let credential = &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER];
        assert!(matches!(
            plane.begin_package_upload(id, credential, Some(5)),
            Err(FileError::SizeMismatch)
        ));
        let mut receiver = plane
            .begin_package_upload(id, credential, None)
            .expect("a refused length does not burn the grant");
        receiver.write(&bytes).await.unwrap();
        assert!(matches!(
            receiver.finish().await,
            Err(FileError::DigestMismatch)
        ));
        assert!(matches!(
            plane.take_package(&authorized.file.uri).await,
            Err(FileError::Unavailable)
        ));

        let authorized = plane
            .authorize_upload(AuthorizeUploadParams {
                size: Some(bytes.len() as u64),
                digest: Some(digest_of(&bytes)),
                ..AuthorizeUploadParams::default()
            })
            .unwrap();
        let id = authorized.upload.url.rsplit('/').next().unwrap();
        let credential = &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER];
        let mut receiver = plane.begin_package_upload(id, credential, None).unwrap();
        receiver.write(&bytes[1..]).await.unwrap();
        assert!(matches!(
            receiver.finish().await,
            Err(FileError::SizeMismatch)
        ));
        assert!(
            matches!(
                plane.begin_package_upload(id, credential, None),
                Err(FileError::Unauthorized)
            ),
            "a claimed grant cannot be reused"
        );
        assert!(wait_until_empty(&directory).await.is_empty());
        fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn pending_count_and_disk_total_are_bounded() {
        let directory = staging_directory("limits");
        let plane = plane(&directory);
        let request = |size: u64| AuthorizeUploadParams {
            size: Some(size),
            digest: Some(digest_of(b"declared")),
            ..AuthorizeUploadParams::default()
        };
        assert!(matches!(
            plane.authorize_upload(request(1024 * 1024 + 1)),
            Err(FileError::TooLarge)
        ));
        let first = plane.authorize_upload(request(1024 * 1024)).unwrap();
        assert!(matches!(
            plane.authorize_upload(request(1024 * 1024)),
            Err(FileError::StorageFull)
        ));
        let _second = plane.authorize_upload(request(512 * 1024)).unwrap();
        assert!(matches!(
            plane.authorize_upload(request(100 * 1024)),
            Err(FileError::TooManyOutstanding)
        ));
        // A small upload stays in memory and does not use disk capacity.
        plane
            .authorize_upload(request(1024))
            .expect("memory uploads are separate");
        drop(first);
        fs::remove_dir_all(&directory).unwrap();
    }

    /// The test runs on a single-threaded runtime, so its own thread is the
    /// only async worker.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_staged_file_of_the_wrong_size_is_closed_off_the_worker() {
        use std::os::unix::fs::MetadataExt as _;
        let directory = staging_directory("wrong-size");
        let plane = plane(&directory);
        let uri = stage(&plane, &vec![4_u8; 100 * 1024]).await;
        let path = directory.join(&staged_names(&directory)[0]);
        io::Write::write_all(
            &mut fs::OpenOptions::new().append(true).open(&path).unwrap(),
            b"x",
        )
        .unwrap();
        let inode = fs::metadata(&path).unwrap().ino();
        let since = closes_so_far();

        assert!(matches!(
            plane.take_package(&uri).await,
            Err(FileError::SizeMismatch)
        ));

        // The file is closed before it is deleted, so once it is gone its
        // close is recorded.
        assert!(wait_until_empty(&directory).await.is_empty());
        let closed_on = closing_thread(inode, since).expect("closed through the staged-file close");
        assert_ne!(closed_on, std::thread::current().id());
        fs::remove_dir_all(&directory).unwrap();
    }

    /// A read stalled on the staging volume keeps the file open, so its share
    /// stays counted until the read returns and the file is closed. A named
    /// pipe with no data stands in for the stalled volume.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_dropped_body_returns_its_share_only_after_a_stalled_read_ends() {
        use std::os::unix::fs::MetadataExt as _;
        use tokio::io::AsyncReadExt as _;
        let directory = staging_directory("stalled-read");
        let plane = plane(&directory);
        let packages = plane.packages.as_ref().unwrap();
        let size = 100 * 1024;
        let (upload_id, staged_id, _) = packages
            .authorize(size, [0; 32], Duration::from_mins(1))
            .unwrap();
        let mut reservation = lock(&packages.tickets)
            .remove(&upload_id)
            .unwrap()
            .reservation;
        let pipe = packages.config.path_for(&staged_id);
        let made = std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap();
        assert!(made.success());
        reservation.created = true;
        // Opening for reading and writing does not wait for a writer.
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pipe)
            .unwrap();
        let inode = file.metadata().unwrap().ino();
        let since = closes_so_far();
        let mut unblock = Unblock(Some(
            fs::OpenOptions::new().write(true).open(&pipe).unwrap(),
        ));
        let mut body = StagedBody {
            file: Some(tokio::fs::File::from_std(file)),
            reservation: Some(reservation),
        };
        let mut buffer = [0_u8; 16];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), body.read(&mut buffer))
                .await
                .is_err(),
            "the read is stalled"
        );

        drop(body);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            usage_of(&plane),
            (1, size),
            "returned while the read stalled"
        );
        assert!(pipe.exists(), "deleted while the read stalled");
        assert_eq!(closing_thread(inode, since), None);

        unblock.now();
        let deadline = Instant::now() + Duration::from_secs(5);
        while usage_of(&plane) != (0, 0) {
            assert!(Instant::now() < deadline, "the share was never returned");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!pipe.exists());
        let closed_on = closing_thread(inode, since).expect("closed before the share returned");
        assert_ne!(closed_on, std::thread::current().id());
        fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn expiry_deletes_a_staged_file_that_is_never_used() {
        let directory = staging_directory("expiry");
        let plane = FilePlane::with_package_staging(
            "https://gitea.example.test",
            Duration::from_millis(50),
            crate::DEFAULT_MAX_STORED_BYTES,
            Some(staging(directory.clone())),
        )
        .unwrap();
        stage(&plane, &vec![3_u8; 100 * 1024]).await;
        assert_eq!(staged_names(&directory).len(), 1);
        assert!(wait_until_empty(&directory).await.is_empty());
        // The share is returned just after the file is deleted, on another
        // thread, so wait for the counters themselves to reach zero.
        let usage = Arc::clone(&plane.packages.as_ref().unwrap().usage);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let (pending, bytes) = {
                let usage = lock(&usage);
                (usage.pending, usage.bytes)
            };
            if (pending, bytes) == (0, 0) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expiry left {pending} uploads and {bytes} bytes counted"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn an_unused_grant_returns_its_share_when_it_expires() {
        let directory = staging_directory("unused");
        let plane = FilePlane::with_package_staging(
            "https://gitea.example.test",
            Duration::from_millis(20),
            crate::DEFAULT_MAX_STORED_BYTES,
            Some(staging(directory.clone())),
        )
        .unwrap();
        let request = || AuthorizeUploadParams {
            size: Some(1024 * 1024),
            digest: Some(digest_of(b"declared")),
            ..AuthorizeUploadParams::default()
        };
        plane.authorize_upload(request()).unwrap();
        assert!(matches!(
            plane.authorize_upload(request()),
            Err(FileError::StorageFull)
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        plane
            .authorize_upload(request())
            .expect("the expired grant returned its share without a file to delete");
        fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn references_cannot_cross_between_secret_and_package_uploads() {
        let directory = staging_directory("cross");
        let plane = plane(&directory);
        let uri = stage(&plane, &vec![9_u8; 100 * 1024]).await;
        assert!(matches!(plane.take_secret(&uri), Err(FileError::WrongTool)));
        plane
            .take_package(&uri)
            .await
            .expect("the refusal did not consume the package file");

        let secret = b"secret value";
        let authorized = plane
            .authorize_upload(AuthorizeUploadParams {
                size: Some(secret.len() as u64),
                ..AuthorizeUploadParams::default()
            })
            .unwrap();
        let id = authorized.upload.url.rsplit('/').next().unwrap();
        let credential = &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER];
        plane.receive(id, credential, secret).unwrap();
        assert!(matches!(
            plane.take_package(&authorized.file.uri).await,
            Err(FileError::WrongTool)
        ));
        assert_eq!(
            plane.take_secret(&authorized.file.uri).unwrap().as_str(),
            "secret value",
            "the refusal did not consume the secret"
        );
        fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn a_package_grant_needs_a_digest_and_enabled_staging() {
        let directory = staging_directory("grant");
        let plane = plane(&directory);
        let large = AuthorizeUploadParams {
            size: Some(100 * 1024),
            ..AuthorizeUploadParams::default()
        };
        assert!(matches!(
            plane.authorize_upload(large.clone()),
            Err(FileError::DigestRequired)
        ));
        let memory_only =
            FilePlane::new("https://gitea.example.test", Duration::from_mins(1)).unwrap();
        assert!(matches!(
            memory_only.authorize_upload(large),
            Err(FileError::PackagesDisabled)
        ));
        fs::remove_dir_all(&directory).unwrap();
    }
}
