//! Transfers for clients whose gateway does not implement the file extension.
//!
//! These wrap the same grants. The links name the origin clients can reach and
//! work once, and an upload reference is redeemed only for its caller.

use super::*;
use crate::{owners::ResourceOwner, resources::ResourceStore};

const CLIENT_PREFIX: &str = "gitea-upload://prepared/";
/// Unused references outlive their upload, so this bounds the memory they hold.
const MAX_CLIENT_UPLOADS: usize = 1024;

pub(super) struct ClientUpload {
    owner: Option<ResourceOwner>,
    staged_uri: String,
    pub(super) expires_at: Instant,
}

impl FilePlane {
    /// Authorize an upload that only `owner` can use, returning the reference
    /// for `data_file` and the upload link.
    ///
    /// # Errors
    ///
    /// Refuses the same declarations as [`Self::authorize_upload`].
    pub fn prepare_upload(
        &self,
        origin: &str,
        owner: Option<ResourceOwner>,
        params: AuthorizeUploadParams,
    ) -> Result<(String, TransferDescriptor), FileError> {
        let token = random_token()?;
        if lock(&self.client_uploads).len() >= MAX_CLIENT_UPLOADS {
            return Err(FileError::TooManyOutstanding);
        }
        let granted = self.authorize_upload(params)?;
        // The link, a slow body, and the staged file each have their own
        // deadline. This entry outlasts them; without it the reference is refused.
        let receive = self
            .package_staging()
            .map_or(Duration::ZERO, |staging| staging.receive_timeout);
        lock(&self.client_uploads).insert(
            token.clone(),
            ClientUpload {
                owner,
                staged_uri: granted.file.uri,
                expires_at: Instant::now() + self.ttl * 3 + receive,
            },
        );
        Ok((
            format!("{CLIENT_PREFIX}{token}"),
            self.at_origin(granted.upload, origin),
        ))
    }

    /// The staged file behind `uri`. Only a reference from
    /// [`Self::prepare_upload`] is tied to a caller; others pass through.
    ///
    /// # Errors
    ///
    /// Refuses an unknown or expired reference, or one of another caller.
    pub fn resolve_upload(
        &self,
        owner: Option<&ResourceOwner>,
        uri: String,
    ) -> Result<String, FileError> {
        let Some(token) = uri.strip_prefix(CLIENT_PREFIX) else {
            return Ok(uri);
        };
        lock(&self.client_uploads)
            .get(token)
            .filter(|upload| upload.owner.as_ref() == owner)
            .map(|upload| upload.staged_uri.clone())
            .ok_or(FileError::Unavailable)
    }

    /// Drop the reference to a staged file that was taken.
    pub(super) fn forget_client_upload(&self, staged_uri: &str) {
        lock(&self.client_uploads).retain(|_, upload| upload.staged_uri != staged_uri);
    }

    /// Authorize one download of a stored result owned by this identity.
    ///
    /// # Errors
    ///
    /// Refuses the same requests as [`Self::authorize_download`].
    pub fn prepare_download(
        &self,
        origin: &str,
        store: &Arc<ResourceStore>,
        params: AuthorizeDownloadParams,
    ) -> Result<TransferDescriptor, FileError> {
        let link = self.authorize_download(store, params)?.download;
        let id = link.url.rsplit('/').next().unwrap_or_default();
        lock(&self.downloads)
            .get_mut(id)
            .ok_or(FileError::Unauthorized)?
            .once = true;
        Ok(self.at_origin(link, origin))
    }

    fn at_origin(&self, mut link: TransferDescriptor, origin: &str) -> TransferDescriptor {
        link.url = link.url.replacen(&self.public_origin, origin, 1);
        link.transport = "https";
        link
    }
}
