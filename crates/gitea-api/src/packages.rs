//! Uploads to Gitea's generic package registry.
//!
//! The registry is not part of Gitea's `OpenAPI` document, so this one request is
//! written by hand. It is sent once, with the service token, and never retried.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use http_body::Frame;
use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE};

use crate::{ApiError, GiteaClient, read_error_message};

/// Longest owner, package name, version, or file name accepted. Gitea stores
/// each in a 255-character column.
pub const MAX_PACKAGE_PART_CHARACTERS: usize = 255;

/// Where one generic package file goes.
#[derive(Debug, Clone, Copy)]
pub struct GenericPackageFile<'a> {
    pub owner: &'a str,
    pub name: &'a str,
    pub version: &'a str,
    pub filename: &'a str,
}

impl GenericPackageFile<'_> {
    /// Apply Gitea's own rules for generic packages, so a call Gitea would
    /// refuse is refused here before anything is sent.
    ///
    /// The rules mirror the pinned Gitea release: owners use ASCII letters, digits, and
    /// `-_.`; in the generic registry, package names use ASCII
    /// letters, digits, and `-_+.`; a one-character name is a letter or digit;
    /// file names use ASCII letters, digits, spaces, and
    /// `-_+=:;.()[]{}~!@#$%^&` with no space at either end; a version has no
    /// space at either end.
    ///
    /// # Errors
    ///
    /// Returns a sentence naming the field and the rule it breaks. It never
    /// quotes the value.
    pub fn validate(&self) -> Result<(), &'static str> {
        for (value, message) in [
            (self.owner, "owner must contain 1 to 255 characters"),
            (self.name, "name must contain 1 to 255 characters"),
            (self.version, "version must contain 1 to 255 characters"),
            (self.filename, "filename must contain 1 to 255 characters"),
        ] {
            if value.is_empty() || value.chars().count() > MAX_PACKAGE_PART_CHARACTERS {
                return Err(message);
            }
        }
        // Gitea user and organization names use ASCII letters, digits, and
        // `-_.`; anything else cannot name an owner.
        if !self
            .owner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            || matches!(self.owner, "." | "..")
        {
            return Err(
                "owner must be a Gitea user or organization name: ASCII letters, digits, and - _ .",
            );
        }
        let name_bytes = self.name.as_bytes();
        if !name_bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'+' | b'.'))
            || self.name == ".."
            || (name_bytes.len() == 1 && !name_bytes[0].is_ascii_alphanumeric())
        {
            return Err(
                "name must use only ASCII letters, digits, and - _ + . and a one-character name must be a letter or digit",
            );
        }
        if self.version.trim() != self.version || matches!(self.version, "." | "..") {
            return Err("version must not start or end with a space and must not be . or ..");
        }
        if !self.filename.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'_'
                        | b'+'
                        | b'='
                        | b':'
                        | b';'
                        | b'.'
                        | b'('
                        | b')'
                        | b'['
                        | b']'
                        | b'{'
                        | b'}'
                        | b'~'
                        | b'!'
                        | b'@'
                        | b'#'
                        | b'$'
                        | b'%'
                        | b'^'
                        | b'&'
                        | b' '
                )
        }) || self.filename.trim() != self.filename
            || matches!(self.filename, "." | "..")
        {
            return Err(
                "filename must use only ASCII letters, digits, spaces, and - _ + = : ; . ( ) [ ] { } ~ ! @ # $ % ^ &, must not start or end with a space, and must not be . or ..",
            );
        }
        Ok(())
    }
}

/// Size of each read when a staged file is sent to Gitea.
const SEND_CHUNK_BYTES: usize = 256 * 1024;

/// Streams a file as a request body, one chunk at a time, so the file is
/// never held whole in memory.
struct FileBody<R> {
    file: R,
    buffer: BytesMut,
    chunk_bytes: usize,
}

impl<R: tokio::io::AsyncRead + Unpin> http_body::Body for FileBody<R> {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = self.get_mut();
        if this.buffer.capacity() == 0 {
            this.buffer.reserve(this.chunk_bytes);
        }
        match tokio_util::io::poll_read_buf(Pin::new(&mut this.file), context, &mut this.buffer) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
            Poll::Ready(Ok(0)) => Poll::Ready(None),
            Poll::Ready(Ok(_)) => Poll::Ready(Some(Ok(Frame::data(this.buffer.split().freeze())))),
        }
    }
}

impl GiteaClient {
    /// Upload one file to the generic package registry, streaming it from
    /// `file` so it is never held whole in memory.
    ///
    /// `file` is dropped when the request is finished with it, which can be
    /// after this call returns and on any runtime thread. A reader whose
    /// closing can block should close itself in the background when dropped.
    ///
    /// The request is sent once with `Content-Length: length`, and `timeout`
    /// replaces the client's usual timeout because a large file takes longer.
    /// Returns Gitea's status, which is 201 for a new file.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Upstream`] with Gitea's status and reason when Gitea
    /// refuses the file, for example 409 when the file already exists in that
    /// version, and a transport error when no status arrived. A dropped
    /// connection after sending began is an unknown outcome.
    pub async fn upload_generic_package(
        &self,
        target: &GenericPackageFile<'_>,
        file: impl tokio::io::AsyncRead + Send + Sync + Unpin + 'static,
        length: u64,
        timeout: Duration,
    ) -> Result<u16, ApiError> {
        target
            .validate()
            .map_err(|reason| ApiError::InvalidArguments(reason.to_owned()))?;
        let url = self.generic_package_url(target)?;
        let body = reqwest::Body::wrap(FileBody {
            file,
            buffer: BytesMut::new(),
            chunk_bytes: SEND_CHUNK_BYTES,
        });
        let response = self
            .http
            .put(url)
            .timeout(timeout)
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(CONTENT_LENGTH, length)
            .body(body)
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
        Ok(status.as_u16())
    }

    /// `{instance}/api/packages/{owner}/generic/{name}/{version}/{filename}`,
    /// with every byte outside the unreserved set percent-encoded.
    fn generic_package_url(&self, target: &GenericPackageFile<'_>) -> Result<url::Url, ApiError> {
        let mut url = self.base_url.clone();
        let api_root = url
            .path()
            .strip_suffix(crate::API_PREFIX)
            .ok_or_else(|| ApiError::InvalidOperation(format!("{url} is not an API root")))?
            .to_owned();
        let path = format!(
            "{api_root}api/packages/{}/generic/{}/{}/{}",
            encode_segment(target.owner),
            encode_segment(target.name),
            encode_segment(target.version),
            encode_segment(target.filename),
        );
        url.set_path(&path);
        Ok(url)
    }
}

fn encode_segment(value: &str) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target<'a>(name: &'a str, version: &'a str, filename: &'a str) -> GenericPackageFile<'a> {
        GenericPackageFile {
            owner: "alice",
            name,
            version,
            filename,
        }
    }

    #[test]
    fn names_follow_gitea_generic_registry_rules() {
        for valid in [
            target("model-weights", "1.0.0", "weights.bin"),
            target("a", "v 1", "x"),
            target("7", "1", "a b#%;=&.tar.gz"),
            target("a+b_c.d", "2026-12-19", "[1]{2}(3)~!@$^"),
        ] {
            assert!(valid.validate().is_ok(), "{valid:?}");
        }
        for invalid in [
            target("", "1", "f"),
            target("_", "1", "f"),
            target("..", "1", "f"),
            target("bad/name", "1", "f"),
            target("café", "1", "f"),
            target("ok", " 1", "f"),
            target("ok", "1 ", "f"),
            target("ok", "..", "f"),
            target("ok", "1", " f"),
            target("ok", "1", "."),
            target("ok", "1", "a/b"),
            target("ok", "1", "a\\b"),
            target("ok", "1", "é"),
            GenericPackageFile {
                owner: "alice/repo",
                ..target("ok", "1", "f")
            },
            GenericPackageFile {
                owner: "   ",
                ..target("ok", "1", "f")
            },
            target(&"n".repeat(256), "1", "f"),
        ] {
            assert!(invalid.validate().is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn the_upload_url_is_beside_the_api_root_and_fully_encoded() {
        let client = GiteaClient::new(
            "https://gitea.example.test/prefix/",
            "",
            Duration::from_secs(1),
        )
        .unwrap();
        let url = client
            .generic_package_url(&target("pkg", "1.0 beta", "a b#%;?.bin"))
            .unwrap();
        assert_eq!(
            url.as_str(),
            "https://gitea.example.test/prefix/api/packages/alice/generic/pkg/1.0%20beta/a%20b%23%25%3B%3F.bin"
        );
    }
}
