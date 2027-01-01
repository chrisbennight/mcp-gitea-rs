//! `prepare_upload` and `prepare_download`: file transfers for clients whose
//! gateway does not implement `files/authorizeUpload` and
//! `files/authorizeDownload`.

use std::sync::Arc;

use base64::Engine as _;
use rmcp::{
    ErrorData as McpError,
    model::{CallToolResult, MetaObject, Tool, ToolAnnotations},
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{
    GiteaMcp,
    files::{AuthorizeDownloadParams, AuthorizeUploadParams, FileDigest, TransferDescriptor},
};

pub(crate) const UPLOAD_TOOL: &str = "prepare_upload";
pub(crate) const DOWNLOAD_TOOL: &str = "prepare_download";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadArguments {
    size: Option<u64>,
    sha256: Option<String>,
}

pub(crate) fn tool_name(name: &str) -> Option<&'static str> {
    [UPLOAD_TOOL, DOWNLOAD_TOOL]
        .into_iter()
        .find(|tool| *tool == name)
}

pub(crate) fn tools() -> [Tool; 2] {
    [
        tool(
            UPLOAD_TOOL,
            "Upload a file without putting it in context. For repository_secret_set, pass no \
             arguments (UTF-8 text up to 64 KiB). For package_upload (over 64 KiB), pass size and \
             sha256. Within 60 seconds, send the exact bytes to upload.url using upload.method and \
             upload.headers, then pass data_file to that tool. One use.",
            &json!({
                "type": "object",
                "properties": {
                    "size": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": crate::package_upload::max_file_bytes(),
                        "description": "File size in bytes."
                    },
                    "sha256": {
                        "type": "string",
                        "pattern": "^[0-9a-fA-F]{64}$",
                        "description": "SHA-256 of the file in hexadecimal."
                    }
                },
                "additionalProperties": false
            }),
        ),
        tool(
            DOWNLOAD_TOOL,
            "Download a complete stored result without putting it in context. Pass a large \
             result's payload.resource_uri as uri. The link works for 60 seconds: request \
             download.url using download.method and download.headers, and save the response to a \
             file. Call again if it fails.",
            &json!({
                "type": "object",
                "properties": {
                    "uri": {"type": "string", "minLength": 1, "maxLength": 512}
                },
                "required": ["uri"],
                "additionalProperties": false
            }),
        ),
    ]
}

fn tool(name: &'static str, description: &'static str, input: &Value) -> Tool {
    let input = Arc::new(input.as_object().cloned().unwrap_or_default());
    let mut tool = Tool::new(name, description, input).with_annotations(
        ToolAnnotations::new()
            .read_only(false)
            .destructive(false)
            .idempotent(false)
            .open_world(false),
    );
    tool.meta = Some(MetaObject(Map::from_iter([
        ("org.cacahuate/risk".to_owned(), json!("mutation")),
        ("org.cacahuate/administrative".to_owned(), json!(false)),
        (crate::SENSITIVE_RESULT_META.to_owned(), json!(true)),
    ])));
    tool
}

impl GiteaMcp {
    pub(crate) fn client_file_result(
        &self,
        tool: &'static str,
        arguments: Option<Map<String, Value>>,
    ) -> Result<CallToolResult, McpError> {
        let (Some(files), Some(origin)) = (&self.files, &self.client_file_origin) else {
            return Err(McpError::internal_error(
                "file transfers are not configured",
                None,
            ));
        };
        let refused = |error| crate::file_authorization_error(&error);
        let value = if tool == UPLOAD_TOOL {
            let arguments = crate::parse_arguments::<UploadArguments>(tool, arguments)?;
            let params = AuthorizeUploadParams {
                size: arguments.size,
                digest: arguments.sha256.as_deref().map(digest).transpose()?,
                ..AuthorizeUploadParams::default()
            };
            let granted = files.authorize_upload(params).map_err(refused)?;
            json!({"data_file": granted.file.uri, "upload": at_origin(granted.upload, origin)})
        } else {
            let params = crate::parse_arguments::<AuthorizeDownloadParams>(tool, arguments)?;
            let granted = files
                .authorize_download(&self.store, params)
                .map_err(refused)?;
            json!({"download": at_origin(granted.download, origin)})
        };
        self.bound_value(tool, &value, true)
    }
}

/// The same link on the HTTPS origin clients can reach.
fn at_origin(mut link: TransferDescriptor, origin: &str) -> TransferDescriptor {
    let path = link.url.rfind("/files/").unwrap_or_default();
    link.url.replace_range(..path, origin);
    link.transport = "https";
    link
}

/// The hexadecimal form `sha256sum` prints, in the form a grant takes.
fn digest(hex: &str) -> Result<FileDigest, McpError> {
    let bytes = (hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| {
            (0..64)
                .step_by(2)
                .map(|at| u8::from_str_radix(&hex[at..at + 2], 16))
                .collect::<Result<Vec<_>, _>>()
                .ok()
        })
        .flatten()
        .ok_or_else(|| McpError::invalid_params("sha256 must be 64 hexadecimal digits", None))?;
    Ok(FileDigest {
        algorithm: "sha-256".to_owned(),
        value: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_digest_is_accepted_as_sha256sum_prints_it() {
        assert_eq!(
            super::digest(&"fF".repeat(32)).unwrap().value,
            "_".repeat(42) + "8"
        );
        for bad in ["ff", &"+f".repeat(32), &"é".repeat(32)] {
            assert!(super::digest(bad).is_err());
        }
    }
}
