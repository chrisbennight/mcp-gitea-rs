//! `package_upload`: publish one uploaded file to Gitea's generic package
//! registry without its bytes passing through the model.

use std::{
    borrow::Cow,
    sync::{Arc, OnceLock},
};

use rmcp::model::{MetaObject, Tool, ToolAnnotations};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::files::DEFAULT_PACKAGE_MAX_BYTES;

pub const TOOL_NAME: &str = "package_upload";

static MAX_FILE_BYTES: OnceLock<u64> = OnceLock::new();

/// Set the largest package file published in the tool schema's `x-mcp-file`
/// declaration, which a gateway enforces before it sends the file.
///
/// Call once at startup, before the tool list is first built.
///
/// # Errors
///
/// Returns the value already in effect when it was set earlier or the tool
/// list was already built.
pub fn set_max_file_bytes(bytes: u64) -> Result<(), u64> {
    MAX_FILE_BYTES.set(bytes).map_err(|_| max_file_bytes())
}

/// The largest package file this process accepts.
#[must_use]
pub fn max_file_bytes() -> u64 {
    *MAX_FILE_BYTES.get_or_init(|| DEFAULT_PACKAGE_MAX_BYTES)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Arguments {
    pub(super) owner: String,
    pub(super) name: String,
    pub(super) version: String,
    pub(super) filename: String,
    pub(super) data_file: String,
}

impl Arguments {
    pub(super) fn target(&self) -> gitea_api::GenericPackageFile<'_> {
        gitea_api::GenericPackageFile {
            owner: &self.owner,
            name: &self.name,
            version: &self.version,
            filename: &self.filename,
        }
    }
}

pub(crate) fn tool() -> Tool {
    let part = |description: &str| {
        json!({
            "type": "string",
            "minLength": 1,
            "maxLength": gitea_api::MAX_PACKAGE_PART_CHARACTERS,
            "description": description
        })
    };
    let mut tool = Tool::new(
        Cow::Borrowed(TOOL_NAME),
        Cow::Borrowed(
            "Publish one file to Gitea's generic package registry from an uploaded file. Pass \
             data_file as an MCP file upload, never as inline text; the file must be larger \
             than 64 KiB, with its size and SHA-256 declared. The file is sent to Gitea \
             once with the server's own credential and is never returned. Gitea refuses a file \
             name that already exists in that package version with HTTP 409.",
        ),
        Arc::new(
            json!({
                "type": "object",
                "properties": {
                    "owner": part("User or organization that owns the package."),
                    "name": part("Package name: ASCII letters, digits, and - _ + ."),
                    "version": part("Package version, with no space at either end."),
                    "filename": part(
                        "File name within the version: ASCII letters, digits, spaces, and \
                         - _ + = : ; . ( ) [ ] { } ~ ! @ # $ % ^ &"
                    ),
                    "data_file": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 512,
                        "description": "Reference to the uploaded file.",
                        "x-mcp-file": {
                            "transferModes": ["upload"],
                            "maxSize": max_file_bytes()
                        }
                    }
                },
                "required": ["owner", "name", "version", "filename", "data_file"],
                "additionalProperties": false
            })
            .as_object()
            .expect("package upload schema")
            .clone(),
        ),
    )
    .with_annotations(
        ToolAnnotations::new()
            .read_only(false)
            .destructive(false)
            .idempotent(false)
            .open_world(true),
    );
    tool.output_schema = Some(Arc::new(crate::displaceable_output_schema(
        json!({
            "status": {"type": "integer"},
            "owner": {"type": "string"},
            "name": {"type": "string"},
            "version": {"type": "string"},
            "filename": {"type": "string"},
            "size": {"type": "integer"},
            "sha256": {"type": "string"}
        }),
        &[
            "status", "owner", "name", "version", "filename", "size", "sha256",
        ],
    )));
    tool.meta = Some(MetaObject(Map::from_iter([
        (
            "org.cacahuate/risk".to_owned(),
            Value::String("mutation".to_owned()),
        ),
        (
            "org.cacahuate/administrative".to_owned(),
            Value::Bool(false),
        ),
        (crate::SENSITIVE_RESULT_META.to_owned(), Value::Bool(false)),
    ])));
    tool
}

#[cfg(test)]
mod tests;

/// Lower-case hexadecimal, the form Gitea uses when it lists package files.
pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

#[cfg(test)]
mod hex_tests {
    #[test]
    fn hex_keeps_leading_zeros_in_every_byte() {
        assert_eq!(super::hex(&[0x00, 0x0a, 0xff]), "000aff");
    }
}
