//! `package_upload` against a local fake of Gitea's generic package registry.

use std::{collections::HashSet, path::PathBuf, sync::Mutex, time::Duration};

use axum::{
    Router,
    body::Body,
    extract::{Path as RoutePath, State},
    http::{HeaderMap, StatusCode, Uri},
    routing::put,
};
use base64::Engine as _;
use futures_util::StreamExt as _;
use gitea_api::GiteaClient;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

use crate::{
    GiteaMcp, OUTCOME_META, files,
    files::{AuthorizeUploadParams, FileDigest, FilePlane, TRANSFER_CREDENTIAL_HEADER},
};

const CHUNK: usize = 64 * 1024;

/// One request the fake registry received.
#[derive(Debug, Clone)]
struct Received {
    uri: String,
    authorization: String,
    content_type: String,
    content_length: Option<u64>,
    size: u64,
    sha256: String,
}

#[derive(Default)]
struct Registry {
    received: Mutex<Vec<Received>>,
    /// Gitea matches package and file names without regard to case.
    files: Mutex<HashSet<(String, String, String, String)>>,
}

async fn upload(
    State(registry): State<std::sync::Arc<Registry>>,
    RoutePath((owner, name, version, filename)): RoutePath<(String, String, String, String)>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> (StatusCode, String) {
    // The body is hashed as it arrives, never collected.
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut chunks = body.into_data_stream();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.expect("body chunk");
        size += chunk.len() as u64;
        hasher.update(&chunk);
    }
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    registry.received.lock().unwrap().push(Received {
        uri: uri.to_string(),
        authorization: header("authorization"),
        content_type: header("content-type"),
        content_length: header("content-length").parse().ok(),
        size,
        sha256: crate::package_upload::hex(&hasher.finalize()),
    });
    let key = (
        owner,
        name.to_ascii_lowercase(),
        version,
        filename.to_ascii_lowercase(),
    );
    if !registry.files.lock().unwrap().insert(key) {
        return (
            StatusCode::CONFLICT,
            r#"{"errors":null,"message":"package file already exists","url":""}"#.to_owned(),
        );
    }
    (StatusCode::CREATED, String::new())
}

async fn fake_registry() -> (String, std::sync::Arc<Registry>) {
    let registry = std::sync::Arc::new(Registry::default());
    let router = Router::new()
        .route(
            "/api/packages/{owner}/generic/{name}/{version}/{filename}",
            put(upload),
        )
        .with_state(std::sync::Arc::clone(&registry));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (format!("http://{address}"), registry)
}

struct Staging {
    directory: PathBuf,
    files: std::sync::Arc<FilePlane>,
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

impl Staging {
    fn new(label: &str) -> Self {
        Self::with_send_timeout(label, Duration::from_mins(1))
    }

    fn with_send_timeout(label: &str, send_timeout: Duration) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "mcp-gitea-rs-test-package-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        let files = FilePlane::with_package_staging(
            "https://gitea.example.test",
            Duration::from_mins(1),
            Some(files::PackageStaging {
                directory: directory.clone(),
                max_file_bytes: 256 * 1024 * 1024,
                max_pending: 4,
                max_disk_bytes: 512 * 1024 * 1024,
                receive_timeout: Duration::from_mins(1),
                send_timeout,
            }),
        )
        .expect("file plane");
        Self { directory, files }
    }

    fn staged_files(&self) -> usize {
        std::fs::read_dir(&self.directory).unwrap().count()
    }

    /// Deletion runs on a blocking thread, so wait for it to finish.
    async fn staged_files_after_cleanup(&self) -> usize {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while self.staged_files() > 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.staged_files()
    }

    /// Upload `chunks` chunks of generated content without ever holding the
    /// whole file, the way the upload route does, and return the reference.
    async fn stage_generated(&self, chunks: usize, seed: u8) -> (String, u64, String) {
        let (size, digest) = generated_digest(chunks, seed);
        let authorized = self
            .files
            .authorize_upload(AuthorizeUploadParams {
                size: Some(size),
                digest: Some(FileDigest {
                    algorithm: "sha-256".to_owned(),
                    value: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest),
                }),
                ..AuthorizeUploadParams::default()
            })
            .expect("authorization");
        let id = authorized.upload.url.rsplit('/').next().unwrap();
        let credential = &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER];
        let mut receiver = self
            .files
            .begin_package_upload(id, credential, Some(size))
            .expect("claim");
        for index in 0..chunks {
            receiver
                .write(&generated_chunk(index, seed))
                .await
                .expect("write");
        }
        receiver.finish().await.expect("finish");
        (
            authorized.file.uri,
            size,
            crate::package_upload::hex(&digest),
        )
    }

    /// Upload a small file, which stays in memory.
    fn stage_small(&self, bytes: &[u8]) -> String {
        let authorized = self
            .files
            .authorize_upload(AuthorizeUploadParams {
                size: Some(bytes.len() as u64),
                ..AuthorizeUploadParams::default()
            })
            .expect("authorization");
        let id = authorized.upload.url.rsplit('/').next().unwrap();
        let credential = &authorized.upload.headers[TRANSFER_CREDENTIAL_HEADER];
        self.files.receive(id, credential, bytes).expect("receive");
        authorized.file.uri
    }
}

fn generated_chunk(index: usize, seed: u8) -> Vec<u8> {
    #[allow(clippy::cast_possible_truncation)]
    let fill = (index % 251) as u8 ^ seed;
    vec![fill; CHUNK]
}

fn generated_digest(chunks: usize, seed: u8) -> (u64, [u8; 32]) {
    let mut hasher = Sha256::new();
    for index in 0..chunks {
        hasher.update(generated_chunk(index, seed));
    }
    ((chunks * CHUNK) as u64, hasher.finalize().into())
}

fn mcp(upstream: &str, files: &std::sync::Arc<FilePlane>) -> GiteaMcp {
    let client = std::sync::Arc::new(
        GiteaClient::new(upstream, "test-token", Duration::from_secs(1)).expect("client"),
    );
    GiteaMcp::new(
        client,
        None::<std::sync::Arc<gitea_api::TokenLifecycleClient>>,
    )
    .with_files(Some(std::sync::Arc::clone(files)))
}

fn call(arguments: &Value) -> CallToolRequestParams {
    CallToolRequestParams::new(crate::package_upload::TOOL_NAME)
        .with_arguments(arguments.as_object().unwrap().clone())
}

fn arguments(filename: &str, data_file: &str) -> Value {
    json!({
        "owner": "alice",
        "name": "model-weights",
        "version": "1.0.0",
        "filename": filename,
        "data_file": data_file,
    })
}

fn error_text(result: &CallToolResult) -> String {
    assert_eq!(result.is_error, Some(true), "{result:?}");
    result.content[0].as_text().unwrap().text.clone()
}

fn error_detail(result: &CallToolResult, key: &str) -> Value {
    result.meta.as_ref().expect("meta").0[key].clone()
}

#[tokio::test]
async fn a_large_file_streams_from_disk_to_gitea_once() {
    let (upstream, registry) = fake_registry().await;
    let staging = Staging::new("large");
    // 48 MiB: far above the 64 KiB secret limit, produced and checked in
    // 64 KiB chunks on both sides.
    let (uri, size, sha256) = staging.stage_generated(768, 0).await;
    assert_eq!(staging.staged_files(), 1);

    let result = mcp(&upstream, &staging.files)
        .invoke_tool(call(&arguments("weights v1 #1.bin", &uri)))
        .await
        .expect("tool result");

    assert_eq!(result.is_error, Some(false), "{result:?}");
    let structured = result.structured_content.expect("structured");
    assert_eq!(structured["status"], json!(201));
    assert_eq!(structured["size"], json!(size));
    assert_eq!(structured["sha256"], json!(sha256));
    let received = registry.received.lock().unwrap().clone();
    assert_eq!(received.len(), 1, "sent exactly once");
    let request = &received[0];
    assert_eq!(
        request.uri,
        "/api/packages/alice/generic/model-weights/1.0.0/weights%20v1%20%231.bin"
    );
    assert_eq!(request.authorization, "token test-token");
    assert_eq!(request.content_type, "application/octet-stream");
    assert_eq!(request.content_length, Some(size));
    assert_eq!(
        (request.size, request.sha256.as_str()),
        (size, sha256.as_str())
    );
    assert_eq!(
        staging.staged_files_after_cleanup().await,
        0,
        "deleted after use"
    );
}

#[tokio::test]
async fn a_prepared_file_is_published_only_for_its_caller() {
    let (upstream, registry) = fake_registry().await;
    let staging = Staging::new("prepared");
    let bytes = vec![7; 100 * 1024];
    let sha256 = crate::package_upload::hex(&Sha256::digest(&bytes));
    let prepare = CallToolRequestParams::new("prepare_upload").with_arguments(Map::from_iter([
        ("size".to_owned(), json!(bytes.len())),
        ("sha256".to_owned(), json!(sha256)),
    ]));
    let server = mcp(&upstream, &staging.files);
    assert!(server.invoke_tool(prepare.clone()).await.is_err(), "unset");
    let server = server.with_client_file_origin(Some("https://files.test".to_owned()));
    let caller = |name| {
        let owner = crate::ResourceOwner::verified("https://idp.test", name).unwrap();
        server.for_owner(owner).unwrap()
    };

    for tool in ["prepare_upload", "prepare_download"] {
        let describe = CallToolRequestParams::new("catalog_describe")
            .with_arguments(Map::from_iter([("operation_id".to_owned(), json!(tool))]));
        let described = server.invoke_tool(describe).await.unwrap();
        assert_ne!(described.is_error, Some(true), "{described:?}");
    }
    let null_size = CallToolRequestParams::new("prepare_upload")
        .with_arguments(Map::from_iter([("size".to_owned(), Value::Null)]));
    let refused = server.invoke_tool(null_size).await.unwrap();
    assert_eq!(refused.is_error, Some(true), "{refused:?}");

    let prepared = caller("alice").invoke_tool(prepare).await.unwrap();
    let prepared = prepared.structured_content.unwrap();
    let upload = &prepared["upload"];
    let id = upload["url"].as_str().unwrap().rsplit('/').next().unwrap();
    let credential = upload["headers"][TRANSFER_CREDENTIAL_HEADER].as_str();
    let mut body = staging
        .files
        .begin_package_upload(id, credential.unwrap(), None)
        .unwrap();
    body.write(&bytes).await.unwrap();
    body.finish().await.unwrap();

    let publish = call(&arguments("a.bin", prepared["data_file"].as_str().unwrap()));
    for (name, refused) in [("bob", true), ("alice", false)] {
        let result = caller(name).invoke_tool(publish.clone()).await.unwrap();
        assert_eq!(result.is_error, Some(refused), "{result:?}");
    }
    let received = registry.received.lock().unwrap();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].sha256, sha256);
}

#[tokio::test]
async fn a_consumed_reference_cannot_be_used_again() {
    let (upstream, registry) = fake_registry().await;
    let staging = Staging::new("reuse");
    let (uri, _, _) = staging.stage_generated(4, 1).await;
    let server = mcp(&upstream, &staging.files);
    let first = server
        .invoke_tool(call(&arguments("a.bin", &uri)))
        .await
        .unwrap();
    assert_eq!(first.is_error, Some(false), "{first:?}");

    let second = server
        .invoke_tool(call(&arguments("b.bin", &uri)))
        .await
        .unwrap();
    assert!(error_text(&second).contains("already consumed"));
    assert_eq!(
        error_detail(&second, crate::ERROR_DETAIL_META)["code"],
        json!("gitea_file_unavailable")
    );
    assert_eq!(registry.received.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn gitea_refuses_a_duplicate_file_with_409_and_it_is_not_retried() {
    let (upstream, registry) = fake_registry().await;
    let staging = Staging::new("duplicate");
    let server = mcp(&upstream, &staging.files);
    let (first, _, _) = staging.stage_generated(2, 2).await;
    let (second, _, _) = staging.stage_generated(2, 3).await;
    let created = server
        .invoke_tool(call(&arguments("weights.bin", &first)))
        .await
        .unwrap();
    assert_eq!(created.is_error, Some(false), "{created:?}");

    let refused = server
        .invoke_tool(call(&arguments("WEIGHTS.bin", &second)))
        .await
        .unwrap();

    let text = error_text(&refused);
    assert!(text.contains("HTTP 409"), "{text}");
    assert!(text.contains("package file already exists"), "{text}");
    let outcome = error_detail(&refused, OUTCOME_META);
    assert_eq!(outcome["outcome"], json!("completed"));
    assert_eq!(outcome["status"], json!(409));
    assert_eq!(outcome["safe_to_retry"], json!(false));
    assert_eq!(registry.received.lock().unwrap().len(), 2);
    assert_eq!(staging.staged_files_after_cleanup().await, 0);
}

#[tokio::test]
async fn a_dropped_connection_is_an_unknown_outcome_and_is_not_retried() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = tokio::spawn(async move {
        let mut connections = 0;
        while let Ok(Ok((mut socket, _))) =
            tokio::time::timeout(Duration::from_millis(500), listener.accept()).await
        {
            connections += 1;
            let mut buffer = vec![0_u8; 16 * 1024];
            let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buffer).await;
            drop(socket);
        }
        connections
    });
    let staging = Staging::new("dropped");
    let (uri, _, _) = staging.stage_generated(4, 4).await;

    let result = mcp(&format!("http://{address}"), &staging.files)
        .invoke_tool(call(&arguments("weights.bin", &uri)))
        .await
        .unwrap();

    let text = error_text(&result);
    assert!(text.contains("listPackageFiles"), "{text}");
    let outcome = error_detail(&result, OUTCOME_META);
    assert_eq!(outcome["outcome"], json!("sent_outcome_unknown"));
    assert_eq!(outcome["safe_to_retry"], json!(false));
    assert_eq!(accepted.await.unwrap(), 1, "the upload was not retried");
    assert_eq!(staging.staged_files_after_cleanup().await, 0);
}

#[tokio::test]
async fn the_configured_send_limit_ends_a_stalled_upload() {
    // Gitea accepts the connection and never answers. The client's own
    // timeout is one minute, so only the configured send limit can end this.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(socket);
    });
    let staging = Staging::with_send_timeout("stalled-send", Duration::from_millis(300));
    let (uri, _, _) = staging.stage_generated(2, 7).await;
    let client = std::sync::Arc::new(
        GiteaClient::new(
            &format!("http://{address}"),
            "test-token",
            Duration::from_mins(1),
        )
        .unwrap(),
    );
    let server = GiteaMcp::new(
        client,
        None::<std::sync::Arc<gitea_api::TokenLifecycleClient>>,
    )
    .with_files(Some(std::sync::Arc::clone(&staging.files)));

    let result = tokio::time::timeout(
        Duration::from_secs(10),
        server.invoke_tool(call(&arguments("weights.bin", &uri))),
    )
    .await
    .expect("the send limit ended the call")
    .unwrap();

    let outcome = error_detail(&result, OUTCOME_META);
    assert_eq!(outcome["outcome"], json!("sent_outcome_unknown"));
    assert_eq!(staging.staged_files_after_cleanup().await, 0);
    held.abort();
}

#[tokio::test]
async fn an_invalid_destination_is_refused_before_the_reference_is_used() {
    let (upstream, registry) = fake_registry().await;
    let staging = Staging::new("invalid");
    let (uri, _, _) = staging.stage_generated(2, 5).await;
    let server = mcp(&upstream, &staging.files);
    for (field, value) in [
        ("name", "!"),
        ("name", "bad/name"),
        ("version", " 1.0"),
        ("filename", "dir/file.bin"),
        ("filename", "trailing "),
        ("owner", ".."),
    ] {
        let mut call_arguments = arguments("weights.bin", &uri);
        call_arguments[field] = json!(value);
        let result = server.invoke_tool(call(&call_arguments)).await.unwrap();
        let text = error_text(&result);
        assert!(text.starts_with(field), "{field}: {text}");
        assert!(!text.contains(value.trim()), "quotes the value: {text}");
    }
    assert!(registry.received.lock().unwrap().is_empty());
    let result = server
        .invoke_tool(call(&arguments("weights.bin", &uri)))
        .await
        .unwrap();
    assert_eq!(result.is_error, Some(false), "the reference survived");
}

#[tokio::test]
async fn a_package_reference_cannot_set_a_secret() {
    let staging = Staging::new("cross");
    let (uri, _, _) = staging.stage_generated(2, 6).await;
    let server = mcp("https://gitea.example.test", &staging.files);
    let result = server
        .invoke_tool(
            CallToolRequestParams::new(crate::repository_secret::TOOL_NAME).with_arguments(
                Map::from_iter([
                    ("owner".to_owned(), json!("alice")),
                    ("repo".to_owned(), json!("demo")),
                    ("name".to_owned(), json!("CI_SECRET")),
                    ("data_file".to_owned(), json!(uri)),
                ]),
            ),
        )
        .await
        .unwrap();
    error_text(&result);
    assert_eq!(
        error_detail(&result, crate::ERROR_DETAIL_META)["code"],
        json!("gitea_file_wrong_tool")
    );
    assert_eq!(staging.staged_files(), 1, "the refusal kept the file");
}

#[tokio::test]
async fn a_secret_reference_cannot_be_published() {
    let (upstream, registry) = fake_registry().await;
    let staging = Staging::new("secret");
    let uri = staging.stage_small(b"fixture-value-never-production");
    let result = mcp(&upstream, &staging.files)
        .invoke_tool(call(&arguments("leak.txt", &uri)))
        .await
        .unwrap();
    let text = error_text(&result);
    assert!(!text.contains("fixture-value-never-production"), "{text}");
    assert_eq!(
        error_detail(&result, crate::ERROR_DETAIL_META)["code"],
        json!("gitea_file_wrong_tool")
    );
    assert!(registry.received.lock().unwrap().is_empty());
    assert_eq!(
        staging.files.take_secret(&uri).unwrap().as_str(),
        "fixture-value-never-production",
        "the refusal did not consume the secret"
    );
}

#[tokio::test]
async fn package_uploads_report_a_missing_staging_directory() {
    let files = FilePlane::new("https://gitea.example.test", Duration::from_mins(1)).unwrap();
    let error = mcp("https://gitea.example.test", &files)
        .invoke_tool(call(&arguments(
            "weights.bin",
            "gitea-package://staged/unused",
        )))
        .await
        .expect_err("a configuration fault is a protocol error");
    assert!(
        error.message.contains("GITEA_MCP_PACKAGE_STAGING_DIR"),
        "{error:?}"
    );
}

#[test]
fn the_schema_publishes_the_configured_maximum_for_the_gateway() {
    let tool = crate::package_upload::tool();
    let declaration = &tool.input_schema["properties"]["data_file"]["x-mcp-file"];
    assert_eq!(declaration["transferModes"], json!(["upload"]));
    assert_eq!(
        declaration["maxSize"],
        json!(crate::package_upload::max_file_bytes())
    );
    let annotations = tool.annotations.expect("annotations");
    assert_eq!(annotations.destructive_hint, Some(false));
    assert_eq!(annotations.read_only_hint, Some(false));
}

#[test]
fn full_staging_is_reported_as_server_capacity_not_bad_arguments() {
    for error in [
        files::FileError::StorageFull,
        files::FileError::TooManyOutstanding,
    ] {
        assert_eq!(
            crate::file_authorization_error(&error).code,
            rmcp::model::ErrorCode::INTERNAL_ERROR,
            "{error:?}"
        );
    }
}
