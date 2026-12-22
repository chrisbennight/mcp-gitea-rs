//! The configured package size limit reaches the published schema. This runs
//! in its own process because the limit is set once per process.

#[test]
fn the_configured_maximum_is_published_for_the_gateway() {
    gitea_mcp::package_upload::set_max_file_bytes(123_456_789).expect("first setting");
    assert_eq!(
        gitea_mcp::package_upload::set_max_file_bytes(1),
        Err(123_456_789),
        "the limit cannot change after it is set"
    );
    let tools = gitea_mcp::GiteaMcp::list_tools_payload().tools;
    let tool = tools
        .iter()
        .find(|tool| tool.name == "package_upload")
        .expect("package_upload is listed");
    assert_eq!(
        tool.input_schema["properties"]["data_file"]["x-mcp-file"]["maxSize"],
        serde_json::json!(123_456_789)
    );
}
