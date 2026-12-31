use std::process::Command;

#[test]
fn identity_configuration_is_complete_or_disabled() {
    let settings = [
        ("GITEA_MCP_IDENTITY_JWKS_URL", "http://127.0.0.1:9/jwks"),
        ("GITEA_MCP_IDENTITY_ISSUER", "https://gateway.test"),
        ("GITEA_MCP_IDENTITY_ACTOR", "gateway.test"),
    ];
    for mask in 0..8 {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mcp-gitea-rs"));
        command
            .arg("--healthcheck")
            .env_clear()
            .env("GITEA_MCP_UPSTREAM_URL", "http://127.0.0.1:9")
            .env("GITEA_MCP_SERVICE_TOKEN", "fixture")
            .env(
                "GITEA_MCP_GATEWAY_BEARER_CURRENT",
                "0123456789abcdef0123456789abcdef",
            )
            .env("GITEA_MCP_HOST", "127.0.0.1")
            .env("GITEA_MCP_PORT", "0");
        for (index, (name, value)) in settings.iter().enumerate() {
            if mask & (1 << index) != 0 {
                command.env(name, value);
            }
        }
        let output = command.output().unwrap();
        let expected = if matches!(mask, 0 | 7) { 1 } else { 2 };
        assert_eq!(
            output.status.code(),
            Some(expected),
            "configuration mask {mask}"
        );
        if expected == 2 {
            assert!(
                String::from_utf8(output.stderr)
                    .unwrap()
                    .contains("configure JWKS_URL, ISSUER, and ACTOR together")
            );
        }
    }
}

#[test]
fn ingress_configuration_rejects_invalid_limits_and_origins() {
    for (name, value) in [
        ("GITEA_MCP_BODY_TIMEOUT_SECONDS", "0"),
        ("GITEA_MCP_BODY_TIMEOUT_SECONDS", "301"),
        ("GITEA_MCP_ALLOWED_ORIGINS", "*"),
        (
            "GITEA_MCP_ALLOWED_ORIGINS",
            "https://user:synthetic-private-value@example.test",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_mcp-gitea-rs"))
            .arg("--healthcheck")
            .env_clear()
            .env("GITEA_MCP_UPSTREAM_URL", "http://127.0.0.1:9")
            .env("GITEA_MCP_SERVICE_TOKEN", "test-service-token")
            .env(
                "GITEA_MCP_GATEWAY_BEARER_CURRENT",
                "0123456789abcdef0123456789abcdef",
            )
            .env(name, value)
            .output()
            .expect("server");
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(name));
        assert!(!stderr.contains("synthetic-private-value"));
    }
}

#[test]
fn startup_requires_an_explicit_upstream_before_accepting_credentials() {
    let output = Command::new(env!("CARGO_BIN_EXE_mcp-gitea-rs"))
        .arg("--healthcheck")
        .env_clear()
        .env("GITEA_MCP_PORT", "0")
        .env("GITEA_MCP_SERVICE_TOKEN", "test-service-token")
        .env("GITEA_MCP_TOKEN_USERNAME", "test-user")
        .env("GITEA_MCP_TOKEN_PASSWORD", "test-password")
        .env(
            "GITEA_MCP_GATEWAY_BEARER_CURRENT",
            "0123456789abcdef0123456789abcdef",
        )
        .output()
        .expect("run server");

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        String::from_utf8(output.stderr).expect("UTF-8 error"),
        "configuration error: GITEA_MCP_UPSTREAM_URL is required\n"
    );
}

#[test]
fn incomplete_token_credentials_fail_without_disclosing_values() {
    for name in ["GITEA_MCP_TOKEN_USERNAME", "GITEA_MCP_TOKEN_PASSWORD"] {
        let output = Command::new(env!("CARGO_BIN_EXE_mcp-gitea-rs"))
            .arg("--healthcheck")
            .env_clear()
            .env("GITEA_MCP_UPSTREAM_URL", "http://127.0.0.1:9")
            .env("GITEA_MCP_SERVICE_TOKEN", "test-service-token")
            .env(
                "GITEA_MCP_GATEWAY_BEARER_CURRENT",
                "0123456789abcdef0123456789abcdef",
            )
            .env(name, "must-not-appear-in-output")
            .output()
            .expect("server");
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8(output.stderr).expect("UTF-8");
        assert!(stderr.contains("configure both credentials or omit both"));
        assert!(!stderr.contains("must-not-appear-in-output"));
    }
}

#[test]
fn pat_only_configuration_reaches_healthcheck() {
    // Port zero cannot identify an existing listener, so no external service is contacted.
    let output = Command::new(env!("CARGO_BIN_EXE_mcp-gitea-rs"))
        .arg("--healthcheck")
        .env_clear()
        .env("GITEA_MCP_UPSTREAM_URL", "http://127.0.0.1:9")
        .env("GITEA_MCP_SERVICE_TOKEN", "test-service-token")
        .env(
            "GITEA_MCP_GATEWAY_BEARER_CURRENT",
            "0123456789abcdef0123456789abcdef",
        )
        .env("GITEA_MCP_HOST", "127.0.0.1")
        .env("GITEA_MCP_PORT", "0")
        .output()
        .expect("server");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        !String::from_utf8(output.stderr)
            .expect("UTF-8")
            .contains("configuration error")
    );
}

fn server_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mcp-gitea-rs"));
    command
        .env_clear()
        .env("GITEA_MCP_UPSTREAM_URL", "http://127.0.0.1:9")
        .env("GITEA_MCP_SERVICE_TOKEN", "synthetic-private-value")
        .env(
            "GITEA_MCP_GATEWAY_BEARER_CURRENT",
            "0123456789abcdef0123456789abcdef",
        )
        .env("GITEA_MCP_HOST", "127.0.0.1")
        .env("GITEA_MCP_PORT", "0");
    command
}

#[test]
fn package_upload_settings_are_bounded() {
    for settings in [
        &[("GITEA_MCP_PACKAGE_MAX_BYTES", "65536")][..],
        &[("GITEA_MCP_PACKAGE_MAX_BYTES", "9007199254740992")],
        &[
            ("GITEA_MCP_PACKAGE_MAX_BYTES", "1048576"),
            ("GITEA_MCP_PACKAGE_MAX_DISK_BYTES", "1048575"),
        ],
        &[("GITEA_MCP_PACKAGE_MAX_PENDING", "0")],
        &[("GITEA_MCP_PACKAGE_RECEIVE_TIMEOUT_SECONDS", "0")],
        &[("GITEA_MCP_PACKAGE_SEND_TIMEOUT_SECONDS", "86401")],
        &[("GITEA_MCP_PACKAGE_STAGING_DIR", "relative/staging")],
        // Staging without file transfers could never receive a file.
        &[("GITEA_MCP_PACKAGE_STAGING_DIR", "/var/lib/mcp-gitea-rs")],
        &[("GITEA_MCP_FILE_CLIENT_ORIGIN", "https://files.test")],
        &[
            ("GITEA_MCP_FILE_PUBLIC_ORIGIN", "http://gitea-mcp:8000"),
            ("GITEA_MCP_FILE_CLIENT_ORIGIN", "http://files.test"),
        ],
    ] {
        let output = server_command()
            .arg("--healthcheck")
            .envs(settings.iter().copied())
            .output()
            .expect("server");
        assert_eq!(output.status.code(), Some(2), "{settings:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        let (last_name, _) = settings[settings.len() - 1];
        assert!(stderr.contains(last_name), "{stderr}");
        assert!(!stderr.contains("synthetic-private-value"));
    }
}

#[test]
fn an_unusable_staging_directory_stops_startup_with_the_setting_named() {
    let blocker = std::env::temp_dir().join(format!(
        "mcp-gitea-rs-staging-blocker-{}",
        std::process::id()
    ));
    std::fs::write(&blocker, b"a file where a directory is needed").unwrap();
    let output = server_command()
        .env("GITEA_MCP_FILE_PUBLIC_ORIGIN", "http://127.0.0.1:8000")
        .env("GITEA_MCP_PACKAGE_STAGING_DIR", blocker.join("staging"))
        .output()
        .expect("server");
    std::fs::remove_file(&blocker).unwrap();
    assert_eq!(output.status.code(), Some(1));
    let log = String::from_utf8(output.stdout).unwrap();
    assert!(
        log.contains("GITEA_MCP_PACKAGE_STAGING_DIR is unusable"),
        "{log}"
    );
    assert!(!log.contains("synthetic-private-value"));
}
