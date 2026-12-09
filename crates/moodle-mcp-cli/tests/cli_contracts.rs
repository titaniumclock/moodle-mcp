use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

use serde_json::Value;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_moodle-mcp")
}

#[test]
fn stdio_rejects_world_readable_token_file_and_surfaces_guidance_on_tool_call() {
    let temp = std::env::temp_dir().join(format!("moodle-mcp-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp);
    fs::create_dir_all(&temp).unwrap();

    let token_path = temp.join("token");
    fs::write(&token_path, "test_token_value\n").unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o444)).unwrap();

    let mut child = Command::new(bin_path())
        .args([
            "--base-url",
            "https://moodle.example.edu",
            "--token-file",
            token_path.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-06-18"}}}}"#
    )
    .unwrap();
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )
    .unwrap();
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"moodle_get_site_info","arguments":{{}}}}}}"#
    )
    .unwrap();
    drop(stdin);

    let mut line1 = String::new();
    reader.read_line(&mut line1).unwrap();
    let init_resp: Value = serde_json::from_str(line1.trim()).unwrap();
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-06-18");

    let mut line2 = String::new();
    reader.read_line(&mut line2).unwrap();
    let call_resp: Value = serde_json::from_str(line2.trim()).unwrap();
    assert_eq!(call_resp["id"], 2);
    assert_eq!(call_resp["result"]["isError"], true);
    let err_text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err_text.contains("chmod 600"));
    assert!(!err_text.contains("test_token_value"));

    let status = child.wait().unwrap();
    assert!(status.success());

    let _ = fs::remove_dir_all(&temp);
}

#[test]
fn http_mode_refuses_to_start_without_authentication() {
    let output = Command::new(bin_path())
        .args([
            "--transport",
            "http",
            "--base-url",
            "https://moodle.example.edu",
        ])
        .env_remove("MCP_AUTH_TOKEN")
        .env_remove("MCP_AUTH_TOKEN_FILE")
        .env_remove("MCP_PUBLIC_URL")
        .env_remove("MCP_OAUTH_PASSWORD")
        .env_remove("MCP_OAUTH_PASSWORD_FILE")
        .env_remove("MCP_OAUTH_SIGNING_KEY")
        .env_remove("MCP_OAUTH_SIGNING_KEY_FILE")
        .output()
        .unwrap();

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("without authentication"));
}

#[test]
fn http_mode_enforces_auth_stateless_405_and_remote_tool_scope() {
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let temp = std::env::temp_dir().join(format!("moodle-mcp-http-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp);
    fs::create_dir_all(&temp).unwrap();

    let token_path = temp.join("moodle_token");
    fs::write(&token_path, "dummy_moodle_tok\n").unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();

    let mut child = Command::new(bin_path())
        .args([
            "--transport",
            "http",
            "--bind",
            &addr.to_string(),
            "--base-url",
            "https://moodle.example.edu",
            "--token-file",
            token_path.to_str().unwrap(),
            "--public-url",
            &format!("http://{addr}"),
        ])
        .env("MCP_AUTH_TOKEN", "static-test-bearer-99")
        .env("MCP_OAUTH_PASSWORD", "approve-pw")
        .env("MCP_OAUTH_SIGNING_KEY", "0123456789abcdef0123456789abcdef")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .new_agent();

    let base = format!("http://{addr}");
    let mut ready = false;
    for _ in 0..30 {
        if let Ok(resp) = agent.get(&format!("{base}/health")).call() {
            if resp.status().as_u16() == 200 {
                ready = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "HTTP server did not become healthy in time");

    // GET /mcp must return 405 Method Not Allowed with Allow: POST.
    let get_mcp = agent.get(&format!("{base}/mcp")).call().unwrap();
    assert_eq!(get_mcp.status().as_u16(), 405);
    assert_eq!(
        get_mcp.headers().get("allow").and_then(|v| v.to_str().ok()),
        Some("POST")
    );

    // Unauthenticated POST /mcp must return 401 with WWW-Authenticate pointing to RFC 9728 metadata.
    let unauth = agent
        .post(&format!("{base}/mcp"))
        .send(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);
    let www_auth = unauth
        .headers()
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(www_auth.contains("/.well-known/oauth-protected-resource"));

    // OAuth discovery endpoints respond with RFC 9728 / RFC 8414 JSON.
    let mut prm = agent
        .get(&format!("{base}/.well-known/oauth-protected-resource"))
        .call()
        .unwrap();
    assert_eq!(prm.status().as_u16(), 200);
    let prm_json: Value = serde_json::from_str(&prm.body_mut().read_to_string().unwrap()).unwrap();
    assert_eq!(prm_json["resource"], format!("{base}/mcp"));

    // Authenticated notification returns 202 Accepted.
    let notif = agent
        .post(&format!("{base}/mcp"))
        .header("Authorization", "Bearer static-test-bearer-99")
        .send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
        .unwrap();
    assert_eq!(notif.status().as_u16(), 202);

    // Authenticated tools/list exposes 10 read-only tools (no local download tool in HTTP mode).
    let mut list_resp = agent
        .post(&format!("{base}/mcp"))
        .header("Authorization", "Bearer static-test-bearer-99")
        .send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .unwrap();
    assert_eq!(list_resp.status().as_u16(), 200);
    let list_json: Value =
        serde_json::from_str(&list_resp.body_mut().read_to_string().unwrap()).unwrap();
    let tools = list_json["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 10);
    assert!(
        !tools
            .iter()
            .any(|t| t["name"] == "moodle_download_resource")
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&temp);
}
