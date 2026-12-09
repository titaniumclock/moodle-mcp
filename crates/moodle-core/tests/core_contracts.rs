use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use moodle_core::html::sanitize_html;
use moodle_core::moodle::{
    DownloadOutcome, MoodleBackend, MoodleError, build_rest_form_body,
    extract_filename_from_content_disposition, parse_moodle_json_bytes,
    validate_download_content_type,
};
use moodle_core::oauth::{
    AuthCodeRecord, OAuthConfig, OAuthError, OAuthService, OAuthStore, RefreshTokenRecord,
    RegisteredClient, sha256_b64url, verify_static_bearer,
};
use moodle_core::protocol::{McpOutcome, McpServer, ProtocolVersion};
use moodle_core::tools::ToolAvailability;
use moodle_core::types::{
    BaseUrl, SafeFilename, SecretToken, ValidationError, redact_literal_secret, redact_url,
};
use serde_json::{Value, json};
use url::Url;

fn block_on_ready<F>(future: F) -> F::Output
where
    F: Future,
{
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = pin!(future);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("test future must resolve immediately"),
    }
}

#[test]
fn base_url_enforces_https_same_origin_and_download_normalization() {
    assert!(matches!(
        BaseUrl::parse("http://moodle.example.edu"),
        Err(ValidationError::NonHttpsScheme(_))
    ));
    assert!(matches!(
        BaseUrl::parse("https://moodle.example.edu?foo=1"),
        Err(ValidationError::UnexpectedUrlComponents)
    ));

    let base = BaseUrl::parse("https://moodle.example.edu/").unwrap();
    assert_eq!(
        base.rest_endpoint().as_str(),
        "https://moodle.example.edu/webservice/rest/server.php"
    );

    let token = SecretToken::new("super_secret_tok").unwrap();
    let prepared = base
        .prepare_download_url(
            "https://moodle.example.edu/pluginfile.php/42/mod_resource/content/1/TP1.pdf?forcedownload=1",
            &token,
        )
        .unwrap();
    assert_eq!(
        prepared.path(),
        "/webservice/pluginfile.php/42/mod_resource/content/1/TP1.pdf"
    );
    assert!(prepared.query().unwrap().contains("forcedownload=1"));
    assert!(prepared.query().unwrap().contains("token=super_secret_tok"));
    assert!(!prepared.as_str().contains("?forcedownload=1?"));

    assert_eq!(
        base.prepare_download_url("https://evil.example/pluginfile.php/a.pdf", &token),
        Err(ValidationError::CrossOriginUrl)
    );

    assert_eq!(
        base.validate_redirect_target(&prepared, "https://other.example/file.pdf"),
        Err(ValidationError::CrossOriginRedirect)
    );
    assert_eq!(
        base.validate_redirect_target(&prepared, "http://moodle.example.edu/file.pdf"),
        Err(ValidationError::NonHttpsScheme("http".to_string()))
    );
    assert_eq!(
        base.validate_redirect_target(&prepared, "/login/index.php"),
        Err(ValidationError::AuthRedirectBlocked)
    );
}

#[test]
fn secret_token_redacts_in_display_debug_and_urls() {
    let token = SecretToken::new("  abc123xyz  ").unwrap();
    assert_eq!(format!("{token}"), "[REDACTED]");
    assert_eq!(format!("{token:?}"), "[REDACTED]");
    assert_eq!(token.expose_secret(), "abc123xyz");

    assert_eq!(
        SecretToken::new("   ").unwrap_err(),
        ValidationError::EmptySecret
    );
    assert_eq!(
        SecretToken::new("abc def").unwrap_err(),
        ValidationError::WhitespaceInSecret
    );

    let url = "https://moodle.example.edu/webservice/pluginfile.php/a.pdf?forcedownload=1&token=abc123xyz";
    let redacted = redact_url(url);
    assert!(!redacted.contains("abc123xyz"));
    assert!(redacted.contains("REDACTED"));

    let raw_err = format!("failed request to {url} with abc123xyz");
    let cleaned = redact_literal_secret(&raw_err, &token);
    assert!(!cleaned.contains("abc123xyz"));
}

#[test]
fn safe_filename_rejects_traversal_hidden_control_and_oversized_names() {
    assert!(SafeFilename::parse("TP1_français_과제.pdf").is_ok());
    assert!(SafeFilename::parse("../etc/passwd").is_err());
    assert!(SafeFilename::parse("%2e%2e%2fsecret.pdf").is_err());
    assert!(SafeFilename::parse("sub%2Ffile.pdf").is_err());
    assert!(SafeFilename::parse(".bashrc").is_err());
    assert!(SafeFilename::parse("bad\x1bname.pdf").is_err());
    assert!(SafeFilename::parse("a\\b.pdf").is_err());

    let long_korean = "가".repeat(90); // 270 UTF-8 bytes > 255
    assert!(SafeFilename::parse(&long_korean).is_err());
}

#[test]
fn html_sanitizer_strips_scripts_and_data_uris_and_truncates_utf8_safely() {
    let raw = r#"<p>Hello &amp; welcome!</p>
        <script>alert("xss")</script>
        <img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==" alt="shot">
        <p>Read <a href="https://moodle.example.edu/mod/resource/view.php?id=5">Syllabus PDF</a></p>"#;

    let clean = sanitize_html(raw, 4096);
    assert!(clean.contains("Hello & welcome!"));
    assert!(!clean.contains("alert"));
    assert!(!clean.contains("iVBORw0KGgo"));
    assert!(clean.contains("[inline-data-omitted]"));
    assert!(clean.contains("[Syllabus PDF](https://moodle.example.edu/mod/resource/view.php?id=5)"));

    let multibyte = "한국어와 français 텍스트가 길게 이어집니다. ".repeat(10);
    let truncated = sanitize_html(&multibyte, 40);
    assert!(truncated.contains("[truncated:"));
}

#[test]
fn moodle_rest_error_and_download_content_type_contracts() {
    let token = SecretToken::new("tok_42").unwrap();
    let body = build_rest_form_body(
        &token,
        "core_enrol_get_users_courses",
        &[("userid".to_string(), "7".to_string())],
    );
    assert!(body.contains("wstoken=tok_42"));
    assert!(body.contains("wsfunction=core_enrol_get_users_courses"));
    assert!(body.contains("moodlewsrestformat=json"));

    let err_json = br#"{"exception":"moodle_exception","errorcode":"invalidtoken","message":"Invalid token"}"#;
    let err = parse_moodle_json_bytes(err_json).unwrap_err();
    assert!(matches!(err, MoodleError::Api { errorcode, .. } if errorcode == "invalidtoken"));

    let pdf = SafeFilename::parse("slides.pdf").unwrap();
    assert!(validate_download_content_type(Some("application/pdf"), &pdf).is_ok());
    assert!(validate_download_content_type(Some("application/json; charset=utf-8"), &pdf).is_err());
    assert!(validate_download_content_type(Some("text/html; charset=utf-8"), &pdf).is_err());

    let html = SafeFilename::parse("page.html").unwrap();
    assert!(validate_download_content_type(Some("text/html; charset=utf-8"), &html).is_ok());

    let cd = r#"attachment; filename="fallback.pdf"; filename*=UTF-8''cours%201.pdf"#;
    assert_eq!(
        extract_filename_from_content_disposition(cd).as_deref(),
        Some("cours%201.pdf")
    );
}

struct MockBackend {
    site_info_calls: AtomicUsize,
}

impl MockBackend {
    fn new() -> Self {
        Self {
            site_info_calls: AtomicUsize::new(0),
        }
    }
}

impl MoodleBackend for MockBackend {
    async fn call_rest(
        &self,
        function: &str,
        _params: &[(String, String)],
    ) -> Result<Value, MoodleError> {
        match function {
            "core_webservice_get_site_info" => {
                self.site_info_calls.fetch_add(1, Ordering::SeqCst);
                Ok(json!({
                    "sitename": "Example Moodle",
                    "siteurl": "https://moodle.example.edu",
                    "release": "4.5",
                    "userid": 99,
                    "username": "student",
                    "fullname": "Test Student",
                    "downloadfiles": 1,
                    "functions": [
                        { "name": "core_webservice_get_site_info" },
                        { "name": "core_enrol_get_users_courses" }
                    ]
                }))
            }
            "core_enrol_get_users_courses" => Ok(json!([
                {
                    "id": 101,
                    "shortname": "RUST-101",
                    "fullname": "Systems Programming",
                    "visible": 1,
                    "completed": false,
                    "summary": "<p>Intro <b>Rust</b></p>"
                }
            ])),
            other => Err(MoodleError::FunctionUnavailable {
                function: other.to_string(),
            }),
        }
    }

    async fn download_resource(
        &self,
        _url: &str,
        filename: Option<&str>,
    ) -> Result<DownloadOutcome, MoodleError> {
        Ok(DownloadOutcome {
            saved_path: format!("/tmp/{}", filename.unwrap_or("file.pdf")),
            bytes_written: 128,
            content_type: Some("application/pdf".to_string()),
            filename: filename.unwrap_or("file.pdf").to_string(),
        })
    }
}

#[test]
fn mcp_protocol_negotiation_annotations_batch_and_misconfigured_mode() {
    let server = McpServer::ready(MockBackend::new(), ToolAvailability::LocalWithDownloads);

    // 2024-11-05 omits Tool.annotations.
    let init_old = block_on_ready(server.handle_raw_json(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
    ));
    let McpOutcome::Json(resp) = init_old else {
        panic!("expected json response");
    };
    assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(server.protocol_version(), ProtocolVersion::V2024_11_05);

    let list_old = block_on_ready(
        server.handle_raw_json(r#"{"jsonrpc":"2.0","id":"list-1","method":"tools/list"}"#),
    );
    let McpOutcome::Json(list_resp) = list_old else {
        panic!("expected tools/list response");
    };
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 11);
    assert!(tools[0].get("annotations").is_none());

    // Unknown newer protocolVersion negotiates to latest supported (2025-06-18) with annotations.
    let init_future = block_on_ready(server.handle_raw_json(
        r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2026-09-01"}}"#,
    ));
    let McpOutcome::Json(resp) = init_future else {
        panic!("expected json response");
    };
    assert_eq!(resp["result"]["protocolVersion"], "2025-06-18");

    let list_new = block_on_ready(
        server.handle_raw_json(r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#),
    );
    let McpOutcome::Json(list_resp) = list_new else {
        panic!("expected tools/list response");
    };
    assert!(list_resp["result"]["tools"][0].get("annotations").is_some());

    // Notification must produce no response.
    let notif = block_on_ready(
        server.handle_raw_json(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
    );
    assert_eq!(notif, McpOutcome::NoResponse);

    // Batch with one ping and one notification returns single-element array.
    let batch = block_on_ready(server.handle_raw_json(
        r#"[{"jsonrpc":"2.0","id":4,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]"#,
    ));
    let McpOutcome::Json(Value::Array(items)) = batch else {
        panic!("expected batch array");
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], 4);

    // Tool call caches SiteInfo across calls.
    let call = block_on_ready(server.handle_raw_json(
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"moodle_list_courses","arguments":{}}}"#,
    ));
    let McpOutcome::Json(call_resp) = call else {
        panic!("expected call response");
    };
    assert_eq!(call_resp["result"]["isError"], false);
    assert!(
        call_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("RUST-101")
    );

    // Remote mode exposes 10 tools and refuses moodle_download_resource.
    let remote = McpServer::ready(MockBackend::new(), ToolAvailability::RemoteReadOnly);
    let remote_list = block_on_ready(
        remote.handle_raw_json(r#"{"jsonrpc":"2.0","id":6,"method":"tools/list"}"#),
    );
    let McpOutcome::Json(rlist) = remote_list else {
        panic!("expected list");
    };
    assert_eq!(rlist["result"]["tools"].as_array().unwrap().len(), 10);

    let dl_denied = block_on_ready(remote.handle_raw_json(
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"moodle_download_resource","arguments":{"url":"https://moodle.example.edu/a.pdf"}}}"#,
    ));
    let McpOutcome::Json(dl_resp) = dl_denied else {
        panic!("expected error tool response");
    };
    assert_eq!(dl_resp["result"]["isError"], true);

    // Misconfigured mode initializes cleanly and surfaces guidance on tools/call.
    let mis = McpServer::<MockBackend>::misconfigured(
        "run chmod 600 ~/.config/moodle-mcp/token".to_string(),
        ToolAvailability::LocalWithDownloads,
    );
    let mis_call = block_on_ready(mis.handle_raw_json(
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"moodle_get_site_info","arguments":{}}}"#,
    ));
    let McpOutcome::Json(mis_resp) = mis_call else {
        panic!("expected tool error");
    };
    assert_eq!(mis_resp["result"]["isError"], true);
    assert!(
        mis_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("chmod 600")
    );
}

#[derive(Default)]
struct InMemoryStore {
    clients: Mutex<HashMap<String, RegisteredClient>>,
    codes: Mutex<HashMap<String, AuthCodeRecord>>,
    refreshes: Mutex<HashMap<String, RefreshTokenRecord>>,
}

impl OAuthStore for InMemoryStore {
    async fn put_client(&self, client: &RegisteredClient) -> Result<(), OAuthError> {
        self.clients
            .lock()
            .unwrap()
            .insert(client.client_id.clone(), client.clone());
        Ok(())
    }

    async fn get_client(&self, client_id: &str) -> Result<Option<RegisteredClient>, OAuthError> {
        Ok(self.clients.lock().unwrap().get(client_id).cloned())
    }

    async fn put_auth_code(&self, record: &AuthCodeRecord) -> Result<(), OAuthError> {
        self.codes
            .lock()
            .unwrap()
            .insert(record.code.clone(), record.clone());
        Ok(())
    }

    async fn take_auth_code(&self, code: &str) -> Result<Option<AuthCodeRecord>, OAuthError> {
        Ok(self.codes.lock().unwrap().remove(code))
    }

    async fn put_refresh_token(&self, record: &RefreshTokenRecord) -> Result<(), OAuthError> {
        self.refreshes
            .lock()
            .unwrap()
            .insert(record.token_hash.clone(), record.clone());
        Ok(())
    }

    async fn take_refresh_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<RefreshTokenRecord>, OAuthError> {
        Ok(self.refreshes.lock().unwrap().remove(token_hash))
    }
}

#[test]
fn oauth_pkce_single_use_code_and_refresh_rotation() {
    let service = OAuthService::new(
        OAuthConfig {
            public_base_url: Url::parse("https://mcp.example.workers.dev").unwrap(),
            approval_password: SecretToken::new("approve-pw-123").unwrap(),
            signing_key: SecretToken::new("signing-key-at-least-32-bytes-long!").unwrap(),
        },
        InMemoryStore::default(),
    );

    let reg = block_on_ready(service.register_client(
        &json!({
            "client_name": "Claude",
            "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]
        }),
        1_000,
        [1u8; 32],
    ))
    .unwrap();
    let client_id = reg["client_id"].as_str().unwrap().to_string();

    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let challenge = sha256_b64url(verifier.as_bytes());

    let mut form = HashMap::new();
    form.insert("response_type".to_string(), "code".to_string());
    form.insert("client_id".to_string(), client_id.clone());
    form.insert(
        "redirect_uri".to_string(),
        "https://claude.ai/api/mcp/auth_callback".to_string(),
    );
    form.insert("code_challenge".to_string(), challenge);
    form.insert("code_challenge_method".to_string(), "S256".to_string());
    form.insert("state".to_string(), "xyz".to_string());
    form.insert("password".to_string(), "wrong".to_string());

    assert!(matches!(
        block_on_ready(service.approve_authorize(&form, 1_010, [2u8; 32])),
        Err(OAuthError::Unauthorized(_))
    ));

    form.insert("password".to_string(), "approve-pw-123".to_string());
    let redirect = block_on_ready(service.approve_authorize(&form, 1_010, [2u8; 32])).unwrap();
    let parsed_redirect = Url::parse(&redirect).unwrap();
    let code = parsed_redirect
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let mut token_form = HashMap::new();
    token_form.insert("grant_type".to_string(), "authorization_code".to_string());
    token_form.insert("code".to_string(), code.clone());
    token_form.insert("client_id".to_string(), client_id.clone());
    token_form.insert(
        "redirect_uri".to_string(),
        "https://claude.ai/api/mcp/auth_callback".to_string(),
    );
    token_form.insert("code_verifier".to_string(), verifier.to_string());

    let tok = block_on_ready(service.exchange_token(&token_form, 1_020, [3u8; 32])).unwrap();
    assert!(service.verify_access_token(&tok.access_token, 1_030));
    assert!(!service.verify_access_token(&tok.access_token, 5_000));

    // Reusing the same authorization code must fail (single-use invariant).
    assert!(matches!(
        block_on_ready(service.exchange_token(&token_form, 1_025, [4u8; 32])),
        Err(OAuthError::InvalidGrant(_))
    ));

    // Refresh token rotation invalidates the old refresh token.
    let mut refresh_form = HashMap::new();
    refresh_form.insert("grant_type".to_string(), "refresh_token".to_string());
    refresh_form.insert("refresh_token".to_string(), tok.refresh_token.clone());
    refresh_form.insert("client_id".to_string(), client_id);

    let rotated = block_on_ready(service.exchange_token(&refresh_form, 2_000, [5u8; 32])).unwrap();
    assert_ne!(rotated.refresh_token, tok.refresh_token);
    assert!(matches!(
        block_on_ready(service.exchange_token(&refresh_form, 2_005, [6u8; 32])),
        Err(OAuthError::InvalidGrant(_))
    ));

    // Static Bearer constant-time check.
    let expected = SecretToken::new("my-static-bearer").unwrap();
    assert!(verify_static_bearer(Some("Bearer my-static-bearer"), &expected));
    assert!(!verify_static_bearer(Some("Bearer wrong"), &expected));
    assert!(!verify_static_bearer(None, &expected));
}
