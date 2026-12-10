use moodle_core::moodle::{
    DownloadOutcome, MAX_JSON_RESPONSE_BYTES, MoodleBackend, MoodleError, build_rest_form_body,
    parse_moodle_json_bytes,
};
use moodle_core::oauth::{
    ACCESS_TOKEN_TTL_SECS, AUTH_CODE_TTL_SECS, AuthCodeRecord, OAuthConfig, OAuthError,
    OAuthService, OAuthStore, REFRESH_TOKEN_TTL_SECS, RefreshTokenRecord, RegisteredClient,
    extract_bearer_token, parse_form_urlencoded, verify_static_bearer,
};
use moodle_core::protocol::{McpOutcome, McpServer};
use moodle_core::tools::ToolAvailability;
use moodle_core::types::{BaseUrl, SecretToken, redact_literal_secret};
use serde_json::{Value, json};
use url::Url;
use worker::kv::KvStore;
use worker::{Date, Env, Fetch, Headers, Method, Request, RequestInit, Response, event};

const CLIENT_TTL_SECS: u64 = 90 * 24 * 3600;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

struct WorkerMoodleBackend {
    base_url: BaseUrl,
    token: SecretToken,
}

impl MoodleBackend for WorkerMoodleBackend {
    async fn call_rest(
        &self,
        function: &str,
        params: &[(String, String)],
    ) -> Result<Value, MoodleError> {
        let endpoint = self.base_url.rest_endpoint();
        let form_body = build_rest_form_body(&self.token, function, params);

        let headers = Headers::new();
        headers
            .set("Content-Type", "application/x-www-form-urlencoded")
            .map_err(|err| MoodleError::Transport(err.to_string()))?;
        headers
            .set("Accept", "application/json")
            .map_err(|err| MoodleError::Transport(err.to_string()))?;

        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(form_body.into()));

        let req = Request::new_with_init(endpoint.as_str(), &init)
            .map_err(|err| MoodleError::Transport(redact_literal_secret(&err.to_string(), &self.token)))?;

        let mut resp = Fetch::Request(req)
            .send()
            .await
            .map_err(|err| MoodleError::Transport(redact_literal_secret(&err.to_string(), &self.token)))?;

        let status = resp.status_code();
        if !(200..300).contains(&status) {
            return Err(MoodleError::Transport(format!(
                "Moodle REST endpoint returned HTTP {status} for function '{function}'"
            )));
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|err| MoodleError::Transport(redact_literal_secret(&err.to_string(), &self.token)))?;

        if bytes.len() as u64 > MAX_JSON_RESPONSE_BYTES {
            return Err(MoodleError::ResponseTooLarge {
                limit_bytes: MAX_JSON_RESPONSE_BYTES,
            });
        }

        parse_moodle_json_bytes(&bytes)
    }

    async fn download_resource(
        &self,
        _url: &str,
        _filename: Option<&str>,
    ) -> Result<DownloadOutcome, MoodleError> {
        Err(MoodleError::DisabledInRemoteMode(
            "moodle_download_resource",
        ))
    }
}

struct KvOAuthStore {
    kv: KvStore,
}

impl KvOAuthStore {
    fn new(kv: KvStore) -> Self {
        Self { kv }
    }
}

impl OAuthStore for KvOAuthStore {
    async fn put_client(&self, client: &RegisteredClient) -> Result<(), OAuthError> {
        let key = format!("client:{}", client.client_id);
        let payload =
            serde_json::to_string(client).map_err(|err| OAuthError::Store(err.to_string()))?;
        self.kv
            .put(&key, payload)
            .map_err(|err| OAuthError::Store(err.to_string()))?
            .expiration_ttl(CLIENT_TTL_SECS)
            .execute()
            .await
            .map_err(|err| OAuthError::Store(err.to_string()))
    }

    async fn get_client(&self, client_id: &str) -> Result<Option<RegisteredClient>, OAuthError> {
        let key = format!("client:{client_id}");
        self.kv
            .get(&key)
            .json::<RegisteredClient>()
            .await
            .map_err(|err| OAuthError::Store(err.to_string()))
    }

    async fn put_auth_code(&self, record: &AuthCodeRecord) -> Result<(), OAuthError> {
        let key = format!("code:{}", record.code);
        let payload =
            serde_json::to_string(record).map_err(|err| OAuthError::Store(err.to_string()))?;
        self.kv
            .put(&key, payload)
            .map_err(|err| OAuthError::Store(err.to_string()))?
            .expiration_ttl(AUTH_CODE_TTL_SECS.max(60))
            .execute()
            .await
            .map_err(|err| OAuthError::Store(err.to_string()))
    }

    async fn take_auth_code(&self, code: &str) -> Result<Option<AuthCodeRecord>, OAuthError> {
        let key = format!("code:{code}");
        let existing = self
            .kv
            .get(&key)
            .json::<AuthCodeRecord>()
            .await
            .map_err(|err| OAuthError::Store(err.to_string()))?;
        if existing.is_some() {
            self.kv
                .delete(&key)
                .await
                .map_err(|err| OAuthError::Store(err.to_string()))?;
        }
        Ok(existing)
    }

    async fn put_refresh_token(&self, record: &RefreshTokenRecord) -> Result<(), OAuthError> {
        let key = format!("refresh:{}", record.token_hash);
        let payload =
            serde_json::to_string(record).map_err(|err| OAuthError::Store(err.to_string()))?;
        self.kv
            .put(&key, payload)
            .map_err(|err| OAuthError::Store(err.to_string()))?
            .expiration_ttl(REFRESH_TOKEN_TTL_SECS.max(ACCESS_TOKEN_TTL_SECS))
            .execute()
            .await
            .map_err(|err| OAuthError::Store(err.to_string()))
    }

    async fn take_refresh_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<RefreshTokenRecord>, OAuthError> {
        let key = format!("refresh:{token_hash}");
        let existing = self
            .kv
            .get(&key)
            .json::<RefreshTokenRecord>()
            .await
            .map_err(|err| OAuthError::Store(err.to_string()))?;
        if existing.is_some() {
            self.kv
                .delete(&key)
                .await
                .map_err(|err| OAuthError::Store(err.to_string()))?;
        }
        Ok(existing)
    }
}

#[event(fetch)]
async fn fetch(mut req: Request, env: Env, _ctx: worker::Context) -> worker::Result<Response> {
    let url = req.url()?;
    let path = url.path();
    let method = req.method();

    if method == Method::Get && path == "/health" {
        return json_response(200, &json!({ "status": "ok" }));
    }

    let static_bearer = read_optional_secret(&env, "MCP_AUTH_TOKEN")?;
    let oauth = match build_oauth_service(&env, &url) {
        Ok(svc) => svc,
        Err(msg) => return text_response(500, &msg),
    };

    if static_bearer.is_none() && oauth.is_none() {
        return text_response(
            500,
            "server misconfigured: set OAuth secrets + OAUTH_STORE KV and/or MCP_AUTH_TOKEN",
        );
    }

    match (method, path) {
        (Method::Get, "/.well-known/oauth-protected-resource") => match &oauth {
            Some(svc) => json_response(200, &svc.protected_resource_metadata()),
            None => text_response(404, "OAuth is not enabled"),
        },
        (Method::Get, "/.well-known/oauth-authorization-server") => match &oauth {
            Some(svc) => json_response(200, &svc.authorization_server_metadata()),
            None => text_response(404, "OAuth is not enabled"),
        },
        (Method::Post, "/register") => match &oauth {
            Some(svc) => {
                let Ok(body) = read_bounded_body(&mut req).await else {
                    return json_response(413, &json!({ "error": "invalid_request" }));
                };
                let Ok(json_body) = serde_json::from_str::<Value>(&body) else {
                    return json_response(
                        400,
                        &json!({ "error": "invalid_request", "error_description": "invalid JSON" }),
                    );
                };
                let Ok(rand) = random_32_bytes() else {
                    return json_response(500, &json!({ "error": "server_error" }));
                };
                match svc.register_client(&json_body, now_unix(), rand).await {
                    Ok(resp) => json_response(201, &resp),
                    Err(err) => json_response(
                        400,
                        &json!({ "error": err.oauth_error_code(), "error_description": err.to_string() }),
                    ),
                }
            }
            None => text_response(404, "OAuth is not enabled"),
        },
        (Method::Get, "/authorize") => match &oauth {
            Some(svc) => {
                let query = parse_form_urlencoded(url.query().unwrap_or(""));
                match svc.render_authorize_form(&query).await {
                    Ok(html) => html_response(200, &html),
                    Err(err) => text_response(400, &err.to_string()),
                }
            }
            None => text_response(404, "OAuth is not enabled"),
        },
        (Method::Post, "/authorize") => match &oauth {
            Some(svc) => {
                let Ok(body) = read_bounded_body(&mut req).await else {
                    return text_response(413, "request body too large");
                };
                let form = parse_form_urlencoded(&body);
                let Ok(rand) = random_32_bytes() else {
                    return text_response(500, "CSPRNG failure");
                };
                match svc.approve_authorize(&form, now_unix(), rand).await {
                    Ok(location) => {
                        let headers = Headers::new();
                        headers.set("Location", &location)?;
                        headers.set("Cache-Control", "no-store")?;
                        Ok(Response::empty()?.with_status(302).with_headers(headers))
                    }
                    Err(OAuthError::Unauthorized(_)) => {
                        text_response(403, "Invalid approval password.")
                    }
                    Err(err) => text_response(400, &err.to_string()),
                }
            }
            None => text_response(404, "OAuth is not enabled"),
        },
        (Method::Post, "/token") => match &oauth {
            Some(svc) => {
                let Ok(body) = read_bounded_body(&mut req).await else {
                    return json_response(413, &json!({ "error": "invalid_request" }));
                };
                let form = parse_form_urlencoded(&body);
                let Ok(rand) = random_32_bytes() else {
                    return json_response(500, &json!({ "error": "server_error" }));
                };
                match svc.exchange_token(&form, now_unix(), rand).await {
                    Ok(tok) => {
                        let val = serde_json::to_value(tok).unwrap_or(Value::Null);
                        json_response(200, &val)
                    }
                    Err(err) => json_response(
                        400,
                        &json!({ "error": err.oauth_error_code(), "error_description": err.to_string() }),
                    ),
                }
            }
            None => text_response(404, "OAuth is not enabled"),
        },
        (Method::Get | Method::Delete, "/mcp") => {
            let headers = Headers::new();
            headers.set("Allow", "POST")?;
            Ok(Response::error("Method Not Allowed", 405)?.with_headers(headers))
        }
        (Method::Post, "/mcp") => {
            let auth_header = req.headers().get("Authorization")?;
            let authorized = is_authorized(
                auth_header.as_deref(),
                static_bearer.as_ref(),
                oauth.as_ref(),
                now_unix(),
            );
            if !authorized {
                let headers = Headers::new();
                headers.set("Content-Type", "application/json")?;
                let www_auth = oauth
                    .as_ref()
                    .map(OAuthService::www_authenticate_header)
                    .unwrap_or_else(|| "Bearer".to_string());
                headers.set("WWW-Authenticate", &www_auth)?;
                return Ok(
                    Response::from_body(worker::ResponseBody::Body(
                        br#"{"error":"unauthorized","message":"Valid Bearer token required"}"#
                            .to_vec(),
                    ))?
                    .with_status(401)
                    .with_headers(headers),
                );
            }

            let Ok(body) = read_bounded_body(&mut req).await else {
                return json_response(
                    413,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32600, "message": "request body exceeded limit" }
                    }),
                );
            };

            let server = build_mcp_server(&env);
            match server.handle_raw_json(&body).await {
                McpOutcome::NoResponse => Ok(Response::empty()?.with_status(202)),
                McpOutcome::Json(val) => json_response(200, &val),
            }
        }
        _ => text_response(404, "Not Found"),
    }
}

fn build_mcp_server(env: &Env) -> McpServer<WorkerMoodleBackend> {
    let raw_url = match env.secret("MOODLE_URL").or_else(|_| env.var("MOODLE_URL")) {
        Ok(val) => val.to_string(),
        Err(_) => {
            return McpServer::misconfigured(
                "missing MOODLE_URL secret/variable in Worker environment".to_string(),
                ToolAvailability::RemoteReadOnly,
            );
        }
    };

    let base_url = match BaseUrl::parse(&raw_url) {
        Ok(u) => u,
        Err(err) => {
            return McpServer::misconfigured(
                format!("invalid MOODLE_URL: {err}"),
                ToolAvailability::RemoteReadOnly,
            );
        }
    };

    let raw_token = match env.secret("MOODLE_TOKEN") {
        Ok(val) => val.to_string(),
        Err(_) => {
            return McpServer::misconfigured(
                "missing MOODLE_TOKEN secret in Worker environment".to_string(),
                ToolAvailability::RemoteReadOnly,
            );
        }
    };

    let token = match SecretToken::new(raw_token) {
        Ok(t) => t,
        Err(err) => {
            return McpServer::misconfigured(
                format!("invalid MOODLE_TOKEN: {err}"),
                ToolAvailability::RemoteReadOnly,
            );
        }
    };

    McpServer::ready(
        WorkerMoodleBackend { base_url, token },
        ToolAvailability::RemoteReadOnly,
    )
}

fn build_oauth_service(
    env: &Env,
    request_url: &Url,
) -> Result<Option<OAuthService<KvOAuthStore>>, String> {
    let explicit_public_url = env
        .var("MCP_PUBLIC_URL")
        .or_else(|_| env.secret("MCP_PUBLIC_URL"))
        .ok()
        .map(|v| v.to_string())
        .filter(|s| !s.trim().is_empty());
    let password = read_optional_secret(env, "MCP_OAUTH_PASSWORD")
        .map_err(|err| format!("failed to read MCP_OAUTH_PASSWORD: {err}"))?;
    let signing_key = read_optional_secret(env, "MCP_OAUTH_SIGNING_KEY")
        .map_err(|err| format!("failed to read MCP_OAUTH_SIGNING_KEY: {err}"))?;

    match (password, signing_key) {
        (None, None) => Ok(None),
        (Some(approval_password), Some(signing_key)) => {
            if signing_key.expose_secret().len() < 32 {
                return Err("MCP_OAUTH_SIGNING_KEY must be at least 32 characters long".to_string());
            }
            let public_base_url = resolve_public_base_url(explicit_public_url.as_deref(), request_url)?;
            let kv = env
                .kv("OAUTH_STORE")
                .map_err(|err| format!("missing OAUTH_STORE KV binding: {err}"))?;
            Ok(Some(OAuthService::new(
                OAuthConfig {
                    public_base_url,
                    approval_password,
                    signing_key,
                },
                KvOAuthStore::new(kv),
            )))
        }
        _ => Err(
            "incomplete OAuth configuration: set MCP_OAUTH_PASSWORD, MCP_OAUTH_SIGNING_KEY, and OAUTH_STORE KV binding"
                .to_string(),
        ),
    }
}

fn resolve_public_base_url(explicit: Option<&str>, request_url: &Url) -> Result<Url, String> {
    if let Some(raw) = explicit {
        let parsed = Url::parse(raw.trim().trim_end_matches('/'))
            .map_err(|err| format!("invalid MCP_PUBLIC_URL: {err}"))?;
        if parsed.scheme() != "https" {
            return Err("MCP_PUBLIC_URL must use https".to_string());
        }
        return Ok(parsed);
    }

    if request_url.scheme() != "https" {
        return Err(
            "cannot infer public HTTPS origin from non-https request; set MCP_PUBLIC_URL explicitly"
                .to_string(),
        );
    }

    let Some(host) = request_url.host_str() else {
        return Err("incoming request URL is missing host".to_string());
    };

    let origin = match request_url.port() {
        Some(port) => format!("https://{host}:{port}"),
        None => format!("https://{host}"),
    };
    Url::parse(&origin).map_err(|err| format!("failed to derive public origin: {err}"))
}

fn read_optional_secret(env: &Env, name: &str) -> worker::Result<Option<SecretToken>> {
    let Ok(val) = env.secret(name) else {
        return Ok(None);
    };
    let text = val.to_string();
    if text.trim().is_empty() {
        return Ok(None);
    }
    SecretToken::new(text)
        .map(Some)
        .map_err(|err| worker::Error::RustError(format!("invalid secret {name}: {err}")))
}

fn is_authorized(
    auth_header: Option<&str>,
    static_bearer: Option<&SecretToken>,
    oauth: Option<&OAuthService<KvOAuthStore>>,
    now: u64,
) -> bool {
    if let Some(expected) = static_bearer {
        if verify_static_bearer(auth_header, expected) {
            return true;
        }
    }

    if let (Some(svc), Some(token)) = (oauth, extract_bearer_token(auth_header)) {
        if svc.verify_access_token(token, now) {
            return true;
        }
    }

    false
}

async fn read_bounded_body(req: &mut Request) -> Result<String, ()> {
    let bytes = req.bytes().await.map_err(|_| ())?;
    if bytes.len() > MAX_HTTP_BODY_BYTES {
        return Err(());
    }
    String::from_utf8(bytes).map_err(|_| ())
}

fn json_response(status: u16, value: &Value) -> worker::Result<Response> {
    let serialized = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
    let headers = Headers::new();
    headers.set("Content-Type", "application/json")?;
    headers.set("Cache-Control", "no-store")?;
    Ok(
        Response::from_body(worker::ResponseBody::Body(serialized.into_bytes()))?
            .with_status(status)
            .with_headers(headers),
    )
}

fn html_response(status: u16, html: &str) -> worker::Result<Response> {
    let headers = Headers::new();
    headers.set("Content-Type", "text/html; charset=utf-8")?;
    headers.set("Cache-Control", "no-store")?;
    Ok(
        Response::from_body(worker::ResponseBody::Body(html.as_bytes().to_vec()))?
            .with_status(status)
            .with_headers(headers),
    )
}

fn text_response(status: u16, text: &str) -> worker::Result<Response> {
    let headers = Headers::new();
    headers.set("Content-Type", "text/plain; charset=utf-8")?;
    Ok(
        Response::from_body(worker::ResponseBody::Body(text.as_bytes().to_vec()))?
            .with_status(status)
            .with_headers(headers),
    )
}

fn now_unix() -> u64 {
    Date::now().as_millis() / 1000
}

fn random_32_bytes() -> Result<[u8; 32], String> {
    let mut buf = [0u8; 32];
    getrandom::getrandom(&mut buf).map_err(|err| format!("CSPRNG failure: {err}"))?;
    Ok(buf)
}
