use std::collections::HashMap;
use std::io::{self, Read};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use moodle_core::moodle::MoodleBackend;
use moodle_core::oauth::{
    AuthCodeRecord, OAuthError, OAuthService, OAuthStore, RefreshTokenRecord, RegisteredClient,
    extract_bearer_token, parse_form_urlencoded, verify_static_bearer,
};
use moodle_core::protocol::{McpOutcome, McpServer};
use serde_json::{Value, json};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

use crate::config::HttpConfig;
use crate::runtime::block_on_immediate;

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
struct MemoryOAuthStore {
    clients: Mutex<HashMap<String, RegisteredClient>>,
    codes: Mutex<HashMap<String, AuthCodeRecord>>,
    refreshes: Mutex<HashMap<String, RefreshTokenRecord>>,
}

impl OAuthStore for MemoryOAuthStore {
    async fn put_client(&self, client: &RegisteredClient) -> Result<(), OAuthError> {
        let mut map = self
            .clients
            .lock()
            .map_err(|_| OAuthError::Store("client store poisoned".to_string()))?;
        map.insert(client.client_id.clone(), client.clone());
        Ok(())
    }

    async fn get_client(&self, client_id: &str) -> Result<Option<RegisteredClient>, OAuthError> {
        let map = self
            .clients
            .lock()
            .map_err(|_| OAuthError::Store("client store poisoned".to_string()))?;
        Ok(map.get(client_id).cloned())
    }

    async fn put_auth_code(&self, record: &AuthCodeRecord) -> Result<(), OAuthError> {
        let mut map = self
            .codes
            .lock()
            .map_err(|_| OAuthError::Store("auth code store poisoned".to_string()))?;
        map.insert(record.code.clone(), record.clone());
        Ok(())
    }

    async fn take_auth_code(&self, code: &str) -> Result<Option<AuthCodeRecord>, OAuthError> {
        let mut map = self
            .codes
            .lock()
            .map_err(|_| OAuthError::Store("auth code store poisoned".to_string()))?;
        Ok(map.remove(code))
    }

    async fn put_refresh_token(&self, record: &RefreshTokenRecord) -> Result<(), OAuthError> {
        let mut map = self
            .refreshes
            .lock()
            .map_err(|_| OAuthError::Store("refresh token store poisoned".to_string()))?;
        map.insert(record.token_hash.clone(), record.clone());
        Ok(())
    }

    async fn take_refresh_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<RefreshTokenRecord>, OAuthError> {
        let mut map = self
            .refreshes
            .lock()
            .map_err(|_| OAuthError::Store("refresh token store poisoned".to_string()))?;
        Ok(map.remove(token_hash))
    }
}

pub fn run<B>(server: &McpServer<B>, http_cfg: HttpConfig) -> io::Result<()>
where
    B: MoodleBackend,
{
    let listener = Server::http(http_cfg.bind_addr)
        .map_err(|err| io::Error::other(format!("failed to bind {}: {err}", http_cfg.bind_addr)))?;
    let oauth = http_cfg
        .oauth
        .map(|cfg| OAuthService::new(cfg, MemoryOAuthStore::default()));

    eprintln!(
        "level=info event=http_listen addr={} oauth_enabled={} static_bearer_enabled={}",
        http_cfg.bind_addr,
        oauth.is_some(),
        http_cfg.static_bearer.is_some()
    );

    for mut req in listener.incoming_requests() {
        let (path, query_str) = split_url_path_query(req.url());
        let method = req.method().clone();

        match (method, path) {
            (Method::Get, "/health") => {
                let _ = respond_json(req, 200, &json!({ "status": "ok" }));
            }
            (Method::Get, "/.well-known/oauth-protected-resource") => match &oauth {
                Some(svc) => {
                    let _ = respond_json(req, 200, &svc.protected_resource_metadata());
                }
                None => {
                    let _ = respond_text(req, 404, "OAuth is not enabled on this server");
                }
            },
            (Method::Get, "/.well-known/oauth-authorization-server") => match &oauth {
                Some(svc) => {
                    let _ = respond_json(req, 200, &svc.authorization_server_metadata());
                }
                None => {
                    let _ = respond_text(req, 404, "OAuth is not enabled on this server");
                }
            },
            (Method::Post, "/register") => match &oauth {
                Some(svc) => {
                    let Ok(body) = read_body(&mut req) else {
                        let _ = respond_json(
                            req,
                            413,
                            &json!({ "error": "invalid_request", "error_description": "body too large" }),
                        );
                        continue;
                    };
                    let Ok(json_body) = serde_json::from_str::<Value>(&body) else {
                        let _ = respond_json(
                            req,
                            400,
                            &json!({ "error": "invalid_request", "error_description": "invalid JSON" }),
                        );
                        continue;
                    };
                    let rand = match random_32_bytes() {
                        Ok(b) => b,
                        Err(err) => {
                            let _ = respond_json(req, 500, &json!({ "error": "server_error", "error_description": err }));
                            continue;
                        }
                    };
                    match block_on_immediate(svc.register_client(&json_body, now_unix(), rand)) {
                        Ok(resp) => {
                            let _ = respond_json(req, 201, &resp);
                        }
                        Err(err) => {
                            let _ = respond_json(
                                req,
                                400,
                                &json!({ "error": err.oauth_error_code(), "error_description": err.to_string() }),
                            );
                        }
                    }
                }
                None => {
                    let _ = respond_text(req, 404, "OAuth is not enabled on this server");
                }
            },
            (Method::Get, "/authorize") => match &oauth {
                Some(svc) => {
                    let params = parse_form_urlencoded(query_str);
                    match block_on_immediate(svc.render_authorize_form(&params)) {
                        Ok(html) => {
                            let _ = respond_html(req, 200, &html);
                        }
                        Err(err) => {
                            let _ = respond_text(req, 400, &err.to_string());
                        }
                    }
                }
                None => {
                    let _ = respond_text(req, 404, "OAuth is not enabled on this server");
                }
            },
            (Method::Post, "/authorize") => match &oauth {
                Some(svc) => {
                    let Ok(body) = read_body(&mut req) else {
                        let _ = respond_text(req, 413, "request body too large");
                        continue;
                    };
                    let form = parse_form_urlencoded(&body);
                    let rand = match random_32_bytes() {
                        Ok(b) => b,
                        Err(err) => {
                            let _ = respond_text(req, 500, &err);
                            continue;
                        }
                    };
                    match block_on_immediate(svc.approve_authorize(&form, now_unix(), rand)) {
                        Ok(location) => {
                            let mut resp = Response::from_string("").with_status_code(StatusCode(302));
                            if let Ok(hdr) = Header::from_bytes("Location", location) {
                                resp.add_header(hdr);
                            }
                            let _ = req.respond(resp);
                        }
                        Err(OAuthError::Unauthorized(_)) => {
                            let _ = respond_text(req, 403, "Invalid approval password.");
                        }
                        Err(err) => {
                            let _ = respond_text(req, 400, &err.to_string());
                        }
                    }
                }
                None => {
                    let _ = respond_text(req, 404, "OAuth is not enabled on this server");
                }
            },
            (Method::Post, "/token") => match &oauth {
                Some(svc) => {
                    let Ok(body) = read_body(&mut req) else {
                        let _ = respond_json(req, 413, &json!({ "error": "invalid_request" }));
                        continue;
                    };
                    let form = parse_form_urlencoded(&body);
                    let rand = match random_32_bytes() {
                        Ok(b) => b,
                        Err(err) => {
                            let _ = respond_json(req, 500, &json!({ "error": "server_error", "error_description": err }));
                            continue;
                        }
                    };
                    match block_on_immediate(svc.exchange_token(&form, now_unix(), rand)) {
                        Ok(tok) => {
                            let val = serde_json::to_value(tok).unwrap_or(Value::Null);
                            let _ = respond_json(req, 200, &val);
                        }
                        Err(err) => {
                            let _ = respond_json(
                                req,
                                400,
                                &json!({ "error": err.oauth_error_code(), "error_description": err.to_string() }),
                            );
                        }
                    }
                }
                None => {
                    let _ = respond_text(req, 404, "OAuth is not enabled on this server");
                }
            },
            (Method::Get | Method::Delete, "/mcp") => {
                // Stateless Streamable HTTP server does not expose a persistent SSE stream.
                let mut resp = Response::from_string("Method Not Allowed")
                    .with_status_code(StatusCode(405));
                if let Ok(hdr) = Header::from_bytes("Allow", "POST") {
                    resp.add_header(hdr);
                }
                let _ = req.respond(resp);
            }
            (Method::Post, "/mcp") => {
                let auth_header = req
                    .headers()
                    .iter()
                    .find(|h| h.field.equiv("Authorization"))
                    .map(|h| h.value.as_str());

                let authorized = is_authorized(
                    auth_header,
                    http_cfg.static_bearer.as_ref(),
                    oauth.as_ref(),
                    now_unix(),
                );
                if !authorized {
                    let mut resp = Response::from_string(
                        r#"{"error":"unauthorized","message":"Valid Bearer token required"}"#,
                    )
                    .with_status_code(StatusCode(401));
                    if let Ok(ct) = Header::from_bytes("Content-Type", "application/json") {
                        resp.add_header(ct);
                    }
                    let www_auth = oauth
                        .as_ref()
                        .map(OAuthService::www_authenticate_header)
                        .unwrap_or_else(|| "Bearer".to_string());
                    if let Ok(hdr) = Header::from_bytes("WWW-Authenticate", www_auth) {
                        resp.add_header(hdr);
                    }
                    let _ = req.respond(resp);
                    continue;
                }

                let Ok(body) = read_body(&mut req) else {
                    let _ = respond_json(
                        req,
                        413,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32600, "message": "request body exceeded limit" }
                        }),
                    );
                    continue;
                };

                match block_on_immediate(server.handle_raw_json(&body)) {
                    McpOutcome::NoResponse => {
                        let resp = Response::from_string("").with_status_code(StatusCode(202));
                        let _ = req.respond(resp);
                    }
                    McpOutcome::Json(val) => {
                        let _ = respond_json(req, 200, &val);
                    }
                }
            }
            _ => {
                let _ = respond_text(req, 404, "Not Found");
            }
        }
    }

    Ok(())
}

fn is_authorized(
    auth_header: Option<&str>,
    static_bearer: Option<&moodle_core::types::SecretToken>,
    oauth: Option<&OAuthService<MemoryOAuthStore>>,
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

fn split_url_path_query(raw: &str) -> (&str, &str) {
    match raw.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw, ""),
    }
}

fn read_body(req: &mut Request) -> Result<String, ()> {
    let mut bytes = Vec::new();
    let mut reader = req.as_reader().take((MAX_HTTP_BODY_BYTES + 1) as u64);
    reader.read_to_end(&mut bytes).map_err(|_| ())?;
    if bytes.len() > MAX_HTTP_BODY_BYTES {
        return Err(());
    }
    String::from_utf8(bytes).map_err(|_| ())
}

fn respond_json(req: Request, status: u16, body: &Value) -> io::Result<()> {
    let serialized = serde_json::to_string(body).unwrap_or_else(|_| "{}".to_string());
    let mut resp = Response::from_string(serialized).with_status_code(StatusCode(status));
    if let Ok(hdr) = Header::from_bytes("Content-Type", "application/json") {
        resp.add_header(hdr);
    }
    if let Ok(hdr) = Header::from_bytes("Cache-Control", "no-store") {
        resp.add_header(hdr);
    }
    req.respond(resp)
}

fn respond_html(req: Request, status: u16, html: &str) -> io::Result<()> {
    let mut resp = Response::from_string(html).with_status_code(StatusCode(status));
    if let Ok(hdr) = Header::from_bytes("Content-Type", "text/html; charset=utf-8") {
        resp.add_header(hdr);
    }
    if let Ok(hdr) = Header::from_bytes("Cache-Control", "no-store") {
        resp.add_header(hdr);
    }
    req.respond(resp)
}

fn respond_text(req: Request, status: u16, text: &str) -> io::Result<()> {
    let mut resp = Response::from_string(text).with_status_code(StatusCode(status));
    if let Ok(hdr) = Header::from_bytes("Content-Type", "text/plain; charset=utf-8") {
        resp.add_header(hdr);
    }
    req.respond(resp)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn random_32_bytes() -> Result<[u8; 32], String> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|err| format!("CSPRNG failure: {err}"))?;
    Ok(buf)
}
