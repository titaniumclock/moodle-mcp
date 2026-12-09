use std::collections::HashMap;
use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

use crate::types::SecretToken;

type HmacSha256 = Hmac<Sha256>;

pub const AUTH_CODE_TTL_SECS: u64 = 120;
pub const ACCESS_TOKEN_TTL_SECS: u64 = 3600;
pub const REFRESH_TOKEN_TTL_SECS: u64 = 30 * 24 * 3600;

#[derive(Debug, PartialEq, Eq)]
pub enum OAuthError {
    InvalidRequest(String),
    InvalidClient(String),
    InvalidGrant(String),
    Unauthorized(String),
    Store(String),
}

impl fmt::Display for OAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(msg) => write!(f, "invalid_request: {msg}"),
            Self::InvalidClient(msg) => write!(f, "invalid_client: {msg}"),
            Self::InvalidGrant(msg) => write!(f, "invalid_grant: {msg}"),
            Self::Unauthorized(msg) => write!(f, "unauthorized: {msg}"),
            Self::Store(msg) => write!(f, "oauth store error: {msg}"),
        }
    }
}

impl std::error::Error for OAuthError {}

impl OAuthError {
    pub fn oauth_error_code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "invalid_request",
            Self::InvalidClient(_) => "invalid_client",
            Self::InvalidGrant(_) => "invalid_grant",
            Self::Unauthorized(_) => "access_denied",
            Self::Store(_) => "server_error",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisteredClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthCodeRecord {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub scope: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RefreshTokenRecord {
    pub token_hash: String,
    pub client_id: String,
    pub scope: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    pub refresh_token: String,
    pub scope: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct AccessTokenClaims {
    sub: String,
    cid: String,
    aud: String,
    scope: String,
    exp: u64,
    iat: u64,
}

#[allow(async_fn_in_trait)]
pub trait OAuthStore {
    async fn put_client(&self, client: &RegisteredClient) -> Result<(), OAuthError>;
    async fn get_client(&self, client_id: &str) -> Result<Option<RegisteredClient>, OAuthError>;
    async fn put_auth_code(&self, record: &AuthCodeRecord) -> Result<(), OAuthError>;
    async fn take_auth_code(&self, code: &str) -> Result<Option<AuthCodeRecord>, OAuthError>;
    async fn put_refresh_token(&self, record: &RefreshTokenRecord) -> Result<(), OAuthError>;
    async fn take_refresh_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<RefreshTokenRecord>, OAuthError>;
}

pub struct OAuthConfig {
    pub public_base_url: Url,
    pub approval_password: SecretToken,
    pub signing_key: SecretToken,
}

pub struct OAuthService<S>
where
    S: OAuthStore,
{
    config: OAuthConfig,
    store: S,
}

impl<S> OAuthService<S>
where
    S: OAuthStore,
{
    pub fn new(config: OAuthConfig, store: S) -> Self {
        Self { config, store }
    }

    pub fn issuer(&self) -> String {
        self.config
            .public_base_url
            .as_str()
            .trim_end_matches('/')
            .to_string()
    }

    pub fn resource_url(&self) -> String {
        format!("{}/mcp", self.issuer())
    }

    pub fn www_authenticate_header(&self) -> String {
        format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
            self.issuer()
        )
    }

    pub fn protected_resource_metadata(&self) -> Value {
        let issuer = self.issuer();
        json!({
            "resource": self.resource_url(),
            "authorization_servers": [issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["moodle:read"]
        })
    }

    pub fn authorization_server_metadata(&self) -> Value {
        let issuer = self.issuer();
        json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "registration_endpoint": format!("{issuer}/register"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["moodle:read"]
        })
    }

    pub async fn register_client(
        &self,
        body: &Value,
        now_unix_secs: u64,
        random_bytes: [u8; 32],
    ) -> Result<Value, OAuthError> {
        let Some(uris_val) = body.get("redirect_uris").and_then(Value::as_array) else {
            return Err(OAuthError::InvalidRequest(
                "redirect_uris must be a non-empty array".to_string(),
            ));
        };

        let mut redirect_uris = Vec::with_capacity(uris_val.len());
        for entry in uris_val {
            let Some(uri_str) = entry.as_str() else {
                return Err(OAuthError::InvalidRequest(
                    "redirect_uris entries must be strings".to_string(),
                ));
            };
            validate_redirect_uri(uri_str)?;
            redirect_uris.push(uri_str.to_string());
        }

        if redirect_uris.is_empty() {
            return Err(OAuthError::InvalidRequest(
                "redirect_uris must not be empty".to_string(),
            ));
        }

        let client_name = body
            .get("client_name")
            .and_then(Value::as_str)
            .unwrap_or("MCP Client")
            .trim()
            .chars()
            .take(120)
            .collect::<String>();

        let client_id = format!("cli_{}", URL_SAFE_NO_PAD.encode(random_bytes));
        let client = RegisteredClient {
            client_id: client_id.clone(),
            client_name: client_name.clone(),
            redirect_uris: redirect_uris.clone(),
            created_at: now_unix_secs,
        };
        self.store.put_client(&client).await?;

        Ok(json!({
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]
        }))
    }

    pub async fn render_authorize_form(
        &self,
        query: &HashMap<String, String>,
    ) -> Result<String, OAuthError> {
        let req = self.validate_authorize_params(query).await?;
        Ok(build_authorize_html(&req, None))
    }

    pub async fn approve_authorize(
        &self,
        form: &HashMap<String, String>,
        now_unix_secs: u64,
        random_bytes: [u8; 32],
    ) -> Result<String, OAuthError> {
        let req = self.validate_authorize_params(form).await?;
        let provided_pw = form.get("password").map(String::as_str).unwrap_or("");

        if !constant_time_eq(
            provided_pw.as_bytes(),
            self.config.approval_password.expose_secret().as_bytes(),
        ) {
            return Err(OAuthError::Unauthorized("invalid approval password".to_string()));
        }

        let code = format!("ac_{}", URL_SAFE_NO_PAD.encode(random_bytes));
        let record = AuthCodeRecord {
            code: code.clone(),
            client_id: req.client_id,
            redirect_uri: req.redirect_uri.clone(),
            code_challenge: req.code_challenge,
            scope: req.scope,
            expires_at: now_unix_secs.saturating_add(AUTH_CODE_TTL_SECS),
        };
        self.store.put_auth_code(&record).await?;

        let mut target = Url::parse(&req.redirect_uri)
            .map_err(|err| OAuthError::InvalidRequest(err.to_string()))?;
        {
            let mut pairs = target.query_pairs_mut();
            pairs.append_pair("code", &code);
            if !req.state.is_empty() {
                pairs.append_pair("state", &req.state);
            }
        }

        Ok(target.into())
    }

    pub async fn exchange_token(
        &self,
        form: &HashMap<String, String>,
        now_unix_secs: u64,
        random_bytes: [u8; 32],
    ) -> Result<TokenResponse, OAuthError> {
        let grant_type = form
            .get("grant_type")
            .map(String::as_str)
            .ok_or_else(|| OAuthError::InvalidRequest("missing grant_type".to_string()))?;

        match grant_type {
            "authorization_code" => {
                let code = required_field(form, "code")?;
                let redirect_uri = required_field(form, "redirect_uri")?;
                let code_verifier = required_field(form, "code_verifier")?;
                let client_id = required_field(form, "client_id")?;

                let Some(record) = self.store.take_auth_code(code).await? else {
                    return Err(OAuthError::InvalidGrant(
                        "authorization code is invalid or already used".to_string(),
                    ));
                };

                if now_unix_secs > record.expires_at {
                    return Err(OAuthError::InvalidGrant(
                        "authorization code expired".to_string(),
                    ));
                }

                if record.client_id != client_id || record.redirect_uri != redirect_uri {
                    return Err(OAuthError::InvalidGrant(
                        "client_id or redirect_uri mismatch".to_string(),
                    ));
                }

                if !verify_pkce_s256(code_verifier, &record.code_challenge) {
                    return Err(OAuthError::InvalidGrant(
                        "PKCE S256 verification failed".to_string(),
                    ));
                }

                self.issue_tokens(&record.client_id, &record.scope, now_unix_secs, random_bytes)
                    .await
            }
            "refresh_token" => {
                let refresh_token = required_field(form, "refresh_token")?;
                let client_id = required_field(form, "client_id")?;
                let hash = sha256_b64url(refresh_token.as_bytes());

                let Some(record) = self.store.take_refresh_token(&hash).await? else {
                    return Err(OAuthError::InvalidGrant(
                        "refresh token is invalid or revoked".to_string(),
                    ));
                };

                if now_unix_secs > record.expires_at {
                    return Err(OAuthError::InvalidGrant(
                        "refresh token expired".to_string(),
                    ));
                }

                if record.client_id != client_id {
                    return Err(OAuthError::InvalidGrant("client_id mismatch".to_string()));
                }

                self.issue_tokens(&record.client_id, &record.scope, now_unix_secs, random_bytes)
                    .await
            }
            other => Err(OAuthError::InvalidGrant(format!(
                "unsupported grant_type '{other}'"
            ))),
        }
    }

    pub fn verify_access_token(&self, bearer_token: &str, now_unix_secs: u64) -> bool {
        let mut parts = bearer_token.split('.');
        let Some("v1") = parts.next() else {
            return false;
        };
        let Some(payload_b64) = parts.next() else {
            return false;
        };
        let Some(sig_b64) = parts.next() else {
            return false;
        };
        if parts.next().is_some() {
            return false;
        }

        let Ok(provided_sig) = URL_SAFE_NO_PAD.decode(sig_b64) else {
            return false;
        };
        let expected_sig = compute_hmac(
            self.config.signing_key.expose_secret().as_bytes(),
            payload_b64.as_bytes(),
        );
        if !constant_time_eq(&provided_sig, &expected_sig) {
            return false;
        }

        let Ok(payload_bytes) = URL_SAFE_NO_PAD.decode(payload_b64) else {
            return false;
        };
        let Ok(claims) = serde_json::from_slice::<AccessTokenClaims>(&payload_bytes) else {
            return false;
        };

        claims.aud == self.resource_url() && now_unix_secs <= claims.exp
    }

    async fn issue_tokens(
        &self,
        client_id: &str,
        scope: &str,
        now_unix_secs: u64,
        random_bytes: [u8; 32],
    ) -> Result<TokenResponse, OAuthError> {
        let claims = AccessTokenClaims {
            sub: "owner".to_string(),
            cid: client_id.to_string(),
            aud: self.resource_url(),
            scope: scope.to_string(),
            iat: now_unix_secs,
            exp: now_unix_secs.saturating_add(ACCESS_TOKEN_TTL_SECS),
        };
        let payload_bytes =
            serde_json::to_vec(&claims).map_err(|err| OAuthError::Store(err.to_string()))?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_bytes);
        let sig = compute_hmac(
            self.config.signing_key.expose_secret().as_bytes(),
            payload_b64.as_bytes(),
        );
        let access_token = format!("v1.{payload_b64}.{}", URL_SAFE_NO_PAD.encode(sig));

        let refresh_token = format!("rt_{}", URL_SAFE_NO_PAD.encode(random_bytes));
        let refresh_record = RefreshTokenRecord {
            token_hash: sha256_b64url(refresh_token.as_bytes()),
            client_id: client_id.to_string(),
            scope: scope.to_string(),
            expires_at: now_unix_secs.saturating_add(REFRESH_TOKEN_TTL_SECS),
        };
        self.store.put_refresh_token(&refresh_record).await?;

        Ok(TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: ACCESS_TOKEN_TTL_SECS,
            refresh_token,
            scope: scope.to_string(),
        })
    }

    async fn validate_authorize_params(
        &self,
        params: &HashMap<String, String>,
    ) -> Result<AuthorizeParams, OAuthError> {
        let response_type = required_field(params, "response_type")?;
        if response_type != "code" {
            return Err(OAuthError::InvalidRequest(
                "response_type must be 'code'".to_string(),
            ));
        }

        let client_id = required_field(params, "client_id")?;
        let redirect_uri = required_field(params, "redirect_uri")?;
        validate_redirect_uri(redirect_uri)?;

        let code_challenge = required_field(params, "code_challenge")?;
        let method = params
            .get("code_challenge_method")
            .map(String::as_str)
            .unwrap_or("");
        if method != "S256" {
            return Err(OAuthError::InvalidRequest(
                "code_challenge_method must be 'S256'".to_string(),
            ));
        }

        let client = self.store.get_client(client_id).await?;
        let client_name = match client {
            Some(registered) => {
                if !registered.redirect_uris.iter().any(|u| u == redirect_uri) {
                    return Err(OAuthError::InvalidClient(
                        "redirect_uri is not registered for this client".to_string(),
                    ));
                }
                registered.client_name
            }
            None => {
                // Support Client ID Metadata Documents (https:// client_id) by validating
                // that the redirect URI is HTTPS and not an open redirect to arbitrary schemes.
                let is_cimd = Url::parse(client_id)
                    .map(|u| u.scheme() == "https")
                    .unwrap_or(false);
                if !is_cimd {
                    return Err(OAuthError::InvalidClient(
                        "unknown client_id; register via /register first".to_string(),
                    ));
                }
                client_id.to_string()
            }
        };

        let scope = params
            .get("scope")
            .cloned()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "moodle:read".to_string());
        let state = params.get("state").cloned().unwrap_or_default();

        Ok(AuthorizeParams {
            client_id: client_id.to_string(),
            client_name,
            redirect_uri: redirect_uri.to_string(),
            code_challenge: code_challenge.to_string(),
            scope,
            state,
        })
    }
}

struct AuthorizeParams {
    client_id: String,
    client_name: String,
    redirect_uri: String,
    code_challenge: String,
    scope: String,
    state: String,
}

pub fn verify_static_bearer(authorization_header: Option<&str>, expected: &SecretToken) -> bool {
    let Some(token) = extract_bearer_token(authorization_header) else {
        return false;
    };
    constant_time_eq(token.as_bytes(), expected.expose_secret().as_bytes())
}

pub fn extract_bearer_token(authorization_header: Option<&str>) -> Option<&str> {
    let header = authorization_header?.trim();
    let (scheme, token) = header.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

pub fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
    if !(43..=128).contains(&code_verifier.len()) {
        return false;
    }
    let computed = sha256_b64url(code_verifier.as_bytes());
    constant_time_eq(computed.as_bytes(), expected_challenge.as_bytes())
}

pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    bool::from(left.ct_eq(right))
}

pub fn sha256_b64url(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    URL_SAFE_NO_PAD.encode(digest)
}

pub fn parse_form_urlencoded(body: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(body.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn compute_hmac(key: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(payload);
    mac.finalize().into_bytes().to_vec()
}

fn validate_redirect_uri(uri: &str) -> Result<(), OAuthError> {
    let parsed = Url::parse(uri)
        .map_err(|err| OAuthError::InvalidRequest(format!("invalid redirect_uri: {err}")))?;
    let is_https = parsed.scheme() == "https";
    let is_loopback_http = parsed.scheme() == "http"
        && matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));

    if !is_https && !is_loopback_http {
        return Err(OAuthError::InvalidRequest(
            "redirect_uri must use https or loopback http".to_string(),
        ));
    }

    if parsed.fragment().is_some() {
        return Err(OAuthError::InvalidRequest(
            "redirect_uri must not include a fragment".to_string(),
        ));
    }

    Ok(())
}

fn required_field<'a>(
    map: &'a HashMap<String, String>,
    key: &str,
) -> Result<&'a str, OAuthError> {
    map.get(key)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OAuthError::InvalidRequest(format!("missing required parameter '{key}'")))
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn build_authorize_html(req: &AuthorizeParams, error_msg: Option<&str>) -> String {
    let error_block = match error_msg {
        Some(msg) => format!("<p style=\"color:#b91c1c;\">{}</p>", escape_html(msg)),
        None => String::new(),
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Authorize Moodle MCP</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 440px; margin: 3rem auto; padding: 0 1rem; }}
    .card {{ border: 1px solid #d1d5db; border-radius: 10px; padding: 1.5rem; }}
    input {{ width: 100%; box-sizing: border-box; padding: .6rem; margin: .5rem 0 1rem; }}
    button {{ width: 100%; padding: .7rem; background: #111827; color: #fff; border: 0; border-radius: 6px; cursor: pointer; }}
  </style>
</head>
<body>
  <div class="card">
    <h2>Authorize Moodle MCP</h2>
    <p>Client: <strong>{client_name}</strong></p>
    <p>Scope: <code>{scope}</code></p>
    {error_block}
    <form method="post" action="/authorize">
      <input type="hidden" name="response_type" value="code">
      <input type="hidden" name="client_id" value="{client_id}">
      <input type="hidden" name="redirect_uri" value="{redirect_uri}">
      <input type="hidden" name="code_challenge" value="{code_challenge}">
      <input type="hidden" name="code_challenge_method" value="S256">
      <input type="hidden" name="scope" value="{scope}">
      <input type="hidden" name="state" value="{state}">
      <label for="password">Approval password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required>
      <button type="submit">Approve access</button>
    </form>
  </div>
</body>
</html>"#,
        client_name = escape_html(&req.client_name),
        client_id = escape_html(&req.client_id),
        redirect_uri = escape_html(&req.redirect_uri),
        code_challenge = escape_html(&req.code_challenge),
        scope = escape_html(&req.scope),
        state = escape_html(&req.state),
        error_block = error_block,
    )
}
