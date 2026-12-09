use std::fmt;
use std::path::{Component, Path};

use url::Url;

pub const MAX_FILENAME_BYTES: usize = 255;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseUrl {
    inner: Url,
}

impl BaseUrl {
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        let trimmed = raw.trim().trim_end_matches('/');
        let parsed = Url::parse(trimmed).map_err(|err| ValidationError::InvalidUrl(err.to_string()))?;

        if parsed.scheme() != "https" {
            return Err(ValidationError::NonHttpsScheme(parsed.scheme().to_string()));
        }

        if parsed.host_str().is_none() {
            return Err(ValidationError::MissingHost);
        }

        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(ValidationError::UnexpectedUrlComponents);
        }

        Ok(Self { inner: parsed })
    }

    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    pub fn base_path(&self) -> &str {
        self.inner.path().trim_end_matches('/')
    }

    pub fn rest_endpoint(&self) -> Url {
        let mut endpoint = self.inner.clone();
        let path = format!("{}/webservice/rest/server.php", self.base_path());
        endpoint.set_path(&path);
        endpoint
    }

    pub fn is_same_origin(&self, candidate: &Url) -> bool {
        candidate.scheme() == self.inner.scheme()
            && candidate.host_str() == self.inner.host_str()
            && candidate.port_or_known_default() == self.inner.port_or_known_default()
    }

    /// Normalizes a same-origin Moodle download URL and attaches the webservice
    /// `token` query parameter without duplicating existing query separators.
    pub fn prepare_download_url(
        &self,
        raw_url: &str,
        token: &SecretToken,
    ) -> Result<Url, ValidationError> {
        let mut parsed =
            Url::parse(raw_url.trim()).map_err(|err| ValidationError::InvalidUrl(err.to_string()))?;

        if parsed.scheme() != "https" {
            return Err(ValidationError::NonHttpsScheme(parsed.scheme().to_string()));
        }

        if !self.is_same_origin(&parsed) {
            return Err(ValidationError::CrossOriginUrl);
        }

        let base_prefix = self.base_path();
        let non_ws_prefix = format!("{base_prefix}/pluginfile.php/");
        if let Some(rest) = parsed.path().strip_prefix(&non_ws_prefix) {
            let normalized = format!("{base_prefix}/webservice/pluginfile.php/{rest}");
            parsed.set_path(&normalized);
        }

        let preserved_pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .filter(|(key, _)| key != "token" && key != "wstoken")
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();

        {
            let mut pairs = parsed.query_pairs_mut();
            pairs.clear();
            for (key, value) in &preserved_pairs {
                pairs.append_pair(key, value);
            }
            pairs.append_pair("token", token.expose_secret());
        }

        Ok(parsed)
    }

    pub fn validate_redirect_target(&self, current: &Url, location: &str) -> Result<Url, ValidationError> {
        let target = current
            .join(location.trim())
            .map_err(|err| ValidationError::InvalidUrl(err.to_string()))?;

        if target.scheme() != "https" {
            return Err(ValidationError::NonHttpsScheme(target.scheme().to_string()));
        }

        if !self.is_same_origin(&target) {
            return Err(ValidationError::CrossOriginRedirect);
        }

        let lower_path = target.path().to_ascii_lowercase();
        let login_prefix = format!("{}/login/", self.base_path().to_ascii_lowercase());
        if lower_path.starts_with(&login_prefix) || lower_path.contains("/login/index.php") {
            return Err(ValidationError::AuthRedirectBlocked);
        }

        Ok(target)
    }
}

impl fmt::Display for BaseUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.inner.as_str())
    }
}

pub struct SecretToken {
    value: String,
}

impl SecretToken {
    pub fn new(raw: impl Into<String>) -> Result<Self, ValidationError> {
        let trimmed = raw.into().trim().to_string();
        if trimmed.is_empty() {
            return Err(ValidationError::EmptySecret);
        }

        if trimmed.chars().any(char::is_whitespace) {
            return Err(ValidationError::WhitespaceInSecret);
        }

        Ok(Self { value: trimmed })
    }

    pub fn expose_secret(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeFilename {
    name: String,
}

impl SafeFilename {
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        let decoded = percent_decode_utf8(raw.trim())?;
        let trimmed = decoded.trim();

        if trimmed.is_empty() {
            return Err(ValidationError::InvalidFilename("filename is empty"));
        }

        if trimmed.starts_with('.') {
            return Err(ValidationError::InvalidFilename("hidden filenames starting with '.' are not allowed"));
        }

        if trimmed.contains('/') || trimmed.contains('\\') {
            return Err(ValidationError::InvalidFilename("path separators are not allowed in filename"));
        }

        if trimmed.bytes().any(|b| b <= 0x1F || b == 0x7F) {
            return Err(ValidationError::InvalidFilename("control characters are not allowed in filename"));
        }

        if trimmed.len() > MAX_FILENAME_BYTES {
            return Err(ValidationError::InvalidFilename("filename exceeds 255 UTF-8 bytes"));
        }

        let path = Path::new(trimmed);
        let mut components = path.components();
        let Some(Component::Normal(single)) = components.next() else {
            return Err(ValidationError::InvalidFilename("filename must be a single path component"));
        };

        if components.next().is_some() || single != std::ffi::OsStr::new(trimmed) {
            return Err(ValidationError::InvalidFilename("filename must be a single path component"));
        }

        Ok(Self {
            name: trimmed.to_string(),
        })
    }

    pub fn from_url(url: &Url) -> Result<Self, ValidationError> {
        let Some(segment) = url.path_segments().and_then(|mut s| s.next_back()) else {
            return Err(ValidationError::InvalidFilename("URL has no filename segment"));
        };

        Self::parse(segment)
    }

    pub fn as_str(&self) -> &str {
        &self.name
    }

    pub fn is_html_extension(&self) -> bool {
        let lower = self.name.to_ascii_lowercase();
        lower.ends_with(".html") || lower.ends_with(".htm")
    }
}

impl fmt::Display for SafeFilename {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

pub fn redact_url(raw: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw) else {
        return redact_secret_params_in_text(raw);
    };

    if parsed.query().is_none() {
        return parsed.into();
    }

    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(key, value)| {
            let redacted = if key.eq_ignore_ascii_case("token")
                || key.eq_ignore_ascii_case("wstoken")
                || key.eq_ignore_ascii_case("access_token")
                || key.eq_ignore_ascii_case("refresh_token")
            {
                "[REDACTED]".to_string()
            } else {
                value.into_owned()
            };
            (key.into_owned(), redacted)
        })
        .collect();

    {
        let mut query = parsed.query_pairs_mut();
        query.clear();
        for (key, value) in &pairs {
            query.append_pair(key, value);
        }
    }

    parsed.into()
}

pub fn redact_secret_params_in_text(input: &str) -> String {
    let mut result = input.to_string();
    for key in ["wstoken=", "token=", "access_token=", "refresh_token="] {
        let mut out = String::with_capacity(result.len());
        let mut cursor = 0;

        while let Some(rel) = result[cursor..].find(key) {
            let start = cursor + rel;
            out.push_str(&result[cursor..start + key.len()]);
            out.push_str("[REDACTED]");
            let val_start = start + key.len();
            let val_end = result[val_start..]
                .find(|c: char| matches!(c, '&' | ' ' | '\t' | '\r' | '\n' | '"' | '\'' | ')' | ']'))
                .map_or(result.len(), |offset| val_start + offset);
            cursor = val_end;
        }

        out.push_str(&result[cursor..]);
        result = out;
    }

    result
}

pub fn redact_literal_secret(input: &str, secret: &SecretToken) -> String {
    let without_literal = input.replace(secret.expose_secret(), "[REDACTED]");
    redact_secret_params_in_text(&without_literal)
}

pub fn percent_decode_utf8(input: &str) -> Result<String, ValidationError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8(out).map_err(|_| ValidationError::InvalidFilename("filename is not valid UTF-8"))
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ValidationError {
    InvalidUrl(String),
    NonHttpsScheme(String),
    MissingHost,
    UnexpectedUrlComponents,
    CrossOriginUrl,
    CrossOriginRedirect,
    AuthRedirectBlocked,
    EmptySecret,
    WhitespaceInSecret,
    InvalidFilename(&'static str),
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid URL: {msg}"),
            Self::NonHttpsScheme(scheme) => write!(f, "only https URLs are allowed, got '{scheme}'"),
            Self::MissingHost => write!(f, "URL must include a host"),
            Self::UnexpectedUrlComponents => {
                write!(f, "base URL must not include a query string or fragment")
            }
            Self::CrossOriginUrl => {
                write!(f, "download URL origin does not match the configured Moodle base URL")
            }
            Self::CrossOriginRedirect => {
                write!(f, "redirect target origin does not match the configured Moodle base URL")
            }
            Self::AuthRedirectBlocked => {
                write!(f, "redirect to login endpoint blocked; verify token validity and file permissions")
            }
            Self::EmptySecret => write!(f, "secret token must not be empty"),
            Self::WhitespaceInSecret => write!(f, "secret token must not contain whitespace"),
            Self::InvalidFilename(reason) => write!(f, "invalid filename: {reason}"),
        }
    }
}

impl std::error::Error for ValidationError {}
