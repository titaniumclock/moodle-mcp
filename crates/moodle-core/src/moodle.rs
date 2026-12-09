use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{SafeFilename, SecretToken, ValidationError};

pub const MAX_JSON_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_DOWNLOAD_BYTES: u64 = 100 * 1024 * 1024;
pub const MAX_REDIRECT_HOPS: usize = 5;

#[derive(Debug)]
pub enum MoodleError {
    Validation(ValidationError),
    Api {
        errorcode: String,
        exception: String,
        message: String,
    },
    FunctionUnavailable {
        function: String,
    },
    DownloadDisabled,
    UnexpectedContentType {
        content_type: String,
        filename: String,
    },
    ResponseTooLarge {
        limit_bytes: u64,
    },
    FileAlreadyExists {
        path: String,
        suggested_hint: String,
    },
    RedirectLimitExceeded,
    Transport(String),
    Decode(String),
    Io(String),
    InvalidArguments(String),
    DisabledInRemoteMode(&'static str),
}

impl fmt::Display for MoodleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(err) => write!(f, "{err}"),
            Self::Api {
                errorcode,
                exception,
                message,
            } => write!(f, "Moodle API error ({errorcode}, {exception}): {message}"),
            Self::FunctionUnavailable { function } => write!(
                f,
                "Moodle function '{function}' is not enabled for this web service token"
            ),
            Self::DownloadDisabled => {
                write!(f, "file download is disabled for this Moodle web service token")
            }
            Self::UnexpectedContentType {
                content_type,
                filename,
            } => write!(
                f,
                "refused to save '{filename}': server returned unexpected Content-Type '{content_type}'"
            ),
            Self::ResponseTooLarge { limit_bytes } => {
                write!(f, "response exceeded maximum allowed size of {limit_bytes} bytes")
            }
            Self::FileAlreadyExists {
                path,
                suggested_hint,
            } => write!(f, "file already exists at '{path}'. {suggested_hint}"),
            Self::RedirectLimitExceeded => {
                write!(f, "download exceeded maximum of {MAX_REDIRECT_HOPS} redirects")
            }
            Self::Transport(msg) => write!(f, "HTTP transport error: {msg}"),
            Self::Decode(msg) => write!(f, "failed to decode Moodle response: {msg}"),
            Self::Io(msg) => write!(f, "filesystem error: {msg}"),
            Self::InvalidArguments(msg) => write!(f, "invalid tool arguments: {msg}"),
            Self::DisabledInRemoteMode(tool) => write!(
                f,
                "tool '{tool}' is disabled in remote HTTP mode because remote clients cannot access server local storage"
            ),
        }
    }
}

impl std::error::Error for MoodleError {}

impl From<ValidationError> for MoodleError {
    fn from(value: ValidationError) -> Self {
        Self::Validation(value)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SiteFunction {
    pub name: String,
    #[serde(default)]
    pub version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SiteInfo {
    pub sitename: String,
    pub username: String,
    pub fullname: String,
    pub userid: u64,
    #[serde(default)]
    pub siteurl: String,
    #[serde(default)]
    pub release: String,
    #[serde(default)]
    pub downloadfiles: i64,
    #[serde(default)]
    pub functions: Vec<SiteFunction>,
}

impl SiteInfo {
    pub fn supports_function(&self, function_name: &str) -> bool {
        if self.functions.is_empty() {
            return true;
        }
        self.functions.iter().any(|f| f.name == function_name)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DownloadOutcome {
    pub saved_path: String,
    pub bytes_written: u64,
    pub content_type: Option<String>,
    pub filename: String,
}

pub fn build_rest_form_body(
    token: &SecretToken,
    function: &str,
    params: &[(String, String)],
) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("wstoken", token.expose_secret());
    serializer.append_pair("wsfunction", function);
    serializer.append_pair("moodlewsrestformat", "json");
    for (key, value) in params {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

pub fn parse_moodle_json_bytes(bytes: &[u8]) -> Result<Value, MoodleError> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|err| MoodleError::Decode(err.to_string()))?;
    detect_moodle_api_error(&value)?;
    Ok(value)
}

pub fn detect_moodle_api_error(value: &Value) -> Result<(), MoodleError> {
    let Some(obj) = value.as_object() else {
        return Ok(());
    };

    if obj.contains_key("exception") || obj.contains_key("errorcode") {
        let errorcode = obj
            .get("errorcode")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let exception = obj
            .get("exception")
            .and_then(Value::as_str)
            .unwrap_or("moodle_exception")
            .to_string();
        let message = obj
            .get("message")
            .or_else(|| obj.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("Moodle returned an unspecified error")
            .to_string();

        return Err(MoodleError::Api {
            errorcode,
            exception,
            message,
        });
    }

    Ok(())
}

pub fn validate_download_content_type(
    content_type: Option<&str>,
    filename: &SafeFilename,
) -> Result<(), MoodleError> {
    let Some(raw) = content_type else {
        return Ok(());
    };

    let media_type = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if media_type == "application/json" {
        return Err(MoodleError::UnexpectedContentType {
            content_type: media_type,
            filename: filename.as_str().to_string(),
        });
    }

    if media_type == "text/html" && !filename.is_html_extension() {
        return Err(MoodleError::UnexpectedContentType {
            content_type: media_type,
            filename: filename.as_str().to_string(),
        });
    }

    Ok(())
}

pub fn extract_filename_from_content_disposition(header: &str) -> Option<String> {
    for part in header.split(';').skip(1) {
        let trimmed = part.trim();
        if let Some(rest) = trimmed
            .strip_prefix("filename*=")
            .or_else(|| trimmed.strip_prefix("FILENAME*="))
        {
            let value = rest.trim().trim_matches('"');
            if let Some((_, encoded)) = value.rsplit_once("''") {
                return Some(encoded.to_string());
            }
            return Some(value.to_string());
        }
    }

    for part in header.split(';').skip(1) {
        let trimmed = part.trim();
        if let Some(rest) = trimmed
            .strip_prefix("filename=")
            .or_else(|| trimmed.strip_prefix("FILENAME="))
        {
            return Some(rest.trim().trim_matches('"').to_string());
        }
    }

    None
}

#[allow(async_fn_in_trait)]
pub trait MoodleBackend {
    async fn call_rest(
        &self,
        function: &str,
        params: &[(String, String)],
    ) -> Result<Value, MoodleError>;

    async fn download_resource(
        &self,
        url: &str,
        filename: Option<&str>,
    ) -> Result<DownloadOutcome, MoodleError>;
}
