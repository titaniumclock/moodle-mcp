use std::env;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use moodle_core::oauth::OAuthConfig;
use moodle_core::types::{BaseUrl, SecretToken};
use url::Url;

pub const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8787";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportMode {
    Stdio,
    Http,
}

pub struct MoodleConfig {
    pub base_url: BaseUrl,
    pub token: SecretToken,
    pub download_root: PathBuf,
}

pub struct HttpConfig {
    pub bind_addr: SocketAddr,
    pub static_bearer: Option<SecretToken>,
    pub oauth: Option<OAuthConfig>,
}

pub struct CliArgs {
    pub transport: TransportMode,
    pub base_url: Option<String>,
    pub token_file: Option<PathBuf>,
    pub download_dir: Option<PathBuf>,
    pub bind: Option<String>,
    pub public_url: Option<String>,
    pub http_auth_token_file: Option<PathBuf>,
    pub oauth_password_file: Option<PathBuf>,
    pub oauth_signing_key_file: Option<PathBuf>,
    pub show_help: bool,
    pub show_version: bool,
}

#[derive(Debug)]
pub struct ConfigError(String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

impl CliArgs {
    pub fn parse<I>(iter: I) -> Result<Self, ConfigError>
    where
        I: IntoIterator<Item = String>,
    {
        let mut args = Self {
            transport: TransportMode::Stdio,
            base_url: None,
            token_file: None,
            download_dir: None,
            bind: None,
            public_url: None,
            http_auth_token_file: None,
            oauth_password_file: None,
            oauth_signing_key_file: None,
            show_help: false,
            show_version: false,
        };

        let mut it = iter.into_iter();
        while let Some(flag) = it.next() {
            match flag.as_str() {
                "-h" | "--help" => args.show_help = true,
                "-V" | "--version" => args.show_version = true,
                "--transport" => {
                    let val = next_val(&mut it, "--transport")?;
                    args.transport = match val.as_str() {
                        "stdio" => TransportMode::Stdio,
                        "http" => TransportMode::Http,
                        other => {
                            return Err(ConfigError(format!(
                                "invalid --transport '{other}'; expected 'stdio' or 'http'"
                            )));
                        }
                    };
                }
                "--base-url" => args.base_url = Some(next_val(&mut it, "--base-url")?),
                "--token-file" => {
                    args.token_file = Some(PathBuf::from(next_val(&mut it, "--token-file")?));
                }
                "--download-dir" => {
                    args.download_dir = Some(PathBuf::from(next_val(&mut it, "--download-dir")?));
                }
                "--bind" => args.bind = Some(next_val(&mut it, "--bind")?),
                "--public-url" => args.public_url = Some(next_val(&mut it, "--public-url")?),
                "--http-auth-token-file" => {
                    args.http_auth_token_file =
                        Some(PathBuf::from(next_val(&mut it, "--http-auth-token-file")?));
                }
                "--oauth-password-file" => {
                    args.oauth_password_file =
                        Some(PathBuf::from(next_val(&mut it, "--oauth-password-file")?));
                }
                "--oauth-signing-key-file" => {
                    args.oauth_signing_key_file =
                        Some(PathBuf::from(next_val(&mut it, "--oauth-signing-key-file")?));
                }
                other => {
                    return Err(ConfigError(format!(
                        "unrecognized argument '{other}'. Run 'moodle-mcp --help' for usage."
                    )));
                }
            }
        }

        Ok(args)
    }
}

pub fn load_moodle_config(args: &CliArgs) -> Result<MoodleConfig, ConfigError> {
    let raw_url = args
        .base_url
        .clone()
        .or_else(|| env::var("MOODLE_URL").ok())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            ConfigError(
                "missing Moodle base URL. Pass --base-url https://<host> or set MOODLE_URL."
                    .to_string(),
            )
        })?;

    let base_url = BaseUrl::parse(&raw_url).map_err(|err| ConfigError(err.to_string()))?;

    let token = load_moodle_token(args)?;

    let download_root = match args
        .download_dir
        .clone()
        .or_else(|| env::var_os("MOODLE_DOWNLOAD_DIR").map(PathBuf::from))
    {
        Some(path) => expand_tilde(&path)?,
        None => resolve_home_dir()?.join("moodle-downloads"),
    };

    Ok(MoodleConfig {
        base_url,
        token,
        download_root,
    })
}

pub fn load_http_config(args: &CliArgs) -> Result<HttpConfig, ConfigError> {
    let bind_raw = args
        .bind
        .clone()
        .or_else(|| env::var("MCP_BIND_ADDR").ok())
        .unwrap_or_else(|| DEFAULT_BIND_ADDR.to_string());
    let bind_addr: SocketAddr = bind_raw
        .parse()
        .map_err(|err| ConfigError(format!("invalid bind address '{bind_raw}': {err}")))?;

    let static_bearer = load_optional_secret(
        args.http_auth_token_file.as_deref(),
        "MCP_AUTH_TOKEN_FILE",
        "MCP_AUTH_TOKEN",
    )?;

    let public_url_raw = args
        .public_url
        .clone()
        .or_else(|| env::var("MCP_PUBLIC_URL").ok())
        .filter(|s| !s.trim().is_empty());

    let oauth_password = load_optional_secret(
        args.oauth_password_file.as_deref(),
        "MCP_OAUTH_PASSWORD_FILE",
        "MCP_OAUTH_PASSWORD",
    )?;

    let oauth_signing_key = load_optional_secret(
        args.oauth_signing_key_file.as_deref(),
        "MCP_OAUTH_SIGNING_KEY_FILE",
        "MCP_OAUTH_SIGNING_KEY",
    )?;

    let oauth = match (public_url_raw, oauth_password, oauth_signing_key) {
        (None, None, None) => None,
        (Some(url_str), Some(approval_password), Some(signing_key)) => {
            let public_base_url = Url::parse(url_str.trim().trim_end_matches('/'))
                .map_err(|err| ConfigError(format!("invalid MCP_PUBLIC_URL: {err}")))?;
            if public_base_url.scheme() != "https"
                && !matches!(
                    public_base_url.host_str(),
                    Some("localhost" | "127.0.0.1" | "[::1]")
                )
            {
                return Err(ConfigError(
                    "MCP_PUBLIC_URL must use https (except loopback for local testing)".to_string(),
                ));
            }
            if signing_key.expose_secret().len() < 32 {
                return Err(ConfigError(
                    "OAuth signing key must be at least 32 characters long".to_string(),
                ));
            }
            Some(OAuthConfig {
                public_base_url,
                approval_password,
                signing_key,
            })
        }
        _ => {
            return Err(ConfigError(
                "incomplete OAuth configuration: MCP_PUBLIC_URL, MCP_OAUTH_PASSWORD(_FILE), and MCP_OAUTH_SIGNING_KEY(_FILE) must all be provided together"
                    .to_string(),
            ));
        }
    };

    if static_bearer.is_none() && oauth.is_none() {
        return Err(ConfigError(
            "refusing to start HTTP server without authentication: configure OAuth (MCP_PUBLIC_URL + password + signing key) and/or static bearer (MCP_AUTH_TOKEN or --http-auth-token-file)"
                .to_string(),
        ));
    }

    Ok(HttpConfig {
        bind_addr,
        static_bearer,
        oauth,
    })
}

fn load_moodle_token(args: &CliArgs) -> Result<SecretToken, ConfigError> {
    if let Some(path) = &args.token_file {
        let expanded = expand_tilde(path)?;
        return read_secret_file(&expanded);
    }

    if let Some(path) = env::var_os("MOODLE_TOKEN_FILE") {
        let expanded = expand_tilde(&PathBuf::from(path))?;
        return read_secret_file(&expanded);
    }

    if let Ok(raw) = env::var("MOODLE_TOKEN") {
        if !raw.trim().is_empty() {
            return SecretToken::new(raw).map_err(|err| ConfigError(err.to_string()));
        }
    }

    let default_path = resolve_home_dir()?.join(".config/moodle-mcp/token");
    if !default_path.exists() {
        return Err(ConfigError(format!(
            "Moodle token not found. Save your Moodle mobile web service token to '{}' with mode 0600 (chmod 600 '{}'), or set MOODLE_TOKEN_FILE / MOODLE_TOKEN.",
            default_path.display(),
            default_path.display()
        )));
    }

    read_secret_file(&default_path)
}

fn load_optional_secret(
    cli_file: Option<&Path>,
    env_file_key: &str,
    env_val_key: &str,
) -> Result<Option<SecretToken>, ConfigError> {
    if let Some(path) = cli_file {
        let expanded = expand_tilde(path)?;
        return read_secret_file(&expanded).map(Some);
    }

    if let Some(path) = env::var_os(env_file_key) {
        let expanded = expand_tilde(&PathBuf::from(path))?;
        return read_secret_file(&expanded).map(Some);
    }

    if let Ok(raw) = env::var(env_val_key) {
        if !raw.trim().is_empty() {
            return SecretToken::new(raw)
                .map(Some)
                .map_err(|err| ConfigError(err.to_string()));
        }
    }

    Ok(None)
}

pub fn read_secret_file(path: &Path) -> Result<SecretToken, ConfigError> {
    let mut file = File::open(path).map_err(|err| {
        ConfigError(format!(
            "failed to open secret file '{}': {err}",
            path.display()
        ))
    })?;

    let metadata = file.metadata().map_err(|err| {
        ConfigError(format!(
            "failed to inspect secret file '{}': {err}",
            path.display()
        ))
    })?;

    if !metadata.is_file() {
        return Err(ConfigError(format!(
            "secret path '{}' is not a regular file",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode();
        if (mode & 0o077) != 0 {
            return Err(ConfigError(format!(
                "refusing to read secret file '{}' with mode {:04o}: group/other permissions must be cleared. Run: chmod 600 '{}' (on Android Termux, keep secret files inside ~/.config/moodle-mcp/ rather than /sdcard).",
                path.display(),
                mode & 0o777,
                path.display()
            )));
        }
    }

    let mut content = String::new();
    file.read_to_string(&mut content).map_err(|err| {
        ConfigError(format!(
            "failed to read secret file '{}': {err}",
            path.display()
        ))
    })?;

    SecretToken::new(content).map_err(|err| {
        ConfigError(format!(
            "invalid secret in '{}': {err}",
            path.display()
        ))
    })
}

pub fn resolve_home_dir() -> Result<PathBuf, ConfigError> {
    let Some(home) = env::var_os("HOME") else {
        return Err(ConfigError(
            "HOME environment variable is not set; specify paths explicitly".to_string(),
        ));
    };

    let path = PathBuf::from(home);
    if !path.is_absolute() {
        return Err(ConfigError(format!(
            "HOME environment variable must be an absolute path, got '{}'",
            path.display()
        )));
    }

    Ok(path)
}

pub fn expand_tilde(path: &Path) -> Result<PathBuf, ConfigError> {
    let Some(raw) = path.to_str() else {
        return Ok(path.to_path_buf());
    };

    if raw == "~" {
        return resolve_home_dir();
    }

    if let Some(rest) = raw.strip_prefix("~/") {
        return Ok(resolve_home_dir()?.join(rest));
    }

    Ok(path.to_path_buf())
}

fn next_val<I>(it: &mut I, flag: &str) -> Result<String, ConfigError>
where
    I: Iterator<Item = String>,
{
    it.next()
        .ok_or_else(|| ConfigError(format!("flag '{flag}' requires a value")))
}

pub fn usage_text() -> &'static str {
    "Usage: moodle-mcp [OPTIONS]

Generic Moodle MCP server supporting local stdio and remote Streamable HTTP.

Options:
  --transport <stdio|http>          Transport mode (default: stdio)
  --base-url <URL>                  Moodle HTTPS base URL (or MOODLE_URL)
  --token-file <PATH>               Moodle token file with mode 0600 (or MOODLE_TOKEN_FILE / MOODLE_TOKEN)
  --download-dir <PATH>             Local download directory for stdio mode (default: ~/moodle-downloads)
  --bind <ADDR:PORT>                HTTP listen address (default: 127.0.0.1:8787, or MCP_BIND_ADDR)
  --public-url <URL>                Public HTTPS origin for OAuth metadata (or MCP_PUBLIC_URL)
  --http-auth-token-file <PATH>     Static Bearer token file for HTTP mode (or MCP_AUTH_TOKEN_FILE / MCP_AUTH_TOKEN)
  --oauth-password-file <PATH>      Approval password file for built-in OAuth 2.1 (or MCP_OAUTH_PASSWORD_FILE / MCP_OAUTH_PASSWORD)
  --oauth-signing-key-file <PATH>   >=32-char HMAC signing key file (or MCP_OAUTH_SIGNING_KEY_FILE / MCP_OAUTH_SIGNING_KEY)
  -h, --help                        Print help
  -V, --version                     Print version"
}
