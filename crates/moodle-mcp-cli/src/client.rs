use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use moodle_core::moodle::{
    DownloadOutcome, MAX_DOWNLOAD_BYTES, MAX_JSON_RESPONSE_BYTES, MAX_REDIRECT_HOPS,
    MoodleBackend, MoodleError, build_rest_form_body, extract_filename_from_content_disposition,
    parse_moodle_json_bytes, validate_download_content_type,
};
use moodle_core::types::{BaseUrl, SafeFilename, SecretToken, redact_literal_secret};
use serde_json::Value;
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

pub struct UreqMoodleBackend {
    base_url: BaseUrl,
    token: SecretToken,
    download_root: PathBuf,
    rest_agent: Agent,
    download_agent: Agent,
}

impl UreqMoodleBackend {
    pub fn new(base_url: BaseUrl, token: SecretToken, download_root: PathBuf) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();

        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::WebPki)
            .build();

        let rest_agent = Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_secs(30)))
            .max_redirects(0)
            .http_status_as_error(false)
            .tls_config(tls.clone())
            .build()
            .new_agent();

        let download_agent = Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_recv_response(Some(Duration::from_secs(30)))
            .timeout_recv_body(Some(Duration::from_secs(120)))
            .max_redirects(0)
            .http_status_as_error(false)
            .tls_config(tls)
            .build()
            .new_agent();

        Self {
            base_url,
            token,
            download_root,
            rest_agent,
            download_agent,
        }
    }

    fn sanitize_err(&self, raw: impl ToString) -> String {
        redact_literal_secret(&raw.to_string(), &self.token)
    }

    fn ensure_download_root(&self) -> Result<PathBuf, MoodleError> {
        if !self.download_root.exists() {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&self.download_root).map_err(|err| {
                MoodleError::Io(format!(
                    "failed to create download directory '{}': {err}",
                    self.download_root.display()
                ))
            })?;
        }

        fs::canonicalize(&self.download_root).map_err(|err| {
            MoodleError::Io(format!(
                "failed to canonicalize download directory '{}': {err}",
                self.download_root.display()
            ))
        })
    }
}

impl MoodleBackend for UreqMoodleBackend {
    async fn call_rest(
        &self,
        function: &str,
        params: &[(String, String)],
    ) -> Result<Value, MoodleError> {
        let endpoint = self.base_url.rest_endpoint();
        let body = build_rest_form_body(&self.token, function, params);

        let mut response = self
            .rest_agent
            .post(endpoint.as_str())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .send(body.as_bytes())
            .map_err(|err| MoodleError::Transport(self.sanitize_err(err)))?;

        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(MoodleError::Transport(format!(
                "Moodle REST endpoint returned HTTP {status} for function '{function}'"
            )));
        }

        let mut bytes = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take(MAX_JSON_RESPONSE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|err| MoodleError::Transport(self.sanitize_err(err)))?;

        if bytes.len() as u64 > MAX_JSON_RESPONSE_BYTES {
            return Err(MoodleError::ResponseTooLarge {
                limit_bytes: MAX_JSON_RESPONSE_BYTES,
            });
        }

        parse_moodle_json_bytes(&bytes)
    }

    async fn download_resource(
        &self,
        raw_url: &str,
        requested_filename: Option<&str>,
    ) -> Result<DownloadOutcome, MoodleError> {
        let mut current_url = self.base_url.prepare_download_url(raw_url, &self.token)?;

        let mut response = {
            let mut hops = 0usize;
            loop {
                let resp = self
                    .download_agent
                    .get(current_url.as_str())
                    .call()
                    .map_err(|err| MoodleError::Transport(self.sanitize_err(err)))?;

                let status = resp.status().as_u16();
                if matches!(status, 301 | 302 | 303 | 307 | 308) {
                    hops += 1;
                    if hops > MAX_REDIRECT_HOPS {
                        return Err(MoodleError::RedirectLimitExceeded);
                    }

                    let Some(location) = resp.headers().get("location").and_then(|v| v.to_str().ok())
                    else {
                        return Err(MoodleError::Transport(format!(
                            "HTTP {status} redirect missing Location header"
                        )));
                    };

                    let next = self
                        .base_url
                        .validate_redirect_target(&current_url, location)?;
                    current_url = self
                        .base_url
                        .prepare_download_url(next.as_str(), &self.token)?;
                    continue;
                }

                if !(200..300).contains(&status) {
                    return Err(MoodleError::Transport(format!(
                        "download failed with HTTP {status}"
                    )));
                }

                break resp;
            }
        };

        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        if let Some(len_str) = response
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
        {
            if let Ok(len) = len_str.trim().parse::<u64>() {
                if len > MAX_DOWNLOAD_BYTES {
                    return Err(MoodleError::ResponseTooLarge {
                        limit_bytes: MAX_DOWNLOAD_BYTES,
                    });
                }
            }
        }

        let filename = match requested_filename {
            Some(explicit) => SafeFilename::parse(explicit)?,
            None => {
                let from_header = response
                    .headers()
                    .get("content-disposition")
                    .and_then(|v| v.to_str().ok())
                    .and_then(extract_filename_from_content_disposition);
                match from_header {
                    Some(name) => SafeFilename::parse(&name)?,
                    None => SafeFilename::from_url(&current_url)?,
                }
            }
        };

        validate_download_content_type(content_type.as_deref(), &filename)?;

        let canon_root = self.ensure_download_root()?;
        let final_path = canon_root.join(filename.as_str());

        let temp_guard = TempFileGuard::create_unique(&canon_root)?;
        let bytes_written = stream_capped_to_file(
            response.body_mut().as_reader(),
            temp_guard.path(),
            MAX_DOWNLOAD_BYTES,
        )
        .map_err(|err| match err {
            MoodleError::Transport(msg) => MoodleError::Transport(self.sanitize_err(msg)),
            other => other,
        })?;

        publish_without_overwrite(temp_guard.path(), &final_path, filename.as_str())?;
        drop(temp_guard);

        Ok(DownloadOutcome {
            saved_path: final_path.display().to_string(),
            bytes_written,
            content_type,
            filename: filename.as_str().to_string(),
        })
    }
}

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn create_unique(dir: &Path) -> Result<Self, MoodleError> {
        let pid = std::process::id();
        for _ in 0..32 {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = dir.join(format!(".moodle-mcp-tmp-{pid}-{seq}"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(_) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(MoodleError::Io(format!(
                        "failed to create temp file in '{}': {err}",
                        dir.display()
                    )));
                }
            }
        }

        Err(MoodleError::Io(
            "failed to allocate a unique temporary download filename".to_string(),
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn stream_capped_to_file<R>(mut reader: R, dest: &Path, limit: u64) -> Result<u64, MoodleError>
where
    R: Read,
{
    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(dest)
        .map_err(|err| MoodleError::Io(format!("failed to open temp file: {err}")))?;

    let mut limited = reader.by_ref().take(limit + 1);
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;

    loop {
        let n = limited
            .read(&mut buf)
            .map_err(|err| MoodleError::Transport(format!("stream read error: {err}")))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > limit {
            return Err(MoodleError::ResponseTooLarge { limit_bytes: limit });
        }
        file.write_all(&buf[..n])
            .map_err(|err| MoodleError::Io(format!("failed to write temp file: {err}")))?;
    }

    file.flush()
        .map_err(|err| MoodleError::Io(format!("failed to flush temp file: {err}")))?;

    Ok(total)
}

fn publish_without_overwrite(
    temp_path: &Path,
    final_path: &Path,
    filename: &str,
) -> Result<(), MoodleError> {
    match fs::hard_link(temp_path, final_path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            Err(MoodleError::FileAlreadyExists {
                path: final_path.display().to_string(),
                suggested_hint: format!(
                    "Retry with an explicit single filename (for example, 'course_{filename}') to avoid overwriting."
                ),
            })
        }
        Err(err) if is_hard_link_unsupported(&err) => {
            // Android shared storage (FUSE) and FAT volumes reject link(2). Fall back to
            // symlink_metadata + O_CREAT|O_EXCL so dangling symlinks are never followed.
            if fs::symlink_metadata(final_path).is_ok() {
                return Err(MoodleError::FileAlreadyExists {
                    path: final_path.display().to_string(),
                    suggested_hint: format!(
                        "Retry with an explicit single filename (for example, 'course_{filename}') to avoid overwriting."
                    ),
                });
            }

            let mut dst = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(final_path)
                .map_err(|open_err| {
                    if open_err.kind() == io::ErrorKind::AlreadyExists {
                        MoodleError::FileAlreadyExists {
                            path: final_path.display().to_string(),
                            suggested_hint: format!(
                                "Retry with an explicit single filename (for example, 'course_{filename}') to avoid overwriting."
                            ),
                        }
                    } else {
                        MoodleError::Io(format!(
                            "failed to create '{}': {open_err}",
                            final_path.display()
                        ))
                    }
                })?;

            let mut src = File::open(temp_path)
                .map_err(|open_err| MoodleError::Io(format!("failed to reopen temp file: {open_err}")))?;
            if let Err(copy_err) = io::copy(&mut src, &mut dst) {
                let _ = fs::remove_file(final_path);
                return Err(MoodleError::Io(format!(
                    "failed to write '{}': {copy_err}",
                    final_path.display()
                )));
            }
            dst.flush()
                .map_err(|flush_err| MoodleError::Io(format!("failed to flush file: {flush_err}")))?;
            Ok(())
        }
        Err(err) => Err(MoodleError::Io(format!(
            "failed to publish '{}': {err}",
            final_path.display()
        ))),
    }
}

fn is_hard_link_unsupported(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
    ) || matches!(err.raw_os_error(), Some(1 | 18 | 38 | 95))
}
