mod client;
mod config;
mod runtime;
mod transport;

use std::env;
use std::process;

use moodle_core::protocol::{McpServer, SERVER_NAME, SERVER_VERSION};
use moodle_core::tools::ToolAvailability;

use crate::client::UreqMoodleBackend;
use crate::config::{CliArgs, TransportMode, load_http_config, load_moodle_config, usage_text};

fn main() {
    let args = match CliArgs::parse(env::args().skip(1)) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("level=error event=cli_parse_failed error=\"{err}\"");
            process::exit(2);
        }
    };

    if args.show_help {
        println!("{}", usage_text());
        return;
    }

    if args.show_version {
        println!("{SERVER_NAME} {SERVER_VERSION}");
        return;
    }

    match args.transport {
        TransportMode::Stdio => {
            let server = match load_moodle_config(&args) {
                Ok(cfg) => {
                    let backend =
                        UreqMoodleBackend::new(cfg.base_url, cfg.token, cfg.download_root);
                    McpServer::ready(backend, ToolAvailability::LocalWithDownloads)
                }
                Err(err) => {
                    eprintln!("level=warn event=config_error mode=stdio error=\"{err}\"");
                    McpServer::misconfigured(err.to_string(), ToolAvailability::LocalWithDownloads)
                }
            };

            if let Err(err) = transport::stdio::run(&server) {
                eprintln!("level=error event=stdio_io_error error=\"{err}\"");
                process::exit(1);
            }
        }
        TransportMode::Http => {
            let http_cfg = match load_http_config(&args) {
                Ok(cfg) => cfg,
                Err(err) => {
                    eprintln!("level=error event=http_config_failed error=\"{err}\"");
                    process::exit(2);
                }
            };

            let moodle_cfg = match load_moodle_config(&args) {
                Ok(cfg) => cfg,
                Err(err) => {
                    eprintln!("level=error event=moodle_config_failed error=\"{err}\"");
                    process::exit(2);
                }
            };

            let backend = UreqMoodleBackend::new(
                moodle_cfg.base_url,
                moodle_cfg.token,
                moodle_cfg.download_root,
            );
            let server = McpServer::ready(backend, ToolAvailability::RemoteReadOnly);

            if let Err(err) = transport::http::run(&server, http_cfg) {
                eprintln!("level=error event=http_server_failed error=\"{err}\"");
                process::exit(1);
            }
        }
    }
}
