use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};

use moodle_core::moodle::MoodleBackend;
use moodle_core::protocol::{McpOutcome, McpServer};
use serde_json::Value;

use crate::runtime::block_on_immediate;

const MAX_STDIN_LINE_BYTES: usize = 4 * 1024 * 1024;

struct StdoutFrameWriter<W>
where
    W: Write,
{
    writer: BufWriter<W>,
}

impl<W> StdoutFrameWriter<W>
where
    W: Write,
{
    fn new(inner: W) -> Self {
        Self {
            writer: BufWriter::new(inner),
        }
    }

    fn write_json(&mut self, value: &Value) -> io::Result<()> {
        serde_json::to_writer(&mut self.writer, value)
            .map_err(|err| io::Error::other(err.to_string()))?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()
    }
}

pub fn run<B>(server: &McpServer<B>) -> io::Result<()>
where
    B: MoodleBackend,
{
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut stdout = StdoutFrameWriter::new(io::stdout().lock());

    let mut line_buf = Vec::with_capacity(4096);
    loop {
        line_buf.clear();
        let bytes_read = read_bounded_line(&mut reader, &mut line_buf, MAX_STDIN_LINE_BYTES)?;
        if bytes_read == 0 {
            break;
        }

        if line_buf.len() > MAX_STDIN_LINE_BYTES {
            eprintln!("level=warn event=stdin_line_too_large limit_bytes={MAX_STDIN_LINE_BYTES}");
            let err_json = serde_json::json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32600,
                    "message": "request line exceeded maximum allowed size"
                }
            });
            stdout.write_json(&err_json)?;
            continue;
        }

        let Ok(line_str) = std::str::from_utf8(&line_buf) else {
            let err_json = serde_json::json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32700,
                    "message": "request line is not valid UTF-8"
                }
            });
            stdout.write_json(&err_json)?;
            continue;
        };

        let trimmed = line_str.trim();
        if trimmed.is_empty() {
            continue;
        }

        match block_on_immediate(server.handle_raw_json(trimmed)) {
            McpOutcome::NoResponse => {}
            McpOutcome::Json(resp) => stdout.write_json(&resp)?,
        }
    }

    Ok(())
}

fn read_bounded_line<R>(reader: &mut R, buf: &mut Vec<u8>, limit: usize) -> io::Result<usize>
where
    R: BufRead,
{
    let mut total = 0usize;
    let mut limited = reader.by_ref().take((limit + 1) as u64);
    let read_n = limited.read_until(b'\n', buf)?;
    total += read_n;

    if read_n > limit && !buf.ends_with(b"\n") {
        let mut discard = Vec::new();
        let _ = reader.read_until(b'\n', &mut discard)?;
    }

    Ok(total)
}
