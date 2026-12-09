use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::moodle::MoodleBackend;
use crate::tools::{MoodleTools, ToolAvailability};

pub const SERVER_NAME: &str = "moodle-mcp";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RequestId {
    Int(i64),
    Str(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolVersion {
    V2024_11_05,
    V2025_03_26,
    V2025_06_18,
}

impl ProtocolVersion {
    pub fn negotiate(requested: Option<&str>) -> Self {
        match requested {
            Some("2024-11-05") => Self::V2024_11_05,
            Some("2025-03-26") => Self::V2025_03_26,
            Some("2025-06-18") => Self::V2025_06_18,
            _ => Self::V2025_06_18,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::V2024_11_05 => "2024-11-05",
            Self::V2025_03_26 => "2025-03-26",
            Self::V2025_06_18 => "2025-06-18",
        }
    }

    pub fn supports_annotations(self) -> bool {
        self != Self::V2024_11_05
    }
}

#[derive(Debug, PartialEq)]
pub enum McpOutcome {
    NoResponse,
    Json(Value),
}

enum RuntimeState<B>
where
    B: MoodleBackend,
{
    Ready(MoodleTools<B>),
    Misconfigured {
        message: String,
        availability: ToolAvailability,
    },
}

pub struct McpServer<B>
where
    B: MoodleBackend,
{
    state: RuntimeState<B>,
    negotiated_version: Mutex<ProtocolVersion>,
}

impl<B> McpServer<B>
where
    B: MoodleBackend,
{
    pub fn ready(backend: B, availability: ToolAvailability) -> Self {
        Self {
            state: RuntimeState::Ready(MoodleTools::new(backend, availability)),
            negotiated_version: Mutex::new(ProtocolVersion::V2025_06_18),
        }
    }

    /// Creates a server that completes MCP initialization and surfaces the startup
    /// configuration error on tool invocation so GUI clients display actionable guidance.
    pub fn misconfigured(message: String, availability: ToolAvailability) -> Self {
        Self {
            state: RuntimeState::Misconfigured {
                message,
                availability,
            },
            negotiated_version: Mutex::new(ProtocolVersion::V2025_06_18),
        }
    }

    pub fn protocol_version(&self) -> ProtocolVersion {
        self.negotiated_version
            .lock()
            .map(|guard| *guard)
            .unwrap_or(ProtocolVersion::V2025_06_18)
    }

    pub async fn handle_raw_json(&self, raw: &str) -> McpOutcome {
        let parsed: Value = match serde_json::from_str(raw) {
            Ok(val) => val,
            Err(err) => {
                return McpOutcome::Json(error_response(
                    Value::Null,
                    ERR_PARSE,
                    &format!("invalid JSON: {err}"),
                ));
            }
        };

        match parsed {
            Value::Object(_) => match self.handle_single_value(parsed).await {
                Some(resp) => McpOutcome::Json(resp),
                None => McpOutcome::NoResponse,
            },
            Value::Array(items) => {
                if items.is_empty() {
                    return McpOutcome::Json(error_response(
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        "JSON-RPC batch must not be empty",
                    ));
                }

                let mut responses = Vec::with_capacity(items.len());
                for item in items {
                    if let Some(resp) = self.handle_single_value(item).await {
                        responses.push(resp);
                    }
                }

                if responses.is_empty() {
                    McpOutcome::NoResponse
                } else {
                    McpOutcome::Json(Value::Array(responses))
                }
            }
            _ => McpOutcome::Json(error_response(
                Value::Null,
                ERR_INVALID_REQUEST,
                "JSON-RPC message must be an object or non-empty array",
            )),
        }
    }

    async fn handle_single_value(&self, value: Value) -> Option<Value> {
        let Some(obj) = value.as_object() else {
            return Some(error_response(
                Value::Null,
                ERR_INVALID_REQUEST,
                "JSON-RPC message must be a JSON object",
            ));
        };

        let id_value = obj.get("id").cloned();
        let parsed_id = match id_value.as_ref() {
            None | Some(Value::Null) => None,
            Some(val) => match serde_json::from_value::<RequestId>(val.clone()) {
                Ok(id) => Some(id),
                Err(_) => {
                    return Some(error_response(
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        "JSON-RPC 'id' must be an integer or string",
                    ));
                }
            },
        };

        let jsonrpc = obj.get("jsonrpc").and_then(Value::as_str);
        if jsonrpc != Some("2.0") {
            let resp_id = parsed_id
                .map(|id| serde_json::to_value(id).unwrap_or(Value::Null))
                .unwrap_or(Value::Null);
            return Some(error_response(
                resp_id,
                ERR_INVALID_REQUEST,
                "JSON-RPC 'jsonrpc' field must be '2.0'",
            ));
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            let resp_id = parsed_id
                .map(|id| serde_json::to_value(id).unwrap_or(Value::Null))
                .unwrap_or(Value::Null);
            return Some(error_response(
                resp_id,
                ERR_INVALID_REQUEST,
                "JSON-RPC message is missing string 'method'",
            ));
        };

        let params = obj
            .get("params")
            .cloned()
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));

        let Some(req_id) = parsed_id else {
            return None;
        };

        let id_json = serde_json::to_value(req_id).unwrap_or(Value::Null);
        Some(self.dispatch_request(id_json, method, &params).await)
    }

    async fn dispatch_request(&self, id: Value, method: &str, params: &Value) -> Value {
        match method {
            "initialize" => {
                let requested = params.get("protocolVersion").and_then(Value::as_str);
                let negotiated = ProtocolVersion::negotiate(requested);
                if let Ok(mut guard) = self.negotiated_version.lock() {
                    *guard = negotiated;
                }

                ok_response(
                    id,
                    json!({
                        "protocolVersion": negotiated.as_str(),
                        "capabilities": {
                            "tools": {}
                        },
                        "serverInfo": {
                            "name": SERVER_NAME,
                            "version": SERVER_VERSION
                        }
                    }),
                )
            }
            "ping" => ok_response(id, json!({})),
            "tools/list" => {
                let include_annotations = self.protocol_version().supports_annotations();
                let tools = match &self.state {
                    RuntimeState::Ready(registry) => registry.list_tools(include_annotations),
                    RuntimeState::Misconfigured { availability, .. } => {
                        let dummy = MoodleTools::new(UnreachableBackend, *availability);
                        dummy.list_tools(include_annotations)
                    }
                };
                ok_response(id, json!({ "tools": tools }))
            }
            "tools/call" => {
                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    return error_response(
                        id,
                        ERR_INVALID_PARAMS,
                        "tools/call requires string 'name'",
                    );
                };

                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(serde_json::Map::new()));

                match &self.state {
                    RuntimeState::Misconfigured { message, .. } => ok_response(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": message }],
                            "isError": true
                        }),
                    ),
                    RuntimeState::Ready(registry) => match registry.call_tool(tool_name, &args).await {
                        Ok(text) => ok_response(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": text }],
                                "isError": false
                            }),
                        ),
                        Err(err) => ok_response(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": err.to_string() }],
                                "isError": true
                            }),
                        ),
                    },
                }
            }
            _ => error_response(
                id,
                ERR_METHOD_NOT_FOUND,
                &format!("method not found: '{method}'"),
            ),
        }
    }
}

fn ok_response(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

struct UnreachableBackend;

impl MoodleBackend for UnreachableBackend {
    async fn call_rest(
        &self,
        _function: &str,
        _params: &[(String, String)],
    ) -> Result<Value, crate::moodle::MoodleError> {
        Err(crate::moodle::MoodleError::Transport(
            "server is misconfigured".to_string(),
        ))
    }

    async fn download_resource(
        &self,
        _url: &str,
        _filename: Option<&str>,
    ) -> Result<crate::moodle::DownloadOutcome, crate::moodle::MoodleError> {
        Err(crate::moodle::MoodleError::Transport(
            "server is misconfigured".to_string(),
        ))
    }
}
