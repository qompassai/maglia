//! maglia-mcp's MCP handler on the raw rmcp `ServerHandler`
//! surface.
//!
//! The tool definitions are data, not macro output: `tools.json`
//! carries the definitions exactly as served, parsed into rmcp
//! `Tool` values at list time (the fleet's raw-tools pattern), so
//! the served surface is a reviewed artifact. Dispatch is
//! hand-written per tool: arguments are validated here, all work
//! happens in `maglia-mcp-core`, and every failure of a valid call
//! returns an `isError` tool result — never a protocol error.

use std::sync::{Arc, Mutex};

use maglia_mcp_core::{CoreError, EnrolArgs, Service};
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData,
    Implementation, InitializeResult, ListToolsResult, PaginatedRequestParams, ProtocolVersion,
    ServerCapabilities, Tool, ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use serde::Deserialize;
use serde_json::{json, Map, Value};

/// The served tool definitions, as data (see the module docs).
const TOOLS_JSON: &str = include_str!("tools.json");

/// The tool definitions exactly as served, parsed from the data
/// table. A parse failure yields an empty surface rather than a
/// panic (the table is a compile-time artifact; the tests pin its
/// shape).
pub fn tool_list() -> Value {
    serde_json::from_str(TOOLS_JSON).unwrap_or(Value::Null)
}

fn build_tools() -> Vec<Tool> {
    let Value::Array(definitions) = tool_list() else {
        return Vec::new();
    };
    definitions
        .iter()
        .filter_map(|definition| {
            let name = definition.get("name")?.as_str()?.to_string();
            let description = definition
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let schema = definition.get("inputSchema")?.as_object()?.clone();
            let mut tool = Tool::new(name, description, schema);
            if let Some(annotations) = definition.get("annotations") {
                let flag = |key: &str| annotations.get(key).and_then(Value::as_bool);
                tool.annotations = Some(ToolAnnotations::from_raw(
                    None,
                    flag("readOnlyHint"),
                    flag("destructiveHint"),
                    flag("idempotentHint"),
                    flag("openWorldHint"),
                ));
            }
            Some(tool)
        })
        .collect()
}

fn text_result(text: String, is_error: bool) -> CallToolResult {
    if is_error {
        CallToolResult::error(vec![ContentBlock::text(text)])
    } else {
        CallToolResult::success(vec![ContentBlock::text(text)])
    }
}

/// A successful result: the payload as pretty JSON text.
fn json_result(payload: &Value) -> CallToolResult {
    text_result(
        serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_string()),
        false,
    )
}

/// A failed execution of a valid call: `isError`, with the typed
/// core failure rendered as the message.
fn error_result(error: &CoreError) -> CallToolResult {
    text_result(error.to_string(), true)
}

/// Deserialize tool arguments; a shape failure is a tool error
/// carrying the serde detail.
fn parse_params<T: for<'de> Deserialize<'de>>(arguments: &Map<String, Value>) -> Result<T, String> {
    serde_json::from_value(Value::Object(arguments.clone()))
        .map_err(|error| format!("invalid arguments: {error}"))
}

#[derive(Deserialize)]
struct EnrolParams {
    host_id: String,
    wg_pub: String,
    rp_pub_b64: String,
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct PresenceParams {
    host_id: String,
    endpoints: Vec<String>,
}

#[derive(Deserialize)]
struct ScheduleParams {
    pair: String,
    next_rotation_epoch: i64,
    counter: i64,
}

#[derive(Deserialize)]
struct AuditAlertParams {
    host_id: String,
    alert: String,
    detail: String,
}

/// The MCP handler: one core `Service` behind a dispatch mutex
/// (the coordinator serves sequentially too; serial calls keep
/// the enrolment gate's claim order unambiguous).
pub struct MagliaServer {
    service: Arc<Mutex<Service>>,
}

impl MagliaServer {
    /// Build the handler over a configured core service.
    pub fn new(service: Service) -> MagliaServer {
        MagliaServer {
            service: Arc::new(Mutex::new(service)),
        }
    }

    fn dispatch(&self, name: &str, arguments: &Map<String, Value>) -> CallToolResult {
        let guard = match self.service.lock() {
            Ok(g) => g,
            Err(_) => return text_result("LOCAL_ERROR: service lock poisoned".into(), true),
        };
        match name {
            "maglia_enrol" => match parse_params::<EnrolParams>(arguments) {
                Ok(p) => {
                    let args = EnrolArgs {
                        host_id: p.host_id,
                        wg_pub: p.wg_pub,
                        rp_pub_b64: p.rp_pub_b64,
                        tags: p.tags,
                    };
                    match guard.enrol(&args) {
                        Ok(v) => json_result(&v),
                        Err(e) => error_result(&e),
                    }
                }
                Err(e) => text_result(e, true),
            },
            "maglia_netmap" => match guard.netmap() {
                Ok(v) => json_result(&v),
                Err(e) => error_result(&e),
            },
            "maglia_audit_dump" => match guard.audit_dump() {
                Ok(v) => json_result(&v),
                Err(e) => error_result(&e),
            },
            "maglia_presence" => match parse_params::<PresenceParams>(arguments) {
                Ok(p) => {
                    let body = json!({"host_id": p.host_id, "endpoints": p.endpoints});
                    match guard.presence(&body) {
                        Ok(v) => json_result(&v),
                        Err(e) => error_result(&e),
                    }
                }
                Err(e) => text_result(e, true),
            },
            "maglia_schedule" => match parse_params::<ScheduleParams>(arguments) {
                Ok(p) => {
                    let body = json!({
                        "pair": p.pair,
                        "next_rotation_epoch": p.next_rotation_epoch,
                        "counter": p.counter,
                    });
                    match guard.schedule(&body) {
                        Ok(v) => json_result(&v),
                        Err(e) => error_result(&e),
                    }
                }
                Err(e) => text_result(e, true),
            },
            "maglia_audit_alert" => match parse_params::<AuditAlertParams>(arguments) {
                Ok(p) => {
                    let body = json!({
                        "host_id": p.host_id,
                        "alert": p.alert,
                        "detail": p.detail,
                    });
                    match guard.audit_alert(&body) {
                        Ok(v) => json_result(&v),
                        Err(e) => error_result(&e),
                    }
                }
                Err(e) => text_result(e, true),
            },
            other => text_result(format!("unknown tool: {other}"), true),
        }
    }
}

impl ServerHandler for MagliaServer {
    fn get_info(&self) -> InitializeResult {
        let mut info = InitializeResult::default();
        info.protocol_version = ProtocolVersion::V_2026_07_28;
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info.server_info =
            Implementation::new("maglia-mcp", env!("CARGO_PKG_VERSION")).with_title("Maglia MCP");
        info.instructions = Some(
            "maglia-mcp is the MCP wrapper for maglia, the estate's post-quantum VPN \
             coordination plane. maglia-coord itself is an HTTP service, not an MCP \
             server; this wrapper fronts its two listeners and holds no CA key. \
             Tools: maglia_netmap and maglia_audit_dump read the coordination \
             service's signed netmap and audit chain exactly as served (an \
             unreachable coordinator is an error, never a cached answer); \
             maglia_presence, maglia_schedule, and maglia_audit_alert record \
             peer state. maglia_enrol is gated: it executes only against a \
             single-use Owner approval artefact naming the exact device identity \
             (host id plus the SHA-256 fingerprints of both public keys), and \
             the device must already be pinned in the git-held policy. \
             Enrolment refusals are audit-logged by the wrapper."
                .to_string(),
        );
        info
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult {
            tools: build_tools(),
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let arguments = request.arguments.unwrap_or_default();
        Ok(self.dispatch(&request.name, &arguments).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_table_is_well_formed() {
        let tools = build_tools();
        assert_eq!(tools.len(), 6);
        let mut names: Vec<String> = tools.iter().map(|t| t.name.to_string()).collect();
        names.sort();
        assert_eq!(
            names,
            [
                "maglia_audit_alert",
                "maglia_audit_dump",
                "maglia_enrol",
                "maglia_netmap",
                "maglia_presence",
                "maglia_schedule"
            ]
        );
        for tool in &tools {
            assert!(
                tool.input_schema.get("properties").is_some(),
                "{} lacks properties",
                tool.name
            );
        }
    }
}
