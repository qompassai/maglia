//! The real binary over stdio, in the modern era shape (fleet
//! D-113): sessions open with `server/discover`, every request
//! carries its protocol version in `params._meta`, the legacy
//! `initialize` handshake is refused by the era guard with
//! −32022, and failed executions come back as `isError` tool
//! results — never protocol errors.

use std::io::Write;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

const DEADLINE: Duration = Duration::from_secs(20);

/// The modern per-request metadata every frame carries.
const META: &str = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"0"},"io.modelcontextprotocol/clientCapabilities":{}}"#;

fn discover(id: u64) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"server/discover","params":{{{META}}}}}"#)
}

fn request(id: u64, method: &str, params: &str) -> String {
    let params = if params.is_empty() {
        META.to_string()
    } else {
        format!("{params},{META}")
    };
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{{{params}}}}}"#)
}

fn call(id: u64, name: &str, arguments: &str) -> String {
    request(
        id,
        "tools/call",
        &format!(r#""name":"{name}","arguments":{{{arguments}}}"#),
    )
}

/// Spawn the wrapper with a scratch state dir and the coordinator
/// addresses pointed at closed ports: every network path in these
/// tests is the honest-failure path.
fn spawn() -> (Child, std::path::PathBuf) {
    let state = std::env::temp_dir().join(format!("maglia-mcp-stdio-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state);
    std::fs::create_dir_all(&state).expect("state dir");
    let child = Command::new(env!("CARGO_BIN_EXE_maglia-mcp"))
        .env("MAGLIA_MCP_STATE_DIR", &state)
        .env("MAGLIA_ENROL_ADDR", "127.0.0.1:1")
        .env("MAGLIA_DATA_ADDR", "127.0.0.1:1")
        .env("MAGLIA_VALKEY_ADDR", "127.0.0.1:1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn maglia-mcp");
    (child, state)
}

fn finish(mut child: Child, requests: &[String]) -> Output {
    {
        let mut stdin = child.stdin.take().expect("stdin");
        for request in requests {
            if writeln!(stdin, "{request}").is_err() {
                break;
            }
        }
    }
    let started = Instant::now();
    while child.try_wait().expect("poll").is_none() {
        if started.elapsed() > DEADLINE {
            child.kill().expect("kill");
            panic!("maglia-mcp did not exit within {DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().expect("output")
}

fn by_id(output: &Output, id: u64) -> Value {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("stdout is JSON-RPC only"))
        .find(|response| response["id"] == id)
        .unwrap_or_else(|| panic!("no response with id {id}"))
}

fn result_text(response: &Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

#[test]
fn ok_discover_and_tools_list_in_era_shape() {
    let (child, _state) = spawn();
    let output = finish(child, &[discover(1), request(2, "tools/list", "")]);
    let discovered = by_id(&output, 1);
    assert!(discovered.get("error").is_none(), "{discovered}");
    let listed = by_id(&output, 2);
    let tools = listed["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 6);
    for tool in tools {
        assert!(
            tool["inputSchema"].get("properties").is_some(),
            "{} lacks properties",
            tool["name"]
        );
    }
}

#[test]
fn adv_legacy_initialize_is_refused() {
    let (child, _state) = spawn();
    let legacy = r#"{"jsonrpc":"2.0","id":9,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"legacy","version":"0"}}}"#;
    let output = finish(child, &[legacy.to_string()]);
    let refused = by_id(&output, 9);
    assert_eq!(refused["error"]["code"], -32022);
    assert_eq!(
        refused["error"]["data"]["supported"],
        serde_json::json!(["2026-07-28"])
    );
}

#[test]
fn adv_unapproved_enrol_is_refused_as_tool_error() {
    let (child, _state) = spawn();
    let enrol = call(
        3,
        "maglia_enrol",
        r#""host_id":"dev-x","wg_pub":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","rp_pub_b64":"AAAA","tags":["fleet"]"#,
    );
    let output = finish(child, &[discover(1), enrol]);
    let refused = by_id(&output, 3);
    assert_eq!(refused["result"]["isError"], true);
    assert!(
        result_text(&refused).contains("ENROL_APPROVAL_REFUSED"),
        "{refused}"
    );
}

#[test]
fn adv_netmap_with_coordinator_down_is_an_honest_error() {
    let (child, _state) = spawn();
    let netmap = call(4, "maglia_netmap", "");
    let output = finish(child, &[discover(1), netmap]);
    let failed = by_id(&output, 4);
    assert_eq!(failed["result"]["isError"], true);
    assert!(
        result_text(&failed).contains("COORD_UNREACHABLE"),
        "{failed}"
    );
}
