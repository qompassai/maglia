//! Manifest agreement: the agent card and server.json are a
//! provisioning pair (D-1605). Client configs for the estate's
//! agent runtimes are generated from card + server.json pairs, so
//! the join keys must agree exactly, from birth:
//!
//! - card `name` == server.json `title`
//! - card `version` == server.json `version`
//! - the card's MCP-interface extension `registryName` ==
//!   server.json `name`
//! - the card's declared tool list == the served `tools.json`
//! - the card declares exactly one interface, whose `url` equals
//!   the extension's `invocation.command`

use std::path::PathBuf;

use serde_json::Value;

fn read_json(rel: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn card() -> Value {
    read_json("agent-card.json")
}

fn server() -> Value {
    read_json("server.json")
}

fn served_tool_names() -> Vec<String> {
    let tools = read_json("src/tools.json");
    let mut names: Vec<String> = tools
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("tool name").to_string())
        .collect();
    names.sort();
    names
}

#[test]
fn card_and_server_json_agree_on_the_join_keys() {
    let card = card();
    let server = server();
    assert_eq!(card["name"], server["title"], "card name / server title");
    assert_eq!(
        card["version"], server["version"],
        "card version / server version"
    );
    let extension = &card["capabilities"]["extensions"][0];
    assert_eq!(
        extension["params"]["registryName"], server["name"],
        "extension registryName / server name"
    );
}

#[test]
fn card_declares_one_stdio_interface_and_no_a2a_endpoint() {
    let card = card();
    let interfaces = card["supportedInterfaces"].as_array().expect("interfaces");
    assert_eq!(interfaces.len(), 1);
    assert_eq!(
        interfaces[0]["protocolBinding"],
        "https://qompass.ai/extensions/mcp-interface/v1"
    );
    let extension = &card["capabilities"]["extensions"][0];
    assert_eq!(
        interfaces[0]["url"], extension["params"]["invocation"]["command"],
        "interface url / invocation command"
    );
    assert_eq!(extension["params"]["invocation"]["transport"], "stdio");
    assert_eq!(
        extension["params"]["invocation"]["protocolEra"],
        "2026-07-28"
    );
}

#[test]
fn card_tool_list_matches_the_served_tools() {
    let card = card();
    let extension = &card["capabilities"]["extensions"][0];
    let mut declared: Vec<String> = extension["params"]["tools"]
        .as_array()
        .expect("card tools")
        .iter()
        .map(|t| t.as_str().expect("tool name").to_string())
        .collect();
    declared.sort();
    assert_eq!(declared, served_tool_names());
}
