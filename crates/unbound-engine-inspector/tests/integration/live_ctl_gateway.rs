use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use unbound_app_control_plane::control_plane::ControlPlaneTransport;
use unbound_engine_core::EngineApp;
use unbound_engine_inspector::HeadlessInspector;
use unbound_engine_inspector::live_ctl::{
    CAP_LIVE_CTL_PING, CTL_METHOD_TIME_MACHINE_SEEK, CTL_METHOD_TIME_MACHINE_SNAPSHOT,
    CTL_METHOD_WORLD_STEP_TICKS, CTL_METHOD_WORLD_SUMMARY, CtlRequest, LIVE_CTL_SUPPORTED_METHODS,
    LiveCtlControlPlaneConfig, LiveCtlControlPlaneHost, LiveCtlDispatcher,
    send_local_ipc_http_request,
};
use unbound_mcp::McpCapabilityTier;

struct TempRuntimeDir {
    path: PathBuf,
}

impl TempRuntimeDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "ue_live_ctl_gw_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&path).expect("create temp runtime dir");
        Self { path }
    }
}

impl Drop for TempRuntimeDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn spawn_frame_boundary_pump(
    host: Arc<LiveCtlControlPlaneHost>,
    stop: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut app = EngineApp::new();
        let mut dispatcher = LiveCtlDispatcher::new(HeadlessInspector::new());
        let init_req = CtlRequest::new("init", CTL_METHOD_TIME_MACHINE_SNAPSHOT, json!({}));
        let init_resp = dispatcher.dispatch_request(&mut app, &init_req);
        assert!(init_resp.is_ok(), "seed initial time machine keyframe");
        while !stop.load(Ordering::Relaxed) {
            let dispatched = host.poll_and_dispatch(&mut dispatcher, &mut app);
            if dispatched == 0 {
                thread::sleep(Duration::from_millis(2));
            }
        }
        let _ = host.poll_and_dispatch(&mut dispatcher, &mut app);
    })
}

#[test]
fn live_ctl_gateway_real_local_ipc_discovery_auth_and_ext_invocation() {
    let runtime_dir = TempRuntimeDir::new("ipc_ext");
    let config = LiveCtlControlPlaneConfig::default()
        .with_app_name("ue-live-ctl-ipc-smoke")
        .with_transport(ControlPlaneTransport::LocalIpc)
        .with_no_auth(false)
        .with_runtime_dir(runtime_dir.path.clone());

    let host = Arc::new(LiveCtlControlPlaneHost::start(config).expect("start gateway"));
    let endpoint = host
        .ipc_endpoint()
        .expect("local IPC endpoint must be active")
        .to_owned();
    let token = host
        .token()
        .expect("bearer token must be generated when auth is enabled")
        .to_owned();

    let unauth = send_local_ipc_http_request(&endpoint, "GET", "/commands", None, None)
        .expect("unauthenticated request should return HTTP response");
    assert_eq!(unauth.status, 401);

    let commands_resp =
        send_local_ipc_http_request(&endpoint, "GET", "/commands", Some(&token), None)
            .expect("GET /commands over Local IPC");
    assert_eq!(commands_resp.status, 200);
    let commands_json = commands_resp.json().expect("parse /commands JSON");
    let command_list = commands_json
        .as_array()
        .expect("/commands must return a JSON array");
    assert!(command_list.len() >= LIVE_CTL_SUPPORTED_METHODS.len());

    let ping_entry = command_list
        .iter()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(CAP_LIVE_CTL_PING))
        .expect("live_ctl.ping must appear in GET /commands");
    assert_eq!(
        ping_entry.get("mcpName").and_then(Value::as_str),
        Some("live_ctl_ping")
    );
    assert_eq!(
        ping_entry.get("risk").and_then(Value::as_str),
        Some("read_only")
    );

    let seek_entry = command_list
        .iter()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(CTL_METHOD_TIME_MACHINE_SEEK))
        .expect("time_machine.seek must appear in GET /commands");
    assert_eq!(
        seek_entry.get("mcpName").and_then(Value::as_str),
        Some("time_machine_seek")
    );
    assert_eq!(
        seek_entry.get("risk").and_then(Value::as_str),
        Some("destructive")
    );

    let stop = Arc::new(AtomicBool::new(false));
    let pump = spawn_frame_boundary_pump(Arc::clone(&host), Arc::clone(&stop));

    let ping_body = json!({
        "method": CAP_LIVE_CTL_PING,
        "params": {}
    })
    .to_string();
    let ping_resp =
        send_local_ipc_http_request(&endpoint, "POST", "/ext", Some(&token), Some(&ping_body))
            .expect("POST /ext live_ctl.ping");
    assert_eq!(ping_resp.status, 200);
    let ping_json = ping_resp.json().expect("parse ping reply");
    assert_eq!(ping_json.get("pong").and_then(Value::as_bool), Some(true));
    assert_eq!(ping_json.get("tick").and_then(Value::as_u64), Some(0));

    let step_body = json!({
        "params": { "ticks": 3 }
    })
    .to_string();
    let step_path = format!("/ext/{CTL_METHOD_WORLD_STEP_TICKS}");
    let step_resp = send_local_ipc_http_request(
        &endpoint,
        "POST",
        &step_path,
        Some(&token),
        Some(&step_body),
    )
    .expect("POST /ext/world.step_ticks");
    assert_eq!(step_resp.status, 200);
    let step_json = step_resp.json().expect("parse step reply");
    assert_eq!(step_json.get("tick").and_then(Value::as_u64), Some(3));
    assert_eq!(
        step_json.get("fixed_steps").and_then(Value::as_u64),
        Some(3)
    );

    let summary_body = json!({
        "method": CTL_METHOD_WORLD_SUMMARY,
        "params": {}
    })
    .to_string();
    let summary_resp =
        send_local_ipc_http_request(&endpoint, "POST", "/ext", Some(&token), Some(&summary_body))
            .expect("POST /ext world.summary");
    assert_eq!(summary_resp.status, 200);
    let summary_json = summary_resp.json().expect("parse world summary");
    assert_eq!(summary_json.get("tick").and_then(Value::as_u64), Some(3));

    stop.store(true, Ordering::Relaxed);
    pump.join().expect("join frame pump");
}

#[test]
fn live_ctl_gateway_mcp_dot_to_underscore_and_three_tier_policy_enforcement() {
    let runtime_dir = TempRuntimeDir::new("ipc_mcp");
    let config = LiveCtlControlPlaneConfig::default()
        .with_app_name("ue-live-ctl-mcp-smoke")
        .with_transport(ControlPlaneTransport::LocalIpc)
        .with_no_auth(false)
        .with_runtime_dir(runtime_dir.path.clone());

    let host = Arc::new(LiveCtlControlPlaneHost::start(config).expect("start gateway"));
    let endpoint = host
        .ipc_endpoint()
        .expect("local IPC endpoint must be active")
        .to_owned();
    let token = host
        .token()
        .expect("bearer token must be generated")
        .to_owned();

    host.mcp_policy().update(|policy| {
        policy.disable_tier(&McpCapabilityTier::Write);
        policy.disable_tier(&McpCapabilityTier::Admin);
        policy.enable_tier(McpCapabilityTier::ReadOnly);
    });

    let stop = Arc::new(AtomicBool::new(false));
    let pump = spawn_frame_boundary_pump(Arc::clone(&host), Arc::clone(&stop));

    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    })
    .to_string();
    let list_resp =
        send_local_ipc_http_request(&endpoint, "POST", "/mcp", Some(&token), Some(&list_req))
            .expect("POST /mcp tools/list");
    assert_eq!(list_resp.status, 200);
    let list_json = list_resp.json().expect("parse tools/list response");
    let tools = list_json["result"]["tools"]
        .as_array()
        .expect("tools/list must return result.tools array");
    let tool_names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    assert!(tool_names.contains(&"live_ctl_ping"));
    assert!(tool_names.contains(&"world_summary"));
    assert!(!tool_names.contains(&"world_step_ticks"));
    assert!(!tool_names.contains(&"time_machine_seek"));

    let call_ro = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "live_ctl_ping",
            "arguments": {}
        }
    })
    .to_string();
    let call_ro_resp =
        send_local_ipc_http_request(&endpoint, "POST", "/mcp", Some(&token), Some(&call_ro))
            .expect("POST /mcp tools/call live_ctl_ping");
    assert_eq!(call_ro_resp.status, 200);
    let call_ro_json = call_ro_resp.json().expect("parse live_ctl_ping mcp reply");
    assert!(call_ro_json.get("error").is_none());

    let call_write_blocked = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "world_step_ticks",
            "arguments": { "ticks": 2 }
        }
    })
    .to_string();
    let call_write_blocked_resp = send_local_ipc_http_request(
        &endpoint,
        "POST",
        "/mcp",
        Some(&token),
        Some(&call_write_blocked),
    )
    .expect("POST /mcp tools/call world_step_ticks while Write disabled");
    assert_eq!(call_write_blocked_resp.status, 200);
    let call_write_blocked_json = call_write_blocked_resp
        .json()
        .expect("parse blocked write reply");
    assert!(call_write_blocked_json.get("error").is_some());

    host.mcp_policy().enable_tier(McpCapabilityTier::Write);

    let call_write_allowed = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "time_machine_step",
            "arguments": { "ticks": 2, "capture_keyframe": true }
        }
    })
    .to_string();
    let call_write_allowed_resp = send_local_ipc_http_request(
        &endpoint,
        "POST",
        "/mcp",
        Some(&token),
        Some(&call_write_allowed),
    )
    .expect("POST /mcp tools/call time_machine_step with Write enabled");
    assert_eq!(call_write_allowed_resp.status, 200);
    let call_write_allowed_json = call_write_allowed_resp
        .json()
        .expect("parse allowed write reply");
    assert!(call_write_allowed_json.get("error").is_none());

    let call_admin_blocked = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "time_machine_seek",
            "arguments": { "target_tick": 0 }
        }
    })
    .to_string();
    let call_admin_blocked_resp = send_local_ipc_http_request(
        &endpoint,
        "POST",
        "/mcp",
        Some(&token),
        Some(&call_admin_blocked),
    )
    .expect("POST /mcp tools/call time_machine_seek while Admin disabled");
    assert_eq!(call_admin_blocked_resp.status, 200);
    let call_admin_blocked_json = call_admin_blocked_resp
        .json()
        .expect("parse blocked admin reply");
    assert!(call_admin_blocked_json.get("error").is_some());

    host.mcp_policy().enable_tier(McpCapabilityTier::Admin);

    let list_all_resp =
        send_local_ipc_http_request(&endpoint, "POST", "/mcp", Some(&token), Some(&list_req))
            .expect("POST /mcp tools/list with all tiers enabled");
    let list_all_json = list_all_resp.json().expect("parse full tools/list");
    let all_tool_names: Vec<&str> = list_all_json["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    assert!(all_tool_names.contains(&"world_step_ticks"));
    assert!(all_tool_names.contains(&"time_machine_seek"));

    let call_admin_allowed = json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "time_machine_seek",
            "arguments": { "target_tick": 0 }
        }
    })
    .to_string();
    let call_admin_allowed_resp = send_local_ipc_http_request(
        &endpoint,
        "POST",
        "/mcp",
        Some(&token),
        Some(&call_admin_allowed),
    )
    .expect("POST /mcp tools/call time_machine_seek with Admin enabled");
    assert_eq!(call_admin_allowed_resp.status, 200);
    let call_admin_allowed_json = call_admin_allowed_resp
        .json()
        .expect("parse allowed admin reply");
    assert!(call_admin_allowed_json.get("error").is_none());

    stop.store(true, Ordering::Relaxed);
    pump.join().expect("join frame pump");
}
