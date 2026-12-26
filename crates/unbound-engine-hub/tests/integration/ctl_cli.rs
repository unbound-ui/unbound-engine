use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;

use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{EXIT_CTL_FAILED, EXIT_INVALID_ARGS, EXIT_IO, HubError, run_hub_args};

fn hub_bin() -> &'static str {
    env!("CARGO_BIN_EXE_unbound-engine-hub")
}

fn spawn_mock_ctl_server(
    expected_requests: usize,
) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock loopback ctl server");
    let addr = listener.local_addr().expect("mock ctl local_addr");
    let handle = thread::spawn(move || {
        for _ in 0..expected_requests {
            let (stream, _) = listener.accept().expect("accept ctl client");
            let write_stream = stream.try_clone().expect("clone stream");
            let mut reader = BufReader::new(stream);
            let mut writer = write_stream;
            let mut line = String::new();
            let n = reader.read_line(&mut line).expect("read request line");
            assert!(n > 0, "client must send a non-empty NDJSON line");
            let req = ParsedJson::parse(line.trim()).expect("request must be valid JSON");
            let obj = req.as_object().expect("request object");
            let method = obj
                .get("method")
                .and_then(|v| v.as_str().ok())
                .unwrap_or("");
            let id = obj
                .get("id")
                .and_then(|v| v.as_str().ok())
                .unwrap_or("unknown");

            let resp = match method {
                "ping" => format!(
                    "{{\"jsonrpc\":\"2.0\",\"protocol_version\":1,\"id\":\"{id}\",\"result\":{{\"pong\":true,\"tick\":42}}}}\n"
                ),
                "world.step_ticks" => {
                    let ticks = obj
                        .get("params")
                        .and_then(|p| p.as_object().ok())
                        .and_then(|m| m.get("ticks"))
                        .and_then(|t| t.as_u64().ok())
                        .unwrap_or(0);
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"protocol_version\":1,\"id\":\"{id}\",\"result\":{{\"executed_ticks\":{ticks},\"final_tick\":{ticks}}}}}\n"
                    )
                }
                _ => format!(
                    "{{\"jsonrpc\":\"2.0\",\"protocol_version\":1,\"id\":\"{id}\",\"error\":{{\"code\":-32601,\"kind\":\"method_not_found\",\"message\":\"unknown method `{method}`\"}}}}\n"
                ),
            };
            writer
                .write_all(resp.as_bytes())
                .and_then(|()| writer.flush())
                .expect("write response");
        }
    });
    (addr, handle)
}

#[test]
fn hub_ctl_roundtrips_ping_and_params_deterministically_in_json_and_text_modes() {
    let (addr, server) = spawn_mock_ctl_server(4);
    let addr_str = addr.to_string();
    let port_str = addr.port().to_string();

    // 1. Plain text ping via --addr
    let text_out = run_hub_args(["ctl", "--addr", &addr_str, "ping"]).expect("ctl ping text");
    assert!(text_out.contains("ctl ok:"));
    assert!(text_out.contains("method=ping"));
    assert!(text_out.contains("\"pong\":true"));

    // 2. Deterministic JSON envelope with --params via --port
    let json_a = run_hub_args([
        "ctl",
        "--port",
        &port_str,
        "world.step_ticks",
        "--params",
        r#"{"ticks":7}"#,
        "--id",
        "req-7",
        "--json",
    ])
    .expect("ctl step json A");
    let json_b = run_hub_args([
        "ctl",
        "--port",
        &port_str,
        "world.step_ticks",
        "--params={\"ticks\":7}",
        "--id=req-7",
        "--json",
    ])
    .expect("ctl step json B");
    assert_eq!(json_a, json_b, "ctl --json output must be deterministic");

    let parsed = ParsedJson::parse(&json_a).expect("parse ctl json envelope");
    let map = parsed.as_object().expect("envelope object");
    assert_eq!(map.get("ok").and_then(|v| v.as_bool().ok()), Some(true));
    assert_eq!(
        map.get("method").and_then(|v| v.as_str().ok()),
        Some("world.step_ticks")
    );
    let result = map
        .get("result")
        .and_then(|v| v.as_object().ok())
        .expect("result object");
    assert_eq!(
        result.get("executed_ticks").and_then(|v| v.as_u64().ok()),
        Some(7)
    );

    // 3. RPC error returns EXIT_CTL_FAILED via compiled binary
    let err_out = Command::new(hub_bin())
        .args(["ctl", "--addr", &addr_str, "unknown.method", "--json"])
        .output()
        .expect("spawn unbound-engine-hub ctl");
    assert_eq!(err_out.status.code(), Some(i32::from(EXIT_CTL_FAILED)));
    let stderr = String::from_utf8(err_out.stderr).expect("utf-8 stderr");
    let err_json = ParsedJson::parse(stderr.trim()).expect("error json envelope");
    assert_eq!(
        err_json
            .as_object()
            .ok()
            .and_then(|m| m.get("ok"))
            .and_then(|v| v.as_bool().ok()),
        Some(false)
    );

    server.join().expect("mock ctl server thread join");
}

#[test]
fn hub_ctl_rejects_non_loopback_invalid_params_and_unreachable_server() {
    let non_loopback = run_hub_args(["ctl", "--addr", "192.0.2.1:9999", "ping"])
        .expect_err("non-loopback must fail");
    assert_eq!(non_loopback.exit_code(), EXIT_INVALID_ARGS);

    let bad_params = run_hub_args(["ctl", "--port", "9999", "ping", "--params", "{broken"])
        .expect_err("malformed params must fail");
    assert_eq!(bad_params.exit_code(), EXIT_INVALID_ARGS);

    // Bind and immediately drop a loopback listener to obtain a closed port.
    let closed_port = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind temp port");
        listener.local_addr().expect("temp addr").port()
    };
    let conn_err = run_hub_args([
        "ctl",
        "--port",
        &closed_port.to_string(),
        "ping",
        "--timeout-ms",
        "250",
    ])
    .expect_err("closed port must fail");
    assert!(matches!(
        conn_err,
        HubError::CtlFailed {
            code: "connect_failed",
            is_io: true,
            ..
        }
    ));
    assert_eq!(conn_err.exit_code(), EXIT_IO);
}

#[test]
fn hub_new_scaffold_wires_runner_contract_v1_cli_and_preserves_cargo_config() {
    let tmp = std::env::temp_dir().join(format!(
        "unbound_hub_scaffold_contract_v1_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    let target = tmp.join("demo_contract_game");

    let out = run_hub_args(["new", target.to_str().expect("utf8 path"), "--json"])
        .expect("hub new must succeed");
    assert!(out.contains("demo_contract_game"));

    let main_rs =
        std::fs::read_to_string(target.join("src/main.rs")).expect("read generated src/main.rs");
    for needle in [
        "--contract-version",
        "--scenario",
        "--seed",
        "--ticks",
        "--tick-hz",
        "--entities",
        "final_layered_hash",
        "final_world_hash_hex",
        "run_headless_contract_v1",
        "run_game(StarterGameApp::new(debug_overlay), config)",
    ] {
        assert!(
            main_rs.contains(needle),
            "generated src/main.rs must contain `{needle}`"
        );
    }

    let cargo_cfg = std::fs::read_to_string(target.join(".cargo/config.toml"))
        .expect("generated .cargo/config.toml must remain present");
    assert!(!cargo_cfg.trim().is_empty());

    let _ = std::fs::remove_dir_all(&tmp);
}
