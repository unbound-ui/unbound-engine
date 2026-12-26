use std::fs;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_CTL_FAILED, EXIT_CTL_RPC_ERROR, EXIT_INVALID_ARGS, HubError, ScaffoldOptions,
    ScaffoldTemplate, StressRunSpec, parse_contract_v1_outcome, run_ctl_ndjson_batch, run_hub_args,
    scaffold_project,
};

use super::{TempDir, parse_json};

struct MockCtlServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockCtlServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ctl server");
        listener
            .set_nonblocking(true)
            .expect("set nonblocking listener");
        let addr = listener.local_addr().expect("mock server local_addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut tick = 0_u64;
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let reader_stream = stream.try_clone().expect("clone stream");
                        let mut reader = BufReader::new(reader_stream);
                        let mut line = String::new();
                        loop {
                            line.clear();
                            match reader.read_line(&mut line) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {
                                    let trimmed = line.trim();
                                    if trimmed.is_empty() {
                                        continue;
                                    }
                                    let response = handle_mock_rpc(trimmed, &mut tick);
                                    let _ = stream.write_all(response.as_bytes());
                                    let _ = stream.write_all(b"\n");
                                    let _ = stream.flush();
                                }
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn addr_string(&self) -> String {
        self.addr.to_string()
    }
}

impl Drop for MockCtlServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_mock_rpc(raw_line: &str, tick: &mut u64) -> String {
    let Ok(parsed) = ParsedJson::parse(raw_line) else {
        return String::from(
            r#"{"jsonrpc":"2.0","protocol_version":1,"id":null,"error":{"code":-32700,"kind":"parse_error","message":"malformed json"}}"#,
        );
    };
    let Ok(obj) = parsed.as_object() else {
        return String::from(
            r#"{"jsonrpc":"2.0","protocol_version":1,"id":null,"error":{"code":-32600,"kind":"invalid_request","message":"expected object"}}"#,
        );
    };
    let id_str = match obj.get("id") {
        Some(ParsedJson::Number(n)) => n.clone(),
        Some(ParsedJson::String(s)) => format!("\"{s}\""),
        _ => String::from("null"),
    };
    let method = obj
        .get("method")
        .and_then(|v| v.as_str().ok())
        .unwrap_or("");

    match method {
        "ping" => format!(
            r#"{{"jsonrpc":"2.0","protocol_version":1,"id":{id_str},"result":{{"pong":true,"tick":{tick}}}}}"#
        ),
        "time_machine.status" => format!(
            r#"{{"jsonrpc":"2.0","protocol_version":1,"id":{id_str},"result":{{"current_tick":{tick},"active_branch":"main","snapshot_count":1}}}}"#
        ),
        "time_machine.step" => {
            let ticks = obj
                .get("params")
                .and_then(|v| v.as_object().ok())
                .and_then(|p| p.get("ticks"))
                .and_then(|v| v.as_u64().ok())
                .unwrap_or(1);
            *tick = tick.saturating_add(ticks);
            format!(
                r#"{{"jsonrpc":"2.0","protocol_version":1,"id":{id_str},"result":{{"tick":{tick},"stepped":{ticks}}}}}"#
            )
        }
        other => format!(
            r#"{{"jsonrpc":"2.0","protocol_version":1,"id":{id_str},"error":{{"code":-32601,"kind":"method_not_found","message":"unknown method `{other}`"}}}}"#
        ),
    }
}

#[test]
fn hub_ctl_roundtrips_single_rpc_batch_ndjson_and_error_exit_codes() {
    let server = MockCtlServer::start();
    let addr = server.addr_string();

    let ping_json = run_hub_args(["ctl", "--addr", &addr, "--method", "ping", "--json"])
        .expect("hub ctl ping --json");
    let ping_parsed = parse_json(&ping_json);
    let ping_obj = ping_parsed.as_object().expect("ping object");
    assert_eq!(
        ping_obj.get("status").and_then(|v| v.as_str().ok()),
        Some("ok")
    );
    assert_eq!(
        ping_obj
            .get("response")
            .and_then(|v| v.as_object().ok())
            .and_then(|r| r.get("result"))
            .and_then(|v| v.as_object().ok())
            .and_then(|r| r.get("pong"))
            .and_then(|v| v.as_bool().ok()),
        Some(true)
    );

    let step_json = run_hub_args([
        "ctl",
        "--addr",
        &addr,
        "--method",
        "time_machine.step",
        "--params",
        r#"{"ticks":4}"#,
        "--json",
    ])
    .expect("hub ctl time_machine.step");
    let step_parsed = parse_json(&step_json);
    assert_eq!(
        step_parsed
            .as_object()
            .expect("step object")
            .get("response")
            .and_then(|v| v.as_object().ok())
            .and_then(|r| r.get("result"))
            .and_then(|v| v.as_object().ok())
            .and_then(|r| r.get("tick"))
            .and_then(|v| v.as_u64().ok()),
        Some(4)
    );

    let batch_input = concat!(
        "{\"method\":\"time_machine.status\"}\n",
        "{\"jsonrpc\":\"2.0\",\"protocol_version\":1,\"id\":9,\"method\":\"time_machine.step\",\"params\":{\"ticks\":2}}\n"
    );
    let batch_json = run_ctl_ndjson_batch(
        &addr,
        Duration::from_secs(2),
        Cursor::new(batch_input.as_bytes()),
        true,
    )
    .expect("hub ctl batch ndjson");
    let batch_parsed = parse_json(&batch_json);
    let batch_obj = batch_parsed.as_object().expect("batch object");
    assert_eq!(
        batch_obj.get("total").and_then(|v| v.as_u64().ok()),
        Some(2)
    );
    assert_eq!(
        batch_obj.get("error_count").and_then(|v| v.as_u64().ok()),
        Some(0)
    );

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let mut child = Command::new(bin)
        .args(["ctl", "--addr", &addr, "--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn unbound-engine-hub ctl --stdin");
    {
        let stdin = child.stdin.as_mut().expect("child stdin");
        stdin
            .write_all(b"{\"method\":\"ping\"}\n{\"method\":\"time_machine.status\"}\n")
            .expect("write stdin batch");
    }
    let output = child.wait_with_output().expect("wait hub ctl --stdin");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let cli_batch = parse_json(stdout.trim());
    assert_eq!(
        cli_batch
            .as_object()
            .expect("cli batch obj")
            .get("total")
            .and_then(|v| v.as_u64().ok()),
        Some(2)
    );

    let rpc_err = run_hub_args([
        "ctl",
        "--addr",
        &addr,
        "--method",
        "nonexistent.method",
        "--json",
    ])
    .expect_err("unknown rpc must fail with EXIT_CTL_RPC_ERROR");
    assert!(matches!(rpc_err, HubError::CtlRpcError { .. }));
    assert_eq!(rpc_err.exit_code(), EXIT_CTL_RPC_ERROR);

    let remote_err = run_hub_args(["ctl", "--addr", "192.0.2.1:9000", "--method", "ping"])
        .expect_err("remote addr must be rejected");
    assert!(matches!(remote_err, HubError::InvalidArguments(_)));
    assert_eq!(remote_err.exit_code(), EXIT_INVALID_ARGS);

    drop(server);

    let dead_listener = TcpListener::bind("127.0.0.1:0").expect("bind temp port");
    let dead_addr = dead_listener
        .local_addr()
        .expect("dead local addr")
        .to_string();
    drop(dead_listener);
    let conn_err = run_hub_args([
        "ctl",
        "--addr",
        &dead_addr,
        "--method",
        "ping",
        "--timeout-ms",
        "500",
    ])
    .expect_err("unreachable server must fail with EXIT_CTL_FAILED");
    assert!(matches!(conn_err, HubError::CtlFailed { .. }));
    assert_eq!(conn_err.exit_code(), EXIT_CTL_FAILED);
}

#[test]
fn scaffold_main_rs_includes_runner_contract_v1_headless_branch() {
    let dir = TempDir::new("scaffold_contract_v1");
    let target = dir.path().join("contract-demo");
    let report = scaffold_project(
        &target,
        &ScaffoldOptions {
            project_name: Some(String::from("contract-demo")),
            template: ScaffoldTemplate::Minimal,
            engine_path: None,
            dry_run: false,
        },
    )
    .expect("scaffold project");
    assert!(report.self_check_passed);

    let main_rs = fs::read_to_string(target.join("src/main.rs")).expect("read generated main.rs");
    for needle in [
        "--contract-version",
        "--headless",
        "--frames",
        "--ticks",
        "--seed",
        "--tick-hz",
        "--entities",
        "--scenario",
        "final_layered_hash",
        "run_headless_replay",
    ] {
        assert!(
            main_rs.contains(needle),
            "generated src/main.rs missing `{needle}`"
        );
    }

    let sample_contract_json = format!(
        "{{\"contract_version\":1,\"scenario\":\"contract-demo\",\"seed\":42,\"tick_hz\":60,\"entities\":1,\"total_ticks\":60,\"survived_ticks\":60,\"won\":true,\"assertion_failed\":null,\"final_layered_hash\":{{\"ecs\":\"{h}\",\"physics\":\"{h}\",\"nav\":\"{h}\",\"input\":\"{h}\",\"rng_clock\":\"{h}\",\"animation\":\"{h}\"}},\"p50_us\":10,\"p95_us\":10,\"p99_us\":10,\"max_us\":10,\"wall_elapsed_us\":600}}",
        h = "a".repeat(64)
    );
    let spec = StressRunSpec {
        seed: 42,
        ticks: 60,
        tick_hz: 60,
        entity_count: 1,
        checkpoint_interval_ticks: 30,
        record_replay: false,
        scenario: String::from("contract-demo"),
    };
    let outcome =
        parse_contract_v1_outcome(&sample_contract_json, &spec, 600).expect("parse contract v1");
    assert_eq!(outcome.seed, 42);
    assert_eq!(outcome.survived_ticks, 60);
    assert!(outcome.won);
    assert!(outcome.assertion_failed.is_none());
}
