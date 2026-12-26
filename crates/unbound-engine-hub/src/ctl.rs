use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use crate::json::{JsonValue, ParsedJson};
use crate::{EXIT_CTL_FAILED, EXIT_CTL_RPC_ERROR, HubError};

pub const CTL_JSON_SCHEMA_VERSION: u64 = 1;
pub const CTL_PROTOCOL_VERSION: u64 = 1;
pub const DEFAULT_CTL_TIMEOUT_MS: u64 = 5_000;
pub const MAX_CTL_TIMEOUT_MS: u64 = 60_000;
pub const MAX_CTL_LINE_BYTES: usize = 1024 * 1024;
pub const MAX_CTL_BATCH_REQUESTS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedCtlArgs {
    addr: String,
    mode: CtlMode,
    timeout: Duration,
    json_output: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CtlMode {
    Single { method: String, params: ParsedJson },
    StdinBatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CtlExchange {
    id: String,
    method: Option<String>,
    response: ParsedJson,
    is_error: bool,
    error_code: Option<i64>,
    error_kind: Option<String>,
    error_message: Option<String>,
}

pub(crate) fn run_ctl(args: &[String]) -> Result<String, HubError> {
    let parsed = parse_ctl_args(args)?;
    match parsed.mode {
        CtlMode::Single { method, params } => run_ctl_single(
            &parsed.addr,
            &method,
            &params,
            parsed.timeout,
            parsed.json_output,
        ),
        CtlMode::StdinBatch => {
            let stdin = io::stdin();
            let reader = BufReader::new(stdin.lock());
            run_ctl_ndjson_batch(&parsed.addr, parsed.timeout, reader, parsed.json_output)
        }
    }
}

pub fn run_ctl_ndjson_batch<R: BufRead>(
    addr: &str,
    timeout: Duration,
    mut reader: R,
    json_output: bool,
) -> Result<String, HubError> {
    let socket_addr = resolve_loopback_addr(addr)?;
    let mut requests: Vec<(String, Option<String>, String)> = Vec::new();
    let mut line_buf = String::new();
    let mut seq: u64 = 0;

    loop {
        line_buf.clear();
        let read = reader.read_line(&mut line_buf).map_err(|err| {
            ctl_failed(
                addr,
                "STDIN_READ_ERROR",
                &format!("failed to read stdin NDJSON: {err}"),
                json_output,
            )
        })?;
        if read == 0 {
            break;
        }
        if line_buf.len() > MAX_CTL_LINE_BYTES {
            return Err(HubError::InvalidArguments(format!(
                "stdin NDJSON line exceeds maximum length of {MAX_CTL_LINE_BYTES} bytes"
            )));
        }
        let trimmed = line_buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        if requests.len() >= MAX_CTL_BATCH_REQUESTS {
            return Err(HubError::InvalidArguments(format!(
                "stdin NDJSON batch exceeds maximum of {MAX_CTL_BATCH_REQUESTS} requests"
            )));
        }
        seq = seq.saturating_add(1);
        let parsed = ParsedJson::parse(trimmed).map_err(|err| {
            HubError::InvalidArguments(format!("invalid JSON on stdin line {seq}: {err}"))
        })?;
        let obj = parsed.as_object().map_err(|err| {
            HubError::InvalidArguments(format!("stdin line {seq} must be a JSON object: {err}"))
        })?;
        let method = obj
            .get("method")
            .and_then(|value| value.as_str().ok())
            .map(ToOwned::to_owned);
        let (id_display, wire_line) = if obj.contains_key("jsonrpc") {
            let id_str = obj
                .get("id")
                .map(format_json_id)
                .unwrap_or_else(|| seq.to_string());
            let mut compact = String::new();
            write_compact_parsed_json(&parsed, &mut compact);
            (id_str, compact)
        } else {
            let Some(method_name) = method.as_deref() else {
                return Err(HubError::InvalidArguments(format!(
                    "stdin line {seq} missing required `method` string"
                )));
            };
            let id_json = obj
                .get("id")
                .cloned()
                .unwrap_or_else(|| ParsedJson::Number(seq.to_string()));
            let params_json = obj
                .get("params")
                .cloned()
                .unwrap_or_else(|| ParsedJson::Object(std::collections::BTreeMap::new()));
            let id_str = format_json_id(&id_json);
            let wire = build_rpc_request_line(&id_json, method_name, &params_json);
            (id_str, wire)
        };
        requests.push((id_display, method, wire_line));
    }

    if requests.is_empty() {
        return Err(HubError::InvalidArguments(String::from(
            "stdin NDJSON batch contained no requests",
        )));
    }

    let mut stream = connect_loopback(addr, socket_addr, timeout, json_output)?;
    let mut exchanges = Vec::with_capacity(requests.len());
    let mut had_rpc_error = false;

    for (id_display, method, wire_line) in requests {
        let exchange = send_and_receive_one(
            &mut stream,
            addr,
            &id_display,
            method,
            &wire_line,
            json_output,
        )?;
        if exchange.is_error {
            had_rpc_error = true;
        }
        exchanges.push(exchange);
    }

    let rendered = if json_output {
        format_batch_json(addr, &exchanges, had_rpc_error)
    } else {
        format_batch_text(addr, &exchanges, had_rpc_error)
    };

    if had_rpc_error {
        Err(HubError::CtlRpcError {
            code: "BATCH_RPC_ERROR",
            report: rendered,
        })
    } else {
        Ok(rendered)
    }
}

fn run_ctl_single(
    addr: &str,
    method: &str,
    params: &ParsedJson,
    timeout: Duration,
    json_output: bool,
) -> Result<String, HubError> {
    let socket_addr = resolve_loopback_addr(addr)?;
    let mut stream = connect_loopback(addr, socket_addr, timeout, json_output)?;
    let id_json = ParsedJson::Number(String::from("1"));
    let wire_line = build_rpc_request_line(&id_json, method, params);
    let exchange = send_and_receive_one(
        &mut stream,
        addr,
        "1",
        Some(method.to_owned()),
        &wire_line,
        json_output,
    )?;

    let rendered = if json_output {
        format_single_json(addr, method, &exchange)
    } else {
        format_single_text(addr, method, &exchange)
    };

    if exchange.is_error {
        Err(HubError::CtlRpcError {
            code: "RPC_ERROR",
            report: rendered,
        })
    } else {
        Ok(rendered)
    }
}

fn parse_ctl_args(args: &[String]) -> Result<ParsedCtlArgs, HubError> {
    let mut addr: Option<String> = None;
    let mut method: Option<String> = None;
    let mut params_raw: Option<String> = None;
    let mut use_stdin = false;
    let mut timeout_ms = DEFAULT_CTL_TIMEOUT_MS;
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg == "--stdin" {
            use_stdin = true;
            idx += 1;
        } else if arg == "--addr" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--addr` (expected `<host:port>`)",
                )));
            };
            addr = Some(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--addr=") {
            addr = Some(value.to_owned());
            idx += 1;
        } else if arg == "--method" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--method`",
                )));
            };
            method = Some(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--method=") {
            method = Some(value.to_owned());
            idx += 1;
        } else if arg == "--params" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--params` (expected JSON value)",
                )));
            };
            params_raw = Some(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--params=") {
            params_raw = Some(value.to_owned());
            idx += 1;
        } else if arg == "--timeout-ms" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--timeout-ms`",
                )));
            };
            timeout_ms = parse_timeout_ms(value)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--timeout-ms=") {
            timeout_ms = parse_timeout_ms(value)?;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `ctl`"
            )));
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `ctl`"
            )));
        }
    }

    let Some(addr) = addr else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub ctl --addr <host:port> (--method <rpc> [--params <json>] | --stdin) [--timeout-ms <ms>] [--json]",
        )));
    };

    if use_stdin {
        if method.is_some() || params_raw.is_some() {
            return Err(HubError::InvalidArguments(String::from(
                "cannot combine `--stdin` with `--method` or `--params`",
            )));
        }
        return Ok(ParsedCtlArgs {
            addr,
            mode: CtlMode::StdinBatch,
            timeout: Duration::from_millis(timeout_ms),
            json_output,
        });
    }

    let Some(method) = method else {
        return Err(HubError::InvalidArguments(String::from(
            "missing `--method <rpc>` or `--stdin` for `ctl`",
        )));
    };
    if method.trim().is_empty() || method.chars().any(char::is_control) {
        return Err(HubError::InvalidArguments(String::from(
            "`--method` must be a non-empty RPC method name without control characters",
        )));
    }

    let params = match params_raw {
        Some(raw) => ParsedJson::parse(&raw).map_err(|err| {
            HubError::InvalidArguments(format!("invalid JSON for `--params`: {err}"))
        })?,
        None => ParsedJson::Object(std::collections::BTreeMap::new()),
    };

    Ok(ParsedCtlArgs {
        addr,
        mode: CtlMode::Single { method, params },
        timeout: Duration::from_millis(timeout_ms),
        json_output,
    })
}

fn parse_timeout_ms(raw: &str) -> Result<u64, HubError> {
    let parsed = raw
        .parse::<u64>()
        .map_err(|_| HubError::InvalidArguments(format!("invalid `--timeout-ms` value `{raw}`")))?;
    if parsed == 0 || parsed > MAX_CTL_TIMEOUT_MS {
        return Err(HubError::InvalidArguments(format!(
            "`--timeout-ms` must be in 1..={MAX_CTL_TIMEOUT_MS}, got {parsed}"
        )));
    }
    Ok(parsed)
}

fn resolve_loopback_addr(raw: &str) -> Result<SocketAddr, HubError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(HubError::InvalidArguments(String::from(
            "`--addr` must be a loopback `<host:port>` address",
        )));
    }
    let addr = if let Some(port_str) = trimmed.strip_prefix("localhost:") {
        let port = port_str.parse::<u16>().map_err(|_| {
            HubError::InvalidArguments(format!("invalid port in `--addr` `{trimmed}`"))
        })?;
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    } else {
        trimmed.parse::<SocketAddr>().map_err(|_| {
            HubError::InvalidArguments(format!(
                "invalid `--addr` `{trimmed}` (expected `127.0.0.1:<port>`, `[::1]:<port>`, or `localhost:<port>`)"
            ))
        })?
    };
    if !addr.ip().is_loopback() {
        return Err(HubError::InvalidArguments(format!(
            "refusing non-loopback `--addr` `{addr}`; live_ctl only allows loopback connections"
        )));
    }
    Ok(addr)
}

fn connect_loopback(
    addr_display: &str,
    socket_addr: SocketAddr,
    timeout: Duration,
    json_output: bool,
) -> Result<TcpStream, HubError> {
    let stream = TcpStream::connect_timeout(&socket_addr, timeout).map_err(|err| {
        ctl_failed(
            addr_display,
            "CONNECT_FAILED",
            &format!("failed to connect to live_ctl server at `{addr_display}`: {err}"),
            json_output,
        )
    })?;
    stream.set_read_timeout(Some(timeout)).map_err(|err| {
        ctl_failed(
            addr_display,
            "SOCKET_CONFIG_FAILED",
            &format!("failed to configure read timeout: {err}"),
            json_output,
        )
    })?;
    stream.set_write_timeout(Some(timeout)).map_err(|err| {
        ctl_failed(
            addr_display,
            "SOCKET_CONFIG_FAILED",
            &format!("failed to configure write timeout: {err}"),
            json_output,
        )
    })?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn send_and_receive_one(
    stream: &mut TcpStream,
    addr_display: &str,
    id_display: &str,
    method: Option<String>,
    wire_line: &str,
    json_output: bool,
) -> Result<CtlExchange, HubError> {
    stream.write_all(wire_line.as_bytes()).map_err(|err| {
        ctl_failed(
            addr_display,
            "WRITE_FAILED",
            &format!("failed to send live_ctl request: {err}"),
            json_output,
        )
    })?;
    stream.write_all(b"\n").map_err(|err| {
        ctl_failed(
            addr_display,
            "WRITE_FAILED",
            &format!("failed to send live_ctl newline delimiter: {err}"),
            json_output,
        )
    })?;
    stream.flush().map_err(|err| {
        ctl_failed(
            addr_display,
            "WRITE_FAILED",
            &format!("failed to flush live_ctl request: {err}"),
            json_output,
        )
    })?;

    let mut reader = BufReader::new(stream);
    let mut raw_line = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        let n = reader.read(&mut byte).map_err(|err| {
            ctl_failed(
                addr_display,
                "READ_FAILED",
                &format!("failed to read live_ctl response: {err}"),
                json_output,
            )
        })?;
        if n == 0 {
            if raw_line.is_empty() {
                return Err(ctl_failed(
                    addr_display,
                    "UNEXPECTED_EOF",
                    "live_ctl server closed connection before sending a response",
                    json_output,
                ));
            }
            break;
        }
        if byte[0] == b'\n' {
            break;
        }
        if raw_line.len() >= MAX_CTL_LINE_BYTES {
            return Err(ctl_failed(
                addr_display,
                "RESPONSE_TOO_LARGE",
                &format!("live_ctl response exceeded maximum {MAX_CTL_LINE_BYTES} bytes"),
                json_output,
            ));
        }
        raw_line.push(byte[0]);
    }

    let line_str = String::from_utf8(raw_line).map_err(|err| {
        ctl_failed(
            addr_display,
            "INVALID_RESPONSE_UTF8",
            &format!("live_ctl response is not valid UTF-8: {err}"),
            json_output,
        )
    })?;
    let trimmed = line_str.trim();
    let response = ParsedJson::parse(trimmed).map_err(|err| {
        ctl_failed(
            addr_display,
            "INVALID_RESPONSE_JSON",
            &format!("live_ctl response is not valid JSON: {err}"),
            json_output,
        )
    })?;

    let mut is_error = false;
    let mut error_code = None;
    let mut error_kind = None;
    let mut error_message = None;
    if let Ok(obj) = response.as_object()
        && let Some(err_val) = obj.get("error")
        && !matches!(err_val, ParsedJson::Null)
    {
        is_error = true;
        if let Ok(err_obj) = err_val.as_object() {
            error_code = err_obj.get("code").and_then(|v| v.as_i64().ok());
            error_kind = err_obj
                .get("kind")
                .and_then(|v| v.as_str().ok())
                .map(ToOwned::to_owned);
            error_message = err_obj
                .get("message")
                .and_then(|v| v.as_str().ok())
                .map(ToOwned::to_owned);
        }
    }

    Ok(CtlExchange {
        id: id_display.to_owned(),
        method,
        response,
        is_error,
        error_code,
        error_kind,
        error_message,
    })
}

fn build_rpc_request_line(id: &ParsedJson, method: &str, params: &ParsedJson) -> String {
    let mut out = String::new();
    out.push_str("{\"jsonrpc\":\"2.0\",\"protocol_version\":");
    let _ = write!(out, "{CTL_PROTOCOL_VERSION}");
    out.push_str(",\"id\":");
    write_compact_parsed_json(id, &mut out);
    out.push_str(",\"method\":");
    write_escaped_json_string(method, &mut out);
    out.push_str(",\"params\":");
    write_compact_parsed_json(params, &mut out);
    out.push('}');
    out
}

fn ctl_failed(addr: &str, code: &'static str, message: &str, json_output: bool) -> HubError {
    let report = if json_output {
        JsonValue::object([
            ("addr", JsonValue::string(addr)),
            ("command", JsonValue::string("ctl")),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_CTL_FAILED))),
            ("message", JsonValue::string(message)),
            ("schema_version", JsonValue::U64(CTL_JSON_SCHEMA_VERSION)),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string()
    } else {
        format!(
            "ctl: status=failed code={code} exit_code={EXIT_CTL_FAILED} addr={addr} message={message}"
        )
    };
    HubError::CtlFailed { code, report }
}

fn format_single_text(addr: &str, method: &str, exchange: &CtlExchange) -> String {
    let mut compact_resp = String::new();
    write_compact_parsed_json(&exchange.response, &mut compact_resp);
    if exchange.is_error {
        let code = exchange
            .error_code
            .map_or_else(|| String::from("unknown"), |v| v.to_string());
        let kind = exchange.error_kind.as_deref().unwrap_or("rpc_error");
        let message = exchange
            .error_message
            .as_deref()
            .unwrap_or("live_ctl RPC returned an error");
        return [
            format!(
                "ctl: status=rpc_error addr={addr} method={method} exit_code={EXIT_CTL_RPC_ERROR} code={code} kind={kind}"
            ),
            format!("message: {message}"),
            format!("response: {compact_resp}"),
        ]
        .join("\n");
    }
    [
        format!(
            "ctl: status=ok addr={addr} method={method} id={}",
            exchange.id
        ),
        format!("response: {compact_resp}"),
    ]
    .join("\n")
}

fn format_single_json(addr: &str, method: &str, exchange: &CtlExchange) -> String {
    let status = if exchange.is_error { "rpc_error" } else { "ok" };
    let exit_code = if exchange.is_error {
        u64::from(EXIT_CTL_RPC_ERROR)
    } else {
        0
    };
    let mut root = std::collections::BTreeMap::new();
    root.insert(String::from("addr"), ParsedJson::String(addr.to_owned()));
    root.insert(
        String::from("command"),
        ParsedJson::String(String::from("ctl")),
    );
    root.insert(
        String::from("exit_code"),
        ParsedJson::Number(exit_code.to_string()),
    );
    root.insert(
        String::from("method"),
        ParsedJson::String(method.to_owned()),
    );
    root.insert(String::from("response"), exchange.response.clone());
    root.insert(
        String::from("schema_version"),
        ParsedJson::Number(CTL_JSON_SCHEMA_VERSION.to_string()),
    );
    root.insert(
        String::from("status"),
        ParsedJson::String(status.to_owned()),
    );
    let mut out = String::new();
    write_pretty_parsed_json(&ParsedJson::Object(root), 0, &mut out);
    out
}

fn format_batch_text(addr: &str, exchanges: &[CtlExchange], had_rpc_error: bool) -> String {
    let status = if had_rpc_error { "rpc_error" } else { "ok" };
    let error_count = exchanges.iter().filter(|e| e.is_error).count();
    let mut lines = Vec::with_capacity(exchanges.len() + 1);
    lines.push(format!(
        "ctl: status={status} mode=stdin addr={addr} total={} errors={error_count}",
        exchanges.len()
    ));
    for exchange in exchanges {
        let mut compact = String::new();
        write_compact_parsed_json(&exchange.response, &mut compact);
        lines.push(compact);
    }
    lines.join("\n")
}

fn format_batch_json(addr: &str, exchanges: &[CtlExchange], had_rpc_error: bool) -> String {
    let status = if had_rpc_error { "rpc_error" } else { "ok" };
    let exit_code = if had_rpc_error {
        u64::from(EXIT_CTL_RPC_ERROR)
    } else {
        0
    };
    let error_count = exchanges.iter().filter(|e| e.is_error).count();
    let responses: Vec<ParsedJson> = exchanges.iter().map(|e| e.response.clone()).collect();
    let mut root = std::collections::BTreeMap::new();
    root.insert(String::from("addr"), ParsedJson::String(addr.to_owned()));
    root.insert(
        String::from("command"),
        ParsedJson::String(String::from("ctl")),
    );
    root.insert(
        String::from("error_count"),
        ParsedJson::Number(error_count.to_string()),
    );
    root.insert(
        String::from("exit_code"),
        ParsedJson::Number(exit_code.to_string()),
    );
    root.insert(
        String::from("mode"),
        ParsedJson::String(String::from("stdin")),
    );
    root.insert(String::from("responses"), ParsedJson::Array(responses));
    root.insert(
        String::from("schema_version"),
        ParsedJson::Number(CTL_JSON_SCHEMA_VERSION.to_string()),
    );
    root.insert(
        String::from("status"),
        ParsedJson::String(status.to_owned()),
    );
    root.insert(
        String::from("total"),
        ParsedJson::Number(exchanges.len().to_string()),
    );
    let mut out = String::new();
    write_pretty_parsed_json(&ParsedJson::Object(root), 0, &mut out);
    out
}

fn format_json_id(value: &ParsedJson) -> String {
    match value {
        ParsedJson::Number(raw) => raw.clone(),
        ParsedJson::String(raw) => raw.clone(),
        _ => String::from("null"),
    }
}

fn write_compact_parsed_json(value: &ParsedJson, out: &mut String) {
    match value {
        ParsedJson::Null => out.push_str("null"),
        ParsedJson::Bool(true) => out.push_str("true"),
        ParsedJson::Bool(false) => out.push_str("false"),
        ParsedJson::Number(raw) => out.push_str(raw),
        ParsedJson::String(text) => write_escaped_json_string(text, out),
        ParsedJson::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_compact_parsed_json(item, out);
            }
            out.push(']');
        }
        ParsedJson::Object(map) => {
            out.push('{');
            for (idx, (key, val)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_escaped_json_string(key, out);
                out.push(':');
                write_compact_parsed_json(val, out);
            }
            out.push('}');
        }
    }
}

fn write_pretty_parsed_json(value: &ParsedJson, indent: usize, out: &mut String) {
    match value {
        ParsedJson::Null => out.push_str("null"),
        ParsedJson::Bool(true) => out.push_str("true"),
        ParsedJson::Bool(false) => out.push_str("false"),
        ParsedJson::Number(raw) => out.push_str(raw),
        ParsedJson::String(text) => write_escaped_json_string(text, out),
        ParsedJson::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            let child_indent = indent + 2;
            for (idx, item) in items.iter().enumerate() {
                push_indent(child_indent, out);
                write_pretty_parsed_json(item, child_indent, out);
                if idx + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(indent, out);
            out.push(']');
        }
        ParsedJson::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            let child_indent = indent + 2;
            let len = map.len();
            for (idx, (key, val)) in map.iter().enumerate() {
                push_indent(child_indent, out);
                write_escaped_json_string(key, out);
                out.push_str(": ");
                write_pretty_parsed_json(val, child_indent, out);
                if idx + 1 < len {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(indent, out);
            out.push('}');
        }
    }
}

fn push_indent(spaces: usize, out: &mut String) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn write_escaped_json_string(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::{parse_ctl_args, resolve_loopback_addr};

    #[test]
    fn resolve_loopback_addr_accepts_loopback_and_rejects_remote() {
        let ipv4 = resolve_loopback_addr("127.0.0.1:9123").expect("ipv4 loopback");
        assert_eq!(ipv4.port(), 9123);
        let localhost = resolve_loopback_addr("localhost:9124").expect("localhost");
        assert_eq!(localhost.port(), 9124);
        assert!(resolve_loopback_addr("[::1]:9125").is_ok());
        assert!(resolve_loopback_addr("192.0.2.1:9123").is_err());
        assert!(resolve_loopback_addr("0.0.0.0:9123").is_err());
    }

    #[test]
    fn parse_ctl_args_validates_combinations() {
        assert!(parse_ctl_args(&[]).is_err());
        assert!(parse_ctl_args(&[String::from("--addr"), String::from("127.0.0.1:9000")]).is_err());
        assert!(
            parse_ctl_args(&[
                String::from("--addr=127.0.0.1:9000"),
                String::from("--stdin"),
                String::from("--method=ping"),
            ])
            .is_err()
        );
        assert!(
            parse_ctl_args(&[
                String::from("--addr=127.0.0.1:9000"),
                String::from("--method=ping"),
                String::from("--params={bad"),
            ])
            .is_err()
        );
        assert!(
            parse_ctl_args(&[
                String::from("--addr=127.0.0.1:9000"),
                String::from("--method=ping"),
                String::from("--params={\"a\":1}"),
                String::from("--json"),
            ])
            .is_ok()
        );
    }
}
