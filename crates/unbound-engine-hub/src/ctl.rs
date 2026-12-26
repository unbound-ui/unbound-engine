use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::time::Duration;

use crate::HubError;
use crate::json::ParsedJson;

pub const CTL_JSON_SCHEMA_VERSION: u64 = 1;
pub const CTL_WIRE_JSONRPC_VERSION: &str = "2.0";
pub const CTL_WIRE_PROTOCOL_VERSION: u64 = 1;
pub const DEFAULT_CTL_TIMEOUT_MS: u64 = 5_000;
pub const MAX_CTL_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtlClientConfig {
    pub addr: SocketAddr,
    pub method: String,
    pub params: ParsedJson,
    pub request_id: String,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtlClientResponse {
    pub addr: SocketAddr,
    pub method: String,
    pub request_id: String,
    pub raw_response: ParsedJson,
    pub ok: bool,
    pub result: Option<ParsedJson>,
    pub error: Option<ParsedJson>,
}

impl CtlClientResponse {
    #[must_use]
    pub fn to_json_envelope(&self) -> ParsedJson {
        let mut root = BTreeMap::new();
        root.insert(
            String::from("schema_version"),
            ParsedJson::Number(CTL_JSON_SCHEMA_VERSION.to_string()),
        );
        root.insert(
            String::from("command"),
            ParsedJson::String(String::from("ctl")),
        );
        root.insert(
            String::from("addr"),
            ParsedJson::String(self.addr.to_string()),
        );
        root.insert(
            String::from("method"),
            ParsedJson::String(self.method.clone()),
        );
        root.insert(
            String::from("id"),
            ParsedJson::String(self.request_id.clone()),
        );
        root.insert(String::from("ok"), ParsedJson::Bool(self.ok));
        if let Some(ref result) = self.result {
            root.insert(String::from("result"), result.clone());
        } else {
            root.insert(String::from("result"), ParsedJson::Null);
        }
        if let Some(ref error) = self.error {
            root.insert(String::from("error"), error.clone());
        } else {
            root.insert(String::from("error"), ParsedJson::Null);
        }
        root.insert(String::from("response"), self.raw_response.clone());
        ParsedJson::Object(root)
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        if self.ok {
            let payload = self
                .result
                .as_ref()
                .map_or_else(|| String::from("null"), ParsedJson::to_compact_string);
            format!(
                "ctl ok: addr={} method={} id={}\nresult: {}",
                self.addr, self.method, self.request_id, payload
            )
        } else {
            let payload = self
                .error
                .as_ref()
                .map_or_else(|| String::from("null"), ParsedJson::to_compact_string);
            format!(
                "ctl error: addr={} method={} id={}\nerror: {}",
                self.addr, self.method, self.request_id, payload
            )
        }
    }
}

#[must_use]
pub fn ctl_usage_text() -> String {
    [
        "USAGE:",
        "  unbound-engine-hub ctl (--addr <loopback:port> | --port <port>) <method> [--params <json>] [--id <id>] [--timeout-ms <ms>] [--json | --raw]",
        "",
        "OPTIONS:",
        "  --addr <host:port>   Loopback TCP address of the live engine ctl server (e.g. 127.0.0.1:4242)",
        "  --port <port>        Shorthand for --addr 127.0.0.1:<port>",
        "  --params <json>      JSON payload for request `params` (default: null)",
        "  --id <id>            Request identifier string (default: hub-ctl-1)",
        "  --timeout-ms <ms>    Connect/read/write timeout in milliseconds (default: 5000)",
        "  --json               Emit deterministic structured JSON envelope",
        "  --raw                Emit canonical compact JSON-RPC response line",
    ]
    .join("\n")
}

pub fn send_ctl_request(config: &CtlClientConfig) -> Result<CtlClientResponse, HubError> {
    if !config.addr.ip().is_loopback() {
        return Err(HubError::InvalidArguments(format!(
            "hub ctl only connects to loopback addresses, got `{}`",
            config.addr
        )));
    }
    if config.method.trim().is_empty() {
        return Err(HubError::InvalidArguments(String::from(
            "hub ctl method must not be empty",
        )));
    }

    let mut req_obj = BTreeMap::new();
    req_obj.insert(
        String::from("jsonrpc"),
        ParsedJson::String(String::from(CTL_WIRE_JSONRPC_VERSION)),
    );
    req_obj.insert(
        String::from("protocol_version"),
        ParsedJson::Number(CTL_WIRE_PROTOCOL_VERSION.to_string()),
    );
    req_obj.insert(
        String::from("id"),
        ParsedJson::String(config.request_id.clone()),
    );
    req_obj.insert(
        String::from("method"),
        ParsedJson::String(config.method.clone()),
    );
    req_obj.insert(String::from("params"), config.params.clone());

    let encoded_line = ParsedJson::Object(req_obj).to_compact_string();
    if encoded_line.len() > MAX_CTL_FRAME_BYTES {
        return Err(HubError::InvalidArguments(format!(
            "ctl request frame size {} exceeds maximum {} bytes",
            encoded_line.len(),
            MAX_CTL_FRAME_BYTES
        )));
    }

    let timeout = Duration::from_millis(config.timeout_ms.max(1));
    let mut stream =
        TcpStream::connect_timeout(&config.addr, timeout).map_err(|err| HubError::CtlFailed {
            code: "connect_failed",
            report: format!(
                "failed to connect to live ctl server at `{}`: {err}",
                config.addr
            ),
            is_io: true,
        })?;
    let _ = stream.set_nodelay(true);
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| HubError::CtlFailed {
            code: "io_timeout_config",
            report: format!(
                "failed to configure read timeout for `{}`: {err}",
                config.addr
            ),
            is_io: true,
        })?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| HubError::CtlFailed {
            code: "io_timeout_config",
            report: format!(
                "failed to configure write timeout for `{}`: {err}",
                config.addr
            ),
            is_io: true,
        })?;

    stream
        .write_all(encoded_line.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|err| HubError::CtlFailed {
            code: "write_failed",
            report: format!(
                "failed to write ctl request `{}` to `{}`: {err}",
                config.method, config.addr
            ),
            is_io: true,
        })?;

    let mut reader = BufReader::new(stream);
    let mut response_line = String::new();
    let bytes_read = reader
        .read_line(&mut response_line)
        .map_err(|err| HubError::CtlFailed {
            code: "read_failed",
            report: format!("failed to read ctl response from `{}`: {err}", config.addr),
            is_io: true,
        })?;
    let _ = reader.into_inner().shutdown(Shutdown::Both);

    if bytes_read == 0 {
        return Err(HubError::CtlFailed {
            code: "empty_response",
            report: format!(
                "live ctl server `{}` closed connection without sending a response",
                config.addr
            ),
            is_io: true,
        });
    }
    let trimmed = response_line.trim();
    if trimmed.len() > MAX_CTL_FRAME_BYTES {
        return Err(HubError::CtlFailed {
            code: "frame_too_large",
            report: format!(
                "ctl response frame size {} exceeds maximum {} bytes",
                trimmed.len(),
                MAX_CTL_FRAME_BYTES
            ),
            is_io: false,
        });
    }

    let raw_response = ParsedJson::parse(trimmed).map_err(|err| HubError::CtlFailed {
        code: "invalid_response_json",
        report: format!("live ctl server returned invalid JSON: {err}"),
        is_io: false,
    })?;
    let obj = raw_response
        .as_object()
        .map_err(|err| HubError::CtlFailed {
            code: "invalid_response_envelope",
            report: format!("live ctl response must be a JSON object: {err}"),
            is_io: false,
        })?;

    let error = obj
        .get("error")
        .filter(|val| !matches!(val, ParsedJson::Null))
        .cloned();
    let result = obj.get("result").cloned();
    let ok = error.is_none();

    Ok(CtlClientResponse {
        addr: config.addr,
        method: config.method.clone(),
        request_id: config.request_id.clone(),
        raw_response,
        ok,
        result,
        error,
    })
}

pub(crate) fn run_ctl(args: &[String]) -> Result<String, HubError> {
    if args.is_empty() || matches!(args[0].as_str(), "help" | "--help" | "-h") {
        if args.is_empty() {
            return Err(HubError::InvalidArguments(format!(
                "missing arguments for `ctl`\n\n{}",
                ctl_usage_text()
            )));
        }
        return Ok(ctl_usage_text());
    }

    let mut addr: Option<SocketAddr> = None;
    let mut method: Option<String> = None;
    let mut params = ParsedJson::Null;
    let mut request_id = String::from("hub-ctl-1");
    let mut timeout_ms = DEFAULT_CTL_TIMEOUT_MS;
    let mut json_output = false;
    let mut raw_output = false;

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--addr" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--addr`",
                )));
            };
            addr = Some(parse_loopback_addr(val)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--addr=") {
            addr = Some(parse_loopback_addr(val)?);
            idx += 1;
        } else if arg == "--port" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--port`",
                )));
            };
            addr = Some(parse_loopback_port(val)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--port=") {
            addr = Some(parse_loopback_port(val)?);
            idx += 1;
        } else if arg == "--params" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--params`",
                )));
            };
            params = parse_params_json(val)?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--params=") {
            params = parse_params_json(val)?;
            idx += 1;
        } else if arg == "--id" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--id`",
                )));
            };
            if val.trim().is_empty() {
                return Err(HubError::InvalidArguments(String::from(
                    "`--id` must not be empty",
                )));
            }
            request_id = val.to_owned();
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--id=") {
            if val.trim().is_empty() {
                return Err(HubError::InvalidArguments(String::from(
                    "`--id` must not be empty",
                )));
            }
            request_id = val.to_owned();
            idx += 1;
        } else if arg == "--timeout-ms" {
            let Some(val) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--timeout-ms`",
                )));
            };
            timeout_ms = parse_timeout_ms(val)?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--timeout-ms=") {
            timeout_ms = parse_timeout_ms(val)?;
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg == "--raw" {
            raw_output = true;
            idx += 1;
        } else if arg == "--help" || arg == "-h" {
            return Ok(ctl_usage_text());
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `ctl`"
            )));
        } else if method.is_none() {
            method = Some(arg.to_owned());
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `ctl`"
            )));
        }
    }

    if json_output && raw_output {
        return Err(HubError::InvalidArguments(String::from(
            "`--json` and `--raw` cannot be used together",
        )));
    }

    let Some(addr) = addr else {
        return Err(HubError::InvalidArguments(format!(
            "missing `--addr <loopback:port>` or `--port <port>` for `ctl`\n\n{}",
            ctl_usage_text()
        )));
    };
    let Some(method) = method else {
        return Err(HubError::InvalidArguments(format!(
            "missing `<method>` for `ctl`\n\n{}",
            ctl_usage_text()
        )));
    };

    let config = CtlClientConfig {
        addr,
        method,
        params,
        request_id,
        timeout_ms,
    };
    let response = send_ctl_request(&config)?;
    let rendered = if raw_output {
        response.raw_response.to_compact_string()
    } else if json_output {
        response.to_json_envelope().to_pretty_string()
    } else {
        response.to_plain_text()
    };

    if response.ok {
        Ok(rendered)
    } else {
        Err(HubError::CtlFailed {
            code: "rpc_error",
            report: rendered,
            is_io: false,
        })
    }
}

fn parse_loopback_addr(raw: &str) -> Result<SocketAddr, HubError> {
    let addr: SocketAddr = raw.parse().map_err(|err| {
        HubError::InvalidArguments(format!(
            "invalid `--addr` value `{raw}` (expected `<ip>:<port>`): {err}"
        ))
    })?;
    if !addr.ip().is_loopback() {
        return Err(HubError::InvalidArguments(format!(
            "hub ctl only allows loopback addresses, got `{addr}`"
        )));
    }
    if addr.port() == 0 {
        return Err(HubError::InvalidArguments(String::from(
            "`--addr` port must be non-zero",
        )));
    }
    Ok(addr)
}

fn parse_loopback_port(raw: &str) -> Result<SocketAddr, HubError> {
    let port: u16 = raw.parse().map_err(|err| {
        HubError::InvalidArguments(format!("invalid `--port` value `{raw}`: {err}"))
    })?;
    if port == 0 {
        return Err(HubError::InvalidArguments(String::from(
            "`--port` must be non-zero",
        )));
    }
    Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
}

fn parse_params_json(raw: &str) -> Result<ParsedJson, HubError> {
    ParsedJson::parse(raw)
        .map_err(|err| HubError::InvalidArguments(format!("invalid JSON for `--params`: {err}")))
}

fn parse_timeout_ms(raw: &str) -> Result<u64, HubError> {
    let ms: u64 = raw.parse().map_err(|err| {
        HubError::InvalidArguments(format!("invalid `--timeout-ms` value `{raw}`: {err}"))
    })?;
    if ms == 0 {
        return Err(HubError::InvalidArguments(String::from(
            "`--timeout-ms` must be greater than 0",
        )));
    }
    Ok(ms)
}
