use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use unbound_app_control_plane::capability::{
    CapabilityError, CapabilityHandler, CapabilityProvider, CapabilityRegistry, CapabilityResult,
    InvocationContext,
};
use unbound_app_control_plane::control_plane::{
    ControlPlaneConfig, ControlPlaneGateway, ControlPlanePolicy, ControlPlaneTransport, connect_ipc,
};
use unbound_engine_core::EngineApp;

use crate::live_ctl::capability::{
    LiveCtlCapabilityProvider, ctl_error_to_capability_error, live_ctl_method_from_capability,
};
use crate::live_ctl::dispatcher::LiveCtlDispatcher;
use crate::live_ctl::protocol::CtlRequest;

pub const DEFAULT_CONTROL_PLANE_APP_NAME: &str = "unbound-engine-live-ctl";
pub const DEFAULT_CONTROL_PLANE_QUEUE_CAPACITY: usize = 64;
pub const DEFAULT_CONTROL_PLANE_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct LiveCtlControlPlaneConfig {
    pub app_name: String,
    pub transport: ControlPlaneTransport,
    pub no_auth: bool,
    pub runtime_dir: Option<PathBuf>,
    pub headless: bool,
    pub allow_mutations: bool,
    pub queue_capacity: usize,
    pub request_timeout: Duration,
}

impl Default for LiveCtlControlPlaneConfig {
    fn default() -> Self {
        Self {
            app_name: DEFAULT_CONTROL_PLANE_APP_NAME.to_owned(),
            transport: ControlPlaneTransport::LocalIpc,
            no_auth: false,
            runtime_dir: None,
            headless: true,
            allow_mutations: true,
            queue_capacity: DEFAULT_CONTROL_PLANE_QUEUE_CAPACITY,
            request_timeout: DEFAULT_CONTROL_PLANE_REQUEST_TIMEOUT,
        }
    }
}

impl LiveCtlControlPlaneConfig {
    #[must_use]
    pub fn with_app_name(mut self, name: impl Into<String>) -> Self {
        self.app_name = name.into();
        self
    }

    #[must_use]
    pub const fn with_transport(mut self, transport: ControlPlaneTransport) -> Self {
        self.transport = transport;
        self
    }

    #[must_use]
    pub const fn with_no_auth(mut self, no_auth: bool) -> Self {
        self.no_auth = no_auth;
        self
    }

    #[must_use]
    pub fn with_runtime_dir(mut self, dir: PathBuf) -> Self {
        self.runtime_dir = Some(dir);
        self
    }

    #[must_use]
    pub const fn with_headless(mut self, headless: bool) -> Self {
        self.headless = headless;
        self
    }

    #[must_use]
    pub const fn with_allow_mutations(mut self, allow_mutations: bool) -> Self {
        self.allow_mutations = allow_mutations;
        self
    }

    #[must_use]
    pub const fn with_queue_capacity(mut self, queue_capacity: usize) -> Self {
        self.queue_capacity = queue_capacity;
        self
    }

    #[must_use]
    pub const fn with_request_timeout(mut self, request_timeout: Duration) -> Self {
        self.request_timeout = request_timeout;
        self
    }
}

struct PendingCapabilityCall {
    live_ctl_method: &'static str,
    request_id: String,
    params: Value,
    reply_tx: mpsc::Sender<CapabilityResult>,
}

struct QueuedLiveCtlHandler {
    capability_name: String,
    live_ctl_method: &'static str,
    tx: SyncSender<PendingCapabilityCall>,
    closed: Arc<AtomicBool>,
    seq: Arc<AtomicU64>,
    timeout: Duration,
}

impl CapabilityHandler for QueuedLiveCtlHandler {
    fn invoke(&self, ctx: &InvocationContext, params: Value) -> CapabilityResult {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CapabilityError::busy(
                format!(
                    "live_ctl control plane host is shutting down for `{}`",
                    self.capability_name
                ),
                Some(50),
            ));
        }

        let (reply_tx, reply_rx) = mpsc::channel();
        let request_id = if ctx.request_id.trim().is_empty() {
            format!("cp-{}", self.seq.fetch_add(1, Ordering::Relaxed) + 1)
        } else {
            ctx.request_id.clone()
        };
        let call = PendingCapabilityCall {
            live_ctl_method: self.live_ctl_method,
            request_id,
            params,
            reply_tx,
        };

        match self.tx.try_send(call) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                return Err(CapabilityError::busy(
                    format!(
                        "live_ctl slow-path queue is full for `{}`",
                        self.capability_name
                    ),
                    Some(16),
                ));
            }
            Err(TrySendError::Disconnected(_)) => {
                return Err(CapabilityError::busy(
                    format!(
                        "live_ctl control plane host disconnected for `{}`",
                        self.capability_name
                    ),
                    Some(50),
                ));
            }
        }

        match reply_rx.recv_timeout(self.timeout) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(CapabilityError::busy(
                format!(
                    "live_ctl capability `{}` timed out waiting for host frame boundary",
                    self.capability_name
                ),
                Some(50),
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(CapabilityError::busy(
                format!(
                    "live_ctl host closed before completing `{}`",
                    self.capability_name
                ),
                Some(50),
            )),
        }
    }
}

pub struct LiveCtlControlPlaneHost {
    gateway: ControlPlaneGateway,
    pending_rx: Mutex<Receiver<PendingCapabilityCall>>,
    closed: Arc<AtomicBool>,
}

impl LiveCtlControlPlaneHost {
    pub fn start(config: LiveCtlControlPlaneConfig) -> io::Result<Self> {
        let mut cp_config = ControlPlaneConfig::default()
            .with_app_name(config.app_name)
            .with_policy(ControlPlanePolicy::Enabled)
            .with_transport(config.transport)
            .with_no_auth(config.no_auth)
            .with_headless(config.headless);
        if let Some(runtime_dir) = config.runtime_dir {
            cp_config = cp_config.with_runtime_dir(runtime_dir);
        }

        let gateway = ControlPlaneGateway::start(cp_config)?;
        let provider =
            LiveCtlCapabilityProvider::new().with_allow_mutations(config.allow_mutations);
        gateway
            .register_capability_provider(&provider)
            .map_err(|err| io::Error::other(err.to_string()))?;

        let queue_capacity = config.queue_capacity.max(1);
        let (tx, pending_rx) = mpsc::sync_channel(queue_capacity);
        let closed = Arc::new(AtomicBool::new(false));
        let seq = Arc::new(AtomicU64::new(0));

        for spec in provider.specs() {
            let live_ctl_method = live_ctl_method_from_capability(&spec.name).ok_or_else(|| {
                io::Error::other(format!("unmapped live_ctl capability `{}`", spec.name))
            })?;
            let handler: Arc<dyn CapabilityHandler> = Arc::new(QueuedLiveCtlHandler {
                capability_name: spec.name.clone(),
                live_ctl_method,
                tx: tx.clone(),
                closed: Arc::clone(&closed),
                seq: Arc::clone(&seq),
                timeout: config.request_timeout,
            });
            gateway
                .register_capability_handler(&spec.name, handler)
                .map_err(|err| io::Error::other(err.to_string()))?;
        }

        Ok(Self {
            gateway,
            pending_rx: Mutex::new(pending_rx),
            closed,
        })
    }

    #[must_use]
    pub const fn gateway(&self) -> &ControlPlaneGateway {
        &self.gateway
    }

    #[must_use]
    pub fn ipc_endpoint(&self) -> Option<&str> {
        self.gateway.ipc_endpoint()
    }

    #[must_use]
    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.gateway.tcp_addr()
    }

    #[must_use]
    pub fn token(&self) -> Option<&str> {
        self.gateway.token()
    }

    #[must_use]
    pub fn mcp_policy(&self) -> &unbound_mcp::McpPolicyStore {
        self.gateway.mcp_policy()
    }

    #[must_use]
    pub fn capability_registry_snapshot(&self) -> CapabilityRegistry {
        self.gateway.capability_registry_snapshot()
    }

    pub fn poll_and_dispatch(
        &self,
        dispatcher: &mut LiveCtlDispatcher,
        app: &mut EngineApp,
    ) -> usize {
        self.poll_and_dispatch_bounded(dispatcher, app, usize::MAX)
    }

    pub fn poll_and_dispatch_bounded(
        &self,
        dispatcher: &mut LiveCtlDispatcher,
        app: &mut EngineApp,
        max_commands: usize,
    ) -> usize {
        let mut dispatched = 0usize;
        while dispatched < max_commands {
            let call = {
                let Ok(rx) = self.pending_rx.lock() else {
                    break;
                };
                match rx.try_recv() {
                    Ok(call) => call,
                    Err(_) => break,
                }
            };
            let request = CtlRequest::new(call.request_id, call.live_ctl_method, call.params);
            let response = dispatcher.dispatch_request(app, &request);
            let outcome = if let Some(err) = response.error {
                Err(ctl_error_to_capability_error(&err))
            } else {
                Ok(response.result.unwrap_or(Value::Null))
            };
            let _ = call.reply_tx.send(outcome);
            dispatched += 1;
        }
        dispatched
    }
}

impl Drop for LiveCtlControlPlaneHost {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalIpcHttpResponse {
    pub status: u16,
    pub body: String,
}

impl LocalIpcHttpResponse {
    pub fn json(&self) -> serde_json::Result<Value> {
        serde_json::from_str(&self.body)
    }
}

pub fn send_local_ipc_http_request(
    endpoint: &str,
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    body: Option<&str>,
) -> io::Result<LocalIpcHttpResponse> {
    let mut stream = connect_ipc(endpoint, DEFAULT_CONTROL_PLANE_REQUEST_TIMEOUT)?;
    let body_bytes = body.map(str::as_bytes).unwrap_or(&[]);
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(token) = bearer_token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if !body_bytes.is_empty() {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    request.push_str("\r\n");

    stream.write_all(request.as_bytes())?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes)?;
    }
    stream.flush()?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> io::Result<LocalIpcHttpResponse> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP response"))?;
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let status_line = header_text
        .lines()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status line"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status code"))?
        .parse::<u16>()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let body = String::from_utf8_lossy(&raw[header_end + 4..]).into_owned();
    Ok(LocalIpcHttpResponse { status, body })
}
