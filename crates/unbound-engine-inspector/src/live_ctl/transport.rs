use std::collections::VecDeque;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use unbound_engine_core::EngineApp;

use crate::live_ctl::codec::NdjsonCodec;
use crate::live_ctl::dispatcher::LiveCtlDispatcher;
use crate::live_ctl::protocol::{
    CtlCommand, CtlError, CtlErrorCode, CtlRequest, CtlRequestId, CtlResponse,
};

pub const DEFAULT_LOOPBACK_IO_TIMEOUT: Duration = Duration::from_secs(5);
const READ_CHUNK_BYTES: usize = 4096;

#[derive(Debug, Default)]
pub struct InMemoryCtlTransport {
    codec: NdjsonCodec,
    client_to_server: VecDeque<String>,
    server_to_client: VecDeque<String>,
    closed: bool,
}

impl InMemoryCtlTransport {
    #[must_use]
    pub fn new() -> Self {
        Self::with_codec(NdjsonCodec::new())
    }

    #[must_use]
    pub fn with_codec(codec: NdjsonCodec) -> Self {
        Self {
            codec,
            client_to_server: VecDeque::new(),
            server_to_client: VecDeque::new(),
            closed: false,
        }
    }

    #[must_use]
    pub const fn codec(&self) -> NdjsonCodec {
        self.codec
    }

    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn close(&mut self) {
        self.closed = true;
    }

    #[must_use]
    pub fn pending_request_count(&self) -> usize {
        self.client_to_server.len()
    }

    #[must_use]
    pub fn pending_response_count(&self) -> usize {
        self.server_to_client.len()
    }

    pub fn send_request(&mut self, request: &CtlRequest) -> Result<(), CtlError> {
        self.ensure_open()?;
        let line = self.codec.encode_request(request)?;
        self.client_to_server.push_back(line);
        Ok(())
    }

    pub fn send_command(
        &mut self,
        id: impl Into<CtlRequestId>,
        command: &CtlCommand,
    ) -> Result<(), CtlError> {
        let request = CtlRequest::from_command(id, command)?;
        self.send_request(&request)
    }

    pub fn send_raw_line(&mut self, line: impl Into<String>) -> Result<(), CtlError> {
        self.ensure_open()?;
        let mut raw = line.into();
        if !raw.ends_with('\n') {
            raw.push('\n');
        }
        self.client_to_server.push_back(raw);
        Ok(())
    }

    #[must_use]
    pub fn try_recv_request_raw(&mut self) -> Option<String> {
        self.client_to_server.pop_front()
    }

    pub fn send_response(&mut self, response: &CtlResponse) -> Result<(), CtlError> {
        let line = self.codec.encode_response(response)?;
        self.server_to_client.push_back(line);
        Ok(())
    }

    pub fn try_recv_response(&mut self) -> Result<Option<CtlResponse>, CtlError> {
        let Some(raw) = self.server_to_client.pop_front() else {
            return Ok(None);
        };
        self.codec.decode_response_line(&raw).map(Some)
    }

    pub fn pump_server(
        &mut self,
        dispatcher: &mut LiveCtlDispatcher,
        app: &mut EngineApp,
    ) -> Result<usize, CtlError> {
        let mut processed = 0_usize;
        while let Some(raw_line) = self.client_to_server.pop_front() {
            let response = dispatcher.dispatch_ndjson_line(app, &raw_line, &self.codec);
            self.send_response(&response)?;
            processed = processed.saturating_add(1);
        }
        Ok(processed)
    }

    pub fn roundtrip(
        &mut self,
        dispatcher: &mut LiveCtlDispatcher,
        app: &mut EngineApp,
        request: &CtlRequest,
    ) -> Result<CtlResponse, CtlError> {
        self.send_request(request)?;
        let _ = self.pump_server(dispatcher, app)?;
        self.try_recv_response()?.ok_or_else(|| {
            CtlError::new(
                CtlErrorCode::InternalError,
                "in-memory ctl transport produced no response after pump_server",
            )
        })
    }

    pub fn roundtrip_command(
        &mut self,
        dispatcher: &mut LiveCtlDispatcher,
        app: &mut EngineApp,
        id: impl Into<CtlRequestId>,
        command: &CtlCommand,
    ) -> Result<CtlResponse, CtlError> {
        let request = CtlRequest::from_command(id, command)?;
        self.roundtrip(dispatcher, app, &request)
    }

    fn ensure_open(&self) -> Result<(), CtlError> {
        if self.closed {
            return Err(CtlError::new(
                CtlErrorCode::TransportClosed,
                "in-memory ctl transport is closed",
            ));
        }
        Ok(())
    }
}

pub fn serve_ndjson_stream<R: BufRead, W: Write>(
    dispatcher: &mut LiveCtlDispatcher,
    app: &mut EngineApp,
    reader: &mut R,
    writer: &mut W,
    codec: &NdjsonCodec,
) -> Result<usize, CtlError> {
    let mut processed = 0_usize;
    let mut read_buf = Vec::with_capacity(256);
    let mut write_buf = Vec::with_capacity(512);
    while codec.read_line_frame_into(reader, &mut read_buf)? {
        let line = std::str::from_utf8(&read_buf).map_err(|err| {
            CtlError::new(
                CtlErrorCode::ParseError,
                format!("invalid UTF-8 in NDJSON frame: {err}"),
            )
        })?;
        if line.trim().is_empty() {
            continue;
        }
        dispatcher.dispatch_ndjson_line_into(app, line, codec, &mut write_buf)?;
        codec.write_line_frame_bytes(writer, &write_buf)?;
        processed = processed.saturating_add(1);
    }
    Ok(processed)
}

#[derive(Debug)]
struct LoopbackClientConn {
    stream: TcpStream,
    read_buf: Vec<u8>,
    write_buf: VecDeque<u8>,
    closed: bool,
}

impl LoopbackClientConn {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            read_buf: Vec::new(),
            write_buf: VecDeque::new(),
            closed: false,
        }
    }

    fn drain_socket_reads(&mut self, max_buffer_bytes: usize) -> Result<bool, CtlError> {
        let mut chunk = [0_u8; READ_CHUNK_BYTES];
        loop {
            match self.stream.read(&mut chunk) {
                Ok(0) => {
                    self.closed = true;
                    break;
                }
                Ok(n) => {
                    self.read_buf.extend_from_slice(&chunk[..n]);
                    if self.read_buf.len() > max_buffer_bytes {
                        return Ok(true);
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::BrokenPipe
                    ) =>
                {
                    self.closed = true;
                    break;
                }
                Err(err) => {
                    self.closed = true;
                    return Err(CtlError::new(
                        CtlErrorCode::InternalError,
                        format!("loopback ctl read error: {err}"),
                    ));
                }
            }
        }
        Ok(false)
    }

    fn pop_next_line(&mut self) -> Option<Vec<u8>> {
        let pos = self.read_buf.iter().position(|&b| b == b'\n')?;
        let mut line: Vec<u8> = self.read_buf.drain(..=pos).collect();
        while matches!(line.last(), Some(b'\n' | b'\r')) {
            let _ = line.pop();
        }
        Some(line)
    }

    fn enqueue_response(&mut self, encoded_line: &str) {
        self.write_buf.extend(encoded_line.as_bytes());
    }

    fn flush_writes(&mut self) {
        let mut spin_budget = 32_usize;
        while !self.write_buf.is_empty() {
            let (front, _) = self.write_buf.as_slices();
            if front.is_empty() {
                self.write_buf.make_contiguous();
                continue;
            }
            match self.stream.write(front) {
                Ok(0) => {
                    self.closed = true;
                    self.write_buf.clear();
                    break;
                }
                Ok(written) => {
                    let _ = self.write_buf.drain(..written);
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    if spin_budget == 0 {
                        break;
                    }
                    spin_budget -= 1;
                    std::thread::yield_now();
                }
                Err(_) => {
                    self.closed = true;
                    self.write_buf.clear();
                    break;
                }
            }
        }
        let _ = self.stream.flush();
    }
}

#[derive(Debug)]
pub struct LoopbackCtlServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    codec: NdjsonCodec,
    clients: Vec<LoopbackClientConn>,
}

impl LoopbackCtlServer {
    pub fn bind(addr: SocketAddr) -> Result<Self, CtlError> {
        ensure_loopback_addr(addr)?;
        let listener = TcpListener::bind(addr).map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to bind loopback live_ctl listener on {addr}: {err}"),
            )
        })?;
        listener.set_nonblocking(true).map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to configure non-blocking loopback listener: {err}"),
            )
        })?;
        let local_addr = listener.local_addr().map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to query loopback listener address: {err}"),
            )
        })?;
        Ok(Self {
            listener,
            local_addr,
            codec: NdjsonCodec::new(),
            clients: Vec::new(),
        })
    }

    pub fn bind_ephemeral() -> Result<Self, CtlError> {
        Self::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
    }

    pub fn bind_port(port: u16) -> Result<Self, CtlError> {
        Self::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
    }

    #[must_use]
    pub const fn with_codec(mut self, codec: NdjsonCodec) -> Self {
        self.codec = codec;
        self
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub const fn codec(&self) -> NdjsonCodec {
        self.codec
    }

    #[must_use]
    pub fn active_client_count(&self) -> usize {
        self.clients.len()
    }

    pub fn poll_and_pump(
        &mut self,
        dispatcher: &mut LiveCtlDispatcher,
        app: &mut EngineApp,
    ) -> Result<usize, CtlError> {
        self.accept_pending_clients()?;

        let max_buf = self.codec.max_frame_bytes().saturating_add(1024);
        let mut processed = 0_usize;

        for client in &mut self.clients {
            let overflowed = client.drain_socket_reads(max_buf)?;
            if overflowed {
                let err_resp = CtlResponse::err(
                    CtlRequestId::Number(0),
                    CtlError::new(
                        CtlErrorCode::FrameTooLarge,
                        format!(
                            "loopback NDJSON frame exceeded limit of {} bytes",
                            self.codec.max_frame_bytes()
                        ),
                    ),
                );
                let encoded = self.codec.encode_response(&err_resp)?;
                client.enqueue_response(&encoded);
                client.flush_writes();
                client.closed = true;
                processed = processed.saturating_add(1);
                continue;
            }

            while let Some(raw_bytes) = client.pop_next_line() {
                let response = match String::from_utf8(raw_bytes) {
                    Ok(line) => {
                        if line.trim().is_empty() {
                            continue;
                        }
                        dispatcher.dispatch_ndjson_line(app, &line, &self.codec)
                    }
                    Err(err) => CtlResponse::err(
                        CtlRequestId::Number(0),
                        CtlError::new(
                            CtlErrorCode::ParseError,
                            format!("invalid UTF-8 in loopback NDJSON frame: {err}"),
                        ),
                    ),
                };
                let encoded = self.codec.encode_response(&response)?;
                client.enqueue_response(&encoded);
                processed = processed.saturating_add(1);
            }

            client.flush_writes();
        }

        self.clients
            .retain(|client| !client.closed || !client.write_buf.is_empty());

        Ok(processed)
    }

    fn accept_pending_clients(&mut self) -> Result<(), CtlError> {
        loop {
            match self.listener.accept() {
                Ok((stream, _peer)) => {
                    stream.set_nonblocking(true).map_err(|err| {
                        CtlError::new(
                            CtlErrorCode::InternalError,
                            format!("failed to set accepted loopback stream non-blocking: {err}"),
                        )
                    })?;
                    let _ = stream.set_nodelay(true);
                    self.clients.push(LoopbackClientConn::new(stream));
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(CtlError::new(
                        CtlErrorCode::InternalError,
                        format!("failed to accept loopback live_ctl client: {err}"),
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct LoopbackCtlClient {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    peer_addr: SocketAddr,
    codec: NdjsonCodec,
}

impl LoopbackCtlClient {
    pub fn connect(addr: SocketAddr) -> Result<Self, CtlError> {
        Self::connect_with_timeout(addr, DEFAULT_LOOPBACK_IO_TIMEOUT)
    }

    pub fn connect_with_timeout(addr: SocketAddr, timeout: Duration) -> Result<Self, CtlError> {
        ensure_loopback_addr(addr)?;
        let stream = TcpStream::connect_timeout(&addr, timeout).map_err(|err| {
            CtlError::new(
                CtlErrorCode::TransportClosed,
                format!("failed to connect to loopback live_ctl server at {addr}: {err}"),
            )
        })?;
        let _ = stream.set_nodelay(true);
        stream.set_read_timeout(Some(timeout)).map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to set loopback client read timeout: {err}"),
            )
        })?;
        stream.set_write_timeout(Some(timeout)).map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to set loopback client write timeout: {err}"),
            )
        })?;
        let reader_stream = stream.try_clone().map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to clone loopback client stream: {err}"),
            )
        })?;
        Ok(Self {
            reader: BufReader::new(reader_stream),
            writer: stream,
            peer_addr: addr,
            codec: NdjsonCodec::new(),
        })
    }

    pub fn connect_str(addr: &str) -> Result<Self, CtlError> {
        let parsed = parse_loopback_socket_addr(addr)?;
        Self::connect(parsed)
    }

    #[must_use]
    pub const fn with_codec(mut self, codec: NdjsonCodec) -> Self {
        self.codec = codec;
        self
    }

    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    #[must_use]
    pub const fn codec(&self) -> NdjsonCodec {
        self.codec
    }

    pub fn send_request(&mut self, request: &CtlRequest) -> Result<CtlResponse, CtlError> {
        let encoded = self.codec.encode_request(request)?;
        self.send_raw_line(&encoded)
    }

    pub fn send_command(
        &mut self,
        id: impl Into<CtlRequestId>,
        command: &CtlCommand,
    ) -> Result<CtlResponse, CtlError> {
        let request = CtlRequest::from_command(id, command)?;
        self.send_request(&request)
    }

    pub fn send_raw_line(&mut self, line: &str) -> Result<CtlResponse, CtlError> {
        self.codec.write_line_frame(&mut self.writer, line)?;
        let Some(reply_line) = self.codec.read_line_frame(&mut self.reader)? else {
            return Err(CtlError::new(
                CtlErrorCode::TransportClosed,
                "loopback live_ctl server closed connection before responding",
            ));
        };
        self.codec.decode_response_line(&reply_line)
    }
}

fn ensure_loopback_addr(addr: SocketAddr) -> Result<(), CtlError> {
    if !addr.ip().is_loopback() {
        return Err(CtlError::new(
            CtlErrorCode::InvalidRequest,
            format!("live_ctl transport only permits loopback addresses, rejected `{addr}`"),
        ));
    }
    Ok(())
}

fn parse_loopback_socket_addr(raw: &str) -> Result<SocketAddr, CtlError> {
    let trimmed = raw.trim();
    if let Some(port_str) = trimmed.strip_prefix("localhost:") {
        let port = port_str.parse::<u16>().map_err(|_| {
            CtlError::new(
                CtlErrorCode::InvalidRequest,
                format!("invalid loopback port in `{trimmed}`"),
            )
        })?;
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    let addr = trimmed.parse::<SocketAddr>().map_err(|_| {
        CtlError::new(
            CtlErrorCode::InvalidRequest,
            format!("invalid loopback socket address `{trimmed}`"),
        )
    })?;
    ensure_loopback_addr(addr)?;
    Ok(addr)
}
