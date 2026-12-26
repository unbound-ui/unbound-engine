use std::collections::VecDeque;
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use unbound_engine_core::EngineApp;

use crate::live_ctl::codec::NdjsonCodec;
use crate::live_ctl::dispatcher::LiveCtlDispatcher;
use crate::live_ctl::protocol::{
    CtlCommand, CtlError, CtlErrorCode, CtlRequest, CtlRequestId, CtlResponse,
};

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
    while let Some(line) = codec.read_line_frame(reader)? {
        if line.trim().is_empty() {
            continue;
        }
        let response = dispatcher.dispatch_ndjson_line(app, &line, codec);
        let encoded = codec.encode_response(&response)?;
        codec.write_line_frame(writer, &encoded)?;
        processed = processed.saturating_add(1);
    }
    Ok(processed)
}

pub const DEFAULT_LOOPBACK_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_LOOPBACK_CONNECTIONS_PER_PUMP: usize = 16;

fn validate_loopback_addr(addr: SocketAddr) -> Result<(), CtlError> {
    if !addr.ip().is_loopback() {
        return Err(CtlError::new(
            CtlErrorCode::InvalidParams,
            format!("loopback ctl transport only accepts loopback addresses, got `{addr}`"),
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub struct LoopbackCtlServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    codec: NdjsonCodec,
    io_timeout: Option<Duration>,
}

impl LoopbackCtlServer {
    pub fn bind_ephemeral() -> Result<Self, CtlError> {
        Self::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    }

    pub fn bind(addr: SocketAddr) -> Result<Self, CtlError> {
        validate_loopback_addr(addr)?;
        let listener = TcpListener::bind(addr).map_err(|err| {
            CtlError::new(
                CtlErrorCode::TransportClosed,
                format!("failed to bind loopback ctl listener on `{addr}`: {err}"),
            )
        })?;
        let local_addr = listener.local_addr().map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to read loopback ctl listener local_addr: {err}"),
            )
        })?;
        Ok(Self {
            listener,
            local_addr,
            codec: NdjsonCodec::new(),
            io_timeout: Some(DEFAULT_LOOPBACK_IO_TIMEOUT),
        })
    }

    #[must_use]
    pub const fn with_codec(mut self, codec: NdjsonCodec) -> Self {
        self.codec = codec;
        self
    }

    #[must_use]
    pub const fn with_io_timeout(mut self, io_timeout: Option<Duration>) -> Self {
        self.io_timeout = io_timeout;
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
    pub const fn io_timeout(&self) -> Option<Duration> {
        self.io_timeout
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), CtlError> {
        self.listener.set_nonblocking(nonblocking).map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to set loopback ctl listener nonblocking={nonblocking}: {err}"),
            )
        })
    }

    pub fn accept_and_serve_one(
        &self,
        dispatcher: &mut LiveCtlDispatcher,
        app: &mut EngineApp,
    ) -> Result<usize, CtlError> {
        match self.listener.accept() {
            Ok((stream, _peer)) => self.serve_stream(stream, dispatcher, app),
            Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(0),
            Err(err) => Err(CtlError::new(
                CtlErrorCode::TransportClosed,
                format!(
                    "failed to accept loopback ctl connection on `{}`: {err}",
                    self.local_addr
                ),
            )),
        }
    }

    pub fn try_pump_once(
        &self,
        dispatcher: &mut LiveCtlDispatcher,
        app: &mut EngineApp,
    ) -> Result<usize, CtlError> {
        self.set_nonblocking(true)?;
        let mut total_processed = 0_usize;
        for _ in 0..MAX_LOOPBACK_CONNECTIONS_PER_PUMP {
            match self.listener.accept() {
                Ok((stream, _peer)) => {
                    let count = self.serve_stream(stream, dispatcher, app)?;
                    total_processed = total_processed.saturating_add(count);
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) => {
                    return Err(CtlError::new(
                        CtlErrorCode::TransportClosed,
                        format!(
                            "failed to poll loopback ctl connection on `{}`: {err}",
                            self.local_addr
                        ),
                    ));
                }
            }
        }
        Ok(total_processed)
    }

    fn serve_stream(
        &self,
        stream: TcpStream,
        dispatcher: &mut LiveCtlDispatcher,
        app: &mut EngineApp,
    ) -> Result<usize, CtlError> {
        stream.set_nonblocking(false).map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to configure blocking mode on loopback ctl stream: {err}"),
            )
        })?;
        let _ = stream.set_nodelay(true);
        stream.set_read_timeout(self.io_timeout).map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to set read timeout on loopback ctl stream: {err}"),
            )
        })?;
        stream.set_write_timeout(self.io_timeout).map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to set write timeout on loopback ctl stream: {err}"),
            )
        })?;
        let write_stream = stream.try_clone().map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to clone loopback ctl stream: {err}"),
            )
        })?;
        let mut reader = BufReader::new(stream);
        let mut writer = BufWriter::new(write_stream);
        serve_ndjson_stream(dispatcher, app, &mut reader, &mut writer, &self.codec)
    }
}

#[derive(Debug)]
pub struct LoopbackCtlClient {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
    peer_addr: SocketAddr,
    codec: NdjsonCodec,
}

impl LoopbackCtlClient {
    pub fn connect(addr: SocketAddr) -> Result<Self, CtlError> {
        Self::connect_with_timeout(addr, DEFAULT_LOOPBACK_IO_TIMEOUT)
    }

    pub fn connect_with_timeout(addr: SocketAddr, timeout: Duration) -> Result<Self, CtlError> {
        validate_loopback_addr(addr)?;
        let stream = TcpStream::connect_timeout(&addr, timeout).map_err(|err| {
            CtlError::new(
                CtlErrorCode::TransportClosed,
                format!("failed to connect to loopback ctl server at `{addr}`: {err}"),
            )
        })?;
        let _ = stream.set_nodelay(true);
        stream.set_read_timeout(Some(timeout)).map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to set client read timeout for `{addr}`: {err}"),
            )
        })?;
        stream.set_write_timeout(Some(timeout)).map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to set client write timeout for `{addr}`: {err}"),
            )
        })?;
        let write_stream = stream.try_clone().map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to clone loopback ctl client stream: {err}"),
            )
        })?;
        Ok(Self {
            reader: BufReader::new(stream),
            writer: BufWriter::new(write_stream),
            peer_addr: addr,
            codec: NdjsonCodec::new(),
        })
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
        let Some(response_line) = self.codec.read_line_frame(&mut self.reader)? else {
            return Err(CtlError::new(
                CtlErrorCode::TransportClosed,
                format!(
                    "loopback ctl server `{}` closed connection before sending a response",
                    self.peer_addr
                ),
            ));
        };
        self.codec.decode_response_line(&response_line)
    }

    pub fn close(self) {
        if let Ok(stream) = self.writer.into_inner() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}
