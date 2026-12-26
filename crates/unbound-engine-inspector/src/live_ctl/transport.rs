use std::collections::VecDeque;
use std::io::{BufRead, Write};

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
