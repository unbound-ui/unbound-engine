use std::io::{BufRead, Read, Write};

use serde::Serialize;

use crate::live_ctl::protocol::{
    CtlError, CtlErrorCode, CtlRequest, CtlRequestId, CtlResponse, LIVE_CTL_JSONRPC_VERSION,
    LIVE_CTL_PROTOCOL_VERSION,
};

pub const DEFAULT_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NdjsonCodec {
    max_frame_bytes: usize,
}

impl Default for NdjsonCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl NdjsonCodec {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        }
    }

    #[must_use]
    pub const fn with_max_frame_bytes(max_frame_bytes: usize) -> Self {
        let clamped = if max_frame_bytes == 0 {
            1
        } else {
            max_frame_bytes
        };
        Self {
            max_frame_bytes: clamped,
        }
    }

    #[must_use]
    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    pub fn encode_request(&self, request: &CtlRequest) -> Result<String, CtlError> {
        let mut buf = Vec::new();
        self.encode_request_into(request, &mut buf)?;
        String::from_utf8(buf).map_err(|err| {
            CtlError::new(
                CtlErrorCode::ParseError,
                format!("encoded ctl request is not valid UTF-8: {err}"),
            )
        })
    }

    pub fn encode_request_into(
        &self,
        request: &CtlRequest,
        out: &mut Vec<u8>,
    ) -> Result<(), CtlError> {
        out.clear();
        if let Err(err) = serde_json::to_writer(&mut *out, request) {
            out.clear();
            return Err(CtlError::new(
                CtlErrorCode::ParseError,
                format!("failed to encode ctl request as JSON: {err}"),
            ));
        }
        if let Err(err) = self.check_frame_size(out.len()) {
            out.clear();
            return Err(err);
        }
        out.push(b'\n');
        Ok(())
    }

    pub fn encode_response(&self, response: &CtlResponse) -> Result<String, CtlError> {
        let mut buf = Vec::new();
        self.encode_response_into(response, &mut buf)?;
        String::from_utf8(buf).map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("encoded ctl response is not valid UTF-8: {err}"),
            )
        })
    }

    pub fn encode_response_into(
        &self,
        response: &CtlResponse,
        out: &mut Vec<u8>,
    ) -> Result<(), CtlError> {
        out.clear();
        if let Err(err) = serde_json::to_writer(&mut *out, response) {
            out.clear();
            return Err(CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to encode ctl response as JSON: {err}"),
            ));
        }
        if let Err(err) = self.check_frame_size(out.len()) {
            out.clear();
            return Err(err);
        }
        out.push(b'\n');
        Ok(())
    }

    pub fn encode_ok_response_into<T: Serialize + ?Sized>(
        &self,
        id: &CtlRequestId,
        result: &T,
        out: &mut Vec<u8>,
    ) -> Result<(), CtlError> {
        #[derive(Serialize)]
        struct OkEnvelope<'a, U: Serialize + ?Sized> {
            jsonrpc: &'static str,
            protocol_version: u32,
            id: &'a CtlRequestId,
            result: &'a U,
        }

        out.clear();
        let envelope = OkEnvelope {
            jsonrpc: LIVE_CTL_JSONRPC_VERSION,
            protocol_version: LIVE_CTL_PROTOCOL_VERSION,
            id,
            result,
        };
        if let Err(err) = serde_json::to_writer(&mut *out, &envelope) {
            out.clear();
            return Err(CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to encode ctl ok response as JSON: {err}"),
            ));
        }
        if let Err(err) = self.check_frame_size(out.len()) {
            out.clear();
            return Err(err);
        }
        out.push(b'\n');
        Ok(())
    }

    pub fn encode_err_response_into(
        &self,
        id: &CtlRequestId,
        error: &CtlError,
        out: &mut Vec<u8>,
    ) -> Result<(), CtlError> {
        #[derive(Serialize)]
        struct ErrEnvelope<'a> {
            jsonrpc: &'static str,
            protocol_version: u32,
            id: &'a CtlRequestId,
            error: &'a CtlError,
        }

        out.clear();
        let envelope = ErrEnvelope {
            jsonrpc: LIVE_CTL_JSONRPC_VERSION,
            protocol_version: LIVE_CTL_PROTOCOL_VERSION,
            id,
            error,
        };
        if let Err(err) = serde_json::to_writer(&mut *out, &envelope) {
            out.clear();
            return Err(CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to encode ctl error response as JSON: {err}"),
            ));
        }
        if let Err(err) = self.check_frame_size(out.len()) {
            out.clear();
            return Err(err);
        }
        out.push(b'\n');
        Ok(())
    }

    pub fn decode_request_line(&self, line: &str) -> Result<CtlRequest, CtlError> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Err(CtlError::new(
                CtlErrorCode::ParseError,
                "empty NDJSON request line",
            ));
        }
        self.check_frame_size(trimmed.len())?;
        serde_json::from_str(trimmed).map_err(|err| {
            CtlError::new(
                CtlErrorCode::ParseError,
                format!("failed to decode NDJSON request line: {err}"),
            )
        })
    }

    pub fn decode_request_bytes(&self, bytes: &[u8]) -> Result<CtlRequest, CtlError> {
        let line = std::str::from_utf8(bytes).map_err(|err| {
            CtlError::new(
                CtlErrorCode::ParseError,
                format!("invalid UTF-8 in NDJSON request frame: {err}"),
            )
        })?;
        self.decode_request_line(line)
    }

    pub fn decode_response_line(&self, line: &str) -> Result<CtlResponse, CtlError> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Err(CtlError::new(
                CtlErrorCode::ParseError,
                "empty NDJSON response line",
            ));
        }
        self.check_frame_size(trimmed.len())?;
        serde_json::from_str(trimmed).map_err(|err| {
            CtlError::new(
                CtlErrorCode::ParseError,
                format!("failed to decode NDJSON response line: {err}"),
            )
        })
    }

    pub fn decode_response_bytes(&self, bytes: &[u8]) -> Result<CtlResponse, CtlError> {
        let line = std::str::from_utf8(bytes).map_err(|err| {
            CtlError::new(
                CtlErrorCode::ParseError,
                format!("invalid UTF-8 in NDJSON response frame: {err}"),
            )
        })?;
        self.decode_response_line(line)
    }

    pub fn encode_requests_stream(&self, requests: &[CtlRequest]) -> Result<String, CtlError> {
        let mut buf = Vec::new();
        self.encode_requests_stream_into(requests, &mut buf)?;
        String::from_utf8(buf).map_err(|err| {
            CtlError::new(
                CtlErrorCode::ParseError,
                format!("encoded ctl request stream is not valid UTF-8: {err}"),
            )
        })
    }

    pub fn encode_requests_stream_into(
        &self,
        requests: &[CtlRequest],
        out: &mut Vec<u8>,
    ) -> Result<(), CtlError> {
        out.clear();
        for request in requests {
            let start = out.len();
            if let Err(err) = serde_json::to_writer(&mut *out, request) {
                out.clear();
                return Err(CtlError::new(
                    CtlErrorCode::ParseError,
                    format!("failed to encode ctl request as JSON: {err}"),
                ));
            }
            let frame_len = out.len() - start;
            if let Err(err) = self.check_frame_size(frame_len) {
                out.clear();
                return Err(err);
            }
            out.push(b'\n');
        }
        Ok(())
    }

    #[must_use]
    pub fn decode_requests_stream(&self, payload: &str) -> Vec<Result<CtlRequest, CtlError>> {
        let mut results = Vec::new();
        for line in payload.lines() {
            if line.trim().is_empty() {
                continue;
            }
            results.push(self.decode_request_line(line));
        }
        results
    }

    pub fn read_line_frame<R: BufRead>(&self, reader: &mut R) -> Result<Option<String>, CtlError> {
        let mut buf = Vec::new();
        if !self.read_line_frame_into(reader, &mut buf)? {
            return Ok(None);
        }
        String::from_utf8(buf).map(Some).map_err(|err| {
            CtlError::new(
                CtlErrorCode::ParseError,
                format!("invalid UTF-8 in NDJSON frame: {err}"),
            )
        })
    }

    pub fn read_line_frame_into<R: BufRead>(
        &self,
        reader: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<bool, CtlError> {
        out.clear();
        let read_limit = (self.max_frame_bytes as u64).saturating_add(3);
        let bytes_read = reader
            .by_ref()
            .take(read_limit)
            .read_until(b'\n', out)
            .map_err(|err| {
                out.clear();
                CtlError::new(
                    CtlErrorCode::InternalError,
                    format!("failed to read NDJSON frame from stream: {err}"),
                )
            })?;
        if bytes_read == 0 {
            return Ok(false);
        }
        let ended_with_newline = out.last() == Some(&b'\n');
        while matches!(out.last(), Some(b'\n' | b'\r')) {
            let _ = out.pop();
        }
        if let Err(err) = self.check_frame_size(out.len()) {
            out.clear();
            return Err(err);
        }
        if !ended_with_newline && (bytes_read as u64) >= read_limit {
            out.clear();
            return Err(CtlError::new(
                CtlErrorCode::FrameTooLarge,
                format!(
                    "NDJSON frame size exceeds limit of {} bytes",
                    self.max_frame_bytes
                ),
            ));
        }
        if let Err(err) = std::str::from_utf8(out) {
            out.clear();
            return Err(CtlError::new(
                CtlErrorCode::ParseError,
                format!("invalid UTF-8 in NDJSON frame: {err}"),
            ));
        }
        Ok(true)
    }

    pub fn write_line_frame<W: Write>(&self, writer: &mut W, frame: &str) -> Result<(), CtlError> {
        self.write_line_frame_bytes(writer, frame.as_bytes())
    }

    pub fn write_line_frame_bytes<W: Write>(
        &self,
        writer: &mut W,
        frame: &[u8],
    ) -> Result<(), CtlError> {
        let mut end = frame.len();
        while end > 0 && matches!(frame[end - 1], b'\r' | b'\n') {
            end -= 1;
        }
        let trimmed = &frame[..end];
        self.check_frame_size(trimmed.len())?;
        writer.write_all(trimmed).map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to write NDJSON frame to stream: {err}"),
            )
        })?;
        writer.write_all(b"\n").map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to write NDJSON newline delimiter: {err}"),
            )
        })?;
        writer.flush().map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to flush NDJSON writer: {err}"),
            )
        })
    }

    fn check_frame_size(&self, byte_len: usize) -> Result<(), CtlError> {
        if byte_len > self.max_frame_bytes {
            return Err(CtlError::new(
                CtlErrorCode::FrameTooLarge,
                format!(
                    "NDJSON frame size {byte_len} exceeds limit of {} bytes",
                    self.max_frame_bytes
                ),
            ));
        }
        Ok(())
    }
}
