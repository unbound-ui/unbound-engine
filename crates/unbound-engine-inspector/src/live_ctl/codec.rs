use std::io::{BufRead, Write};

use crate::live_ctl::protocol::{CtlError, CtlErrorCode, CtlRequest, CtlResponse};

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
        let mut line = serde_json::to_string(request).map_err(|err| {
            CtlError::new(
                CtlErrorCode::ParseError,
                format!("failed to encode ctl request as JSON: {err}"),
            )
        })?;
        self.check_frame_size(line.len())?;
        line.push('\n');
        Ok(line)
    }

    pub fn encode_response(&self, response: &CtlResponse) -> Result<String, CtlError> {
        let mut line = serde_json::to_string(response).map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to encode ctl response as JSON: {err}"),
            )
        })?;
        self.check_frame_size(line.len())?;
        line.push('\n');
        Ok(line)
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

    pub fn encode_requests_stream(&self, requests: &[CtlRequest]) -> Result<String, CtlError> {
        let mut out = String::new();
        for request in requests {
            let line = self.encode_request(request)?;
            out.push_str(&line);
        }
        Ok(out)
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
        let mut line = String::new();
        let bytes_read = reader.read_line(&mut line).map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to read NDJSON frame from stream: {err}"),
            )
        })?;
        if bytes_read == 0 {
            return Ok(None);
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        self.check_frame_size(trimmed.len())?;
        Ok(Some(trimmed.to_owned()))
    }

    pub fn write_line_frame<W: Write>(&self, writer: &mut W, frame: &str) -> Result<(), CtlError> {
        let trimmed = frame.trim_end_matches(&['\r', '\n'][..]);
        self.check_frame_size(trimmed.len())?;
        writer.write_all(trimmed.as_bytes()).map_err(|err| {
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
