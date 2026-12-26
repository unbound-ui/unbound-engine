use std::collections::BTreeMap;
use std::fmt::Write as _;

pub const MAX_JSON_PARSE_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    I64(i64),
    U64(u64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub(crate) fn string(value: impl Into<String>) -> Self {
        Self::String(value.into())
    }

    pub(crate) fn usize(value: usize) -> Self {
        Self::U64(value as u64)
    }

    pub(crate) fn object<I, K>(entries: I) -> Self
    where
        I: IntoIterator<Item = (K, JsonValue)>,
        K: Into<String>,
    {
        let mut map = BTreeMap::new();
        for (key, value) in entries {
            map.insert(key.into(), value);
        }
        Self::Object(map)
    }

    pub(crate) fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        write_pretty(self, 0, &mut out);
        out
    }
}

fn write_pretty(value: &JsonValue, indent: usize, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::I64(num) => {
            let _ = write!(out, "{num}");
        }
        JsonValue::U64(num) => {
            let _ = write!(out, "{num}");
        }
        JsonValue::String(text) => write_escaped_string(text, out),
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            let child_indent = indent + 2;
            for (idx, item) in items.iter().enumerate() {
                push_indent(child_indent, out);
                write_pretty(item, child_indent, out);
                if idx + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(indent, out);
            out.push(']');
        }
        JsonValue::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            let child_indent = indent + 2;
            let len = map.len();
            for (idx, (key, val)) in map.iter().enumerate() {
                push_indent(child_indent, out);
                write_escaped_string(key, out);
                out.push_str(": ");
                write_pretty(val, child_indent, out);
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

fn write_escaped_string(text: &str, out: &mut String) {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedJson {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<ParsedJson>),
    Object(BTreeMap<String, ParsedJson>),
}

impl ParsedJson {
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut parser = Parser {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        };
        let value = parser.parse_value()?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!("trailing bytes at offset {}", parser.pos));
        }
        Ok(value)
    }

    pub fn as_object(&self) -> Result<&BTreeMap<String, Self>, String> {
        match self {
            Self::Object(map) => Ok(map),
            _ => Err(String::from("expected JSON object")),
        }
    }

    pub fn as_array(&self) -> Result<&[Self], String> {
        match self {
            Self::Array(items) => Ok(items.as_slice()),
            _ => Err(String::from("expected JSON array")),
        }
    }

    pub fn as_str(&self) -> Result<&str, String> {
        match self {
            Self::String(text) => Ok(text.as_str()),
            _ => Err(String::from("expected JSON string")),
        }
    }

    pub fn as_bool(&self) -> Result<bool, String> {
        match self {
            Self::Bool(flag) => Ok(*flag),
            _ => Err(String::from("expected JSON boolean")),
        }
    }

    pub fn as_u64(&self) -> Result<u64, String> {
        match self {
            Self::Number(raw) => raw
                .parse::<u64>()
                .map_err(|_| format!("invalid unsigned integer `{raw}`")),
            _ => Err(String::from("expected JSON unsigned integer")),
        }
    }

    pub fn as_i64(&self) -> Result<i64, String> {
        match self {
            Self::Number(raw) => raw
                .parse::<i64>()
                .map_err(|_| format!("invalid signed integer `{raw}`")),
            _ => Err(String::from("expected JSON signed integer")),
        }
    }

    pub fn as_number_str(&self) -> Result<&str, String> {
        match self {
            Self::Number(raw) => Ok(raw.as_str()),
            _ => Err(String::from("expected JSON number")),
        }
    }

    #[must_use]
    pub fn to_compact_string(&self) -> String {
        let mut out = String::new();
        write_parsed_compact(self, &mut out);
        out
    }

    #[must_use]
    pub fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        write_parsed_pretty(self, 0, &mut out);
        out
    }
}

fn write_parsed_compact(value: &ParsedJson, out: &mut String) {
    match value {
        ParsedJson::Null => out.push_str("null"),
        ParsedJson::Bool(true) => out.push_str("true"),
        ParsedJson::Bool(false) => out.push_str("false"),
        ParsedJson::Number(raw) => out.push_str(raw),
        ParsedJson::String(text) => write_escaped_string(text, out),
        ParsedJson::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_parsed_compact(item, out);
            }
            out.push(']');
        }
        ParsedJson::Object(map) => {
            out.push('{');
            for (idx, (key, val)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_escaped_string(key, out);
                out.push(':');
                write_parsed_compact(val, out);
            }
            out.push('}');
        }
    }
}

fn write_parsed_pretty(value: &ParsedJson, indent: usize, out: &mut String) {
    match value {
        ParsedJson::Null => out.push_str("null"),
        ParsedJson::Bool(true) => out.push_str("true"),
        ParsedJson::Bool(false) => out.push_str("false"),
        ParsedJson::Number(raw) => out.push_str(raw),
        ParsedJson::String(text) => write_escaped_string(text, out),
        ParsedJson::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            let child_indent = indent + 2;
            for (idx, item) in items.iter().enumerate() {
                push_indent(child_indent, out);
                write_parsed_pretty(item, child_indent, out);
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
                write_escaped_string(key, out);
                out.push_str(": ");
                write_parsed_pretty(val, child_indent, out);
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

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl Parser<'_> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<ParsedJson, String> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected EOF in JSON"));
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(ParsedJson::String),
            b't' => self.expect_literal(b"true", ParsedJson::Bool(true)),
            b'f' => self.expect_literal(b"false", ParsedJson::Bool(false)),
            b'n' => self.expect_literal(b"null", ParsedJson::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            )),
        }
    }

    fn expect_literal(&mut self, literal: &[u8], value: ParsedJson) -> Result<ParsedJson, String> {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(format!("invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<ParsedJson, String> {
        if self.depth >= MAX_JSON_PARSE_DEPTH {
            return Err(format!(
                "JSON nesting depth exceeded maximum {MAX_JSON_PARSE_DEPTH}"
            ));
        }
        self.depth += 1;
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ParsedJson::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at offset {}", self.pos));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate JSON key `{key}`"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ParsedJson::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<ParsedJson, String> {
        if self.depth >= MAX_JSON_PARSE_DEPTH {
            return Err(format!(
                "JSON nesting depth exceeded maximum {MAX_JSON_PARSE_DEPTH}"
            ));
        }
        self.depth += 1;
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ParsedJson::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ParsedJson::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(String::from("unterminated JSON escape sequence"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(String::from("truncated unicode escape"));
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| String::from("invalid utf-8 in unicode escape"))?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("invalid hex escape `{hex}`"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("invalid unicode scalar 0x{code:04x}"))?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    other => return Err(format!("invalid escape 0x{other:02x}")),
                }
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| String::from("invalid utf-8 in JSON string"))?;
                let Some(ch) = rest.chars().next() else {
                    return Err(String::from("unexpected EOF in JSON string"));
                };
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(String::from("unterminated JSON string"))
    }

    fn parse_number(&mut self) -> Result<ParsedJson, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut has_digit = false;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                has_digit = true;
                self.pos += 1;
            } else if matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if !has_digit {
            return Err(format!("invalid JSON number at offset {start}"));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid utf-8 in JSON number"))?;
        Ok(ParsedJson::Number(raw.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::{JsonValue, MAX_JSON_PARSE_DEPTH, ParsedJson};

    #[test]
    fn roundtrip_serialized_json_object_and_rejects_malformed_inputs() {
        let serialized = JsonValue::object([
            ("flag", JsonValue::Bool(true)),
            (
                "items",
                JsonValue::Array(vec![JsonValue::U64(1), JsonValue::I64(-7)]),
            ),
            ("none", JsonValue::Null),
            ("text", JsonValue::string("hello\n\"world\"")),
        ])
        .to_pretty_string();

        let parsed = ParsedJson::parse(&serialized).expect("valid serialized JSON");
        let obj = parsed.as_object().expect("root object");
        assert!(obj.get("flag").expect("flag").as_bool().expect("bool"));
        assert_eq!(obj.get("none").expect("none"), &ParsedJson::Null);
        assert_eq!(
            obj.get("text").expect("text").as_str().expect("str"),
            "hello\n\"world\""
        );
        let items = obj.get("items").expect("items").as_array().expect("array");
        assert_eq!(items[0].as_u64().expect("u64"), 1);
        assert_eq!(items[1].as_i64().expect("i64"), -7);

        assert!(ParsedJson::parse("{\"a\": 1, \"a\": 2}").is_err());
        assert!(ParsedJson::parse("{\"a\": 1} trailing").is_err());
        assert!(ParsedJson::parse("").is_err());

        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_PARSE_DEPTH + 1),
            "]".repeat(MAX_JSON_PARSE_DEPTH + 1)
        );
        assert!(ParsedJson::parse(&deep).is_err());
    }
}
