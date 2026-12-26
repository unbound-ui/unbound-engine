use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParsedJson {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<ParsedJson>),
    Object(BTreeMap<String, ParsedJson>),
}

impl ParsedJson {
    pub(crate) fn parse(input: &str) -> Result<Self, String> {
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

    pub(crate) fn as_object(&self) -> Result<&BTreeMap<String, Self>, String> {
        match self {
            Self::Object(map) => Ok(map),
            _ => Err(String::from("expected JSON object")),
        }
    }

    pub(crate) fn as_str(&self) -> Result<&str, String> {
        match self {
            Self::String(text) => Ok(text.as_str()),
            _ => Err(String::from("expected JSON string")),
        }
    }

    pub(crate) fn as_bool(&self) -> Result<bool, String> {
        match self {
            Self::Bool(flag) => Ok(*flag),
            _ => Err(String::from("expected JSON boolean")),
        }
    }

    pub(crate) fn as_u64(&self) -> Result<u64, String> {
        match self {
            Self::Number(raw) => raw
                .parse::<u64>()
                .map_err(|_| format!("invalid unsigned integer `{raw}`")),
            _ => Err(String::from("expected JSON unsigned integer")),
        }
    }
}

const MAX_JSON_DEPTH: usize = 32;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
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
        if self.depth >= MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting depth exceeded"));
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
        if self.depth >= MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting depth exceeded"));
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
