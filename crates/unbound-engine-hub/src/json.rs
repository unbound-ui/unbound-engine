//! Deterministic, zero-dependency JSON serialization helpers for CLI output.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Minimal JSON value tree with lexicographically sorted object keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Signed integer value.
    I64(i64),
    /// Unsigned integer value.
    U64(u64),
    /// UTF-8 string value.
    String(String),
    /// Ordered JSON array.
    Array(Vec<JsonValue>),
    /// Deterministically key-sorted JSON object.
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Constructs a JSON string value.
    pub(crate) fn string(value: impl Into<String>) -> Self {
        Self::String(value.into())
    }

    /// Constructs a JSON unsigned integer value from `usize`.
    pub(crate) fn usize(value: usize) -> Self {
        Self::U64(value as u64)
    }

    /// Constructs a JSON object from an iterator of key-value pairs.
    /// Keys are stored in a `BTreeMap` for deterministic ordering.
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

    /// Renders this value as deterministic, pretty-printed RFC 8259 JSON.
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
