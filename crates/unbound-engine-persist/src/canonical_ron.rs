use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, compute_content_digest, encode_hex};
use crate::error::{PersistError, PersistResult};

pub const CANONICAL_RON_INDENT: &str = "    ";

pub const CANONICAL_RON_NEWLINE: &str = "\n";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalRonDocument {
    pub text: String,
    pub digest: [u8; 32],
    pub digest_hex: String,
}

impl CanonicalRonDocument {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.text.as_bytes()
    }
}

#[must_use]
pub fn canonical_pretty_config() -> ron::ser::PrettyConfig {
    ron::ser::PrettyConfig::default()
        .new_line(String::from(CANONICAL_RON_NEWLINE))
        .indentor(String::from(CANONICAL_RON_INDENT))
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .struct_names(false)
}

pub fn to_canonical_ron_string<T: Serialize>(value: &T) -> PersistResult<String> {
    let text = ron::ser::to_string_pretty(value, canonical_pretty_config())
        .map_err(|err| PersistError::RonEncode(err.to_string()))?;
    validate_ron_text_safety(&text, "canonical RON encode", usize::MAX)?;
    Ok(text)
}

pub fn to_canonical_ron<T: Serialize>(value: &T) -> PersistResult<CanonicalRonDocument> {
    let text = to_canonical_ron_string(value)?;
    let digest = compute_content_digest(text.as_bytes());
    let digest_hex = encode_hex(&digest);
    Ok(CanonicalRonDocument {
        text,
        digest,
        digest_hex,
    })
}

pub fn parse_ron_strict_bytes<T: DeserializeOwned>(
    bytes: &[u8],
    context: &str,
) -> PersistResult<T> {
    parse_ron_strict_bytes_with_depth(bytes, context, DEFAULT_MAX_NESTING_DEPTH)
}

pub fn parse_ron_strict_bytes_with_depth<T: DeserializeOwned>(
    bytes: &[u8],
    context: &str,
    max_depth: usize,
) -> PersistResult<T> {
    let text = std::str::from_utf8(bytes).map_err(|err| PersistError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_ron_strict_with_depth(text, context, max_depth)
}

pub fn parse_ron_strict_with_depth<T: DeserializeOwned>(
    input: &str,
    context: &str,
    max_depth: usize,
) -> PersistResult<T> {
    validate_ron_text_safety(input, context, max_depth)?;
    ron::Options::default()
        .from_str(input)
        .map_err(|source| PersistError::RonDecode {
            context: context.to_owned(),
            source: Box::new(source),
        })
}

pub fn canonicalize_ron_typed<T>(input: &str, context: &str) -> PersistResult<CanonicalRonDocument>
where
    T: Serialize + DeserializeOwned,
{
    let parsed: T = parse_ron_strict_with_depth(input, context, DEFAULT_MAX_NESTING_DEPTH)?;
    to_canonical_ron(&parsed)
}

pub fn verify_ron_roundtrip_stability<T>(
    value: &T,
    context: &str,
) -> PersistResult<CanonicalRonDocument>
where
    T: Serialize + DeserializeOwned + PartialEq,
{
    let first = to_canonical_ron(value)?;
    let decoded_once: T = parse_ron_strict_bytes(first.as_bytes(), context)?;
    let second = to_canonical_ron(&decoded_once)?;

    if first.text != second.text || first.digest != second.digest {
        return Err(PersistError::NonCanonicalOutput {
            context: context.to_owned(),
            first_digest: first.digest_hex,
            second_digest: second.digest_hex,
        });
    }

    let decoded_twice: T = parse_ron_strict_bytes(second.as_bytes(), context)?;
    if decoded_once != *value || decoded_twice != *value {
        return Err(PersistError::NonCanonicalOutput {
            context: context.to_owned(),
            first_digest: first.digest_hex,
            second_digest: second.digest_hex,
        });
    }

    Ok(first)
}

pub(crate) fn validate_ron_bytes_safety(
    bytes: &[u8],
    context: &str,
    max_depth: usize,
) -> PersistResult<()> {
    let text = std::str::from_utf8(bytes).map_err(|err| PersistError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    validate_ron_text_safety(text, context, max_depth)
}

pub(crate) fn validate_ron_text_safety(
    text: &str,
    context: &str,
    max_depth: usize,
) -> PersistResult<()> {
    let raw = text.as_bytes();
    let mut i = 0_usize;
    let mut line = 1_usize;
    let mut col = 1_usize;
    let mut depth = 0_usize;
    let mut current_field: Option<&str> = None;
    let mut field_stack = RonFieldStack::new();

    while i < raw.len() {
        let b = raw[i];

        if b == b'/' && i + 1 < raw.len() {
            if raw[i + 1] == b'/' {
                i += 2;
                col += 2;
                while i < raw.len() && raw[i] != b'\n' {
                    i += 1;
                    col += 1;
                }
                continue;
            }
            if raw[i + 1] == b'*' {
                i += 2;
                col += 2;
                let mut comment_depth = 1_usize;
                while i < raw.len() && comment_depth > 0 {
                    if i + 1 < raw.len() && raw[i] == b'/' && raw[i + 1] == b'*' {
                        comment_depth += 1;
                        i += 2;
                        col += 2;
                    } else if i + 1 < raw.len() && raw[i] == b'*' && raw[i + 1] == b'/' {
                        comment_depth -= 1;
                        i += 2;
                        col += 2;
                    } else {
                        advance_byte(raw[i], &mut i, &mut line, &mut col);
                    }
                }
                continue;
            }
        }

        if b == b'"' {
            advance_byte(b, &mut i, &mut line, &mut col);
            while i < raw.len() {
                if raw[i] == b'\\' {
                    advance_byte(raw[i], &mut i, &mut line, &mut col);
                    if i < raw.len() {
                        advance_byte(raw[i], &mut i, &mut line, &mut col);
                    }
                } else if raw[i] == b'"' {
                    advance_byte(raw[i], &mut i, &mut line, &mut col);
                    break;
                } else {
                    advance_byte(raw[i], &mut i, &mut line, &mut col);
                }
            }
            continue;
        }

        if b == b'r' {
            let mut j = i + 1;
            let mut hashes = 0_usize;
            while j < raw.len() && raw[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < raw.len() && raw[j] == b'"' {
                let consumed = (j + 1).saturating_sub(i);
                i = j + 1;
                col += consumed;
                while i < raw.len() {
                    if raw[i] == b'"' {
                        let mut matched = 0_usize;
                        while matched < hashes && i + 1 + matched < raw.len() {
                            if raw[i + 1 + matched] == b'#' {
                                matched += 1;
                            } else {
                                break;
                            }
                        }
                        if matched == hashes {
                            i += 1 + hashes;
                            col += 1 + hashes;
                            break;
                        }
                    }
                    advance_byte(raw[i], &mut i, &mut line, &mut col);
                }
                continue;
            }
        }

        if b == b'\'' {
            advance_byte(b, &mut i, &mut line, &mut col);
            while i < raw.len() {
                if raw[i] == b'\\' {
                    advance_byte(raw[i], &mut i, &mut line, &mut col);
                    if i < raw.len() {
                        advance_byte(raw[i], &mut i, &mut line, &mut col);
                    }
                } else if raw[i] == b'\'' {
                    advance_byte(raw[i], &mut i, &mut line, &mut col);
                    break;
                } else {
                    advance_byte(raw[i], &mut i, &mut line, &mut col);
                }
            }
            continue;
        }

        if (b == b'+' || b == b'-') && i + 1 < raw.len() && raw[i + 1].is_ascii_alphabetic() {
            let token_line = line;
            let token_col = col;
            let start = i;
            i += 1;
            col += 1;
            while i < raw.len() && (raw[i].is_ascii_alphanumeric() || raw[i] == b'_') {
                i += 1;
                col += 1;
            }
            let literal = &text[start..i];
            let unsigned_part = &literal[1..];
            if is_non_finite_keyword(unsigned_part) {
                return Err(PersistError::NonFiniteFloat {
                    context: context.to_owned(),
                    field: current_field
                        .or_else(|| field_stack.last_some())
                        .map(ToOwned::to_owned),
                    literal: literal.to_owned(),
                    line: token_line,
                    col: token_col,
                });
            }
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let token_line = line;
            let token_col = col;
            let start = i;
            while i < raw.len() && (raw[i].is_ascii_alphanumeric() || raw[i] == b'_') {
                i += 1;
                col += 1;
            }
            let ident = &text[start..i];

            let mut lookahead = i;
            while lookahead < raw.len() && raw[lookahead].is_ascii_whitespace() {
                lookahead += 1;
            }
            if lookahead < raw.len() && raw[lookahead] == b':' {
                current_field = Some(ident);
            } else if is_non_finite_keyword(ident) {
                return Err(PersistError::NonFiniteFloat {
                    context: context.to_owned(),
                    field: current_field
                        .or_else(|| field_stack.last_some())
                        .map(ToOwned::to_owned),
                    literal: ident.to_owned(),
                    line: token_line,
                    col: token_col,
                });
            }
            continue;
        }

        if b.is_ascii_digit() {
            while i < raw.len()
                && (raw[i].is_ascii_alphanumeric() || raw[i] == b'_' || raw[i] == b'.')
            {
                i += 1;
                col += 1;
            }
            continue;
        }

        match b {
            b'(' | b'[' | b'{' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(PersistError::NestingDepthExceeded { depth, max_depth });
                }
                field_stack.push(current_field.take());
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                let _ = field_stack.pop();
                current_field = None;
            }
            b',' => {
                current_field = None;
            }
            _ => {}
        }

        advance_byte(b, &mut i, &mut line, &mut col);
    }

    Ok(())
}

const INLINE_FIELD_STACK_CAP: usize = 32;

struct RonFieldStack<'a> {
    inline: [Option<&'a str>; INLINE_FIELD_STACK_CAP],
    inline_len: usize,
    overflow: Vec<Option<&'a str>>,
}

impl<'a> RonFieldStack<'a> {
    const fn new() -> Self {
        Self {
            inline: [None; INLINE_FIELD_STACK_CAP],
            inline_len: 0,
            overflow: Vec::new(),
        }
    }

    fn push(&mut self, value: Option<&'a str>) {
        if self.inline_len < INLINE_FIELD_STACK_CAP {
            self.inline[self.inline_len] = value;
            self.inline_len += 1;
        } else {
            self.overflow.push(value);
        }
    }

    fn pop(&mut self) -> Option<Option<&'a str>> {
        if !self.overflow.is_empty() {
            self.overflow.pop()
        } else if self.inline_len > 0 {
            self.inline_len -= 1;
            Some(self.inline[self.inline_len])
        } else {
            None
        }
    }

    fn last_some(&self) -> Option<&'a str> {
        if let Some(found) = self.overflow.iter().rev().flatten().copied().next() {
            return Some(found);
        }
        self.inline[..self.inline_len]
            .iter()
            .rev()
            .flatten()
            .copied()
            .next()
    }
}

fn advance_byte(byte: u8, i: &mut usize, line: &mut usize, col: &mut usize) {
    *i += 1;
    if byte == b'\n' {
        *line += 1;
        *col = 1;
    } else {
        *col += 1;
    }
}

fn is_non_finite_keyword(token: &str) -> bool {
    token.eq_ignore_ascii_case("nan")
        || token.eq_ignore_ascii_case("inf")
        || token.eq_ignore_ascii_case("infinity")
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde::{Deserialize, Serialize};

    use super::{
        canonicalize_ron_typed, parse_ron_strict_bytes, to_canonical_ron,
        verify_ron_roundtrip_stability,
    };
    use crate::error::PersistError;

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SceneNode {
        name: String,
        position: (f32, f32, f32),
        tags: BTreeSet<String>,
        props: BTreeMap<String, i32>,
    }

    #[test]
    fn canonical_ron_normalizes_whitespace_crlf_and_key_order() {
        let messy_a = "// scene comment\r\n(\r\n  name: \"root\",\r\n  position: (1.0, 2.5, -3.0),\r\n  tags: [\"zeta\", \"alpha\"],\r\n  props: { \"z\": 2, \"a\": 1 },\r\n)";
        let messy_b = "(name:\"root\",position:(1.0,2.5,-3.0),tags:[\"alpha\",\"zeta\"],props:{\"a\":1,\"z\":2})";

        let Ok(doc_a) = canonicalize_ron_typed::<SceneNode>(messy_a, "scene_a.scene.ron") else {
            panic!("canonicalize_ron_typed A failed");
        };
        let Ok(doc_b) = canonicalize_ron_typed::<SceneNode>(messy_b, "scene_b.scene.ron") else {
            panic!("canonicalize_ron_typed B failed");
        };

        assert_eq!(doc_a.text, doc_b.text);
        assert_eq!(doc_a.digest, doc_b.digest);
        assert_eq!(doc_a.digest_hex, doc_b.digest_hex);
        assert!(!doc_a.text.contains("\r\n"));

        let Ok(parsed): Result<SceneNode, _> =
            parse_ron_strict_bytes(doc_a.as_bytes(), "roundtrip.scene.ron")
        else {
            panic!("roundtrip parse failed");
        };
        assert!(verify_ron_roundtrip_stability(&parsed, "roundtrip.scene.ron").is_ok());
    }

    #[test]
    fn non_finite_float_detection_reports_field_and_ignores_strings_and_idents() {
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct SafeNames {
            info: String,
            nanosecond: u64,
            ratio: f32,
        }

        let valid = r#"// NaN -inf in comment
        (
            info: "NaN infinity -inf",
            nanosecond: 100,
            ratio: 1.5,
        )"#;
        let Ok(parsed) = parse_ron_strict_bytes::<SafeNames>(valid.as_bytes(), "safe.ron") else {
            panic!("valid RON with safe names failed to parse");
        };
        assert_eq!(parsed.info, "NaN infinity -inf");
        assert_eq!(parsed.nanosecond, 100);
        assert!((parsed.ratio - 1.5).abs() < f32::EPSILON);

        let with_nan = "(info: \"ok\", nanosecond: 1, ratio: NaN)";
        let err = parse_ron_strict_bytes::<SafeNames>(with_nan.as_bytes(), "bad_nan.ron");
        assert!(matches!(
            err,
            Err(PersistError::NonFiniteFloat {
                ref field,
                ref literal,
                line: 1,
                ..
            }) if field.as_deref() == Some("ratio") && literal == "NaN"
        ));

        let with_neg_inf = "(info: \"ok\", nanosecond: 1, ratio: -inf)";
        let err = parse_ron_strict_bytes::<SafeNames>(with_neg_inf.as_bytes(), "bad_inf.ron");
        assert!(matches!(
            err,
            Err(PersistError::NonFiniteFloat {
                ref field,
                ref literal,
                ..
            }) if field.as_deref() == Some("ratio") && literal == "-inf"
        ));

        let bad_node = SceneNode {
            name: String::from("bad"),
            position: (0.0, f32::INFINITY, 0.0),
            tags: BTreeSet::new(),
            props: BTreeMap::new(),
        };
        assert!(matches!(
            to_canonical_ron(&bad_node),
            Err(PersistError::NonFiniteFloat { .. })
        ));
    }
}
