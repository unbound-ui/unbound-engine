//! 规范化 RON 序列化、结构安全扫描与往返字节稳定性校验。
//!
//! 本模块确保 `.scene.ron`、`.prefab.ron`、配置表与 Dev 模式存档在跨平台
//! （Linux / macOS / Windows）下产出 100% 逐字节一致的规范化 RON 文本与 `BLAKE3` 摘要，
//! 并在反序列化前以纯 CPU 无递归方式拦截非法 UTF-8、超深嵌套与非有限浮点字面量（`NaN` / `±Inf`）。

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::envelope::{
    DEFAULT_MAX_NESTING_DEPTH, compute_content_digest, compute_content_digest_hex,
};
use crate::error::{PersistError, PersistResult};

/// 规范化 RON 统一缩进（4 空格）。
pub const CANONICAL_RON_INDENT: &str = "    ";

/// 规范化 RON 统一换行符（跨平台恒定 LF，避免 Windows CRLF 漂移）。
pub const CANONICAL_RON_NEWLINE: &str = "\n";

/// 规范化 RON 文档产物，包含确定性文本及其 `BLAKE3` 摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalRonDocument {
    /// 规范化后的 RON UTF-8 文本。
    pub text: String,
    /// 32 字节 `BLAKE3` 原始摘要。
    pub digest: [u8; 32],
    /// 小写十六进制 `BLAKE3` 摘要字符串。
    pub digest_hex: String,
}

impl CanonicalRonDocument {
    /// 返回规范化 RON 文本切片。
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// 返回规范化 RON UTF-8 字节切片。
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.text.as_bytes()
    }
}

/// 构造跨平台确定性的 RON `PrettyConfig`。
///
/// 显式锁定换行符为 `\n` 与缩进为 4 空格，消除不同操作系统默认换行符差异。
#[must_use]
pub fn canonical_pretty_config() -> ron::ser::PrettyConfig {
    ron::ser::PrettyConfig::default()
        .new_line(String::from(CANONICAL_RON_NEWLINE))
        .indentor(String::from(CANONICAL_RON_INDENT))
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .struct_names(false)
}

/// 将任意可序列化值编码为跨平台规范化 RON 文本，并拒绝非有限浮点输出。
///
/// # Errors
///
/// 当 RON 序列化失败或序列化产物包含非有限浮点字面量（`NaN` / `±Inf`）时返回错误。
pub fn to_canonical_ron_string<T: Serialize>(value: &T) -> PersistResult<String> {
    let text = ron::ser::to_string_pretty(value, canonical_pretty_config())
        .map_err(|err| PersistError::RonEncode(err.to_string()))?;
    validate_ron_text_safety(&text, "canonical RON encode", usize::MAX)?;
    Ok(text)
}

/// 将任意可序列化值编码为规范化 RON 文档并计算确定性 `BLAKE3` 摘要。
///
/// # Errors
///
/// 当 RON 序列化失败或输出包含非有限浮点字面量时返回错误。
pub fn to_canonical_ron<T: Serialize>(value: &T) -> PersistResult<CanonicalRonDocument> {
    let text = to_canonical_ron_string(value)?;
    let digest = compute_content_digest(text.as_bytes());
    let digest_hex = compute_content_digest_hex(text.as_bytes());
    Ok(CanonicalRonDocument {
        text,
        digest,
        digest_hex,
    })
}

/// 从原始字节切片严格解析 RON：先校验 UTF-8、嵌套深度与非有限浮点，再执行严格反序列化。
///
/// # Errors
///
/// 返回 [`PersistError::InvalidUtf8`]、[`PersistError::NestingDepthExceeded`]、
/// [`PersistError::NonFiniteFloat`] 或 [`PersistError::RonDecode`]。
pub fn parse_ron_strict_bytes<T: DeserializeOwned>(
    bytes: &[u8],
    context: &str,
) -> PersistResult<T> {
    parse_ron_strict_bytes_with_depth(bytes, context, DEFAULT_MAX_NESTING_DEPTH)
}

/// 从原始字节切片严格解析 RON，支持自定义最大嵌套深度。
///
/// # Errors
///
/// 返回 [`PersistError::InvalidUtf8`]、[`PersistError::NestingDepthExceeded`]、
/// [`PersistError::NonFiniteFloat`] 或 [`PersistError::RonDecode`]。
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

/// 从 UTF-8 字符串严格解析 RON，附带自定义最大嵌套深度与非有限浮点保护。
///
/// # Errors
///
/// 返回 [`PersistError::NestingDepthExceeded`]、[`PersistError::NonFiniteFloat`]
/// 或 [`PersistError::RonDecode`]。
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

/// 将任意合法格式的 RON 文本（含注释、CRLF、不同缩进或键序）解析为强类型 `T` 后重新输出为规范化 RON。
///
/// # Errors
///
/// 当输入解析或规范化编码失败时返回结构化 [`PersistError`]。
pub fn canonicalize_ron_typed<T>(input: &str, context: &str) -> PersistResult<CanonicalRonDocument>
where
    T: Serialize + DeserializeOwned,
{
    let parsed: T = parse_ron_strict_with_depth(input, context, DEFAULT_MAX_NESTING_DEPTH)?;
    to_canonical_ron(&parsed)
}

/// 验证给定值在 `encode -> decode -> re-encode -> re-decode` 往返链路中的 RON 文本与 `BLAKE3` 字节稳定性。
///
/// # Errors
///
/// 若任一阶段编解码失败，或两次规范化输出文本 / `BLAKE3` 哈希 / 还原值不一致，
/// 则返回结构化 [`PersistError`]。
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

/// 无递归校验原始 RON 字节流的 UTF-8 合法性、容器嵌套深度与非有限浮点字面量。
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

/// 无递归单遍扫描 RON 文本：检查容器嵌套深度与非有限浮点字面量（`NaN` / `±Inf`）。
///
/// 严格跳过单行注释、嵌套块注释、普通字符串、原始字符串与字符字面量，
/// 并追踪最近的字段名以便在报错时精确定位行列号与字段上下文。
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
    let mut current_field: Option<String> = None;
    let mut field_stack: Vec<Option<String>> = Vec::new();

    while i < raw.len() {
        let b = raw[i];

        // 注释跳过：// 单行注释 与 /* ... */ 嵌套块注释。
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

        // 普通双引号字符串跳过。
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

        // 原始字符串 r"..." / r#"..."# 跳过。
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

        // 单引号字符字面量跳过。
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

        // 带正负号的非有限浮点字面量：+inf / -inf / +NaN / -NaN / -infinity 等。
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
                        .or_else(|| field_stack.iter().rev().flatten().next().cloned()),
                    literal: literal.to_owned(),
                    line: token_line,
                    col: token_col,
                });
            }
            continue;
        }

        // 标识符或无符号关键字（字段名 vs 非有限浮点字面量）。
        if b.is_ascii_alphabetic() || b == b'_' {
            let token_line = line;
            let token_col = col;
            let start = i;
            while i < raw.len() && (raw[i].is_ascii_alphanumeric() || raw[i] == b'_') {
                i += 1;
                col += 1;
            }
            let ident = &text[start..i];

            // 若标识符后紧跟可选空白与 `:`，则它是结构体字段名而非值。
            let mut lookahead = i;
            while lookahead < raw.len() && raw[lookahead].is_ascii_whitespace() {
                lookahead += 1;
            }
            if lookahead < raw.len() && raw[lookahead] == b':' {
                current_field = Some(ident.to_owned());
            } else if is_non_finite_keyword(ident) {
                return Err(PersistError::NonFiniteFloat {
                    context: context.to_owned(),
                    field: current_field
                        .or_else(|| field_stack.iter().rev().flatten().next().cloned()),
                    literal: ident.to_owned(),
                    line: token_line,
                    col: token_col,
                });
            }
            continue;
        }

        // 跳过数字字面量，防止科学计数法（如 `1e10`）中的字母误触发标识符逻辑。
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
