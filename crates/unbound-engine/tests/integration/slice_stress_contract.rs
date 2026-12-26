use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use unbound_engine::core::{LayeredWorldHash, hex_to_hash};

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonVal {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn parse(input: &str) -> Result<Self, String> {
        let mut p = JsonParser {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let val = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing bytes at offset {}", p.pos));
        }
        Ok(val)
    }

    fn as_object(&self) -> Result<&BTreeMap<String, Self>, String> {
        match self {
            Self::Object(map) => Ok(map),
            _ => Err(String::from("expected JSON object")),
        }
    }

    fn as_u64(&self) -> Result<u64, String> {
        match self {
            Self::Number(raw) => raw
                .parse::<u64>()
                .map_err(|_| format!("invalid u64 `{raw}`")),
            _ => Err(String::from("expected JSON unsigned integer")),
        }
    }

    fn as_bool(&self) -> Result<bool, String> {
        match self {
            Self::Bool(flag) => Ok(*flag),
            _ => Err(String::from("expected JSON boolean")),
        }
    }

    fn as_str(&self) -> Result<&str, String> {
        match self {
            Self::String(s) => Ok(s.as_str()),
            _ => Err(String::from("expected JSON string")),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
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

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected EOF"));
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonVal::String),
            b't' => self.expect_literal(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_literal(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_literal(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!("unexpected byte 0x{other:02x} at {}", self.pos)),
        }
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate key `{key}`"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at {}", self.pos));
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
                    return Err(String::from("unterminated escape"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => return Err(format!("unsupported escape 0x{other:02x}")),
                }
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| String::from("invalid utf-8"))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(String::from("unterminated string"))
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut has_digit = false;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                has_digit = true;
                self.pos += 1;
            } else {
                break;
            }
        }
        if !has_digit {
            return Err(format!("invalid number at {start}"));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid utf-8 in number"))?;
        Ok(JsonVal::Number(raw.to_owned()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedContractOutcome {
    contract_version: u64,
    seed: u64,
    survived_ticks: u64,
    total_ticks: u64,
    won: bool,
    assertion_failed: Option<String>,
    final_layered_hash: LayeredWorldHash,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    max_us: u64,
    wall_elapsed_us: u64,
}

fn parse_and_validate_contract_v1_line(stdout: &str) -> ParsedContractOutcome {
    let trimmed = stdout.trim();
    assert!(
        !trimmed.is_empty(),
        "Runner Contract v1 stdout must not be empty"
    );
    assert!(
        !trimmed.contains('\n') && !trimmed.contains('\r'),
        "Runner Contract v1 stdout must be a single JSON line, got: {trimmed}"
    );

    let root = JsonVal::parse(trimmed)
        .unwrap_or_else(|err| panic!("invalid Runner Contract v1 JSON `{trimmed}`: {err}"));
    let map = root.as_object().expect("top-level JSON object");

    let contract_version = map
        .get("contract_version")
        .expect("missing contract_version")
        .as_u64()
        .expect("contract_version u64");
    assert_eq!(contract_version, 1);

    let seed = map
        .get("seed")
        .expect("missing seed")
        .as_u64()
        .expect("seed u64");
    let survived_ticks = map
        .get("survived_ticks")
        .expect("missing survived_ticks")
        .as_u64()
        .expect("survived_ticks u64");
    let total_ticks = map
        .get("total_ticks")
        .expect("missing total_ticks")
        .as_u64()
        .expect("total_ticks u64");
    let won = map
        .get("won")
        .expect("missing won")
        .as_bool()
        .expect("won bool");
    let assertion_failed = match map
        .get("assertion_failed")
        .expect("missing assertion_failed")
    {
        JsonVal::Null => None,
        JsonVal::String(s) => Some(s.clone()),
        other => panic!("unexpected assertion_failed type: {other:?}"),
    };

    let layered_map = map
        .get("final_layered_hash")
        .expect("missing final_layered_hash")
        .as_object()
        .expect("final_layered_hash object");
    let read_layer = |key: &str| -> [u8; 32] {
        let hex = layered_map
            .get(key)
            .unwrap_or_else(|| panic!("final_layered_hash missing `{key}`"))
            .as_str()
            .unwrap_or_else(|err| panic!("final_layered_hash.{key} must be string: {err}"));
        assert_eq!(
            hex.len(),
            64,
            "final_layered_hash.{key} must be 64-char hex, got `{hex}`"
        );
        hex_to_hash(hex).unwrap_or_else(|| panic!("final_layered_hash.{key} invalid hex `{hex}`"))
    };
    let final_layered_hash = LayeredWorldHash::from_layers(
        read_layer("ecs"),
        read_layer("physics"),
        read_layer("nav"),
        read_layer("input"),
        read_layer("rng_clock"),
        read_layer("animation"),
    );
    assert!(final_layered_hash.verify_world_hash());

    let p50_us = map
        .get("p50_us")
        .expect("missing p50_us")
        .as_u64()
        .expect("p50_us u64");
    let p95_us = map
        .get("p95_us")
        .expect("missing p95_us")
        .as_u64()
        .expect("p95_us u64");
    let p99_us = map
        .get("p99_us")
        .expect("missing p99_us")
        .as_u64()
        .expect("p99_us u64");
    let max_us = map
        .get("max_us")
        .expect("missing max_us")
        .as_u64()
        .expect("max_us u64");
    let wall_elapsed_us = map
        .get("wall_elapsed_us")
        .expect("missing wall_elapsed_us")
        .as_u64()
        .expect("wall_elapsed_us u64");

    assert!(p50_us <= p95_us && p95_us <= p99_us && p99_us <= max_us);

    ParsedContractOutcome {
        contract_version,
        seed,
        survived_ticks,
        total_ticks,
        won,
        assertion_failed,
        final_layered_hash,
        p50_us,
        p95_us,
        p99_us,
        max_us,
        wall_elapsed_us,
    }
}

fn built_example_binaries() -> &'static BTreeMap<String, PathBuf> {
    static BINARIES: OnceLock<BTreeMap<String, PathBuf>> = OnceLock::new();
    BINARIES.get_or_init(|| {
        let mut cmd = Command::new(env!("CARGO"));
        cmd.arg("build")
            .arg("--message-format=json")
            .arg("--no-default-features")
            .arg("-p")
            .arg("unbound-engine")
            .arg("--example")
            .arg("swarm_slice")
            .arg("--example")
            .arg("diorama_slice");
        if !cfg!(debug_assertions) {
            cmd.arg("--release");
        }
        let output = cmd
            .output()
            .expect("invoke cargo build for vertical slice examples");
        assert!(
            output.status.success(),
            "failed to build vertical slice examples: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("cargo json stdout utf-8");
        let mut bins = BTreeMap::new();
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(parsed) = JsonVal::parse(trimmed) else {
                continue;
            };
            let Ok(obj) = parsed.as_object() else {
                continue;
            };
            if obj.get("reason").and_then(|v| v.as_str().ok()) != Some("compiler-artifact") {
                continue;
            }
            let Some(exec) = obj.get("executable").and_then(|v| v.as_str().ok()) else {
                continue;
            };
            let Some(name) = obj
                .get("target")
                .and_then(|v| v.as_object().ok())
                .and_then(|t| t.get("name"))
                .and_then(|v| v.as_str().ok())
            else {
                continue;
            };
            if matches!(name, "swarm_slice" | "diorama_slice") {
                bins.insert(name.to_owned(), PathBuf::from(exec));
            }
        }
        bins
    })
}

fn example_binary_path(name: &str) -> PathBuf {
    let path = built_example_binaries()
        .get(name)
        .unwrap_or_else(|| panic!("cargo build json did not report executable for `{name}`"))
        .clone();
    assert!(
        path.is_file(),
        "expected compiled example binary at `{}`",
        path.display()
    );
    path
}

fn run_slice_contract_v1(
    example: &str,
    scenario: &str,
    seed: u64,
    ticks: u64,
    tick_hz: u32,
    entities: usize,
) -> ParsedContractOutcome {
    let bin = example_binary_path(example);
    let output = Command::new(&bin)
        .args([
            "--contract-version",
            "1",
            "--scenario",
            scenario,
            "--seed",
            &seed.to_string(),
            "--ticks",
            &ticks.to_string(),
            "--tick-hz",
            &tick_hz.to_string(),
            "--entities",
            &entities.to_string(),
        ])
        .output()
        .unwrap_or_else(|err| panic!("failed to run `{}`: {err}", bin.display()));
    assert!(
        output.status.success(),
        "`{example}` contract v1 failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("stdout must be valid utf-8");
    let outcome = parse_and_validate_contract_v1_line(&stdout);
    assert_eq!(outcome.contract_version, 1);
    assert_eq!(outcome.seed, seed);
    assert_eq!(outcome.survived_ticks, ticks);
    assert_eq!(outcome.total_ticks, ticks);
    assert!(outcome.won, "`{example}` expected won=true");
    assert_eq!(outcome.assertion_failed, None);
    assert!(outcome.wall_elapsed_us > 0 || outcome.max_us == 0);
    outcome
}

#[test]
fn swarm_slice_runner_contract_v1_compliant_and_bit_deterministic() {
    let run_a = run_slice_contract_v1("swarm_slice", "swarm_slice", 424_242, 60, 60, 128);
    let run_b = run_slice_contract_v1("swarm_slice", "swarm_slice", 424_242, 60, 60, 128);
    assert_eq!(
        run_a.final_layered_hash, run_b.final_layered_hash,
        "swarm_slice Runner Contract v1 final_layered_hash must match bit-for-bit on same seed"
    );

    let other_seed = run_slice_contract_v1("swarm_slice", "swarm_slice", 424_243, 60, 60, 128);
    assert_ne!(
        run_a.final_layered_hash, other_seed.final_layered_hash,
        "swarm_slice Runner Contract v1 must vary hash across distinct seeds"
    );
}

#[test]
fn diorama_slice_runner_contract_v1_compliant_and_bit_deterministic() {
    let run_a = run_slice_contract_v1("diorama_slice", "diorama_slice", 777_777, 60, 60, 64);
    let run_b = run_slice_contract_v1("diorama_slice", "diorama_slice", 777_777, 60, 60, 64);
    assert_eq!(
        run_a.final_layered_hash, run_b.final_layered_hash,
        "diorama_slice Runner Contract v1 final_layered_hash must match bit-for-bit on same seed"
    );

    let other_seed = run_slice_contract_v1("diorama_slice", "diorama_slice", 777_778, 60, 60, 64);
    assert_ne!(
        run_a.final_layered_hash, other_seed.final_layered_hash,
        "diorama_slice Runner Contract v1 must vary hash across distinct seeds"
    );
}

#[test]
fn slices_reject_unsupported_contract_version_fail_fast() {
    for example in ["swarm_slice", "diorama_slice"] {
        let bin = example_binary_path(example);
        let output = Command::new(&bin)
            .args([
                "--contract-version",
                "99",
                "--scenario",
                example,
                "--seed",
                "1",
                "--ticks",
                "10",
                "--tick-hz",
                "60",
                "--entities",
                "16",
            ])
            .output()
            .unwrap_or_else(|err| panic!("failed to run `{}`: {err}", bin.display()));
        assert!(
            !output.status.success(),
            "`{example}` must reject unsupported contract version 99"
        );
    }
}

#[test]
fn slices_preserve_legacy_verify_golden_zero_regression() {
    for (example, marker) in [
        ("swarm_slice", "swarm_slice OK"),
        ("diorama_slice", "diorama_slice OK"),
    ] {
        let bin = example_binary_path(example);
        let output = Command::new(&bin)
            .args(["--headless", "--verify-golden"])
            .output()
            .unwrap_or_else(|err| panic!("failed to run `{}`: {err}", bin.display()));
        assert!(
            output.status.success(),
            "`{example} --headless --verify-golden` failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("stdout utf-8");
        assert!(
            stdout.contains(marker),
            "`{example}` legacy output missing `{marker}`: {stdout}"
        );
    }
}
