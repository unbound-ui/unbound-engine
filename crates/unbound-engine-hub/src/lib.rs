//! `unbound-engine-hub`: CLI-first developer tooling for asset validation,
//! deterministic offline `.ubpk` cooking, `.replay` inspection, and slice indexing.

use std::fmt;
use std::fs;
use std::path::Path;

use unbound_engine_assets::{
    AssetError, CookOptions, ValidationIssue, ValidationMode, ValidationSeverity, cook_directory,
    validate_asset_directory,
};
use unbound_engine_input::{InputError, ReplayFile};

/// Marker type for the `unbound-engine-hub` CLI facade.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HubCli;

/// Structured error returned by `unbound-engine-hub` CLI commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubError {
    /// Missing subcommand, unknown flag, or malformed CLI arguments.
    InvalidArguments(String),
    /// Filesystem I/O failure while reading or writing a CLI target path.
    Io {
        /// Path that failed to open or read.
        path: String,
        /// Underlying OS error description.
        message: String,
    },
    /// Asset validation or strict cook failed with one or more diagnostic issues.
    ValidationFailed {
        /// Structured validation issues collected from the asset directory.
        issues: Vec<ValidationIssue>,
        /// Pre-formatted line-by-line diagnostic report.
        report: String,
    },
    /// General asset pipeline error returned by `unbound-engine-assets`.
    Asset(AssetError),
    /// Replay decoding or integrity verification error returned by `unbound-engine-input`.
    Replay(InputError),
}

impl fmt::Display for HubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArguments(message) => write!(f, "{message}"),
            Self::Io { path, message } => write!(f, "io error at `{path}`: {message}"),
            Self::ValidationFailed { report, .. } => write!(f, "{report}"),
            Self::Asset(err) => write!(f, "{err}"),
            Self::Replay(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for HubError {}

impl From<AssetError> for HubError {
    fn from(err: AssetError) -> Self {
        match err {
            AssetError::ValidationFailed { issues } => {
                let report = format_validation_failure(&issues);
                Self::ValidationFailed { issues, report }
            }
            other => Self::Asset(other),
        }
    }
}

impl From<InputError> for HubError {
    fn from(err: InputError) -> Self {
        Self::Replay(err)
    }
}

/// Executes a `unbound-engine-hub` subcommand from an iterator of CLI arguments
/// (excluding the executable name `argv[0]`).
pub fn run_hub_args<I, S>(args: I) -> Result<String, HubError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let raw_args: Vec<String> = args
        .into_iter()
        .map(|arg| arg.as_ref().to_owned())
        .collect();
    let Some(command) = raw_args.first().map(String::as_str) else {
        return Err(HubError::InvalidArguments(format!(
            "missing subcommand\n\n{}",
            usage_text()
        )));
    };

    let rest = &raw_args[1..];
    match command {
        "validate" => run_validate(rest),
        "cook" => run_cook(rest),
        "replay-inspect" => run_replay_inspect(rest),
        "examples" => run_examples(rest),
        "help" | "--help" | "-h" => Ok(usage_text()),
        other => Err(HubError::InvalidArguments(format!(
            "unknown subcommand `{other}`\n\n{}",
            usage_text()
        ))),
    }
}

/// Returns concise CLI usage documentation for `unbound-engine-hub`.
#[must_use]
pub fn usage_text() -> String {
    [
        "unbound-engine-hub - deterministic asset, cook, and replay CLI",
        "",
        "USAGE:",
        "  unbound-engine-hub validate <asset_dir> [--mode dev|ship-cook]",
        "  unbound-engine-hub cook <asset_dir> <out.ubpk>",
        "  unbound-engine-hub replay-inspect <file.replay>",
        "  unbound-engine-hub examples",
    ]
    .join("\n")
}

fn run_validate(args: &[String]) -> Result<String, HubError> {
    let mut asset_dir: Option<&str> = None;
    let mut mode = ValidationMode::Dev;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--mode" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--mode` (expected `dev` or `ship-cook`)",
                )));
            };
            mode = parse_validation_mode(value)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--mode=") {
            mode = parse_validation_mode(value)?;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `validate`"
            )));
        } else if asset_dir.is_none() {
            asset_dir = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `validate`"
            )));
        }
    }

    let Some(dir) = asset_dir else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub validate <asset_dir> [--mode dev|ship-cook]",
        )));
    };

    let issues = validate_asset_directory(Path::new(dir), mode)?;
    let mode_label = match mode {
        ValidationMode::Dev => "dev",
        ValidationMode::ShipCook => "ship-cook",
    };

    let error_count = issues
        .iter()
        .filter(|issue| issue.severity == ValidationSeverity::Error)
        .count();
    let warning_count = issues
        .iter()
        .filter(|issue| issue.severity == ValidationSeverity::Warning)
        .count();

    let mut lines = Vec::with_capacity(issues.len() + 2);
    lines.push(format!(
        "validate: status=ok mode={mode_label} dir={dir} issues={} warnings={warning_count} errors={error_count}",
        issues.len()
    ));
    for issue in &issues {
        lines.push(format_issue_line(issue));
    }
    Ok(lines.join("\n"))
}

fn run_cook(args: &[String]) -> Result<String, HubError> {
    if args.len() != 2 {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub cook <asset_dir> <out.ubpk>",
        )));
    }
    let asset_dir = Path::new(&args[0]);
    let output_pak = Path::new(&args[1]);
    let report = cook_directory(asset_dir, output_pak, CookOptions::default())?;
    let blake3_hex = encode_hex(&report.archive_blake3);

    Ok([
        format!("cook: status=ok output={}", output_pak.display()),
        format!("assets: {}", report.asset_count),
        format!("bytes: {}", report.total_bytes),
        format!("blake3: {blake3_hex}"),
    ]
    .join("\n"))
}

fn run_replay_inspect(args: &[String]) -> Result<String, HubError> {
    if args.len() != 1 {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub replay-inspect <file.replay>",
        )));
    }
    let replay_path = &args[0];
    let bytes = fs::read(replay_path).map_err(|err| HubError::Io {
        path: replay_path.clone(),
        message: err.to_string(),
    })?;
    let replay = ReplayFile::from_bytes(&bytes)?;

    let total_ticks = replay.final_tick.saturating_add(1);
    let mut lines = vec![
        format!("replay-inspect: status=ok file={replay_path}"),
        format!("format_version: {}", replay.header.format_version),
        format!("engine_version: {}", replay.header.engine_version),
        format!("map_id: {}", replay.header.map_id),
        format!("seed: 0x{:016x}", replay.header.seed),
        format!("tick_hz: {}", replay.header.tick_hz),
        format!("total_ticks: {total_ticks}"),
        format!("final_tick: {}", replay.final_tick),
        format!("delta_frames: {}", replay.frames.len()),
        format!("checkpoints: {}", replay.checkpoints.len()),
        format!(
            "checkpoint_interval_ticks: {}",
            replay.header.checkpoint_interval_ticks
        ),
        format!(
            "initial_world_hash: 0x{:016x}",
            replay.header.initial_world_hash
        ),
        format!("final_world_hash: 0x{:016x}", replay.final_world_hash),
    ];

    if let Some(layered) = &replay.final_layered_hash {
        let world_hex = encode_hex(&layered.world_hash);
        let ecs_hex = encode_hex(&layered.ecs_hash);
        let physics_hex = encode_hex(&layered.physics_hash);
        let nav_hex = encode_hex(&layered.nav_hash);
        let input_hex = encode_hex(&layered.input_hash);
        let rng_hex = encode_hex(&layered.rng_clock_hash);
        let anim_hex = encode_hex(&layered.animation_hash);

        lines.push(format!("final_layered_world_hash: {world_hex}"));
        lines.push(format!("final_layer_ecs: {ecs_hex}"));
        lines.push(format!("final_layer_physics: {physics_hex}"));
        lines.push(format!("final_layer_nav: {nav_hex}"));
        lines.push(format!("final_layer_input: {input_hex}"));
        lines.push(format!("final_layer_rng_clock: {rng_hex}"));
        lines.push(format!("final_layer_animation: {anim_hex}"));
    }

    Ok(lines.join("\n"))
}

fn run_examples(args: &[String]) -> Result<String, HubError> {
    if !args.is_empty() {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub examples",
        )));
    }

    Ok([
        "unbound-engine headless vertical slices & acceptance commands:",
        "",
        "SLICES:",
        "  - swarm_slice: Genre A swarm / crowd survival headless slice (FlowField + ORCA + fixed-tick sim)",
        "    cargo run -p unbound-engine --example swarm_slice",
        "  - diorama_slice: Genre B 3D diorama headless slice (KCC + camera sweep + scene/prefab + replay)",
        "    cargo run -p unbound-engine --example diorama_slice",
        "",
        "ACCEPTANCE COMMANDS:",
        "  - Asset directory strict validation:",
        "    cargo run -p unbound-engine-hub -- validate <asset_dir> --mode ship-cook",
        "  - Asset directory dev diagnostic scan:",
        "    cargo run -p unbound-engine-hub -- validate <asset_dir> --mode dev",
        "  - Deterministic offline Ship Cook packaging:",
        "    cargo run -p unbound-engine-hub -- cook <asset_dir> <out.ubpk>",
        "  - Deterministic replay integrity & hash inspection:",
        "    cargo run -p unbound-engine-hub -- replay-inspect <file.replay>",
    ]
    .join("\n"))
}

fn parse_validation_mode(raw: &str) -> Result<ValidationMode, HubError> {
    match raw {
        "dev" => Ok(ValidationMode::Dev),
        "ship-cook" | "ship_cook" => Ok(ValidationMode::ShipCook),
        other => Err(HubError::InvalidArguments(format!(
            "invalid validation mode `{other}` (expected `dev` or `ship-cook`)"
        ))),
    }
}

fn format_validation_failure(issues: &[ValidationIssue]) -> String {
    let mut lines = Vec::with_capacity(issues.len() + 1);
    lines.push(format!(
        "validate: status=failed mode=ship-cook issues={}",
        issues.len()
    ));
    for issue in issues {
        lines.push(format_issue_line(issue));
    }
    lines.join("\n")
}

fn format_issue_line(issue: &ValidationIssue) -> String {
    let severity = match issue.severity {
        ValidationSeverity::Warning => "warning",
        ValidationSeverity::Error => "error",
    };
    let uid = issue
        .uid
        .map_or_else(|| String::from("none"), |id| id.to_hex());
    format!(
        "  - [{severity}] uid={uid} path={} reason={}",
        issue.path, issue.message
    )
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{HubCli, HubError, run_hub_args};

    #[test]
    fn hub_skeleton_compiles_headless() {
        let _hub = HubCli;
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }

    #[test]
    fn examples_and_help_return_index() {
        let examples = run_hub_args(["examples"]).expect("examples command should succeed");
        assert!(examples.contains("swarm_slice"));
        assert!(examples.contains("diorama_slice"));

        let help = run_hub_args(["--help"]).expect("help flag should succeed");
        assert!(help.contains("validate"));
        assert!(help.contains("cook"));
        assert!(help.contains("replay-inspect"));
    }

    #[test]
    fn rejects_unknown_subcommand_and_invalid_mode() {
        assert!(matches!(
            run_hub_args(["nonexistent"]),
            Err(HubError::InvalidArguments(_))
        ));
        assert!(matches!(
            run_hub_args(["validate", "assets", "--mode", "invalid"]),
            Err(HubError::InvalidArguments(_))
        ));
    }
}
