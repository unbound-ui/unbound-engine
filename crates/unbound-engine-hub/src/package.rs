use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use unbound_engine_assets::{CookOptions, cook_directory_to_bytes, verify_ubpk_bundle};
use unbound_engine_core::blake3_hash;

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{EXIT_OK, EXIT_PACKAGE_FAILED, EXIT_PACKAGE_TAMPERED, HubError, encode_hex};

pub const PACKAGE_MANIFEST_FILE: &str = "package-manifest.json";
pub const SYMBOL_BUNDLE_MANIFEST_FILE: &str = "symbol-bundle-manifest.json";
pub const PACKAGE_MANIFEST_SCHEMA_VERSION: u64 = 1;
pub const SYMBOL_BUNDLE_MANIFEST_SCHEMA_VERSION: u64 = 1;
pub const PACKAGE_COMMAND_JSON_SCHEMA_VERSION: u64 = 1;
pub const PACKAGE_VERIFY_JSON_SCHEMA_VERSION: u64 = 1;
pub const RELEASE_UBPK_REL_PATH: &str = "assets/game.ubpk";
pub const MAX_PACKAGE_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

const FORBIDDEN_DIR_NAMES: &[&str] = &["target", "crash-bundle"];
const FORBIDDEN_SUFFIXES: &[&str] = &[".pdb", ".dsym", ".debug", ".rs", ".toml", ".blend", ".psd"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PackageFileKind {
    Binary,
    AssetPack,
    Metadata,
}

impl PackageFileKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::AssetPack => "asset_pack",
            Self::Metadata => "metadata",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "binary" => Some(Self::Binary),
            "asset_pack" => Some(Self::AssetPack),
            "metadata" => Some(Self::Metadata),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SymbolFormat {
    Pdb,
    Dsym,
    Dwarf,
}

impl SymbolFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pdb => "pdb",
            Self::Dsym => "dsym",
            Self::Dwarf => "dwarf",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pdb" => Some(Self::Pdb),
            "dsym" => Some(Self::Dsym),
            "dwarf" => Some(Self::Dwarf),
            _ => None,
        }
    }

    #[must_use]
    pub fn detect_from_file_name(name: &str) -> Option<Self> {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".pdb") {
            Some(Self::Pdb)
        } else if lower.ends_with(".dsym") {
            Some(Self::Dsym)
        } else if lower.ends_with(".debug") || lower.ends_with(".dwarf") || lower.ends_with(".dwp")
        {
            Some(Self::Dwarf)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageUbpkInfo {
    pub path: String,
    pub archive_blake3: String,
    pub manifest_bytes: u64,
    pub payload_bytes: u64,
    pub entry_count: u64,
}

impl PackageUbpkInfo {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            (
                "archive_blake3",
                JsonValue::string(self.archive_blake3.clone()),
            ),
            ("entry_count", JsonValue::U64(self.entry_count)),
            ("manifest_bytes", JsonValue::U64(self.manifest_bytes)),
            ("path", JsonValue::string(self.path.clone())),
            ("payload_bytes", JsonValue::U64(self.payload_bytes)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageFileEntry {
    pub path: String,
    pub bytes: u64,
    pub blake3: String,
    pub kind: PackageFileKind,
}

impl PackageFileEntry {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("blake3", JsonValue::string(self.blake3.clone())),
            ("bytes", JsonValue::U64(self.bytes)),
            ("kind", JsonValue::string(self.kind.as_str())),
            ("path", JsonValue::string(self.path.clone())),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageManifest {
    pub schema_version: u64,
    pub app_name: String,
    pub app_version: String,
    pub build_id: String,
    pub target_triple: String,
    pub ubpk: PackageUbpkInfo,
    pub files: Vec<PackageFileEntry>,
}

impl PackageManifest {
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut out = self.to_json_value().to_pretty_string();
        out.push('\n');
        out
    }

    fn to_json_value(&self) -> JsonValue {
        let files_json = self
            .files
            .iter()
            .map(PackageFileEntry::to_json_value)
            .collect();
        JsonValue::object([
            ("app_name", JsonValue::string(self.app_name.clone())),
            ("app_version", JsonValue::string(self.app_version.clone())),
            ("build_id", JsonValue::string(self.build_id.clone())),
            ("files", JsonValue::Array(files_json)),
            ("schema_version", JsonValue::U64(self.schema_version)),
            (
                "target_triple",
                JsonValue::string(self.target_triple.clone()),
            ),
            ("ubpk", self.ubpk.to_json_value()),
        ])
    }

    pub fn from_json_str(raw: &str) -> Result<Self, PackageError> {
        let parsed = ParsedJson::parse(raw).map_err(|err| {
            PackageError::failed(
                "MANIFEST_PARSE_ERROR",
                format!("failed to parse `{PACKAGE_MANIFEST_FILE}`: {err}"),
            )
        })?;
        let obj = parsed.as_object().map_err(|_| {
            PackageError::failed(
                "MANIFEST_INVALID",
                format!("`{PACKAGE_MANIFEST_FILE}` root must be a JSON object"),
            )
        })?;

        let schema_version = require_u64(obj, "schema_version", PACKAGE_MANIFEST_FILE)?;
        if schema_version != PACKAGE_MANIFEST_SCHEMA_VERSION {
            return Err(PackageError::failed(
                "SCHEMA_VERSION_MISMATCH",
                format!(
                    "unsupported `{PACKAGE_MANIFEST_FILE}` schema_version {schema_version} (expected {PACKAGE_MANIFEST_SCHEMA_VERSION})"
                ),
            ));
        }

        let app_name = require_non_empty_string(obj, "app_name", PACKAGE_MANIFEST_FILE)?;
        let app_version = require_non_empty_string(obj, "app_version", PACKAGE_MANIFEST_FILE)?;
        let build_id = require_non_empty_string(obj, "build_id", PACKAGE_MANIFEST_FILE)?;
        let target_triple = require_non_empty_string(obj, "target_triple", PACKAGE_MANIFEST_FILE)?;

        let ubpk_obj = obj
            .get("ubpk")
            .and_then(|value| value.as_object().ok())
            .ok_or_else(|| {
                PackageError::failed(
                    "MANIFEST_INVALID",
                    format!("`{PACKAGE_MANIFEST_FILE}` missing object field `ubpk`"),
                )
            })?;
        let ubpk_path = require_canonical_rel_path(ubpk_obj, "path", PACKAGE_MANIFEST_FILE)?;
        if ubpk_path != RELEASE_UBPK_REL_PATH {
            return Err(PackageError::failed(
                "MANIFEST_INVALID",
                format!("`ubpk.path` must be `{RELEASE_UBPK_REL_PATH}`, got `{ubpk_path}`"),
            ));
        }
        let archive_blake3 = require_blake3_hex(ubpk_obj, "archive_blake3", PACKAGE_MANIFEST_FILE)?;
        let manifest_bytes = require_u64(ubpk_obj, "manifest_bytes", PACKAGE_MANIFEST_FILE)?;
        let payload_bytes = require_u64(ubpk_obj, "payload_bytes", PACKAGE_MANIFEST_FILE)?;
        let entry_count = require_u64(ubpk_obj, "entry_count", PACKAGE_MANIFEST_FILE)?;

        let files_arr = obj
            .get("files")
            .and_then(|value| value.as_array().ok())
            .ok_or_else(|| {
                PackageError::failed(
                    "MANIFEST_INVALID",
                    format!("`{PACKAGE_MANIFEST_FILE}` missing array field `files`"),
                )
            })?;

        let mut files = Vec::with_capacity(files_arr.len());
        let mut prev_path: Option<String> = None;
        let mut binary_count = 0usize;
        let mut has_ubpk_entry = false;

        for (index, item) in files_arr.iter().enumerate() {
            let entry_obj = item.as_object().map_err(|_| {
                PackageError::failed(
                    "MANIFEST_INVALID",
                    format!("`files[{index}]` must be a JSON object"),
                )
            })?;
            let path = require_canonical_rel_path(entry_obj, "path", PACKAGE_MANIFEST_FILE)?;
            if path == PACKAGE_MANIFEST_FILE {
                return Err(PackageError::failed(
                    "MANIFEST_INVALID",
                    format!("`{PACKAGE_MANIFEST_FILE}` must not list itself in `files`"),
                ));
            }
            if let Some(previous) = &prev_path
                && path <= *previous
            {
                return Err(PackageError::failed(
                    "MANIFEST_UNSORTED",
                    format!(
                        "`files` must be strictly sorted without duplicates (`{path}` after `{previous}`)"
                    ),
                ));
            }
            prev_path = Some(path.clone());

            let bytes = require_u64(entry_obj, "bytes", PACKAGE_MANIFEST_FILE)?;
            let blake3 = require_blake3_hex(entry_obj, "blake3", PACKAGE_MANIFEST_FILE)?;
            let kind_raw = require_non_empty_string(entry_obj, "kind", PACKAGE_MANIFEST_FILE)?;
            let kind = PackageFileKind::parse(&kind_raw).ok_or_else(|| {
                PackageError::failed(
                    "MANIFEST_INVALID",
                    format!(
                        "invalid `files[{index}].kind` `{kind_raw}` (expected `binary`, `asset_pack`, or `metadata`)"
                    ),
                )
            })?;

            if kind == PackageFileKind::Binary {
                binary_count += 1;
            }
            if kind == PackageFileKind::AssetPack && path == ubpk_path {
                has_ubpk_entry = true;
            }

            files.push(PackageFileEntry {
                path,
                bytes,
                blake3,
                kind,
            });
        }

        if binary_count != 1 {
            return Err(PackageError::failed(
                "MANIFEST_INVALID",
                format!(
                    "`{PACKAGE_MANIFEST_FILE}` must declare exactly 1 `binary` entry, found {binary_count}"
                ),
            ));
        }
        if !has_ubpk_entry {
            return Err(PackageError::failed(
                "MANIFEST_INVALID",
                format!("`{PACKAGE_MANIFEST_FILE}` missing `asset_pack` entry for `{ubpk_path}`"),
            ));
        }

        Ok(Self {
            schema_version,
            app_name,
            app_version,
            build_id,
            target_triple,
            ubpk: PackageUbpkInfo {
                path: ubpk_path,
                archive_blake3,
                manifest_bytes,
                payload_bytes,
                entry_count,
            },
            files,
        })
    }

    #[must_use]
    pub fn binary_entry(&self) -> Option<&PackageFileEntry> {
        self.files
            .iter()
            .find(|entry| entry.kind == PackageFileKind::Binary)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolEntry {
    pub path: String,
    pub blake3: String,
    pub bytes: u64,
    pub format: SymbolFormat,
}

impl SymbolEntry {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("blake3", JsonValue::string(self.blake3.clone())),
            ("bytes", JsonValue::U64(self.bytes)),
            ("format", JsonValue::string(self.format.as_str())),
            ("path", JsonValue::string(self.path.clone())),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolBundleManifest {
    pub schema_version: u64,
    pub build_id: String,
    pub target_triple: String,
    pub binary_blake3: String,
    pub symbols: Vec<SymbolEntry>,
}

impl SymbolBundleManifest {
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut out = self.to_json_value().to_pretty_string();
        out.push('\n');
        out
    }

    fn to_json_value(&self) -> JsonValue {
        let symbols_json = self
            .symbols
            .iter()
            .map(SymbolEntry::to_json_value)
            .collect();
        JsonValue::object([
            (
                "binary_blake3",
                JsonValue::string(self.binary_blake3.clone()),
            ),
            ("build_id", JsonValue::string(self.build_id.clone())),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("symbols", JsonValue::Array(symbols_json)),
            (
                "target_triple",
                JsonValue::string(self.target_triple.clone()),
            ),
        ])
    }

    pub fn from_json_str(raw: &str) -> Result<Self, PackageError> {
        let parsed = ParsedJson::parse(raw).map_err(|err| {
            PackageError::failed(
                "SYMBOL_MANIFEST_PARSE_ERROR",
                format!("failed to parse `{SYMBOL_BUNDLE_MANIFEST_FILE}`: {err}"),
            )
        })?;
        let obj = parsed.as_object().map_err(|_| {
            PackageError::failed(
                "SYMBOL_MANIFEST_INVALID",
                format!("`{SYMBOL_BUNDLE_MANIFEST_FILE}` root must be a JSON object"),
            )
        })?;

        let schema_version = require_u64(obj, "schema_version", SYMBOL_BUNDLE_MANIFEST_FILE)?;
        if schema_version != SYMBOL_BUNDLE_MANIFEST_SCHEMA_VERSION {
            return Err(PackageError::failed(
                "SYMBOL_SCHEMA_VERSION_MISMATCH",
                format!(
                    "unsupported `{SYMBOL_BUNDLE_MANIFEST_FILE}` schema_version {schema_version} (expected {SYMBOL_BUNDLE_MANIFEST_SCHEMA_VERSION})"
                ),
            ));
        }

        let build_id = require_non_empty_string(obj, "build_id", SYMBOL_BUNDLE_MANIFEST_FILE)?;
        let target_triple =
            require_non_empty_string(obj, "target_triple", SYMBOL_BUNDLE_MANIFEST_FILE)?;
        let binary_blake3 = require_blake3_hex(obj, "binary_blake3", SYMBOL_BUNDLE_MANIFEST_FILE)?;

        let symbols_arr = obj
            .get("symbols")
            .and_then(|value| value.as_array().ok())
            .ok_or_else(|| {
                PackageError::failed(
                    "SYMBOL_MANIFEST_INVALID",
                    format!("`{SYMBOL_BUNDLE_MANIFEST_FILE}` missing array field `symbols`"),
                )
            })?;

        let mut symbols = Vec::with_capacity(symbols_arr.len());
        let mut prev_path: Option<String> = None;

        for (index, item) in symbols_arr.iter().enumerate() {
            let entry_obj = item.as_object().map_err(|_| {
                PackageError::failed(
                    "SYMBOL_MANIFEST_INVALID",
                    format!("`symbols[{index}]` must be a JSON object"),
                )
            })?;
            let path = require_canonical_rel_path(entry_obj, "path", SYMBOL_BUNDLE_MANIFEST_FILE)?;
            if path == SYMBOL_BUNDLE_MANIFEST_FILE {
                return Err(PackageError::failed(
                    "SYMBOL_MANIFEST_INVALID",
                    format!("`{SYMBOL_BUNDLE_MANIFEST_FILE}` must not list itself in `symbols`"),
                ));
            }
            if let Some(previous) = &prev_path
                && path <= *previous
            {
                return Err(PackageError::failed(
                    "SYMBOL_MANIFEST_UNSORTED",
                    format!(
                        "`symbols` must be strictly sorted without duplicates (`{path}` after `{previous}`)"
                    ),
                ));
            }
            prev_path = Some(path.clone());

            let bytes = require_u64(entry_obj, "bytes", SYMBOL_BUNDLE_MANIFEST_FILE)?;
            let blake3 = require_blake3_hex(entry_obj, "blake3", SYMBOL_BUNDLE_MANIFEST_FILE)?;
            let format_raw =
                require_non_empty_string(entry_obj, "format", SYMBOL_BUNDLE_MANIFEST_FILE)?;
            let format = SymbolFormat::parse(&format_raw).ok_or_else(|| {
                PackageError::failed(
                    "SYMBOL_MANIFEST_INVALID",
                    format!(
                        "invalid `symbols[{index}].format` `{format_raw}` (expected `pdb`, `dsym`, or `dwarf`)"
                    ),
                )
            })?;

            symbols.push(SymbolEntry {
                path,
                blake3,
                bytes,
                format,
            });
        }

        Ok(Self {
            schema_version,
            build_id,
            target_triple,
            binary_blake3,
            symbols,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageAssetInput {
    AssetsDir(PathBuf),
    UbpkFile(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageOptions {
    pub app_name: String,
    pub app_version: String,
    pub build_id: String,
    pub target_triple: String,
    pub bin_path: PathBuf,
    pub asset_input: PackageAssetInput,
    pub out_dir: PathBuf,
    pub symbols_out_dir: Option<PathBuf>,
    pub symbol_paths: Vec<PathBuf>,
    pub metadata_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageFailureKind {
    Failed,
    Tampered,
}

impl PackageFailureKind {
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Failed => EXIT_PACKAGE_FAILED,
            Self::Tampered => EXIT_PACKAGE_TAMPERED,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageError {
    pub kind: PackageFailureKind,
    pub code: &'static str,
    pub message: String,
}

impl PackageError {
    fn failed(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind: PackageFailureKind::Failed,
            code,
            message: message.into(),
        }
    }

    fn tampered(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind: PackageFailureKind::Tampered,
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for PackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for PackageError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageReport {
    pub out_dir: String,
    pub symbols_out_dir: String,
    pub package_manifest_path: String,
    pub symbol_manifest_path: String,
    pub manifest: PackageManifest,
    pub symbol_manifest: SymbolBundleManifest,
}

impl PackageReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "package: status=ok out_dir={} symbols_out_dir={}",
            self.out_dir, self.symbols_out_dir
        ));
        lines.push(format!("app_name: {}", self.manifest.app_name));
        lines.push(format!("app_version: {}", self.manifest.app_version));
        lines.push(format!("build_id: {}", self.manifest.build_id));
        lines.push(format!("target_triple: {}", self.manifest.target_triple));
        lines.push(format!("files: {}", self.manifest.files.len()));
        lines.push(format!("symbols: {}", self.symbol_manifest.symbols.len()));
        lines.push(format!(
            "ubpk_archive_blake3: {}",
            self.manifest.ubpk.archive_blake3
        ));
        lines.push(format!(
            "binary_blake3: {}",
            self.symbol_manifest.binary_blake3
        ));
        lines.push(format!("package_manifest: {}", self.package_manifest_path));
        lines.push(format!("symbol_manifest: {}", self.symbol_manifest_path));
        lines.join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        JsonValue::object([
            ("command", JsonValue::string("package")),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("out_dir", JsonValue::string(self.out_dir.clone())),
            ("package_manifest", self.manifest.to_json_value()),
            (
                "package_manifest_path",
                JsonValue::string(self.package_manifest_path.clone()),
            ),
            (
                "schema_version",
                JsonValue::U64(PACKAGE_COMMAND_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("symbol_manifest", self.symbol_manifest.to_json_value()),
            (
                "symbol_manifest_path",
                JsonValue::string(self.symbol_manifest_path.clone()),
            ),
            (
                "symbols_out_dir",
                JsonValue::string(self.symbols_out_dir.clone()),
            ),
        ])
        .to_pretty_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageVerifyReport {
    pub out_dir: String,
    pub symbols_dir: Option<String>,
    pub manifest: PackageManifest,
    pub symbol_manifest: Option<SymbolBundleManifest>,
    pub verified_files: usize,
    pub verified_symbols: usize,
}

impl PackageVerifyReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "package-verify: status=ok out_dir={}",
            self.out_dir
        ));
        if let Some(symbols_dir) = &self.symbols_dir {
            lines.push(format!("symbols_dir: {symbols_dir}"));
        }
        lines.push(format!("app_name: {}", self.manifest.app_name));
        lines.push(format!("app_version: {}", self.manifest.app_version));
        lines.push(format!("build_id: {}", self.manifest.build_id));
        lines.push(format!("target_triple: {}", self.manifest.target_triple));
        lines.push(format!("verified_files: {}", self.verified_files));
        lines.push(format!("verified_symbols: {}", self.verified_symbols));
        lines.push(format!(
            "ubpk_archive_blake3: {}",
            self.manifest.ubpk.archive_blake3
        ));
        lines.join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let symbols_dir_json = match &self.symbols_dir {
            Some(dir) => JsonValue::string(dir.clone()),
            None => JsonValue::Null,
        };
        let symbol_manifest_json = match &self.symbol_manifest {
            Some(manifest) => manifest.to_json_value(),
            None => JsonValue::Null,
        };
        JsonValue::object([
            (
                "app_name",
                JsonValue::string(self.manifest.app_name.clone()),
            ),
            (
                "app_version",
                JsonValue::string(self.manifest.app_version.clone()),
            ),
            (
                "build_id",
                JsonValue::string(self.manifest.build_id.clone()),
            ),
            ("command", JsonValue::string("package-verify")),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("out_dir", JsonValue::string(self.out_dir.clone())),
            (
                "schema_version",
                JsonValue::U64(PACKAGE_VERIFY_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("symbol_manifest", symbol_manifest_json),
            ("symbols_dir", symbols_dir_json),
            (
                "target_triple",
                JsonValue::string(self.manifest.target_triple.clone()),
            ),
            (
                "ubpk_archive_blake3",
                JsonValue::string(self.manifest.ubpk.archive_blake3.clone()),
            ),
            ("verified_files", JsonValue::usize(self.verified_files)),
            ("verified_symbols", JsonValue::usize(self.verified_symbols)),
        ])
        .to_pretty_string()
    }
}

pub fn default_symbols_out_dir(out_dir: &Path) -> Result<PathBuf, PackageError> {
    let Some(name) = out_dir.file_name().and_then(|n| n.to_str()) else {
        return Err(PackageError::failed(
            "INVALID_SYMBOLS_OUT_DIR",
            format!(
                "cannot derive default symbols output directory from `{}`; pass `--symbols-out` explicitly",
                normalize_display_path(out_dir)
            ),
        ));
    };
    if name.is_empty() {
        return Err(PackageError::failed(
            "INVALID_SYMBOLS_OUT_DIR",
            String::from(
                "cannot derive default symbols output directory from empty directory name",
            ),
        ));
    }
    let sibling_name = format!("{name}-symbols");
    Ok(match out_dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(sibling_name),
        _ => PathBuf::from(sibling_name),
    })
}

pub fn build_release_package(options: &PackageOptions) -> Result<PackageReport, PackageError> {
    validate_non_empty_field("app_name", &options.app_name)?;
    validate_non_empty_field("app_version", &options.app_version)?;
    validate_non_empty_field("build_id", &options.build_id)?;
    validate_non_empty_field("target_triple", &options.target_triple)?;

    let symbols_out_dir = match &options.symbols_out_dir {
        Some(dir) => dir.clone(),
        None => default_symbols_out_dir(&options.out_dir)?,
    };

    ensure_disjoint_directories(&options.out_dir, &symbols_out_dir)?;

    let bin_file_name = extract_regular_file_name(&options.bin_path, "binary")?;
    if is_forbidden_component(&bin_file_name) {
        return Err(PackageError::failed(
            "FORBIDDEN_BINARY_NAME",
            format!("binary filename `{bin_file_name}` matches forbidden debug/editor blacklist"),
        ));
    }
    let bin_bytes = read_regular_file(&options.bin_path, "binary")?;
    let bin_blake3 = encode_hex(&blake3_hash(&bin_bytes));
    let bin_rel_path = format!("bin/{bin_file_name}");

    let ubpk_bytes = match &options.asset_input {
        PackageAssetInput::AssetsDir(assets_dir) => {
            cook_directory_to_bytes(assets_dir, CookOptions::default()).map_err(|err| {
                PackageError::failed(
                    "COOK_FAILED",
                    format!("failed to cook asset directory: {err}"),
                )
            })?
        }
        PackageAssetInput::UbpkFile(ubpk_path) => read_regular_file(ubpk_path, "ubpk")?,
    };

    let ubpk_verified = verify_ubpk_bundle(&ubpk_bytes).map_err(|err| {
        PackageError::failed(
            "UBPK_INVALID",
            format!("`{RELEASE_UBPK_REL_PATH}` failed bundle verification: {err}"),
        )
    })?;
    let ubpk_archive_blake3 = encode_hex(&ubpk_verified.archive_blake3);
    let ubpk_file_blake3 = encode_hex(&blake3_hash(&ubpk_bytes));

    let mut release_blobs: BTreeMap<String, (Vec<u8>, PackageFileKind)> = BTreeMap::new();
    release_blobs.insert(bin_rel_path, (bin_bytes, PackageFileKind::Binary));
    release_blobs.insert(
        String::from(RELEASE_UBPK_REL_PATH),
        (ubpk_bytes, PackageFileKind::AssetPack),
    );

    for meta_path in &options.metadata_paths {
        let file_name = extract_regular_file_name(meta_path, "metadata")?;
        if is_forbidden_component(&file_name) {
            return Err(PackageError::failed(
                "FORBIDDEN_METADATA_NAME",
                format!("metadata filename `{file_name}` matches forbidden debug/editor blacklist"),
            ));
        }
        let rel_path = format!("metadata/{file_name}");
        if release_blobs.contains_key(&rel_path) {
            return Err(PackageError::failed(
                "DUPLICATE_METADATA_FILE",
                format!("duplicate metadata output path `{rel_path}`"),
            ));
        }
        let bytes = read_regular_file(meta_path, "metadata")?;
        release_blobs.insert(rel_path, (bytes, PackageFileKind::Metadata));
    }

    let mut symbol_blobs: BTreeMap<String, (Vec<u8>, SymbolFormat)> = BTreeMap::new();
    for symbol_path in &options.symbol_paths {
        let file_name = extract_regular_file_name(symbol_path, "symbol")?;
        let Some(format) = SymbolFormat::detect_from_file_name(&file_name) else {
            return Err(PackageError::failed(
                "UNSUPPORTED_SYMBOL_FORMAT",
                format!(
                    "unsupported symbol file `{file_name}` (expected `.pdb`, `.dSYM`, or `.debug`)"
                ),
            ));
        };
        let meta = fs::symlink_metadata(symbol_path).map_err(|err| {
            PackageError::failed(
                "INPUT_IO_ERROR",
                format!(
                    "cannot read symbol path `{}`: {err}",
                    normalize_display_path(symbol_path)
                ),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(PackageError::failed(
                "SYMLINK_NOT_ALLOWED",
                format!(
                    "symbol symlink `{}` is not permitted",
                    normalize_display_path(symbol_path)
                ),
            ));
        }
        if meta.is_dir() {
            if format != SymbolFormat::Dsym {
                return Err(PackageError::failed(
                    "INPUT_NOT_A_FILE",
                    format!(
                        "symbol path `{}` must be a regular file (only `.dSYM` bundles may be directories)",
                        normalize_display_path(symbol_path)
                    ),
                ));
            }
            let base_rel = format!("symbols/{file_name}");
            collect_dsym_directory_files(symbol_path, symbol_path, &base_rel, &mut symbol_blobs)?;
        } else if meta.is_file() {
            let rel_path = format!("symbols/{file_name}");
            if symbol_blobs.contains_key(&rel_path) {
                return Err(PackageError::failed(
                    "DUPLICATE_SYMBOL_FILE",
                    format!("duplicate symbol output path `{rel_path}`"),
                ));
            }
            let bytes = read_regular_file(symbol_path, "symbol")?;
            symbol_blobs.insert(rel_path, (bytes, format));
        } else {
            return Err(PackageError::failed(
                "INPUT_NOT_A_FILE",
                format!(
                    "symbol path `{}` must be a regular file or `.dSYM` directory",
                    normalize_display_path(symbol_path)
                ),
            ));
        }
    }

    ensure_output_safe_to_clean(&options.out_dir, "release output", options)?;
    ensure_output_safe_to_clean(&symbols_out_dir, "symbols output", options)?;
    prepare_output_dir(&options.out_dir, "release output")?;
    prepare_output_dir(&symbols_out_dir, "symbols output")?;

    let mut file_entries = Vec::with_capacity(release_blobs.len());
    for (rel_path, (bytes, kind)) in &release_blobs {
        let dest = options.out_dir.join(rel_path);
        write_file_creating_parents(&dest, bytes)?;
        if *kind == PackageFileKind::Binary {
            set_executable_permissions(&dest)?;
        }
        let digest = if rel_path == RELEASE_UBPK_REL_PATH {
            ubpk_file_blake3.clone()
        } else {
            encode_hex(&blake3_hash(bytes))
        };
        file_entries.push(PackageFileEntry {
            path: rel_path.clone(),
            bytes: bytes.len() as u64,
            blake3: digest,
            kind: *kind,
        });
    }

    let manifest = PackageManifest {
        schema_version: PACKAGE_MANIFEST_SCHEMA_VERSION,
        app_name: options.app_name.clone(),
        app_version: options.app_version.clone(),
        build_id: options.build_id.clone(),
        target_triple: options.target_triple.clone(),
        ubpk: PackageUbpkInfo {
            path: String::from(RELEASE_UBPK_REL_PATH),
            archive_blake3: ubpk_archive_blake3,
            manifest_bytes: ubpk_verified.manifest_bytes,
            payload_bytes: ubpk_verified.payload_bytes,
            entry_count: ubpk_verified.asset_count as u64,
        },
        files: file_entries,
    };

    let package_manifest_path = options.out_dir.join(PACKAGE_MANIFEST_FILE);
    write_file_creating_parents(&package_manifest_path, manifest.to_json_string().as_bytes())?;

    let mut symbol_entries = Vec::with_capacity(symbol_blobs.len());
    for (rel_path, (bytes, format)) in &symbol_blobs {
        let dest = symbols_out_dir.join(rel_path);
        write_file_creating_parents(&dest, bytes)?;
        symbol_entries.push(SymbolEntry {
            path: rel_path.clone(),
            blake3: encode_hex(&blake3_hash(bytes)),
            bytes: bytes.len() as u64,
            format: *format,
        });
    }

    let symbol_manifest = SymbolBundleManifest {
        schema_version: SYMBOL_BUNDLE_MANIFEST_SCHEMA_VERSION,
        build_id: options.build_id.clone(),
        target_triple: options.target_triple.clone(),
        binary_blake3: bin_blake3,
        symbols: symbol_entries,
    };

    let symbol_manifest_path = symbols_out_dir.join(SYMBOL_BUNDLE_MANIFEST_FILE);
    write_file_creating_parents(
        &symbol_manifest_path,
        symbol_manifest.to_json_string().as_bytes(),
    )?;

    Ok(PackageReport {
        out_dir: normalize_display_path(&options.out_dir),
        symbols_out_dir: normalize_display_path(&symbols_out_dir),
        package_manifest_path: normalize_display_path(&package_manifest_path),
        symbol_manifest_path: normalize_display_path(&symbol_manifest_path),
        manifest,
        symbol_manifest,
    })
}

pub fn verify_release_package(
    out_dir: &Path,
    symbols_dir: Option<&Path>,
) -> Result<PackageVerifyReport, PackageError> {
    let out_meta = fs::metadata(out_dir).map_err(|err| {
        PackageError::failed(
            "PACKAGE_DIR_INVALID",
            format!(
                "cannot access release directory `{}`: {err}",
                normalize_display_path(out_dir)
            ),
        )
    })?;
    if !out_meta.is_dir() {
        return Err(PackageError::failed(
            "PACKAGE_DIR_INVALID",
            format!(
                "release path `{}` is not a directory",
                normalize_display_path(out_dir)
            ),
        ));
    }

    let discovered_files = scan_release_directory_and_check_blacklist(out_dir)?;

    let manifest_path = out_dir.join(PACKAGE_MANIFEST_FILE);
    let manifest_raw = read_manifest_text(&manifest_path, "MANIFEST_MISSING")?;
    let manifest = PackageManifest::from_json_str(&manifest_raw)?;
    let binary_entry = manifest.binary_entry().ok_or_else(|| {
        PackageError::failed(
            "MANIFEST_INVALID",
            format!("`{PACKAGE_MANIFEST_FILE}` missing `binary` entry"),
        )
    })?;

    let mut verified_symbol_manifest: Option<SymbolBundleManifest> = None;
    let mut symbol_discovered_files: Option<BTreeSet<String>> = None;

    if let Some(sym_dir) = symbols_dir {
        let sym_meta = fs::metadata(sym_dir).map_err(|err| {
            PackageError::failed(
                "SYMBOLS_DIR_INVALID",
                format!(
                    "cannot access symbols directory `{}`: {err}",
                    normalize_display_path(sym_dir)
                ),
            )
        })?;
        if !sym_meta.is_dir() {
            return Err(PackageError::failed(
                "SYMBOLS_DIR_INVALID",
                format!(
                    "symbols path `{}` is not a directory",
                    normalize_display_path(sym_dir)
                ),
            ));
        }
        ensure_disjoint_directories(out_dir, sym_dir)?;

        let sym_manifest_path = sym_dir.join(SYMBOL_BUNDLE_MANIFEST_FILE);
        let sym_manifest_raw = read_manifest_text(&sym_manifest_path, "SYMBOL_MANIFEST_MISSING")?;
        let sym_manifest = SymbolBundleManifest::from_json_str(&sym_manifest_raw)?;

        if sym_manifest.build_id != manifest.build_id
            || sym_manifest.binary_blake3 != binary_entry.blake3
            || sym_manifest.target_triple != manifest.target_triple
        {
            return Err(PackageError::failed(
                "SYMBOL_TRIPLE_MISMATCH",
                format!(
                    "symbol sidecar triple mismatch: package=(build_id={}, binary_blake3={}, target_triple={}) vs symbols=(build_id={}, binary_blake3={}, target_triple={})",
                    manifest.build_id,
                    binary_entry.blake3,
                    manifest.target_triple,
                    sym_manifest.build_id,
                    sym_manifest.binary_blake3,
                    sym_manifest.target_triple
                ),
            ));
        }

        let sym_files = scan_directory_regular_files(sym_dir, SYMBOL_BUNDLE_MANIFEST_FILE)?;
        verified_symbol_manifest = Some(sym_manifest);
        symbol_discovered_files = Some(sym_files);
    }

    let expected_paths: BTreeSet<String> = manifest
        .files
        .iter()
        .map(|entry| entry.path.clone())
        .collect();

    if let Some(extra) = discovered_files.difference(&expected_paths).next() {
        return Err(PackageError::tampered(
            "UNREGISTERED_FILE",
            format!("unregistered file `{extra}` found in release package"),
        ));
    }

    if let Some(missing) = expected_paths.difference(&discovered_files).next() {
        return Err(PackageError::tampered(
            "MISSING_FILE",
            format!("registered file `{missing}` is missing from release package"),
        ));
    }

    for entry in &manifest.files {
        let full_path = out_dir.join(&entry.path);
        let bytes = fs::read(&full_path).map_err(|err| {
            PackageError::tampered(
                "FILE_READ_FAILED",
                format!("failed to read registered file `{}`: {err}", entry.path),
            )
        })?;
        if bytes.len() as u64 != entry.bytes {
            return Err(PackageError::tampered(
                "FILE_SIZE_MISMATCH",
                format!(
                    "size mismatch for `{}`: manifest={} actual={}",
                    entry.path,
                    entry.bytes,
                    bytes.len()
                ),
            ));
        }
        let actual_blake3 = encode_hex(&blake3_hash(&bytes));
        if actual_blake3 != entry.blake3 {
            return Err(PackageError::tampered(
                "FILE_HASH_MISMATCH",
                format!(
                    "blake3 mismatch for `{}`: manifest={} actual={actual_blake3}",
                    entry.path, entry.blake3
                ),
            ));
        }
    }

    let ubpk_path = out_dir.join(&manifest.ubpk.path);
    let ubpk_bytes = fs::read(&ubpk_path).map_err(|err| {
        PackageError::tampered(
            "UBPK_READ_FAILED",
            format!("failed to read `{}`: {err}", manifest.ubpk.path),
        )
    })?;
    let ubpk_report = verify_ubpk_bundle(&ubpk_bytes).map_err(|err| {
        PackageError::tampered(
            "UBPK_VERIFICATION_FAILED",
            format!("`{}` failed ubpk verification: {err}", manifest.ubpk.path),
        )
    })?;
    let actual_ubpk_blake3 = encode_hex(&ubpk_report.archive_blake3);
    if actual_ubpk_blake3 != manifest.ubpk.archive_blake3
        || ubpk_report.manifest_bytes != manifest.ubpk.manifest_bytes
        || ubpk_report.payload_bytes != manifest.ubpk.payload_bytes
        || ubpk_report.asset_count as u64 != manifest.ubpk.entry_count
    {
        return Err(PackageError::tampered(
            "UBPK_DIGEST_MISMATCH",
            format!(
                "`{}` verification summary does not match `{PACKAGE_MANIFEST_FILE}`",
                manifest.ubpk.path
            ),
        ));
    }

    let mut verified_symbols = 0usize;
    if let (Some(sym_dir), Some(sym_manifest), Some(sym_discovered)) = (
        symbols_dir,
        verified_symbol_manifest.as_ref(),
        symbol_discovered_files.as_ref(),
    ) {
        let expected_sym_paths: BTreeSet<String> = sym_manifest
            .symbols
            .iter()
            .map(|entry| entry.path.clone())
            .collect();

        if let Some(extra) = sym_discovered.difference(&expected_sym_paths).next() {
            return Err(PackageError::tampered(
                "UNREGISTERED_SYMBOL_FILE",
                format!("unregistered file `{extra}` found in symbols directory"),
            ));
        }
        if let Some(missing) = expected_sym_paths.difference(sym_discovered).next() {
            return Err(PackageError::tampered(
                "MISSING_SYMBOL_FILE",
                format!("registered symbol file `{missing}` is missing from symbols directory"),
            ));
        }
        for entry in &sym_manifest.symbols {
            let full_path = sym_dir.join(&entry.path);
            let bytes = fs::read(&full_path).map_err(|err| {
                PackageError::tampered(
                    "SYMBOL_READ_FAILED",
                    format!("failed to read symbol file `{}`: {err}", entry.path),
                )
            })?;
            if bytes.len() as u64 != entry.bytes {
                return Err(PackageError::tampered(
                    "SYMBOL_SIZE_MISMATCH",
                    format!(
                        "size mismatch for symbol `{}`: manifest={} actual={}",
                        entry.path,
                        entry.bytes,
                        bytes.len()
                    ),
                ));
            }
            let actual_blake3 = encode_hex(&blake3_hash(&bytes));
            if actual_blake3 != entry.blake3 {
                return Err(PackageError::tampered(
                    "SYMBOL_HASH_MISMATCH",
                    format!(
                        "blake3 mismatch for symbol `{}`: manifest={} actual={actual_blake3}",
                        entry.path, entry.blake3
                    ),
                ));
            }
        }
        verified_symbols = sym_manifest.symbols.len();
    }

    let verified_files = manifest.files.len();
    Ok(PackageVerifyReport {
        out_dir: normalize_display_path(out_dir),
        symbols_dir: symbols_dir.map(normalize_display_path),
        manifest,
        symbol_manifest: verified_symbol_manifest,
        verified_files,
        verified_symbols,
    })
}

pub(crate) fn run_package(args: &[String]) -> Result<String, HubError> {
    let mut out_dir: Option<PathBuf> = None;
    let mut symbols_out_dir: Option<PathBuf> = None;
    let mut bin_path: Option<PathBuf> = None;
    let mut assets_dir: Option<PathBuf> = None;
    let mut ubpk_path: Option<PathBuf> = None;
    let mut app_name: Option<String> = None;
    let mut app_version: Option<String> = None;
    let mut build_id: Option<String> = None;
    let mut target_triple: Option<String> = None;
    let mut symbol_paths: Vec<PathBuf> = Vec::new();
    let mut metadata_paths: Vec<PathBuf> = Vec::new();
    let mut json_output = false;

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if let Some((flag, value, consumed)) = split_flag_value(args, idx)? {
            match flag {
                "--out" => set_once(&mut out_dir, PathBuf::from(value), "--out", "package")?,
                "--symbols-out" => set_once(
                    &mut symbols_out_dir,
                    PathBuf::from(value),
                    "--symbols-out",
                    "package",
                )?,
                "--bin" => set_once(&mut bin_path, PathBuf::from(value), "--bin", "package")?,
                "--assets-dir" => set_once(
                    &mut assets_dir,
                    PathBuf::from(value),
                    "--assets-dir",
                    "package",
                )?,
                "--ubpk" => set_once(&mut ubpk_path, PathBuf::from(value), "--ubpk", "package")?,
                "--app-name" => {
                    set_once(&mut app_name, value.to_owned(), "--app-name", "package")?;
                }
                "--app-version" => set_once(
                    &mut app_version,
                    value.to_owned(),
                    "--app-version",
                    "package",
                )?,
                "--build-id" => {
                    set_once(&mut build_id, value.to_owned(), "--build-id", "package")?;
                }
                "--target-triple" => set_once(
                    &mut target_triple,
                    value.to_owned(),
                    "--target-triple",
                    "package",
                )?,
                "--symbol" => symbol_paths.push(PathBuf::from(value)),
                "--metadata" => metadata_paths.push(PathBuf::from(value)),
                other => {
                    return Err(HubError::InvalidArguments(format!(
                        "unknown flag `{other}` for `package`"
                    )));
                }
            }
            idx += consumed;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `package`"
            )));
        } else if out_dir.is_none() {
            out_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `package`"
            )));
        }
    }

    let Some(out_dir) = out_dir else {
        return Err(HubError::InvalidArguments(package_usage_error()));
    };
    let Some(bin_path) = bin_path else {
        return Err(HubError::InvalidArguments(String::from(
            "missing required flag `--bin <app_bin>` for `package`",
        )));
    };
    let Some(app_name) = app_name else {
        return Err(HubError::InvalidArguments(String::from(
            "missing required flag `--app-name <name>` for `package`",
        )));
    };
    let Some(app_version) = app_version else {
        return Err(HubError::InvalidArguments(String::from(
            "missing required flag `--app-version <ver>` for `package`",
        )));
    };
    let Some(build_id) = build_id else {
        return Err(HubError::InvalidArguments(String::from(
            "missing required flag `--build-id <id>` for `package`",
        )));
    };
    let Some(target_triple) = target_triple else {
        return Err(HubError::InvalidArguments(String::from(
            "missing required flag `--target-triple <triple>` for `package`",
        )));
    };

    let asset_input = match (assets_dir, ubpk_path) {
        (Some(dir), None) => PackageAssetInput::AssetsDir(dir),
        (None, Some(ubpk)) => PackageAssetInput::UbpkFile(ubpk),
        (Some(_), Some(_)) => {
            return Err(HubError::InvalidArguments(String::from(
                "cannot combine `--assets-dir` and `--ubpk` for `package`",
            )));
        }
        (None, None) => {
            return Err(HubError::InvalidArguments(String::from(
                "must pass either `--assets-dir <dir>` or `--ubpk <file.ubpk>` for `package`",
            )));
        }
    };

    let out_display = normalize_display_path(&out_dir);
    let options = PackageOptions {
        app_name,
        app_version,
        build_id,
        target_triple,
        bin_path,
        asset_input,
        out_dir,
        symbols_out_dir,
        symbol_paths,
        metadata_paths,
    };

    match build_release_package(&options) {
        Ok(report) => Ok(if json_output {
            report.to_json_string()
        } else {
            report.to_plain_text()
        }),
        Err(err) => Err(package_error_to_hub_error(
            "package",
            &out_display,
            json_output,
            err,
        )),
    }
}

pub(crate) fn run_package_verify(args: &[String]) -> Result<String, HubError> {
    let mut out_dir: Option<PathBuf> = None;
    let mut symbols_dir: Option<PathBuf> = None;
    let mut json_output = false;

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if let Some((flag, value, consumed)) = split_flag_value(args, idx)? {
            match flag {
                "--symbols-dir" => set_once(
                    &mut symbols_dir,
                    PathBuf::from(value),
                    "--symbols-dir",
                    "package-verify",
                )?,
                "--out" => set_once(
                    &mut out_dir,
                    PathBuf::from(value),
                    "--out",
                    "package-verify",
                )?,
                other => {
                    return Err(HubError::InvalidArguments(format!(
                        "unknown flag `{other}` for `package-verify`"
                    )));
                }
            }
            idx += consumed;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `package-verify`"
            )));
        } else if out_dir.is_none() {
            out_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `package-verify`"
            )));
        }
    }

    let Some(out_dir) = out_dir else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub package-verify <out_dir> [--symbols-dir <dir>] [--json]",
        )));
    };

    let out_display = normalize_display_path(&out_dir);
    match verify_release_package(&out_dir, symbols_dir.as_deref()) {
        Ok(report) => Ok(if json_output {
            report.to_json_string()
        } else {
            report.to_plain_text()
        }),
        Err(err) => Err(package_error_to_hub_error(
            "package-verify",
            &out_display,
            json_output,
            err,
        )),
    }
}

fn package_usage_error() -> String {
    String::from(
        "usage: unbound-engine-hub package --out <out_dir> --bin <app_bin> (--assets-dir <dir> | --ubpk <file.ubpk>) --app-name <name> --app-version <ver> --build-id <id> --target-triple <triple> [--symbols-out <dir>] [--symbol <file>]... [--metadata <file>]... [--json]",
    )
}

fn package_error_to_hub_error(
    command: &'static str,
    out_dir: &str,
    json_output: bool,
    err: PackageError,
) -> HubError {
    let exit_code = err.kind.exit_code();
    let schema_version = if command == "package" {
        PACKAGE_COMMAND_JSON_SCHEMA_VERSION
    } else {
        PACKAGE_VERIFY_JSON_SCHEMA_VERSION
    };
    let report = if json_output {
        JsonValue::object([
            ("command", JsonValue::string(command)),
            ("error_code", JsonValue::string(err.code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(&err.message)),
            ("out_dir", JsonValue::string(out_dir)),
            ("schema_version", JsonValue::U64(schema_version)),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string()
    } else {
        format!(
            "{command}: status=failed code={} exit_code={exit_code} out_dir={out_dir} message={}",
            err.code, err.message
        )
    };

    match err.kind {
        PackageFailureKind::Failed => HubError::PackageFailed {
            code: err.code,
            report,
        },
        PackageFailureKind::Tampered => HubError::PackageTampered {
            code: err.code,
            report,
        },
    }
}

fn split_flag_value(args: &[String], idx: usize) -> Result<Option<(&str, &str, usize)>, HubError> {
    let arg = args[idx].as_str();
    if !arg.starts_with("--") {
        return Ok(None);
    }
    if let Some((flag, value)) = arg.split_once('=') {
        if value.contains('\0') {
            return Err(HubError::InvalidArguments(format!(
                "flag `{flag}` value must not contain NUL bytes"
            )));
        }
        return Ok(Some((flag, value, 1)));
    }
    let Some(value) = args.get(idx + 1).map(String::as_str) else {
        return Err(HubError::InvalidArguments(format!(
            "missing value for `{arg}`"
        )));
    };
    if value.contains('\0') {
        return Err(HubError::InvalidArguments(format!(
            "flag `{arg}` value must not contain NUL bytes"
        )));
    }
    Ok(Some((arg, value, 2)))
}

fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str, command: &str) -> Result<(), HubError> {
    if slot.is_some() {
        return Err(HubError::InvalidArguments(format!(
            "duplicate flag `{flag}` for `{command}`"
        )));
    }
    *slot = Some(value);
    Ok(())
}

fn validate_non_empty_field(name: &str, value: &str) -> Result<(), PackageError> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(PackageError::failed(
            "INVALID_METADATA_FIELD",
            format!("`{name}` must be a non-empty string without NUL bytes"),
        ));
    }
    Ok(())
}

fn ensure_disjoint_directories(out_dir: &Path, symbols_dir: &Path) -> Result<(), PackageError> {
    let norm_out = normalize_absolute_path(out_dir)?;
    let norm_sym = normalize_absolute_path(symbols_dir)?;
    if norm_sym.starts_with(&norm_out) || norm_out.starts_with(&norm_sym) {
        return Err(PackageError::failed(
            "SYMBOLS_DIR_OVERLAPS_PACKAGE",
            format!(
                "symbols directory `{}` must reside strictly outside release directory `{}`",
                normalize_display_path(symbols_dir),
                normalize_display_path(out_dir)
            ),
        ));
    }
    Ok(())
}

fn normalize_absolute_path(path: &Path) -> Result<PathBuf, PackageError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| {
                PackageError::failed(
                    "PATH_RESOLUTION_FAILED",
                    format!("failed to resolve current directory: {err}"),
                )
            })?
            .join(path)
    };

    let lexical = normalize_lexical(&absolute);
    let mut existing = lexical.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            break;
        };
        existing = parent;
    }

    let mut resolved = if existing.exists() {
        fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf())
    } else {
        existing.to_path_buf()
    };
    for component in tail.into_iter().rev() {
        resolved.push(component);
    }
    Ok(normalize_lexical(&resolved))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn extract_regular_file_name(path: &Path, label: &str) -> Result<String, PackageError> {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(PackageError::failed(
            "INVALID_INPUT_PATH",
            format!(
                "{label} path `{}` must end with a valid UTF-8 filename",
                normalize_display_path(path)
            ),
        ));
    };
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') {
        return Err(PackageError::failed(
            "INVALID_INPUT_PATH",
            format!("{label} filename `{name}` is invalid"),
        ));
    }
    Ok(name.to_owned())
}

fn read_regular_file(path: &Path, label: &str) -> Result<Vec<u8>, PackageError> {
    let meta = fs::metadata(path).map_err(|err| {
        PackageError::failed(
            "INPUT_IO_ERROR",
            format!(
                "cannot read {label} file `{}`: {err}",
                normalize_display_path(path)
            ),
        )
    })?;
    if !meta.is_file() {
        return Err(PackageError::failed(
            "INPUT_NOT_A_FILE",
            format!(
                "{label} path `{}` must be a regular file",
                normalize_display_path(path)
            ),
        ));
    }
    fs::read(path).map_err(|err| {
        PackageError::failed(
            "INPUT_IO_ERROR",
            format!(
                "failed to read {label} file `{}`: {err}",
                normalize_display_path(path)
            ),
        )
    })
}

fn collect_dsym_directory_files(
    root: &Path,
    current: &Path,
    base_rel: &str,
    out: &mut BTreeMap<String, (Vec<u8>, SymbolFormat)>,
) -> Result<(), PackageError> {
    let initial_len = out.len();
    walk_dsym_directory(root, current, base_rel, out)?;
    if out.len() == initial_len {
        return Err(PackageError::failed(
            "EMPTY_SYMBOL_BUNDLE",
            format!(
                "`.dSYM` bundle directory `{}` contains no regular files",
                normalize_display_path(root)
            ),
        ));
    }
    Ok(())
}

fn walk_dsym_directory(
    root: &Path,
    current: &Path,
    base_rel: &str,
    out: &mut BTreeMap<String, (Vec<u8>, SymbolFormat)>,
) -> Result<(), PackageError> {
    let read_dir = fs::read_dir(current).map_err(|err| {
        PackageError::failed(
            "INPUT_IO_ERROR",
            format!(
                "failed to read `.dSYM` directory `{}`: {err}",
                normalize_display_path(current)
            ),
        )
    })?;
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|err| {
            PackageError::failed(
                "INPUT_IO_ERROR",
                format!(
                    "failed to iterate `.dSYM` directory `{}`: {err}",
                    normalize_display_path(current)
                ),
            )
        })?;
        children.push(entry.path());
    }
    children.sort();

    for child in children {
        let rel = child.strip_prefix(root).map_err(|err| {
            PackageError::failed(
                "INPUT_IO_ERROR",
                format!(
                    "failed to relativize `{}`: {err}",
                    normalize_display_path(&child)
                ),
            )
        })?;
        let rel_str = canonical_rel_path_from_path(rel)?;
        let meta = fs::symlink_metadata(&child).map_err(|err| {
            PackageError::failed(
                "INPUT_IO_ERROR",
                format!("failed to stat `{}`: {err}", normalize_display_path(&child)),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(PackageError::failed(
                "SYMLINK_NOT_ALLOWED",
                format!("symlink `{base_rel}/{rel_str}` inside `.dSYM` bundle is not permitted"),
            ));
        }
        if meta.is_dir() {
            walk_dsym_directory(root, &child, base_rel, out)?;
        } else if meta.is_file() {
            let full_rel = format!("{base_rel}/{rel_str}");
            if out.contains_key(&full_rel) {
                return Err(PackageError::failed(
                    "DUPLICATE_SYMBOL_FILE",
                    format!("duplicate symbol output path `{full_rel}`"),
                ));
            }
            let bytes = fs::read(&child).map_err(|err| {
                PackageError::failed(
                    "INPUT_IO_ERROR",
                    format!(
                        "failed to read `.dSYM` file `{}`: {err}",
                        normalize_display_path(&child)
                    ),
                )
            })?;
            out.insert(full_rel, (bytes, SymbolFormat::Dsym));
        } else {
            return Err(PackageError::failed(
                "UNSUPPORTED_FILE_TYPE",
                format!("unsupported special file `{base_rel}/{rel_str}` inside `.dSYM` bundle"),
            ));
        }
    }
    Ok(())
}

fn ensure_output_safe_to_clean(
    out_dir: &Path,
    label: &str,
    options: &PackageOptions,
) -> Result<(), PackageError> {
    let norm_out = normalize_absolute_path(out_dir)?;
    if norm_out.parent().is_none() {
        return Err(PackageError::failed(
            "UNSAFE_OUTPUT_DIR",
            format!(
                "{label} directory `{}` cannot be filesystem root",
                normalize_display_path(out_dir)
            ),
        ));
    }
    let mut input_paths: Vec<&Path> = vec![options.bin_path.as_path()];
    match &options.asset_input {
        PackageAssetInput::AssetsDir(dir) => input_paths.push(dir.as_path()),
        PackageAssetInput::UbpkFile(file) => input_paths.push(file.as_path()),
    }
    for meta in &options.metadata_paths {
        input_paths.push(meta.as_path());
    }
    for sym in &options.symbol_paths {
        input_paths.push(sym.as_path());
    }
    for input in input_paths {
        let norm_input = normalize_absolute_path(input)?;
        if norm_input.starts_with(&norm_out) {
            return Err(PackageError::failed(
                "OUTPUT_OVERLAPS_INPUT",
                format!(
                    "{label} directory `{}` overlaps input path `{}`",
                    normalize_display_path(out_dir),
                    normalize_display_path(input)
                ),
            ));
        }
    }
    Ok(())
}

fn prepare_output_dir(dir: &Path, label: &str) -> Result<(), PackageError> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(PackageError::failed(
                "OUTPUT_PATH_NOT_DIR",
                format!(
                    "{label} path `{}` exists and is not a directory",
                    normalize_display_path(dir)
                ),
            ));
        }
        let read_dir = fs::read_dir(dir).map_err(|err| {
            PackageError::failed(
                "OUTPUT_IO_ERROR",
                format!(
                    "failed to read existing {label} directory `{}`: {err}",
                    normalize_display_path(dir)
                ),
            )
        })?;
        for entry in read_dir {
            let entry = entry.map_err(|err| {
                PackageError::failed(
                    "OUTPUT_IO_ERROR",
                    format!(
                        "failed to iterate existing {label} directory `{}`: {err}",
                        normalize_display_path(dir)
                    ),
                )
            })?;
            let child = entry.path();
            let child_meta = fs::symlink_metadata(&child).map_err(|err| {
                PackageError::failed(
                    "OUTPUT_IO_ERROR",
                    format!(
                        "failed to stat stale entry `{}`: {err}",
                        normalize_display_path(&child)
                    ),
                )
            })?;
            let remove_res = if child_meta.is_dir() && !child_meta.file_type().is_symlink() {
                fs::remove_dir_all(&child)
            } else {
                fs::remove_file(&child)
            };
            remove_res.map_err(|err| {
                PackageError::failed(
                    "OUTPUT_IO_ERROR",
                    format!(
                        "failed to clean stale entry `{}` in {label} directory: {err}",
                        normalize_display_path(&child)
                    ),
                )
            })?;
        }
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|err| {
        PackageError::failed(
            "OUTPUT_IO_ERROR",
            format!(
                "failed to create {label} directory `{}`: {err}",
                normalize_display_path(dir)
            ),
        )
    })
}

#[cfg(unix)]
fn set_executable_permissions(path: &Path) -> Result<(), PackageError> {
    use std::os::unix::fs::PermissionsExt as _;

    let perms = fs::Permissions::from_mode(0o755);
    fs::set_permissions(path, perms).map_err(|err| {
        PackageError::failed(
            "OUTPUT_IO_ERROR",
            format!(
                "failed to set executable permissions on `{}`: {err}",
                normalize_display_path(path)
            ),
        )
    })
}

#[cfg(not(unix))]
fn set_executable_permissions(_path: &Path) -> Result<(), PackageError> {
    Ok(())
}

fn write_file_creating_parents(path: &Path, bytes: &[u8]) -> Result<(), PackageError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            PackageError::failed(
                "OUTPUT_IO_ERROR",
                format!(
                    "failed to create parent directory `{}`: {err}",
                    normalize_display_path(parent)
                ),
            )
        })?;
    }
    fs::write(path, bytes).map_err(|err| {
        PackageError::failed(
            "OUTPUT_IO_ERROR",
            format!("failed to write `{}`: {err}", normalize_display_path(path)),
        )
    })
}

fn read_manifest_text(path: &Path, missing_code: &'static str) -> Result<String, PackageError> {
    let meta = fs::metadata(path).map_err(|err| {
        PackageError::failed(
            missing_code,
            format!(
                "cannot read manifest `{}`: {err}",
                normalize_display_path(path)
            ),
        )
    })?;
    if !meta.is_file() {
        return Err(PackageError::failed(
            missing_code,
            format!(
                "manifest path `{}` is not a regular file",
                normalize_display_path(path)
            ),
        ));
    }
    if meta.len() > MAX_PACKAGE_MANIFEST_BYTES {
        return Err(PackageError::failed(
            "MANIFEST_TOO_LARGE",
            format!(
                "manifest `{}` exceeds maximum allowed size of {MAX_PACKAGE_MANIFEST_BYTES} bytes",
                normalize_display_path(path)
            ),
        ));
    }
    fs::read_to_string(path).map_err(|err| {
        PackageError::failed(
            "MANIFEST_IO_ERROR",
            format!(
                "failed to read manifest `{}`: {err}",
                normalize_display_path(path)
            ),
        )
    })
}

fn is_forbidden_component(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if FORBIDDEN_DIR_NAMES.iter().any(|dir| lower == *dir) {
        return true;
    }
    FORBIDDEN_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

fn scan_release_directory_and_check_blacklist(
    root: &Path,
) -> Result<BTreeSet<String>, PackageError> {
    let mut files = BTreeSet::new();
    walk_directory(root, root, PACKAGE_MANIFEST_FILE, true, &mut files)?;
    Ok(files)
}

fn scan_directory_regular_files(
    root: &Path,
    skip_root_file: &str,
) -> Result<BTreeSet<String>, PackageError> {
    let mut files = BTreeSet::new();
    walk_directory(root, root, skip_root_file, false, &mut files)?;
    Ok(files)
}

fn walk_directory(
    root: &Path,
    current: &Path,
    skip_root_file: &str,
    enforce_blacklist: bool,
    out_files: &mut BTreeSet<String>,
) -> Result<(), PackageError> {
    let read_dir = fs::read_dir(current).map_err(|err| {
        PackageError::failed(
            "DIR_SCAN_ERROR",
            format!(
                "failed to read directory `{}`: {err}",
                normalize_display_path(current)
            ),
        )
    })?;

    let mut children: Vec<PathBuf> = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|err| {
            PackageError::failed(
                "DIR_SCAN_ERROR",
                format!(
                    "failed to iterate directory `{}`: {err}",
                    normalize_display_path(current)
                ),
            )
        })?;
        children.push(entry.path());
    }
    children.sort();

    for child in children {
        let rel = child.strip_prefix(root).map_err(|err| {
            PackageError::failed(
                "DIR_SCAN_ERROR",
                format!(
                    "failed to relativize `{}`: {err}",
                    normalize_display_path(&child)
                ),
            )
        })?;
        let rel_str = canonical_rel_path_from_path(rel)?;
        let file_name = child.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            PackageError::failed(
                "INVALID_UTF8_PATH",
                format!(
                    "non-UTF-8 path encountered under `{}`",
                    normalize_display_path(root)
                ),
            )
        })?;

        if enforce_blacklist && is_forbidden_component(file_name) {
            return Err(PackageError::failed(
                "FORBIDDEN_ARTIFACT_PRESENT",
                format!("forbidden debug/editor artifact `{rel_str}` found in release directory"),
            ));
        }

        let meta = fs::symlink_metadata(&child).map_err(|err| {
            PackageError::failed(
                "DIR_SCAN_ERROR",
                format!("failed to stat `{rel_str}`: {err}"),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(PackageError::failed(
                "SYMLINK_NOT_ALLOWED",
                format!("symlink `{rel_str}` is not permitted in release package"),
            ));
        }
        if meta.is_dir() {
            walk_directory(root, &child, skip_root_file, enforce_blacklist, out_files)?;
        } else if meta.is_file() {
            if rel_str != skip_root_file {
                out_files.insert(rel_str);
            }
        } else {
            return Err(PackageError::failed(
                "UNSUPPORTED_FILE_TYPE",
                format!("unsupported special file `{rel_str}` in package directory"),
            ));
        }
    }

    Ok(())
}

fn canonical_rel_path_from_path(rel: &Path) -> Result<String, PackageError> {
    let mut segments: Vec<String> = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => {
                let text = part.to_str().ok_or_else(|| {
                    PackageError::failed(
                        "INVALID_UTF8_PATH",
                        String::from("package path contains non-UTF-8 segment"),
                    )
                })?;
                segments.push(text.to_owned());
            }
            _ => {
                return Err(PackageError::failed(
                    "INVALID_REL_PATH",
                    format!("invalid relative path `{}`", normalize_display_path(rel)),
                ));
            }
        }
    }
    if segments.is_empty() {
        return Err(PackageError::failed(
            "INVALID_REL_PATH",
            String::from("relative path cannot be empty"),
        ));
    }
    Ok(segments.join("/"))
}

fn require_u64(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
    file_name: &str,
) -> Result<u64, PackageError> {
    obj.get(key)
        .and_then(|value| value.as_u64().ok())
        .ok_or_else(|| {
            PackageError::failed(
                "MANIFEST_INVALID",
                format!("`{file_name}` missing valid unsigned integer field `{key}`"),
            )
        })
}

fn require_non_empty_string(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
    file_name: &str,
) -> Result<String, PackageError> {
    let Some(text) = obj.get(key).and_then(|value| value.as_str().ok()) else {
        return Err(PackageError::failed(
            "MANIFEST_INVALID",
            format!("`{file_name}` missing string field `{key}`"),
        ));
    };
    if text.trim().is_empty() || text.contains('\0') {
        return Err(PackageError::failed(
            "MANIFEST_INVALID",
            format!("`{file_name}` field `{key}` must be non-empty without NUL bytes"),
        ));
    }
    Ok(text.to_owned())
}

fn require_canonical_rel_path(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
    file_name: &str,
) -> Result<String, PackageError> {
    let raw = require_non_empty_string(obj, key, file_name)?;
    if raw.starts_with('/') || raw.ends_with('/') || raw.contains('\\') {
        return Err(PackageError::failed(
            "MANIFEST_INVALID",
            format!("`{file_name}` field `{key}` has non-canonical path `{raw}`"),
        ));
    }
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(PackageError::failed(
                "MANIFEST_INVALID",
                format!("`{file_name}` field `{key}` has invalid path segment in `{raw}`"),
            ));
        }
    }
    Ok(raw)
}

fn require_blake3_hex(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
    file_name: &str,
) -> Result<String, PackageError> {
    let raw = require_non_empty_string(obj, key, file_name)?;
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(PackageError::failed(
            "MANIFEST_INVALID",
            format!(
                "`{file_name}` field `{key}` must be a 64-character lowercase hex blake3 digest"
            ),
        ));
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::PackageError;

    fn propagate(result: Result<(), PackageError>) -> Result<(), Box<dyn Error>> {
        result?;
        Ok(())
    }

    #[test]
    fn package_error_implements_display_and_std_error() {
        let failed = PackageError::failed("MANIFEST_INVALID", "missing version");
        assert_eq!(failed.to_string(), "MANIFEST_INVALID: missing version");
        assert!(failed.source().is_none());
        assert!(propagate(Err(failed)).is_err());

        let tampered = PackageError::tampered("DIGEST_MISMATCH", "archive hash mismatch");
        assert_eq!(
            tampered.to_string(),
            "DIGEST_MISMATCH: archive hash mismatch"
        );
        assert!(tampered.source().is_none());
        assert!(propagate(Err(tampered)).is_err());
    }
}
