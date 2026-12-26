//! 稳定资产唯一标识 [`AssetUid`]、资产类型分类与相对路径规范化工具。

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::AssetError;

/// 资产全局唯一标识（128 位确定性或持久化 UID）。
///
/// 序列化为 32 位小写十六进制文本，确保 `.meta`、`.scene.ron` 与 `.prefab.ron`
/// 具备极佳的人类与 AI 可读性。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssetUid(u128);

impl AssetUid {
    /// 空占位标识。
    pub const NIL: Self = Self(0);

    /// 从原始 128 位整数构造 [`AssetUid`]。
    #[must_use]
    pub const fn from_u128(raw: u128) -> Self {
        Self(raw)
    }

    /// 返回底层 128 位无符号整数表示。
    #[must_use]
    pub const fn as_u128(self) -> u128 {
        self.0
    }

    /// 判断是否为空占位标识。
    #[must_use]
    pub const fn is_nil(self) -> bool {
        self.0 == 0
    }

    /// 基于规范化相对路径使用 `BLAKE3` 确定性派生稳定 [`AssetUid`]。
    ///
    /// 同一路径在任意平台、任意时间生成的 UID 完全一致，不依赖系统随机源或墙钟时间。
    #[must_use]
    pub fn from_path(normalized_path: &str) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"unbound-engine-asset-uid-v1:");
        hasher.update(normalized_path.as_bytes());
        let hash = hasher.finalize();
        let bytes = hash.as_bytes();
        let mut raw = [0_u8; 16];
        raw.copy_from_slice(&bytes[..16]);
        let value = u128::from_be_bytes(raw);
        if value == 0 { Self(1) } else { Self(value) }
    }

    /// 导出 32 位小写十六进制字符串表示。
    #[must_use]
    pub fn to_hex(self) -> String {
        format!("{:032x}", self.0)
    }

    /// 从 32 位十六进制字符串解析 [`AssetUid`]。
    pub fn from_hex(hex: &str) -> Result<Self, AssetError> {
        let trimmed = hex.trim();
        if trimmed.len() != 32 {
            return Err(AssetError::Deserialize {
                path: String::from("<uid>"),
                message: format!("expected 32 hex chars for AssetUid, got {}", trimmed.len()),
            });
        }
        let parsed = u128::from_str_radix(trimmed, 16).map_err(|err| AssetError::Deserialize {
            path: String::from("<uid>"),
            message: format!("invalid AssetUid hex `{trimmed}`: {err}"),
        })?;
        Ok(Self(parsed))
    }
}

impl fmt::Display for AssetUid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

impl FromStr for AssetUid {
    type Err = AssetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for AssetUid {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for AssetUid {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_hex(&raw).map_err(serde::de::Error::custom)
    }
}

/// 资产管线支持的源资产逻辑分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AssetKind {
    /// glTF 2.0 场景/网格源资产（`.gltf` / `.glb`）。
    Gltf,
    /// 纹理与 HDR 环境贴图源资产（`.png` / `.hdr` / `.exr`）。
    Texture,
    /// 音频源资产（`.wav` / `.ogg`）。
    Audio,
    /// RON 场景描述文件（`.scene.ron`）。
    Scene,
    /// RON 预制体描述文件（`.prefab.ron`）。
    Prefab,
    /// 通用 RON 配置或数据资产（`.ron`）。
    RonData,
    /// 未特化的原始二进制资产（含烘焙探针体积 `.sh9` / `.lpv` 等二进制载荷）。
    Binary,
}

impl AssetKind {
    /// 判断规范化相对路径是否指向 HDRI / OpenEXR 环境贴图源资产（`.hdr` / `.exr`）。
    #[must_use]
    pub fn is_environment_map_path(path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        lower.ends_with(".hdr") || lower.ends_with(".exr")
    }

    /// 判断规范化相对路径是否指向烘焙 SH9 光照探针体积二进制资产（`.sh9` / `.lpv` / `.sh9.bin`）。
    #[must_use]
    pub fn is_light_probe_volume_path(path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        lower.ends_with(".sh9") || lower.ends_with(".lpv") || lower.ends_with(".sh9.bin")
    }

    /// 根据规范化相对路径的后缀推断 [`AssetKind`]。
    #[must_use]
    pub fn from_path(path: &str) -> Self {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".scene.ron") {
            Self::Scene
        } else if lower.ends_with(".prefab.ron") {
            Self::Prefab
        } else if lower.ends_with(".ron") {
            Self::RonData
        } else if lower.ends_with(".gltf") || lower.ends_with(".glb") {
            Self::Gltf
        } else if lower.ends_with(".png") || Self::is_environment_map_path(&lower) {
            Self::Texture
        } else if lower.ends_with(".wav") || lower.ends_with(".ogg") {
            Self::Audio
        } else {
            Self::Binary
        }
    }
}

/// 面向 `.scene.ron`、`.prefab.ron` 与运行时的资产引用。
///
/// 优先使用稳定 [`AssetUid`] 解析（免疫资产改名与目录移动），缺失或未命中时按 `path` 兜底。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetRef {
    /// 稳定的资产唯一标识。
    #[serde(default)]
    pub uid: Option<AssetUid>,
    /// 原相对路径兜底（可选）。
    #[serde(default)]
    pub path: Option<String>,
}

impl AssetRef {
    /// 构造同时携带 `uid` 与原路径兜底的 [`AssetRef`]。
    #[must_use]
    pub fn new(uid: AssetUid, fallback_path: impl Into<String>) -> Self {
        Self {
            uid: Some(uid),
            path: Some(fallback_path.into()),
        }
    }

    /// 构造仅通过 [`AssetUid`] 解析的引用。
    #[must_use]
    pub const fn by_uid(uid: AssetUid) -> Self {
        Self {
            uid: Some(uid),
            path: None,
        }
    }

    /// 构造仅通过相对路径解析的引用。
    #[must_use]
    pub fn by_path(path: impl Into<String>) -> Self {
        Self {
            uid: None,
            path: Some(path.into()),
        }
    }

    /// 返回用于日志与报错的可读描述文本。
    #[must_use]
    pub fn describe(&self) -> String {
        match (&self.uid, &self.path) {
            (Some(uid), Some(path)) => format!("uid:{uid} (fallback:{path})"),
            (Some(uid), None) => format!("uid:{uid}"),
            (None, Some(path)) => format!("path:{path}"),
            (None, None) => String::from("<empty-ref>"),
        }
    }
}

/// 将任意相对资产路径规范化为 POSIX `/` 风格，并拒绝路径穿越。
pub fn normalize_asset_path(raw: &str) -> Result<String, AssetError> {
    let replaced = raw.replace('\\', "/");
    let mut segments = Vec::new();
    for segment in replaced.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(AssetError::InvalidPath {
                path: raw.to_owned(),
                message: String::from("parent directory traversal `..` is not allowed"),
            });
        }
        segments.push(segment);
    }
    if segments.is_empty() {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from("asset path must not be empty"),
        });
    }
    Ok(segments.join("/"))
}

#[cfg(test)]
mod tests {
    use super::{AssetKind, AssetRef, AssetUid, normalize_asset_path};

    #[test]
    fn uid_from_path_is_deterministic() {
        let a = AssetUid::from_path("models/hero.gltf");
        let b = AssetUid::from_path("models/hero.gltf");
        let c = AssetUid::from_path("models/enemy.gltf");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(!a.is_nil());
    }

    #[test]
    fn uid_hex_roundtrip() {
        let uid = AssetUid::from_path("scenes/main.scene.ron");
        let hex = uid.to_hex();
        assert_eq!(hex.len(), 32);
        let parsed = AssetUid::from_hex(&hex).unwrap_or(AssetUid::NIL);
        assert_eq!(parsed, uid);
    }

    #[test]
    fn normalize_rejects_traversal() {
        assert_eq!(
            normalize_asset_path("./textures\\ui//icon.png").ok(),
            Some(String::from("textures/ui/icon.png"))
        );
        assert!(normalize_asset_path("../secret.ron").is_err());
        assert!(normalize_asset_path("").is_err());
    }

    #[test]
    fn asset_kind_detection_covers_supported_formats() {
        assert_eq!(AssetKind::from_path("levels/a.scene.ron"), AssetKind::Scene);
        assert_eq!(
            AssetKind::from_path("prefabs/p.prefab.ron"),
            AssetKind::Prefab
        );
        assert_eq!(AssetKind::from_path("config/a.ron"), AssetKind::RonData);
        assert_eq!(AssetKind::from_path("mesh/hero.glb"), AssetKind::Gltf);
        assert_eq!(AssetKind::from_path("tex/albedo.PNG"), AssetKind::Texture);
        assert_eq!(AssetKind::from_path("env/studio.hdr"), AssetKind::Texture);
        assert_eq!(AssetKind::from_path("env/sky.EXR"), AssetKind::Texture);
        assert!(AssetKind::is_environment_map_path("env/studio.hdr"));
        assert!(AssetKind::is_environment_map_path("env/sky.EXR"));
        assert!(!AssetKind::is_environment_map_path("tex/albedo.png"));
        assert_eq!(AssetKind::from_path("sfx/hit.wav"), AssetKind::Audio);
        assert_eq!(AssetKind::from_path("bgm/theme.ogg"), AssetKind::Audio);
        assert_eq!(AssetKind::from_path("gi/hall.sh9"), AssetKind::Binary);
        assert_eq!(AssetKind::from_path("gi/hall.lpv"), AssetKind::Binary);
        assert_eq!(AssetKind::from_path("gi/hall.sh9.bin"), AssetKind::Binary);
        assert!(AssetKind::is_light_probe_volume_path("gi/hall.sh9"));
        assert!(AssetKind::is_light_probe_volume_path("gi/hall.LPV"));
        assert!(AssetKind::is_light_probe_volume_path("gi/hall.sh9.bin"));
        assert!(!AssetKind::is_light_probe_volume_path("raw/data.bin"));
        assert_eq!(AssetKind::from_path("raw/data.bin"), AssetKind::Binary);

        let r = AssetRef::by_path("levels/a.scene.ron");
        assert_eq!(r.describe(), "path:levels/a.scene.ron");
    }
}
