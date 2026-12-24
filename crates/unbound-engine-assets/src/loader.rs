//! 可扩展 [`AssetLoader`] Trait 与内置纯 CPU 无头源资产加载器。
//!
//! 覆盖架构基线要求的全部源资产类型：glTF 2.0（`.gltf` / `.glb`）、PNG、WAV、OGG、
//! 通用文本/RON 与原始二进制字节，全程零 GPU、零窗口、零音频硬件依赖。

use std::marker::PhantomData;

use serde::de::DeserializeOwned;

use crate::error::AssetError;
use crate::handle::{Asset, FallbackAsset};
use crate::meta::AssetMeta;
use crate::uid::AssetKind;

/// 将原始字节与 `.meta` 元数据解码为强类型资产的纯 CPU 加载器接口。
pub trait AssetLoader<T: Asset>: Send + Sync {
    /// 执行无头解析，失败时返回结构化 [`AssetError`]（严禁 panic）。
    fn load(&self, bytes: &[u8], meta: &AssetMeta) -> Result<T, AssetError>;
}

/// 原始二进制字节资产。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryAsset {
    /// 原始字节内容。
    pub bytes: Vec<u8>,
    /// 字节内容的 `BLAKE3` 哈希。
    pub blake3_hash: [u8; 32],
}

impl Asset for BinaryAsset {
    const TYPE_NAME: &'static str = "BinaryAsset";
    const KIND: AssetKind = AssetKind::Binary;
}

impl FallbackAsset for BinaryAsset {
    fn fallback() -> Self {
        Self {
            bytes: Vec::new(),
            blake3_hash: *blake3::hash(&[]).as_bytes(),
        }
    }
}

/// 原始二进制字节加载器。
#[derive(Debug, Default, Clone, Copy)]
pub struct BinaryAssetLoader;

impl AssetLoader<BinaryAsset> for BinaryAssetLoader {
    fn load(&self, bytes: &[u8], _meta: &AssetMeta) -> Result<BinaryAsset, AssetError> {
        Ok(BinaryAsset {
            bytes: bytes.to_vec(),
            blake3_hash: *blake3::hash(bytes).as_bytes(),
        })
    }
}

/// UTF-8 文本资产。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextAsset {
    /// 已校验为合法 UTF-8 的文本内容。
    pub text: String,
}

impl Asset for TextAsset {
    const TYPE_NAME: &'static str = "TextAsset";
    const KIND: AssetKind = AssetKind::RonData;
}

impl FallbackAsset for TextAsset {
    fn fallback() -> Self {
        Self {
            text: String::new(),
        }
    }
}

/// UTF-8 文本加载器。
#[derive(Debug, Default, Clone, Copy)]
pub struct TextAssetLoader;

impl AssetLoader<TextAsset> for TextAssetLoader {
    fn load(&self, bytes: &[u8], meta: &AssetMeta) -> Result<TextAsset, AssetError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|err| AssetError::Deserialize {
                path: meta.source_path.clone(),
                message: format!("invalid UTF-8 text: {err}"),
            })?
            .to_owned();
        Ok(TextAsset { text })
    }
}

/// glTF 2.0 源资产容器（支持 `.gltf` JSON 与 `.glb` 二进制封装）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GltfSourceAsset {
    /// `true` 表示 `.glb` 二进制封装，`false` 表示 `.gltf` JSON 文本。
    pub is_binary_glb: bool,
    /// 已通过头部校验的原始源字节。
    pub raw_bytes: Vec<u8>,
}

impl Asset for GltfSourceAsset {
    const TYPE_NAME: &'static str = "GltfSourceAsset";
    const KIND: AssetKind = AssetKind::Gltf;
}

impl FallbackAsset for GltfSourceAsset {
    fn fallback() -> Self {
        Self {
            is_binary_glb: false,
            raw_bytes: br#"{"asset":{"version":"2.0"}}"#.to_vec(),
        }
    }
}

/// glTF 2.0 纯 CPU 源资产加载器（校验 `.glb` 魔数或 `.gltf` UTF-8 JSON 对象头）。
#[derive(Debug, Default, Clone, Copy)]
pub struct GltfAssetLoader;

impl AssetLoader<GltfSourceAsset> for GltfAssetLoader {
    fn load(&self, bytes: &[u8], meta: &AssetMeta) -> Result<GltfSourceAsset, AssetError> {
        if bytes.len() >= 12 && &bytes[0..4] == b"glTF" {
            let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            if version != 2 {
                return Err(AssetError::UnsupportedSchemaVersion {
                    kind: "glb",
                    expected: 2,
                    found: version,
                });
            }
            return Ok(GltfSourceAsset {
                is_binary_glb: true,
                raw_bytes: bytes.to_vec(),
            });
        }

        let text = std::str::from_utf8(bytes).map_err(|err| AssetError::Deserialize {
            path: meta.source_path.clone(),
            message: format!("invalid glTF UTF-8 content: {err}"),
        })?;
        let trimmed = text.trim();
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            return Err(AssetError::Deserialize {
                path: meta.source_path.clone(),
                message: String::from("invalid glTF JSON root object"),
            });
        }
        Ok(GltfSourceAsset {
            is_binary_glb: false,
            raw_bytes: bytes.to_vec(),
        })
    }
}

/// 图像源资产格式分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    /// PNG 无损纹理格式。
    Png,
}

/// 纯 CPU PNG 图像源资产（解析 IHDR 宽高，零 GPU 上传依赖）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageSourceAsset {
    /// 图像编码格式。
    pub format: ImageFormat,
    /// 像素宽度。
    pub width: u32,
    /// 像素高度。
    pub height: u32,
    /// 原始编码字节。
    pub raw_bytes: Vec<u8>,
}

impl Asset for ImageSourceAsset {
    const TYPE_NAME: &'static str = "ImageSourceAsset";
    const KIND: AssetKind = AssetKind::Texture;
}

impl FallbackAsset for ImageSourceAsset {
    fn fallback() -> Self {
        let mut raw_bytes = Vec::with_capacity(24);
        raw_bytes.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
        raw_bytes.extend_from_slice(&13_u32.to_be_bytes());
        raw_bytes.extend_from_slice(b"IHDR");
        raw_bytes.extend_from_slice(&2_u32.to_be_bytes());
        raw_bytes.extend_from_slice(&2_u32.to_be_bytes());
        Self {
            format: ImageFormat::Png,
            width: 2,
            height: 2,
            raw_bytes,
        }
    }
}

/// PNG 头部与 IHDR 尺寸校验加载器。
#[derive(Debug, Default, Clone, Copy)]
pub struct ImageAssetLoader;

impl AssetLoader<ImageSourceAsset> for ImageAssetLoader {
    fn load(&self, bytes: &[u8], meta: &AssetMeta) -> Result<ImageSourceAsset, AssetError> {
        const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
        if bytes.len() < 24 || bytes[0..8] != PNG_SIG || &bytes[12..16] != b"IHDR" {
            return Err(AssetError::Deserialize {
                path: meta.source_path.clone(),
                message: String::from("invalid PNG signature or missing IHDR chunk"),
            });
        }
        let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if width == 0 || height == 0 {
            return Err(AssetError::Deserialize {
                path: meta.source_path.clone(),
                message: String::from("PNG dimensions must be non-zero"),
            });
        }
        Ok(ImageSourceAsset {
            format: ImageFormat::Png,
            width,
            height,
            raw_bytes: bytes.to_vec(),
        })
    }
}

/// 音频源资产格式分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioFormat {
    /// RIFF WAVE 无压缩音频。
    Wav,
    /// Ogg 容器音频。
    Ogg,
}

/// 纯 CPU 音频源资产（支持 WAV / OGG 头部校验，零音频硬件依赖）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioSourceAsset {
    /// 音频编码容器格式。
    pub format: AudioFormat,
    /// 原始音频字节。
    pub raw_bytes: Vec<u8>,
}

impl Asset for AudioSourceAsset {
    const TYPE_NAME: &'static str = "AudioSourceAsset";
    const KIND: AssetKind = AssetKind::Audio;
}

impl FallbackAsset for AudioSourceAsset {
    fn fallback() -> Self {
        let mut raw_bytes = Vec::with_capacity(12);
        raw_bytes.extend_from_slice(b"RIFF");
        raw_bytes.extend_from_slice(&4_u32.to_le_bytes());
        raw_bytes.extend_from_slice(b"WAVE");
        Self {
            format: AudioFormat::Wav,
            raw_bytes,
        }
    }
}

/// WAV / OGG 纯 CPU 源音频加载器。
#[derive(Debug, Default, Clone, Copy)]
pub struct AudioAssetLoader;

impl AssetLoader<AudioSourceAsset> for AudioAssetLoader {
    fn load(&self, bytes: &[u8], meta: &AssetMeta) -> Result<AudioSourceAsset, AssetError> {
        if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
            return Ok(AudioSourceAsset {
                format: AudioFormat::Wav,
                raw_bytes: bytes.to_vec(),
            });
        }
        if bytes.len() >= 4 && &bytes[0..4] == b"OggS" {
            return Ok(AudioSourceAsset {
                format: AudioFormat::Ogg,
                raw_bytes: bytes.to_vec(),
            });
        }
        Err(AssetError::Deserialize {
            path: meta.source_path.clone(),
            message: String::from("unsupported audio header (expected WAV RIFF/WAVE or OGG OggS)"),
        })
    }
}

/// 泛型 RON 数据资产加载器（适用于自定义配置表与结构化数据资产）。
#[derive(Debug)]
pub struct RonAssetLoader<T> {
    _marker: PhantomData<fn() -> T>,
}

impl<T> Default for RonAssetLoader<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> RonAssetLoader<T> {
    /// 构造泛型 RON 加载器。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            _marker: PhantomData,
        }
    }
}

impl<T> AssetLoader<T> for RonAssetLoader<T>
where
    T: Asset + DeserializeOwned,
{
    fn load(&self, bytes: &[u8], meta: &AssetMeta) -> Result<T, AssetError> {
        let text = std::str::from_utf8(bytes).map_err(|err| AssetError::Deserialize {
            path: meta.source_path.clone(),
            message: format!("invalid UTF-8 in RON asset: {err}"),
        })?;
        ron::from_str(text).map_err(|err| AssetError::Deserialize {
            path: meta.source_path.clone(),
            message: err.to_string(),
        })
    }
}
