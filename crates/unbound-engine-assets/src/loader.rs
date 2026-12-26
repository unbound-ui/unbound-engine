//! 可扩展 [`AssetLoader`] Trait 与内置纯 CPU 无头源资产加载器。
//!
//! 覆盖架构基线要求的全部源资产类型：glTF 2.0（`.gltf` / `.glb`）、PNG、
//! HDRI/OpenEXR 环境贴图（`.hdr` / `.exr`，仅文件头魔数校验，零像素解码）、
//! 烘焙 SH9 光照探针体积（`.sh9` / `.lpv` / `.sh9.bin`，仅容器头与长度校验，零 SH9 投影）、
//! WAV、OGG、通用文本/RON 与原始二进制字节，全程零 GPU、零窗口、零音频硬件依赖。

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

/// Radiance HDR（`.hdr`）标准文件头魔数。
pub const RADIANCE_HDR_MAGIC: &[u8] = b"#?RADIANCE";
/// Radiance RGBE（`.hdr`）兼容文件头魔数。
pub const RADIANCE_RGBE_MAGIC: &[u8] = b"#?RGBE";
/// OpenEXR（`.exr`）文件头 4 字节魔数（小端 `20000630`）。
pub const OPENEXR_MAGIC: [u8; 4] = [0x76, 0x2f, 0x31, 0x01];

/// 环境贴图源资产格式分类（仅表示源容器格式，不在资产层执行像素解码）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnvironmentImageFormat {
    /// Radiance RGBE 高动态范围格式（`.hdr`）。
    RadianceHdr,
    /// OpenEXR 高动态范围格式（`.exr`）。
    OpenExr,
}

/// 纯 CPU HDRI / OpenEXR 环境贴图薄源资产。
///
/// 仅执行文件头/魔数校验并保留原始编码字节，严禁在资产层执行像素解码或 IBL 烘焙。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentImageSourceAsset {
    /// 环境贴图源编码格式。
    pub format: EnvironmentImageFormat,
    /// 通过文件头/魔数校验的原始编码字节（回退实例为空）。
    pub raw_bytes: Vec<u8>,
    /// 原始字节的 `BLAKE3` 哈希。
    pub blake3_hash: [u8; 32],
    /// 是否为加载失败或未就绪时的占位回退实例。
    pub is_fallback: bool,
}

impl EnvironmentImageSourceAsset {
    /// 返回资产是否已就绪且携带非空原始源字节（可供下游渲染底座消费）。
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        !self.is_fallback && !self.raw_bytes.is_empty()
    }
}

impl Asset for EnvironmentImageSourceAsset {
    const TYPE_NAME: &'static str = "EnvironmentImageSourceAsset";
    const KIND: AssetKind = AssetKind::Texture;
}

impl FallbackAsset for EnvironmentImageSourceAsset {
    fn fallback() -> Self {
        Self {
            format: EnvironmentImageFormat::RadianceHdr,
            raw_bytes: Vec::new(),
            blake3_hash: *blake3::hash(&[]).as_bytes(),
            is_fallback: true,
        }
    }
}

/// `.hdr` / `.exr` 纯 CPU 文件头与魔数校验加载器（零像素解码、零 IBL 烘焙）。
#[derive(Debug, Default, Clone, Copy)]
pub struct EnvironmentImageAssetLoader;

impl EnvironmentImageAssetLoader {
    fn is_valid_radiance_header(bytes: &[u8]) -> bool {
        let rest = if let Some(after) = bytes.strip_prefix(RADIANCE_HDR_MAGIC) {
            after
        } else if let Some(after) = bytes.strip_prefix(RADIANCE_RGBE_MAGIC) {
            after
        } else {
            return false;
        };

        // 魔数行之后必须以空白或换行结束，且后续存在非空头部/载荷字节（阻断半写截断）。
        let Some(newline_pos) = rest.iter().position(|&b| b == b'\n') else {
            return false;
        };
        let trailing_on_magic_line = &rest[..newline_pos];
        if !trailing_on_magic_line
            .iter()
            .all(|&b| b == b'\r' || b == b' ' || b == b'\t')
        {
            return false;
        }
        newline_pos + 1 < rest.len()
    }

    fn is_valid_openexr_header(bytes: &[u8]) -> bool {
        // OpenEXR 规范：前 4 字节为魔数 0x76 0x2f 0x31 0x01，紧随 4 字节 version/flags 字段（version 非零）。
        bytes.len() >= 8 && bytes[0..4] == OPENEXR_MAGIC && bytes[4] != 0
    }
}

impl AssetLoader<EnvironmentImageSourceAsset> for EnvironmentImageAssetLoader {
    fn load(
        &self,
        bytes: &[u8],
        meta: &AssetMeta,
    ) -> Result<EnvironmentImageSourceAsset, AssetError> {
        let format = if Self::is_valid_radiance_header(bytes) {
            EnvironmentImageFormat::RadianceHdr
        } else if Self::is_valid_openexr_header(bytes) {
            EnvironmentImageFormat::OpenExr
        } else {
            return Err(AssetError::Deserialize {
                path: meta.source_path.clone(),
                message: String::from(
                    "invalid environment map header (expected Radiance #?RADIANCE/#?RGBE or OpenEXR magic)",
                ),
            });
        };

        Ok(EnvironmentImageSourceAsset {
            format,
            raw_bytes: bytes.to_vec(),
            blake3_hash: *blake3::hash(bytes).as_bytes(),
            is_fallback: false,
        })
    }
}

/// 烘焙 SH9 光照探针体积二进制容器魔数（Unbound SH9 Volume）。
pub const LIGHT_PROBE_VOLUME_BLOB_MAGIC: [u8; 4] = *b"US9V";
/// 烘焙 SH9 光照探针体积二进制容器当前版本号。
pub const LIGHT_PROBE_VOLUME_BLOB_VERSION: u32 = 1;
/// 烘焙 SH9 光照探针体积二进制头部固定字节长度（4B 魔数 + 4B 版本 + 3×4B 网格分辨率）。
pub const LIGHT_PROBE_VOLUME_HEADER_BYTES: usize = 20;
/// 单个 `GpuSh9Probe` 在 std430 紧凑布局下的固定字节步长（`7 × float4 = 112B`）。
pub const SH9_PROBE_STRIDE_BYTES: usize = 112;

/// 烘焙 SH9 光照探针体积薄二进制源资产。
///
/// 仅校验容器头与 `grid_resolution * 112B` 字节长度一致性并透传原始字节，
/// 严禁在资产层执行任何 SH9 数学投影或空间插值。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightProbeVolumeBlobAsset {
    /// 容器 Schema 版本号。
    pub schema_version: u32,
    /// 3D Uniform Grid 各轴探针分辨率 `[x, y, z]`（回退占位实例为 `[0, 0, 0]`）。
    pub grid_resolution: [u32; 3],
    /// 网格探针总数（`x * y * z`，回退占位实例为 `0`）。
    pub probe_count: u32,
    /// 完整原始二进制字节（含 20B 头部与紧随其后的原始探针数据，回退实例为空）。
    pub raw_bytes: Vec<u8>,
    /// 完整原始字节的 `BLAKE3` 哈希。
    pub blake3_hash: [u8; 32],
    /// 是否为加载失败或未就绪时的占位回退实例。
    pub is_fallback: bool,
}

impl LightProbeVolumeBlobAsset {
    /// 编码合法的 20 字节 SH9 光照探针体积头部（供烘焙管线与测试构造确定性载荷）。
    pub fn encode_header(
        grid_resolution: [u32; 3],
    ) -> Result<[u8; LIGHT_PROBE_VOLUME_HEADER_BYTES], AssetError> {
        let [gx, gy, gz] = grid_resolution;
        if gx == 0 || gy == 0 || gz == 0 {
            return Err(AssetError::Serialize {
                message: String::from("light probe volume grid dimensions must all be non-zero"),
            });
        }
        let mut header = [0_u8; LIGHT_PROBE_VOLUME_HEADER_BYTES];
        header[0..4].copy_from_slice(&LIGHT_PROBE_VOLUME_BLOB_MAGIC);
        header[4..8].copy_from_slice(&LIGHT_PROBE_VOLUME_BLOB_VERSION.to_le_bytes());
        header[8..12].copy_from_slice(&gx.to_le_bytes());
        header[12..16].copy_from_slice(&gy.to_le_bytes());
        header[16..20].copy_from_slice(&gz.to_le_bytes());
        Ok(header)
    }

    /// 返回资产是否已就绪且携带合法探针载荷（未就绪/回退时下游应自动回退全局 Sky SH9）。
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        !self.is_fallback
            && self.probe_count > 0
            && self.raw_bytes.len() > LIGHT_PROBE_VOLUME_HEADER_BYTES
    }

    /// 返回去除 20B 容器头后的原始 `GpuSh9Probe` 字节切片（回退实例返回空切片）。
    #[must_use]
    pub fn probe_payload_bytes(&self) -> &[u8] {
        if !self.is_ready() {
            return &[];
        }
        &self.raw_bytes[LIGHT_PROBE_VOLUME_HEADER_BYTES..]
    }
}

impl Asset for LightProbeVolumeBlobAsset {
    const TYPE_NAME: &'static str = "LightProbeVolumeBlobAsset";
    const KIND: AssetKind = AssetKind::Binary;
}

impl FallbackAsset for LightProbeVolumeBlobAsset {
    fn fallback() -> Self {
        Self {
            schema_version: LIGHT_PROBE_VOLUME_BLOB_VERSION,
            grid_resolution: [0, 0, 0],
            probe_count: 0,
            raw_bytes: Vec::new(),
            blake3_hash: *blake3::hash(&[]).as_bytes(),
            is_fallback: true,
        }
    }
}

/// 烘焙 SH9 光照探针体积纯 CPU 容器头与长度校验加载器（零 SH9 数学投影）。
#[derive(Debug, Default, Clone, Copy)]
pub struct LightProbeVolumeBlobAssetLoader;

impl AssetLoader<LightProbeVolumeBlobAsset> for LightProbeVolumeBlobAssetLoader {
    fn load(
        &self,
        bytes: &[u8],
        meta: &AssetMeta,
    ) -> Result<LightProbeVolumeBlobAsset, AssetError> {
        if bytes.len() < LIGHT_PROBE_VOLUME_HEADER_BYTES {
            return Err(AssetError::Deserialize {
                path: meta.source_path.clone(),
                message: format!(
                    "light probe volume blob too short: expected at least {LIGHT_PROBE_VOLUME_HEADER_BYTES} bytes, got {}",
                    bytes.len()
                ),
            });
        }
        if bytes[0..4] != LIGHT_PROBE_VOLUME_BLOB_MAGIC {
            return Err(AssetError::Deserialize {
                path: meta.source_path.clone(),
                message: String::from("invalid light probe volume blob magic (expected US9V)"),
            });
        }

        let schema_version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if schema_version != LIGHT_PROBE_VOLUME_BLOB_VERSION {
            return Err(AssetError::UnsupportedSchemaVersion {
                kind: "light_probe_volume_blob",
                expected: LIGHT_PROBE_VOLUME_BLOB_VERSION,
                found: schema_version,
            });
        }

        let gx = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let gy = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let gz = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if gx == 0 || gy == 0 || gz == 0 {
            return Err(AssetError::Deserialize {
                path: meta.source_path.clone(),
                message: format!(
                    "light probe volume grid dimensions must be non-zero, got [{gx}, {gy}, {gz}]"
                ),
            });
        }

        let probe_count = gx
            .checked_mul(gy)
            .and_then(|xy| xy.checked_mul(gz))
            .ok_or_else(|| AssetError::Deserialize {
                path: meta.source_path.clone(),
                message: format!(
                    "light probe volume grid dimensions overflow u32 probe count: [{gx}, {gy}, {gz}]"
                ),
            })?;

        let expected_payload_bytes = u64::from(probe_count)
            .checked_mul(SH9_PROBE_STRIDE_BYTES as u64)
            .ok_or_else(|| AssetError::Deserialize {
                path: meta.source_path.clone(),
                message: String::from("light probe volume expected payload size overflow"),
            })?;

        let actual_payload_bytes = (bytes.len() - LIGHT_PROBE_VOLUME_HEADER_BYTES) as u64;
        if actual_payload_bytes != expected_payload_bytes {
            return Err(AssetError::Deserialize {
                path: meta.source_path.clone(),
                message: format!(
                    "light probe volume payload byte length mismatch: expected {expected_payload_bytes} bytes for {probe_count} probes, got {actual_payload_bytes}"
                ),
            });
        }

        Ok(LightProbeVolumeBlobAsset {
            schema_version,
            grid_resolution: [gx, gy, gz],
            probe_count,
            raw_bytes: bytes.to_vec(),
            blake3_hash: *blake3::hash(bytes).as_bytes(),
            is_fallback: false,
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
