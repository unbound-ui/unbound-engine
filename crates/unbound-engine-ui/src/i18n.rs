//! 引擎与演示应用的国际化词典、系统语言探测与本地偏好持久化。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use unbound_i18n::{AUTO_LOCALE_TAG, Locale, set_global_locale};

include!(concat!(env!("OUT_DIR"), "/survivor_strings.rs"));

/// 配置文件目录名。
const APP_CONFIG_DIR_NAME: &str = "unbound-engine";
/// 本地偏好设置文件名。
const PREFERENCES_FILE_NAME: &str = "preferences.toml";

/// 用户语言偏好设置（默认跟随操作系统语言）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LocalePreference {
    /// 自动跟随操作系统区域设置（无法识别时回退至 `en-US`）。
    #[default]
    Auto,
    /// 显式锁定为某一内置语种。
    Fixed(Locale),
}

impl LocalePreference {
    /// 将语言偏好解析为当前生效的内置 [`Locale`]。
    #[must_use]
    pub fn resolve(self) -> Locale {
        match self {
            Self::Auto => Locale::resolve_tag_or_system(AUTO_LOCALE_TAG),
            Self::Fixed(locale) => locale,
        }
    }

    /// 从配置标签（`"auto"` 或 BCP-47 语种标签）解析语言偏好。
    #[must_use]
    pub fn from_tag(tag: &str) -> Self {
        let trimmed = tag.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(AUTO_LOCALE_TAG) {
            return Self::Auto;
        }
        let resolved = Locale::from_tag(trimmed);
        if resolved == Locale::EnUs {
            let normalized = unbound_i18n::normalize_bcp47_tag(trimmed);
            let lower = normalized.to_ascii_lowercase();
            if lower != "en" && !lower.starts_with("en-") {
                return Self::Auto;
            }
        }
        Self::Fixed(resolved)
    }

    /// 返回用于配置持久化的稳定标签（`"auto"` 或标准 BCP-47 标签）。
    #[must_use]
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::Auto => AUTO_LOCALE_TAG,
            Self::Fixed(locale) => locale.tag(),
        }
    }

    /// 顺次切换到下一个语言偏好：`Auto -> en-US -> zh-CN -> ... -> fr-FR -> Auto`。
    #[must_use]
    pub fn next(self) -> Self {
        match self {
            Self::Auto => Self::Fixed(Locale::ALL[0]),
            Self::Fixed(current) => {
                let pos = Locale::ALL.iter().position(|&loc| loc == current);
                match pos.and_then(|idx| Locale::ALL.get(idx + 1).copied()) {
                    Some(next_locale) => Self::Fixed(next_locale),
                    None => Self::Auto,
                }
            }
        }
    }

    /// 解析当前偏好并同步写入 `unbound-i18n` 全局语言状态，返回生效语种。
    pub fn apply_global(self) -> Locale {
        let resolved = self.resolve();
        set_global_locale(resolved);
        resolved
    }

    /// 格式化展示给用户的当前语言标签（`Auto` 时附带实际生效语种的原生名称）。
    #[must_use]
    pub fn display_label(self, resolved: Locale) -> String {
        let strings = SurvivorStrings::for_locale(resolved);
        match self {
            Self::Auto => {
                strings.fmt_language_auto_resolved(strings.language_auto, resolved.native_name())
            }
            Self::Fixed(locale) => String::from(locale.native_name()),
        }
    }
}

/// 返回平台标准的本地偏好设置文件路径。
#[must_use]
pub fn default_preferences_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(|dir| {
                PathBuf::from(dir)
                    .join(APP_CONFIG_DIR_NAME)
                    .join(PREFERENCES_FILE_NAME)
            })
    }

    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|home| {
                PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join(APP_CONFIG_DIR_NAME)
                    .join(PREFERENCES_FILE_NAME)
            })
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|home| PathBuf::from(home).join(".config"))
            })?;
        Some(base.join(APP_CONFIG_DIR_NAME).join(PREFERENCES_FILE_NAME))
    }
}

/// 从指定配置文件路径读取语言偏好；文件缺失或格式无效时安全回退为 [`LocalePreference::Auto`]。
#[must_use]
pub fn load_locale_preference_from_path(path: &Path) -> LocalePreference {
    let Ok(content) = fs::read_to_string(path) else {
        return LocalePreference::Auto;
    };
    parse_locale_preference_toml(&content)
}

/// 将语言偏好写入指定配置文件路径（自动创建父目录）。
pub fn save_locale_preference_to_path(path: &Path, pref: LocalePreference) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = format!("locale = \"{}\"\n", pref.as_tag());
    fs::write(path, body)
}

/// 从平台默认偏好路径读取语言偏好；无可用配置目录时返回 [`LocalePreference::Auto`]。
#[must_use]
pub fn load_default_locale_preference() -> LocalePreference {
    default_preferences_path()
        .map(|path| load_locale_preference_from_path(&path))
        .unwrap_or_default()
}

/// 将语言偏好保存至平台默认偏好路径。
pub fn save_default_locale_preference(pref: LocalePreference) -> io::Result<()> {
    let Some(path) = default_preferences_path() else {
        return Ok(());
    };
    save_locale_preference_to_path(&path, pref)
}

/// 从轻量 TOML 文本中解析 `locale = "..."` 键。
fn parse_locale_preference_toml(content: &str) -> LocalePreference {
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "locale" {
            continue;
        }
        let unquoted = value.trim().trim_matches(|ch| ch == '"' || ch == '\'');
        return LocalePreference::from_tag(unquoted);
    }
    LocalePreference::Auto
}
