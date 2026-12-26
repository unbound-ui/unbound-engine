use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use unbound_i18n::{AUTO_LOCALE_TAG, Locale, set_global_locale};

const APP_CONFIG_DIR_NAME: &str = "unbound-engine";
const PREFERENCES_FILE_NAME: &str = "preferences.toml";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LocalePreference {
    #[default]
    Auto,
    Fixed(Locale),
}

impl LocalePreference {
    #[must_use]
    pub fn resolve(self) -> Locale {
        match self {
            Self::Auto => Locale::resolve_tag_or_system(AUTO_LOCALE_TAG),
            Self::Fixed(locale) => locale,
        }
    }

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

    #[must_use]
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::Auto => AUTO_LOCALE_TAG,
            Self::Fixed(locale) => locale.tag(),
        }
    }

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

    pub fn apply_global(self) -> Locale {
        let resolved = self.resolve();
        set_global_locale(resolved);
        resolved
    }
}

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

#[must_use]
pub fn load_locale_preference_from_path(path: &Path) -> LocalePreference {
    let Ok(content) = fs::read_to_string(path) else {
        return LocalePreference::Auto;
    };
    parse_locale_preference_toml(&content)
}

pub fn save_locale_preference_to_path(path: &Path, pref: LocalePreference) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = format!("locale = \"{}\"\n", pref.as_tag());
    fs::write(path, body)
}

#[must_use]
pub fn load_default_locale_preference() -> LocalePreference {
    default_preferences_path()
        .map(|path| load_locale_preference_from_path(&path))
        .unwrap_or_default()
}

pub fn save_default_locale_preference(pref: LocalePreference) -> io::Result<()> {
    let Some(path) = default_preferences_path() else {
        return Ok(());
    };
    save_locale_preference_to_path(&path, pref)
}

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
