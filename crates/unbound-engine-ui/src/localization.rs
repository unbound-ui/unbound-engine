use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::DeterministicHasher;
use unbound_i18n::Locale;

use crate::i18n::LocalePreference;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocalizationStatus {
    Exact,
    FallbackLocale,
    MissingKey,
}

impl LocalizationStatus {
    #[must_use]
    pub const fn discriminant(self) -> u64 {
        match self {
            Self::Exact => 1,
            Self::FallbackLocale => 2,
            Self::MissingKey => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalizedResolution {
    pub key: String,
    pub requested_locale: Locale,
    pub resolved_locale: Option<Locale>,
    pub status: LocalizationStatus,
    pub text: String,
    pub missing_placeholders: Vec<String>,
}

impl LocalizedResolution {
    #[must_use]
    pub const fn is_exact(&self) -> bool {
        matches!(self.status, LocalizationStatus::Exact)
    }

    #[must_use]
    pub const fn is_missing_key(&self) -> bool {
        matches!(self.status, LocalizationStatus::MissingKey)
    }

    #[must_use]
    pub fn has_diagnostics(&self) -> bool {
        !self.is_exact() || !self.missing_placeholders.is_empty()
    }

    #[must_use]
    pub fn diagnostic_summary(&self) -> Option<String> {
        if !self.has_diagnostics() {
            return None;
        }
        let mut parts = Vec::new();
        match self.status {
            LocalizationStatus::Exact => {}
            LocalizationStatus::FallbackLocale => {
                let resolved_tag = self.resolved_locale.map_or("none", Locale::tag);
                parts.push(format!(
                    "fallback_locale:{}->{}",
                    self.requested_locale.tag(),
                    resolved_tag
                ));
            }
            LocalizationStatus::MissingKey => {
                parts.push(format!(
                    "missing_key:{}@{}",
                    self.key,
                    self.requested_locale.tag()
                ));
            }
        }
        if !self.missing_placeholders.is_empty() {
            parts.push(format!(
                "missing_placeholders:{}",
                self.missing_placeholders.join(",")
            ));
        }
        Some(parts.join("; "))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalizationTable {
    fallback_locale: Locale,
    entries: BTreeMap<Locale, BTreeMap<String, String>>,
}

impl Default for LocalizationTable {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalizationTable {
    #[must_use]
    pub fn new() -> Self {
        Self::with_fallback_locale(Locale::EnUs)
    }

    #[must_use]
    pub fn with_fallback_locale(fallback_locale: Locale) -> Self {
        Self {
            fallback_locale,
            entries: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn fallback_locale(&self) -> Locale {
        self.fallback_locale
    }

    pub fn set_fallback_locale(&mut self, locale: Locale) {
        self.fallback_locale = locale;
    }

    pub fn insert(&mut self, locale: Locale, key: impl Into<String>, value: impl Into<String>) {
        self.entries
            .entry(locale)
            .or_default()
            .insert(key.into(), value.into());
    }

    pub fn insert_batch<K, V>(&mut self, locale: Locale, pairs: impl IntoIterator<Item = (K, V)>)
    where
        K: Into<String>,
        V: Into<String>,
    {
        let table = self.entries.entry(locale).or_default();
        for (key, value) in pairs {
            table.insert(key.into(), value.into());
        }
    }

    pub fn remove(&mut self, locale: Locale, key: &str) -> Option<String> {
        let table = self.entries.get_mut(&locale)?;
        let removed = table.remove(key);
        if table.is_empty() {
            self.entries.remove(&locale);
        }
        removed
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    #[must_use]
    pub fn locale_count(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn key_count(&self, locale: Locale) -> usize {
        self.entries.get(&locale).map_or(0, BTreeMap::len)
    }

    #[must_use]
    pub fn contains_key(&self, locale: Locale, key: &str) -> bool {
        self.entries
            .get(&locale)
            .is_some_and(|table| table.contains_key(key))
    }

    #[must_use]
    pub fn lookup(&self, locale: Locale, key: &str) -> LocalizedResolution {
        self.format(locale, key, &[])
    }

    #[must_use]
    pub fn format(&self, locale: Locale, key: &str, args: &[(&str, &str)]) -> LocalizedResolution {
        let Some((resolved_locale, status, template)) = self.resolve_template(locale, key) else {
            return LocalizedResolution {
                key: key.to_owned(),
                requested_locale: locale,
                resolved_locale: None,
                status: LocalizationStatus::MissingKey,
                text: format!("[[missing:{key}]]"),
                missing_placeholders: Vec::new(),
            };
        };

        let (text, missing_placeholders) = interpolate_placeholders(template, |name| {
            args.iter().rev().find(|(k, _)| *k == name).map(|(_, v)| *v)
        });

        LocalizedResolution {
            key: key.to_owned(),
            requested_locale: locale,
            resolved_locale: Some(resolved_locale),
            status,
            text,
            missing_placeholders,
        }
    }

    #[must_use]
    pub fn format_map(
        &self,
        locale: Locale,
        key: &str,
        args: &BTreeMap<String, String>,
    ) -> LocalizedResolution {
        let Some((resolved_locale, status, template)) = self.resolve_template(locale, key) else {
            return LocalizedResolution {
                key: key.to_owned(),
                requested_locale: locale,
                resolved_locale: None,
                status: LocalizationStatus::MissingKey,
                text: format!("[[missing:{key}]]"),
                missing_placeholders: Vec::new(),
            };
        };

        let (text, missing_placeholders) =
            interpolate_placeholders(template, |name| args.get(name).map(String::as_str));

        LocalizedResolution {
            key: key.to_owned(),
            requested_locale: locale,
            resolved_locale: Some(resolved_locale),
            status,
            text,
            missing_placeholders,
        }
    }

    #[must_use]
    pub fn format_for_preference(
        &self,
        preference: LocalePreference,
        key: &str,
        args: &[(&str, &str)],
    ) -> LocalizedResolution {
        self.format(preference.resolve(), key, args)
    }

    #[must_use]
    pub fn missing_keys_for_locale(&self, locale: Locale) -> Vec<String> {
        let mut all_keys = BTreeSet::new();
        for table in self.entries.values() {
            for key in table.keys() {
                all_keys.insert(key.as_str());
            }
        }
        let target = self.entries.get(&locale);
        all_keys
            .into_iter()
            .filter(|key| target.is_none_or(|table| !table.contains_key(*key)))
            .map(ToOwned::to_owned)
            .collect()
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.fallback_locale.index() as u64);
        hasher.write_u64(self.entries.len() as u64);
        for (locale, table) in &self.entries {
            hasher.write_u64(locale.index() as u64);
            hasher.write_u64(table.len() as u64);
            for (key, value) in table {
                write_len_str_hash(&mut hasher, key);
                write_len_str_hash(&mut hasher, value);
            }
        }
        hasher.finish()
    }

    fn resolve_template(
        &self,
        requested: Locale,
        key: &str,
    ) -> Option<(Locale, LocalizationStatus, &str)> {
        if let Some(val) = self.entries.get(&requested).and_then(|t| t.get(key)) {
            return Some((requested, LocalizationStatus::Exact, val.as_str()));
        }
        if self.fallback_locale != requested
            && let Some(val) = self
                .entries
                .get(&self.fallback_locale)
                .and_then(|t| t.get(key))
        {
            return Some((
                self.fallback_locale,
                LocalizationStatus::FallbackLocale,
                val.as_str(),
            ));
        }
        if Locale::EnUs != requested
            && Locale::EnUs != self.fallback_locale
            && let Some(val) = self.entries.get(&Locale::EnUs).and_then(|t| t.get(key))
        {
            return Some((
                Locale::EnUs,
                LocalizationStatus::FallbackLocale,
                val.as_str(),
            ));
        }
        None
    }
}

fn interpolate_placeholders<'a>(
    template: &str,
    mut lookup: impl FnMut(&str) -> Option<&'a str>,
) -> (String, Vec<String>) {
    let mut output = String::with_capacity(template.len());
    let mut missing = Vec::new();
    let bytes = template.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let ch = template[i..].chars().next();
        let Some(c) = ch else {
            break;
        };
        if c == '{' {
            if template[i + 1..].starts_with('{') {
                output.push('{');
                i += 2;
                continue;
            }
            if let Some(rel_end) = template[i + 1..].find('}') {
                let name = &template[i + 1..i + 1 + rel_end];
                if !name.is_empty() && !name.contains('{') {
                    if let Some(value) = lookup(name) {
                        output.push_str(value);
                    } else {
                        output.push('{');
                        output.push_str(name);
                        output.push('}');
                        if !missing.iter().any(|existing| existing == name) {
                            missing.push(name.to_owned());
                        }
                    }
                    i += 2 + rel_end;
                    continue;
                }
            }
            output.push('{');
            i += 1;
        } else if c == '}' && template[i + 1..].starts_with('}') {
            output.push('}');
            i += 2;
        } else {
            output.push(c);
            i += c.len_utf8();
        }
    }

    (output, missing)
}

fn write_len_str_hash(hasher: &mut DeterministicHasher, value: &str) {
    hasher.write_u64(value.len() as u64);
    hasher.write_bytes(value.as_bytes());
}

#[cfg(test)]
mod tests {
    use unbound_i18n::Locale;

    use super::{LocalizationStatus, LocalizationTable};

    #[test]
    fn localization_table_interpolation_and_fallback_diagnostics() {
        let mut table = LocalizationTable::new();
        table.insert_batch(
            Locale::EnUs,
            [
                ("hud.hp", "HP: {cur}/{max}"),
                ("hud.escaped", "{{literal}} {item}"),
            ],
        );
        table.insert(Locale::ZhCn, "hud.hp", "生命: {cur}/{max}");

        let exact = table.format(Locale::ZhCn, "hud.hp", &[("cur", "80"), ("max", "100")]);
        assert_eq!(exact.status, LocalizationStatus::Exact);
        assert_eq!(exact.resolved_locale, Some(Locale::ZhCn));
        assert_eq!(exact.text, "生命: 80/100");
        assert!(!exact.has_diagnostics());

        let fallback = table.format(Locale::ZhCn, "hud.escaped", &[("item", "Potion")]);
        assert_eq!(fallback.status, LocalizationStatus::FallbackLocale);
        assert_eq!(fallback.resolved_locale, Some(Locale::EnUs));
        assert_eq!(fallback.text, "{literal} Potion");
        assert!(fallback.has_diagnostics());

        let missing_arg = table.format(Locale::EnUs, "hud.hp", &[("cur", "50")]);
        assert_eq!(missing_arg.text, "HP: 50/{max}");
        assert_eq!(missing_arg.missing_placeholders, vec!["max"]);
        assert!(missing_arg.has_diagnostics());

        let missing_key = table.lookup(Locale::JaJp, "hud.unknown");
        assert_eq!(missing_key.status, LocalizationStatus::MissingKey);
        assert_eq!(missing_key.resolved_locale, None);
        assert_eq!(missing_key.text, "[[missing:hud.unknown]]");
        assert!(missing_key.diagnostic_summary().is_some());

        assert_eq!(
            table.missing_keys_for_locale(Locale::ZhCn),
            vec!["hud.escaped".to_owned()]
        );
    }
}
