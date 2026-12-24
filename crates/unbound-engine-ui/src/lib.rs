//! 引擎通用输入映射、冷却追踪器与多语言偏好持久化基础设施。

pub mod i18n;
pub mod input;

pub use i18n::{
    LocalePreference, default_preferences_path, load_default_locale_preference,
    load_locale_preference_from_path, save_default_locale_preference,
    save_locale_preference_to_path,
};
pub use input::{DEFAULT_DASH_COOLDOWN_SECS, DashCooldownHud, DashCooldownTracker, InputMapper};

#[cfg(test)]
mod tests {
    use super::{
        DashCooldownTracker, InputMapper, LocalePreference, load_locale_preference_from_path,
        save_locale_preference_to_path,
    };
    use unbound_app::{AppKey, Modifiers};
    use unbound_i18n::Locale;

    #[test]
    fn input_mapper_handles_wasd_arrows_dash_pause_and_slot_hotkeys() {
        let mut mapper = InputMapper::new();
        let mods = Modifiers::default();

        mapper.on_key(AppKey::Character('w'), true, mods);
        mapper.on_key(AppKey::Character('d'), true, mods);
        mapper.on_key(AppKey::Space, true, mods);
        mapper.on_key(AppKey::Escape, true, mods);
        mapper.on_key(AppKey::Character('2'), true, mods);
        assert!(mapper.dash_edge_pending());

        let first = mapper.sample_and_clear_edges();
        assert!((first.move_axis.length() - 1.0).abs() < 1e-5);
        assert!(first.move_axis.x > 0.0 && first.move_axis.y < 0.0);
        assert!(first.pause_pressed);
        assert!(first.confirm_pressed);
        assert_eq!(first.select_card_hotkey, Some(1));
        assert!(!mapper.dash_edge_pending());

        let second = mapper.sample_and_clear_edges();
        assert!(!second.pause_pressed);
        assert!(!second.confirm_pressed);
        assert_eq!(second.select_card_hotkey, None);
        assert!((second.move_axis.length() - 1.0).abs() < 1e-5);

        mapper.clear_held_keys();
        mapper.on_key(AppKey::Left, true, mods);
        mapper.set_aim_from_viewport_cursor(960.0, 540.0, 1280.0, 720.0);
        let third = mapper.sample_and_clear_edges();
        assert!((third.move_axis.x + 1.0).abs() < 1e-5);
        assert!(third.aim_dir.is_some());
    }

    #[test]
    fn dash_cooldown_tracker_ticks_and_resets() {
        let mut tracker = DashCooldownTracker::new(2.0);
        assert!(tracker.snapshot().ready);
        assert!(tracker.try_trigger());
        assert!(!tracker.try_trigger());
        assert!(!tracker.snapshot().ready);
        tracker.tick(1.0);
        assert!((tracker.snapshot().readiness_ratio - 0.5).abs() < 1e-5);
        tracker.tick(1.5);
        assert!(tracker.snapshot().ready);
    }

    #[test]
    fn locale_preference_cycles_all_seven_locales_and_persists_roundtrip() {
        let mut pref = LocalePreference::Auto;
        assert_eq!(pref.as_tag(), "auto");

        let mut visited = Vec::new();
        for _ in 0..Locale::ALL.len() {
            pref = pref.next();
            if let LocalePreference::Fixed(locale) = pref {
                visited.push(locale);
            }
        }
        assert_eq!(visited, Locale::ALL);
        assert_eq!(pref.next(), LocalePreference::Auto);

        let temp_dir =
            std::env::temp_dir().join(format!("unbound-engine-i18n-test-{}", std::process::id()));
        let pref_path = temp_dir.join("preferences.toml");
        save_locale_preference_to_path(&pref_path, LocalePreference::Fixed(Locale::ZhCn))
            .expect("save locale preference");
        assert_eq!(
            load_locale_preference_from_path(&pref_path),
            LocalePreference::Fixed(Locale::ZhCn)
        );
        save_locale_preference_to_path(&pref_path, LocalePreference::Auto)
            .expect("save auto preference");
        assert_eq!(
            load_locale_preference_from_path(&pref_path),
            LocalePreference::Auto
        );
        let _ = std::fs::remove_dir_all(&temp_dir);

        assert_eq!(LocalePreference::from_tag("xx-ZZ"), LocalePreference::Auto);
        assert_eq!(
            LocalePreference::from_tag("ja-JP"),
            LocalePreference::Fixed(Locale::JaJp)
        );
        let missing = std::env::temp_dir().join("unbound-engine-nonexistent-pref.toml");
        assert_eq!(
            load_locale_preference_from_path(&missing),
            LocalePreference::Auto
        );
    }
}
