//! `unbound-engine-inspector`：L2 调试与编辑层空壳，按 `debug-overlay` / `editor` Feature 裁剪，发布期零残留。

/// 返回当前构建是否启用了 `debug-overlay` 调试覆盖层 Feature。
#[must_use]
pub const fn debug_overlay_enabled() -> bool {
    cfg!(feature = "debug-overlay")
}

/// 返回当前构建是否启用了 `editor` 一体化场景编辑器 Feature。
#[must_use]
pub const fn editor_enabled() -> bool {
    cfg!(feature = "editor")
}

#[cfg(test)]
mod tests {
    use std::hint::black_box;

    use super::{debug_overlay_enabled, editor_enabled};

    #[test]
    fn editor_feature_implies_debug_overlay() {
        if black_box(editor_enabled()) {
            assert!(black_box(debug_overlay_enabled()));
        }
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }
}
