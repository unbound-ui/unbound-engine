//! `unbound-engine-animation`：L1 glTF 动画采样、分层混合、`BoneSocket` 与轻量 Tween 子系统空壳。

/// L1 子系统骨架占位标记类型。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AnimationSubsystem;

#[cfg(test)]
mod tests {
    use super::AnimationSubsystem;

    #[test]
    fn subsystem_skeleton_compiles_headless() {
        let _subsystem = AnimationSubsystem;
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }
}
