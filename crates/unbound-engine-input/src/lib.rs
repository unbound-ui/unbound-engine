//! `unbound-engine-input`：L1 Action Map、可选 `gilrs` 采集、固定步长输入与 `.replay` 子系统空壳。

/// L1 子系统骨架占位标记类型。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct InputSubsystem;

#[cfg(test)]
mod tests {
    use super::InputSubsystem;

    #[test]
    fn subsystem_skeleton_compiles_headless() {
        let _subsystem = InputSubsystem;
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }
}
