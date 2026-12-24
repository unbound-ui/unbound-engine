//! `unbound-engine-persist`：L1 数值配置表校验加载与版本化原子存档子系统空壳。

/// L1 子系统骨架占位标记类型。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PersistSubsystem;

#[cfg(test)]
mod tests {
    use super::PersistSubsystem;

    #[test]
    fn subsystem_skeleton_compiles_headless() {
        let _subsystem = PersistSubsystem;
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }
}
