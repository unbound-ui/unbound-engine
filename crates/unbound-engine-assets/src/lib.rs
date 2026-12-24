//! `unbound-engine-assets`：L1 资产管线、`.meta` 边车、Cook/VFS 与 Scene/Prefab 序列化子系统空壳。

/// L1 子系统骨架占位标记类型。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AssetsSubsystem;

#[cfg(test)]
mod tests {
    use super::AssetsSubsystem;

    #[test]
    fn subsystem_skeleton_compiles_headless() {
        let _subsystem = AssetsSubsystem;
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }
}
