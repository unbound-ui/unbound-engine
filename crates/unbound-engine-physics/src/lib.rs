//! `unbound-engine-physics`：L1 `rapier3d` 单轨物理封装与 KCC 子系统空壳。

/// L1 子系统骨架占位标记类型。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PhysicsSubsystem;

#[cfg(test)]
mod tests {
    use super::PhysicsSubsystem;

    #[test]
    fn subsystem_skeleton_compiles_headless() {
        let _subsystem = PhysicsSubsystem;
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }
}
