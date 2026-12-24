//! `unbound-engine-nav`：L1 大群整数 Flow Field 与 3D NavMesh（`rerecast` + `landmass`）导航子系统空壳。

/// L1 子系统骨架占位标记类型。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NavSubsystem;

#[cfg(test)]
mod tests {
    use super::NavSubsystem;

    #[test]
    fn subsystem_skeleton_compiles_headless() {
        let _subsystem = NavSubsystem;
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }
}
