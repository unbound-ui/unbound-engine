//! `unbound-engine-hub`：L3 独立工具入口空壳，承载 CLI 为核的模板、示例与文档管理能力。

/// Hub 工具入口骨架占位标记类型。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HubCli;

#[cfg(test)]
mod tests {
    use super::HubCli;

    #[test]
    fn hub_skeleton_compiles_headless() {
        let _hub = HubCli;
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }
}
