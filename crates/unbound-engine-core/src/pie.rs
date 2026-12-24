//! 同进程双 `World` PIE（Play-In-Editor）零泄漏子系统最小契约。
//!
//! 本模块下沉至 L0 `unbound-engine-core`，供各 L1 子系统（`physics`、`nav`、`input`、
//! `audio`、`animation`、`render`、`ui`、`assets`）直接实现，并由 L2 `unbound-engine-inspector`
//! 统一编排，严守 L1 互不依赖与 L2 按 Feature 零残留裁剪的架构红线。

/// 参与 PIE 零泄漏生命周期管理的子系统最小契约。
pub trait PieParticipant {
    /// 返回参与者名称（用于诊断报告）。
    fn participant_name(&self) -> &'static str;

    /// 进入 PIE 前捕获编辑态只读快照。
    fn capture_pie_snapshot(&mut self);

    /// 退出 PIE（含 panic 回滚）时彻底清空试玩期间残留的瞬态缓冲与句柄。
    fn reset_pie_state(&mut self);

    /// 退出 PIE 时逐项还原进入前捕获的编辑态快照。
    fn restore_pie_snapshot(&mut self);

    /// 返回当前子系统确定性状态哈希，用于验证 PIE 退出前后零泄漏。
    fn state_hash(&self) -> [u8; 32];
}

#[cfg(test)]
mod tests {
    use super::PieParticipant;
    use crate::hash::Blake3Hasher;

    #[derive(Default)]
    struct DummyParticipant {
        editing_value: u64,
        transient_queue: Vec<u32>,
        snapshot: Option<u64>,
    }

    impl PieParticipant for DummyParticipant {
        fn participant_name(&self) -> &'static str {
            "dummy"
        }

        fn capture_pie_snapshot(&mut self) {
            self.snapshot = Some(self.editing_value);
        }

        fn reset_pie_state(&mut self) {
            self.transient_queue.clear();
        }

        fn restore_pie_snapshot(&mut self) {
            if let Some(saved) = self.snapshot.take() {
                self.editing_value = saved;
            }
        }

        fn state_hash(&self) -> [u8; 32] {
            let mut hasher = Blake3Hasher::new();
            hasher.write_u64(self.editing_value);
            hasher.write_u64(self.transient_queue.len() as u64);
            for &item in &self.transient_queue {
                hasher.write_u32(item);
            }
            hasher.finalize()
        }
    }

    #[test]
    fn pie_participant_roundtrip_restores_exact_hash() {
        let mut p = DummyParticipant {
            editing_value: 42,
            transient_queue: Vec::new(),
            snapshot: None,
        };
        let before = p.state_hash();
        p.capture_pie_snapshot();

        p.editing_value = 999;
        p.transient_queue.extend_from_slice(&[1, 2, 3]);
        assert_ne!(p.state_hash(), before);

        p.reset_pie_state();
        p.restore_pie_snapshot();
        assert_eq!(p.participant_name(), "dummy");
        assert_eq!(p.state_hash(), before);
    }
}
