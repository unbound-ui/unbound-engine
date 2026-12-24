//! 引擎通用跨 Crate 基础契约类型。

use crate::math::{Vec2, Vec3};

/// 每帧从输入层送入仿真的通用输入状态快照。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct InputState {
    /// 水平移动输入向量（`x` 左右，`y` 前后，常规范围 `[-1.0, 1.0]`）。
    pub move_axis: Vec2,
    /// 可选瞄准方向向量（归一化世界 XZ 平面方向）。
    pub aim_dir: Option<Vec2>,
    /// 本帧是否触发暂停切换边沿。
    pub pause_pressed: bool,
    /// 本帧是否触发确认边沿。
    pub confirm_pressed: bool,
    /// 本帧是否触发数字快捷键槽位选择（`Some(0..=2)`）。
    pub select_card_hotkey: Option<u8>,
}

/// 跟随相机目标描述。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CameraTarget {
    /// 相机注视的世界空间位置（通常为插值后的目标位置）。
    pub focus: Vec3,
    /// 期望相机相对注视点的偏移。
    pub offset: Vec3,
    /// 当前震屏强度（`0.0` 表示无震动）。
    pub shake_intensity: f32,
}

impl Default for CameraTarget {
    fn default() -> Self {
        Self {
            focus: Vec3::ZERO,
            offset: Vec3::new(0.0, 18.0, 14.0),
            shake_intensity: 0.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CameraTarget, InputState};

    #[test]
    fn contracts_have_consistent_defaults() {
        let input = InputState::default();
        assert_eq!(input.move_axis.length_squared(), 0.0);
        assert!(input.aim_dir.is_none());
        assert!(!input.pause_pressed);
        assert!(!input.confirm_pressed);
        assert_eq!(input.select_card_hotkey, None);

        let cam = CameraTarget::default();
        assert_eq!(cam.shake_intensity, 0.0);
        assert!(cam.offset.y > 0.0);
    }
}
