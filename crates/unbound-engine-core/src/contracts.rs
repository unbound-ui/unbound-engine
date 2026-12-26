use crate::math::{Vec2, Vec3};

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct InputState {
    pub move_axis: Vec2,
    pub aim_dir: Option<Vec2>,
    pub pause_pressed: bool,
    pub confirm_pressed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CameraTarget {
    pub focus: Vec3,
    pub offset: Vec3,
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

        let cam = CameraTarget::default();
        assert_eq!(cam.shake_intensity, 0.0);
        assert!(cam.offset.y > 0.0);
    }
}
