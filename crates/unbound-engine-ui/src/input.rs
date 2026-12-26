use unbound_app::{AppKey, Modifiers};
use unbound_engine_core::{InputState, Vec2};

#[derive(Debug, Default, Clone, Copy)]
pub struct InputMapper {
    move_left: bool,
    move_right: bool,
    move_up: bool,
    move_down: bool,
    aim_dir: Option<Vec2>,
    pending_pause: bool,
    pending_confirm: bool,
}

impl InputMapper {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            move_left: false,
            move_right: false,
            move_up: false,
            move_down: false,
            aim_dir: None,
            pending_pause: false,
            pending_confirm: false,
        }
    }

    pub fn on_key(&mut self, key: AppKey, pressed: bool, _modifiers: Modifiers) {
        match key {
            AppKey::Left | AppKey::Character('a' | 'A') => self.move_left = pressed,
            AppKey::Right | AppKey::Character('d' | 'D') => self.move_right = pressed,
            AppKey::Up | AppKey::Character('w' | 'W') => self.move_up = pressed,
            AppKey::Down | AppKey::Character('s' | 'S') => self.move_down = pressed,
            AppKey::Escape if pressed => self.pending_pause = true,
            AppKey::Space | AppKey::Enter if pressed => self.pending_confirm = true,
            _ => {}
        }
    }

    pub fn set_aim_dir(&mut self, dir: Option<Vec2>) {
        self.aim_dir = dir.and_then(|v| {
            if !v.is_finite() {
                return None;
            }
            let normalized = v.normalize_or_zero();
            if normalized.is_finite() && normalized.length_squared() > 1e-6 {
                Some(normalized)
            } else {
                None
            }
        });
    }

    pub fn set_aim_from_viewport_cursor(
        &mut self,
        cursor_x: f32,
        cursor_y: f32,
        width: f32,
        height: f32,
    ) {
        if !cursor_x.is_finite()
            || !cursor_y.is_finite()
            || !width.is_finite()
            || !height.is_finite()
            || width <= 0.0
            || height <= 0.0
        {
            self.aim_dir = None;
            return;
        }
        let dx = cursor_x - width * 0.5;
        let dy = cursor_y - height * 0.5;
        let dir = Vec2::new(dx, dy).normalize_or_zero();
        if dir.length_squared() > 1e-6 {
            self.aim_dir = Some(dir);
        } else {
            self.aim_dir = None;
        }
    }

    pub fn clear_held_keys(&mut self) {
        self.move_left = false;
        self.move_right = false;
        self.move_up = false;
        self.move_down = false;
    }

    pub fn reset(&mut self) {
        self.clear_held_keys();
        self.aim_dir = None;
        self.pending_pause = false;
        self.pending_confirm = false;
    }

    pub fn sample_and_clear_edges(&mut self) -> InputState {
        let x = (i8::from(self.move_right) - i8::from(self.move_left)) as f32;
        let y = (i8::from(self.move_down) - i8::from(self.move_up)) as f32;
        let move_axis = Vec2::new(x, y).normalize_or_zero();

        let state = InputState {
            move_axis,
            aim_dir: self.aim_dir,
            pause_pressed: self.pending_pause,
            confirm_pressed: self.pending_confirm,
        };
        self.pending_pause = false;
        self.pending_confirm = false;
        state
    }
}
