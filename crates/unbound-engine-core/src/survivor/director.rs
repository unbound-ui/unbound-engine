//! 5 分钟紧凑单局波次导演：4 种常规敌种曲线、周期精英怪与终局 Boss 调度。

use crate::contracts::EnemyKind;
use crate::rng::DeterministicRng;
use crate::survivor::config::SurvivorConfig;

/// 波次导演向仿真核心发出的单次刷怪指令。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpawnOrder {
    /// 敌种类型。
    pub kind: EnemyKind,
    /// 是否为周期精英怪（强化体型/血量，必掉宝箱与强力磁铁）。
    pub is_elite: bool,
    /// 相对当前基础模板的血量缩放倍率。
    pub hp_scale: f32,
    /// 相对当前基础模板的速度缩放倍率。
    pub speed_scale: f32,
}

/// 5 分钟（300 秒）6 波次刷怪导演。
#[derive(Debug, Clone)]
pub struct WaveDirector {
    spawn_timer: f32,
    next_elite_index: usize,
    boss_spawned: bool,
    current_wave: u32,
}

/// 周期精英怪触发时间点（秒）。
const ELITE_SCHEDULE_SECS: [f32; 3] = [75.0, 145.0, 205.0];

impl Default for WaveDirector {
    fn default() -> Self {
        Self::new()
    }
}

impl WaveDirector {
    /// 创建初始波次导演。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            spawn_timer: 0.35,
            next_elite_index: 0,
            boss_spawned: false,
            current_wave: 1,
        }
    }

    /// 重置导演状态以开始新对局。
    pub fn reset(&mut self) {
        self.spawn_timer = 0.35;
        self.next_elite_index = 0;
        self.boss_spawned = false;
        self.current_wave = 1;
    }

    /// 返回当前波次编号（`1..=6`）。
    #[must_use]
    pub const fn current_wave(&self) -> u32 {
        self.current_wave
    }

    /// 返回终局 Boss 是否已召唤。
    #[must_use]
    pub const fn boss_spawned(&self) -> bool {
        self.boss_spawned
    }

    /// 按固定步长推进波次导演，输出本步需要刷新的敌人指令。
    pub fn update(
        &mut self,
        dt: f32,
        elapsed_secs: f32,
        alive_enemies: usize,
        config: &SurvivorConfig,
        rng: &mut DeterministicRng,
        out_orders: &mut Vec<SpawnOrder>,
    ) {
        out_orders.clear();
        self.current_wave = wave_for_time(elapsed_secs, config.boss_spawn_time_secs);

        let progress = (elapsed_secs / config.match_duration_secs.max(1.0)).clamp(0.0, 1.2);
        let hp_scale = 1.0 + progress * 1.45;
        let speed_scale = 1.0 + progress * 0.22;

        // 周期精英怪调度（不受常规刷怪冷却影响，保证按时登场）。
        while let Some(&trigger_time) = ELITE_SCHEDULE_SECS.get(self.next_elite_index) {
            if elapsed_secs >= trigger_time {
                let kind = match self.next_elite_index {
                    0 => EnemyKind::Brute,
                    1 => EnemyKind::Sprinter,
                    _ => EnemyKind::Spitter,
                };
                out_orders.push(SpawnOrder {
                    kind,
                    is_elite: true,
                    hp_scale: hp_scale * 3.4,
                    speed_scale: speed_scale * 1.08,
                });
                self.next_elite_index += 1;
            } else {
                break;
            }
        }

        // 终局 Boss 召唤（默认 240s 登场）。
        if !self.boss_spawned && elapsed_secs >= config.boss_spawn_time_secs {
            self.boss_spawned = true;
            out_orders.push(SpawnOrder {
                kind: EnemyKind::Boss,
                is_elite: false,
                hp_scale: 1.0,
                speed_scale: 1.0,
            });
        }

        if alive_enemies >= config.max_enemies {
            return;
        }

        self.spawn_timer -= dt;
        if self.spawn_timer > 0.0 {
            return;
        }

        let (interval, batch_count) = wave_cadence(self.current_wave);
        self.spawn_timer = interval;

        let remaining_cap = config.max_enemies.saturating_sub(alive_enemies);
        let count = batch_count.min(remaining_cap);
        for _ in 0..count {
            let kind = pick_regular_enemy(self.current_wave, rng);
            out_orders.push(SpawnOrder {
                kind,
                is_elite: false,
                hp_scale,
                speed_scale,
            });
        }
    }
}

/// 将已生存秒数映射为 `1..=6` 波次编号。
#[must_use]
pub fn wave_for_time(elapsed_secs: f32, boss_spawn_time_secs: f32) -> u32 {
    if elapsed_secs >= boss_spawn_time_secs {
        return 6;
    }
    let slice = (boss_spawn_time_secs / 5.0).max(1.0);
    let idx = (elapsed_secs / slice).floor() as u32;
    (idx + 1).min(5)
}

const fn wave_cadence(wave: u32) -> (f32, usize) {
    match wave {
        1 => (0.95, 2),
        2 => (0.80, 3),
        3 => (0.72, 4),
        4 => (0.62, 5),
        5 => (0.54, 6),
        _ => (0.85, 4),
    }
}

fn pick_regular_enemy(wave: u32, rng: &mut DeterministicRng) -> EnemyKind {
    let roll = rng.next_f32();
    match wave {
        1 => {
            if roll < 0.85 {
                EnemyKind::Swarmer
            } else {
                EnemyKind::Sprinter
            }
        }
        2 => {
            if roll < 0.50 {
                EnemyKind::Swarmer
            } else if roll < 0.90 {
                EnemyKind::Sprinter
            } else {
                EnemyKind::Brute
            }
        }
        3 => {
            if roll < 0.35 {
                EnemyKind::Swarmer
            } else if roll < 0.65 {
                EnemyKind::Sprinter
            } else if roll < 0.88 {
                EnemyKind::Brute
            } else {
                EnemyKind::Spitter
            }
        }
        4 => {
            if roll < 0.25 {
                EnemyKind::Swarmer
            } else if roll < 0.55 {
                EnemyKind::Sprinter
            } else if roll < 0.78 {
                EnemyKind::Brute
            } else {
                EnemyKind::Spitter
            }
        }
        _ => {
            if roll < 0.22 {
                EnemyKind::Swarmer
            } else if roll < 0.50 {
                EnemyKind::Sprinter
            } else if roll < 0.76 {
                EnemyKind::Brute
            } else {
                EnemyKind::Spitter
            }
        }
    }
}
