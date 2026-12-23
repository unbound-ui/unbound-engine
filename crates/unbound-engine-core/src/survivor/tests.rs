//! Survivor-like 仿真内核全量纯 CPU 确定性单元测试。

use crate::contracts::{
    AudioEvent, EnemyKind, GamePhase, GameSimulation, InputState, PassiveKind, RenderEntityKind,
    UiAction, UpgradeChoice, WeaponKind,
};
use crate::math::Vec2;
use crate::survivor::SurvivorSimulation;
use crate::survivor::config::{
    EVOLVED_WEAPON_LEVEL, MAX_BASE_WEAPON_LEVEL, SurvivorConfig, WeaponEvolutionKind,
};

fn started_sim(seed: u64) -> SurvivorSimulation {
    let mut sim = SurvivorSimulation::new(SurvivorConfig {
        seed,
        ..SurvivorConfig::default()
    });
    sim.apply_action(UiAction::StartGame);
    sim
}

#[test]
fn deterministic_simulation_reproduces_identical_outputs_for_same_seed() {
    let mut sim_a = started_sim(0xABCD_1234);
    let mut sim_b = started_sim(0xABCD_1234);

    for frame in 0..180 {
        let angle = (frame as f32) * 0.05;
        let input = InputState {
            move_axis: Vec2::from_angle(angle),
            aim_dir: Some(Vec2::from_angle(angle + 0.3)),
            confirm_pressed: frame == 30,
            ..InputState::default()
        };
        let out_a = sim_a.tick(1.0 / 60.0, &input);
        let out_b = sim_b.tick(1.0 / 60.0, &input);
        assert_eq!(out_a, out_b);

        if sim_a.phase() == GamePhase::LevelUp {
            sim_a.apply_action(UiAction::SelectUpgrade(0));
            sim_b.apply_action(UiAction::SelectUpgrade(0));
        }
    }
}

#[test]
fn movement_smooth_facing_dash_invuln_and_shake_work() {
    let mut sim = started_sim(7);
    let initial_pos = sim.player_position();
    let initial_yaw = sim.player_yaw();

    let move_input = InputState {
        move_axis: Vec2::new(1.0, 1.0),
        ..InputState::default()
    };
    let out = sim.tick(0.1, &move_input);
    assert!(out.steps_executed >= 5);
    assert!(sim.player_position().x > initial_pos.x);
    assert!(sim.player_position().y > initial_pos.y);
    assert!(sim.player_yaw() > initial_yaw);

    // 触发冲刺：带冷却、无敌帧与震屏反馈，期间免疫近身碰撞伤害。
    let dash_input = InputState {
        move_axis: Vec2::new(1.0, 0.0),
        confirm_pressed: true,
        ..InputState::default()
    };
    let before_hp = sim.snapshot().hud.player_hp;
    let _ = sim.spawn_enemy_at(EnemyKind::Brute, sim.player_position(), false);
    let dash_out = sim.tick(1.0 / 60.0, &dash_input);
    assert!(sim.is_dashing());
    assert!(sim.is_player_invulnerable());
    assert!(sim.dash_cooldown_ratio() < 0.2);
    assert!(dash_out.scene.camera_target.shake_intensity > 0.0);
    assert_eq!(dash_out.hud.player_hp, before_hp);

    // 冷却期间无法重复冲刺。
    assert!(!sim.trigger_dash(Vec2::new(0.0, 1.0)));
}

#[test]
fn all_five_weapons_fire_and_damage_enemies() {
    let weapons = [
        WeaponKind::ArcBolt,
        WeaponKind::OrbitBlade,
        WeaponKind::MeteorOrb,
        WeaponKind::PiercingLance,
        WeaponKind::PulseNova,
    ];

    for weapon in weapons {
        let mut sim = started_sim(100 + weapon as u64);
        sim.set_weapon_level(weapon, 3);
        // 在玩家近处放置高血量测试靶，验证该武器能够触发并造成伤害。
        let target_pos = match weapon {
            WeaponKind::OrbitBlade => Vec2::new(3.2, 0.0),
            WeaponKind::PulseNova => Vec2::new(2.5, 0.0),
            _ => Vec2::new(4.0, 0.0),
        };
        let _ = sim.spawn_enemy_at(EnemyKind::Brute, target_pos, false);
        let initial_kills = sim.snapshot().hud.kills;

        let mut saw_weapon_audio = false;
        let mut saw_hit_audio = false;
        let mut saw_telegraph = false;
        for _ in 0..140 {
            let out = sim.tick(1.0 / 60.0, &InputState::default());
            if out
                .audio_events
                .iter()
                .any(|ev| matches!(ev, AudioEvent::WeaponFired { weapon: w } if *w == weapon))
            {
                saw_weapon_audio = true;
            }
            if out
                .audio_events
                .iter()
                .any(|ev| matches!(ev, AudioEvent::EnemyHit { .. }))
            {
                saw_hit_audio = true;
            }
            if !out.scene.telegraphs.is_empty() {
                saw_telegraph = true;
            }
            if sim.phase() == GamePhase::LevelUp {
                sim.apply_action(UiAction::SelectUpgrade(0));
            }
        }

        assert!(
            saw_weapon_audio,
            "weapon {weapon:?} should emit WeaponFired"
        );
        assert!(
            saw_hit_audio || sim.snapshot().hud.kills > initial_kills,
            "weapon {weapon:?} should hit or defeat enemy"
        );
        if matches!(weapon, WeaponKind::MeteorOrb | WeaponKind::PulseNova) {
            assert!(
                saw_telegraph,
                "weapon {weapon:?} should produce ground telegraph ring"
            );
        }
    }
}

#[test]
fn all_six_passives_modify_computed_player_stats() {
    let mut sim = started_sim(2026);
    let base = sim.player_stats();

    sim.set_passive_level(PassiveKind::Haste, 3);
    sim.set_passive_level(PassiveKind::Might, 3);
    sim.set_passive_level(PassiveKind::Magnet, 3);
    sim.set_passive_level(PassiveKind::Swiftness, 3);
    sim.set_passive_level(PassiveKind::Vitality, 3);
    sim.set_passive_level(PassiveKind::Armor, 3);

    let boosted = sim.player_stats();
    assert!(boosted.cooldown_multiplier < base.cooldown_multiplier);
    assert!(boosted.damage_multiplier > base.damage_multiplier);
    assert!(boosted.area_multiplier > base.area_multiplier);
    assert!(boosted.pickup_radius > base.pickup_radius);
    assert!(boosted.move_speed > base.move_speed);
    assert!(boosted.dash_cooldown < base.dash_cooldown);
    assert!(boosted.max_hp > base.max_hp);
    assert!(boosted.armor_flat > base.armor_flat);
    assert!(boosted.armor_percent > base.armor_percent);
}

#[test]
fn at_least_two_weapon_evolutions_appear_and_activate_on_level_up() {
    let pairs = [
        (
            WeaponKind::ArcBolt,
            PassiveKind::Haste,
            WeaponEvolutionKind::StormTempest,
        ),
        (
            WeaponKind::OrbitBlade,
            PassiveKind::Swiftness,
            WeaponEvolutionKind::PhantomSawstorm,
        ),
        (
            WeaponKind::MeteorOrb,
            PassiveKind::Might,
            WeaponEvolutionKind::CataclysmBarrage,
        ),
    ];

    for (weapon, passive, evo) in pairs {
        let mut sim = started_sim(303);
        sim.set_weapon_level(weapon, MAX_BASE_WEAPON_LEVEL);
        sim.set_passive_level(passive, 1);

        // 放一只近身怪验证升级全屏击退冲击波。
        let _ = sim.spawn_enemy_at(EnemyKind::Swarmer, Vec2::new(2.0, 0.0), false);
        let needed = sim.snapshot().hud.xp_next;
        sim.grant_xp(needed);
        let out = sim.tick(1.0 / 60.0, &InputState::default());

        assert_eq!(out.hud.phase, GamePhase::LevelUp);
        assert_eq!(out.hud.upgrade_cards.len(), 3);
        let evo_idx = out
            .hud
            .upgrade_cards
            .iter()
            .position(|card| {
                card.choice == UpgradeChoice::Weapon(weapon)
                    && card.next_level == EVOLVED_WEAPON_LEVEL
                    && card.title == evo.title()
            })
            .expect("evolution card must be offered when base weapon is max and passive owned");

        sim.apply_action(UiAction::SelectUpgrade(evo_idx));
        let after = sim.snapshot();
        assert_eq!(after.hud.phase, GamePhase::Playing);
        let slot = after
            .hud
            .weapons
            .iter()
            .find(|w| w.kind == weapon)
            .expect("evolved weapon slot must exist");
        assert_eq!(slot.level, EVOLVED_WEAPON_LEVEL);
    }
}

#[test]
fn elite_drop_triggers_global_magnet_and_heal_and_boss_exposes_hp_and_telegraphs() {
    let mut sim = started_sim(404);
    sim.set_weapon_level(WeaponKind::PulseNova, 5);
    sim.set_passive_level(PassiveKind::Might, 5);

    // 放置 4 种常规敌种 + 1 只残血周期精英怪（通过超强输出击杀）。
    let _ = sim.spawn_enemy_at(EnemyKind::Swarmer, Vec2::new(15.0, 0.0), false);
    let _ = sim.spawn_enemy_at(EnemyKind::Sprinter, Vec2::new(16.0, 1.0), false);
    let _ = sim.spawn_enemy_at(EnemyKind::Brute, Vec2::new(17.0, -1.0), false);
    let _ = sim.spawn_enemy_at(EnemyKind::Spitter, Vec2::new(9.0, 0.0), false);
    let _ = sim.spawn_enemy_at(EnemyKind::Sprinter, Vec2::new(3.6, 0.0), true);

    let mut elite_defeated = false;
    let mut saw_heal_pickup = false;
    let mut saw_death_particles = false;
    for _ in 0..240 {
        let out = sim.tick(1.0 / 60.0, &InputState::default());
        if sim.phase() == GamePhase::LevelUp {
            sim.apply_action(UiAction::SelectUpgrade(0));
        }
        if sim.elite_kills() > 0 {
            elite_defeated = true;
        }
        if sim.heal_pickup_count() > 0
            || out
                .scene
                .entities
                .iter()
                .any(|e| e.kind == RenderEntityKind::PickupHeal)
        {
            saw_heal_pickup = true;
        }
        if !out.scene.particles.is_empty() {
            saw_death_particles = true;
        }
        if elite_defeated && saw_heal_pickup {
            break;
        }
    }
    assert!(elite_defeated, "elite should be defeated");
    assert!(saw_heal_pickup, "elite must drop heal chest pickup");
    assert!(
        saw_death_particles,
        "defeated enemies should spawn shatter particles"
    );

    // 终局 Boss 验证：专属 boss_hp_ratio 血条与地面预警圈。
    let mut boss_sim = started_sim(505);
    let _ = boss_sim.spawn_enemy_at(EnemyKind::Boss, Vec2::new(10.0, 0.0), false);
    let mut saw_boss_bar = false;
    let mut saw_boss_telegraph = false;
    for _ in 0..240 {
        let out = boss_sim.tick(1.0 / 60.0, &InputState::default());
        if out.hud.boss_hp_ratio.is_some() {
            saw_boss_bar = true;
        }
        if !out.scene.telegraphs.is_empty() {
            saw_boss_telegraph = true;
        }
        if boss_sim.phase() == GamePhase::LevelUp {
            boss_sim.apply_action(UiAction::SelectUpgrade(0));
        }
    }
    assert!(saw_boss_bar, "active boss must populate hud.boss_hp_ratio");
    assert!(
        saw_boss_telegraph,
        "boss must emit ground telegraph skill warnings"
    );
}

#[test]
fn full_state_machine_transitions_cover_title_playing_pause_levelup_victory_defeat_restart() {
    let mut sim = SurvivorSimulation::new(SurvivorConfig {
        seed: 606,
        match_duration_secs: 2.0,
        boss_spawn_time_secs: 10.0,
        ..SurvivorConfig::default()
    });
    assert_eq!(sim.phase(), GamePhase::Title);

    // Title -> Playing
    sim.apply_action(UiAction::StartGame);
    assert_eq!(sim.phase(), GamePhase::Playing);

    // Playing -> Paused -> Playing
    sim.apply_action(UiAction::PauseGame);
    assert_eq!(sim.phase(), GamePhase::Paused);
    let paused_out = sim.tick(0.5, &InputState::default());
    assert_eq!(paused_out.steps_executed, 0);

    sim.apply_action(UiAction::ResumeGame);
    assert_eq!(sim.phase(), GamePhase::Playing);

    // Playing -> LevelUp -> Playing (via hotkey)
    let xp_needed = sim.snapshot().hud.xp_next;
    sim.grant_xp(xp_needed);
    assert_eq!(sim.phase(), GamePhase::LevelUp);
    let _ = sim.tick(
        1.0 / 60.0,
        &InputState {
            select_card_hotkey: Some(1),
            ..InputState::default()
        },
    );
    assert_eq!(sim.phase(), GamePhase::Playing);

    // Playing -> Victory (survive match_duration_secs)
    for _ in 0..160 {
        let _ = sim.tick(1.0 / 60.0, &InputState::default());
        if sim.phase() == GamePhase::LevelUp {
            sim.apply_action(UiAction::SelectUpgrade(0));
        }
        if sim.phase() == GamePhase::Victory {
            break;
        }
    }
    assert_eq!(sim.phase(), GamePhase::Victory);

    // Victory -> RestartGame -> Defeat -> ReturnToTitle
    sim.apply_action(UiAction::RestartGame);
    assert_eq!(sim.phase(), GamePhase::Playing);
    assert_eq!(sim.snapshot().hud.kills, 0);
    assert_eq!(sim.snapshot().hud.level, 1);

    // 刷出密集重装怪压低血量至 Defeat。
    let mut defeat_sim = SurvivorSimulation::new(SurvivorConfig {
        seed: 707,
        player_base_hp: 25.0,
        hurt_invuln_secs: 0.05,
        ..SurvivorConfig::default()
    });
    defeat_sim.apply_action(UiAction::StartGame);
    for i in 0..8 {
        let offset = Vec2::from_angle(i as f32).scale(0.5);
        let _ = defeat_sim.spawn_enemy_at(EnemyKind::Brute, offset, false);
    }
    for _ in 0..90 {
        let _ = defeat_sim.tick(1.0 / 60.0, &InputState::default());
        if defeat_sim.phase() == GamePhase::Defeat {
            break;
        }
    }
    assert_eq!(defeat_sim.phase(), GamePhase::Defeat);

    defeat_sim.apply_action(UiAction::ReturnToTitle);
    assert_eq!(defeat_sim.phase(), GamePhase::Title);
}

#[test]
fn stress_simulation_handles_over_200_concurrent_entities_cleanly() {
    let mut sim = SurvivorSimulation::new(SurvivorConfig {
        seed: 909,
        max_enemies: 260,
        player_base_hp: 5000.0,
        ..SurvivorConfig::default()
    });
    sim.apply_action(UiAction::StartGame);
    sim.set_weapon_level(WeaponKind::ArcBolt, EVOLVED_WEAPON_LEVEL);
    sim.set_weapon_level(WeaponKind::OrbitBlade, EVOLVED_WEAPON_LEVEL);
    sim.set_weapon_level(WeaponKind::MeteorOrb, EVOLVED_WEAPON_LEVEL);
    sim.set_weapon_level(WeaponKind::PiercingLance, 5);
    sim.set_weapon_level(WeaponKind::PulseNova, 5);

    let kinds = [
        EnemyKind::Swarmer,
        EnemyKind::Sprinter,
        EnemyKind::Brute,
        EnemyKind::Spitter,
    ];
    for i in 0..220 {
        let ring = 6.0 + (i / 24) as f32 * 1.4;
        let angle = (i % 24) as f32 * (std::f32::consts::TAU / 24.0);
        let pos = Vec2::from_angle(angle).scale(ring);
        let _ = sim.spawn_enemy_at(kinds[i % kinds.len()], pos, i % 55 == 0);
    }
    assert!(sim.enemy_count() >= 220);

    let mut last_out = sim.snapshot();
    for step in 0..60 {
        let move_dir = Vec2::from_angle(step as f32 * 0.1);
        last_out = sim.tick(
            1.0 / 60.0,
            &InputState {
                move_axis: move_dir,
                ..InputState::default()
            },
        );
        if sim.phase() == GamePhase::LevelUp {
            sim.apply_action(UiAction::SelectUpgrade(0));
        }
    }

    assert!(last_out.scene.entities.len() >= 150);
    for entity in &last_out.scene.entities {
        assert!(entity.position.x.is_finite());
        assert!(entity.position.y.is_finite());
        assert!(entity.position.z.is_finite());
    }
}

#[test]
fn starter_arc_bolt_one_shots_swarmer_and_pause_clears_camera_shake() {
    let mut sim = started_sim(2026);
    // 验证前 30 秒开局手感：1 级电弧弹可一击击杀普通群聚怪，避免开局坐牢。
    let _ = sim.spawn_enemy_at(EnemyKind::Swarmer, Vec2::new(4.0, 0.0), false);
    let mut killed = false;
    for _ in 0..90 {
        let out = sim.tick(1.0 / 60.0, &InputState::default());
        if out.hud.kills >= 1 {
            killed = true;
            break;
        }
    }
    assert!(killed, "Lv1 ArcBolt should quickly eliminate a Swarmer");

    // 触发冲刺产生震屏，随后暂停并验证快照中相机震屏立即归零。
    let dash_out = sim.tick(
        1.0 / 60.0,
        &InputState {
            move_axis: Vec2::new(1.0, 0.0),
            confirm_pressed: true,
            ..InputState::default()
        },
    );
    assert!(dash_out.scene.camera_target.shake_intensity > 0.0);
    let (rem, total) = sim.dash_cooldown_remaining_and_total();
    assert!(rem > 0.0 && total > 0.0 && rem <= total);

    sim.apply_action(UiAction::PauseGame);
    let paused = sim.tick(1.0 / 60.0, &InputState::default());
    assert_eq!(paused.steps_executed, 0);
    assert_eq!(paused.scene.camera_target.shake_intensity, 0.0);
}

#[test]
fn meteor_orb_emits_falling_projectile_and_telegraph_snapshot() {
    let mut sim = started_sim(777);
    sim.set_weapon_level(WeaponKind::MeteorOrb, 2);
    let _ = sim.spawn_enemy_at(EnemyKind::Brute, Vec2::new(5.0, 0.0), false);

    let mut saw_falling_meteor = false;
    let mut saw_meteor_ring = false;
    for _ in 0..180 {
        let out = sim.tick(1.0 / 60.0, &InputState::default());
        if out
            .scene
            .projectiles
            .iter()
            .any(|p| p.weapon == WeaponKind::MeteorOrb && p.position.y > 0.5)
        {
            saw_falling_meteor = true;
        }
        if out
            .scene
            .telegraphs
            .iter()
            .any(|t| t.color[0] > 0.8 && t.color[1] > 0.4)
        {
            saw_meteor_ring = true;
        }
        if saw_falling_meteor && saw_meteor_ring {
            break;
        }
    }
    assert!(
        saw_falling_meteor,
        "expected falling MeteorOrb 3D projectile"
    );
    assert!(saw_meteor_ring, "expected warm MeteorOrb ground telegraph");
}
