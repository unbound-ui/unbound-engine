use std::collections::BTreeMap;

use glam::{Quat, Vec3};
use unbound_engine_animation::{
    AnimEventPayload, AnimNotifyPhase, AnimParamValue, AnimStateId, AnimStateMachine,
    AnimStateNode, AnimTransitionRule, AnimatedSkeleton, AnimationClip, AnimationEventMarker,
    AnimationNotifyState, AnimationPlayer, AnimationPlugin, BoneSocket, CompareOp,
    EntityAnimationEvent, Interpolation, Joint, JointChannel, JointTransform, LayerBlendMode,
    NotifyEndReason, PlaybackMode, RootMotionConfig, Skeleton, TransitionCondition, Tween,
    TweenLoopMode, TweenPlayer, TweenTarget, TweenValue, Vec3Track, animation_runtime_state_hash,
    capture_animation_pie_snapshot, reset_animation_pie_state, restore_animation_pie_snapshot,
};
use unbound_engine_core::{DeterministicHasher, EngineApp, FixedTimestepClock, Transform, World};

fn make_test_skeleton() -> Skeleton {
    let hips_local = JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE);
    let hand_local = JointTransform::from_trs(Vec3::new(0.5, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE);
    let hips_bind = hips_local.to_matrix();
    let hand_bind = hips_bind * hand_local.to_matrix();

    Skeleton::new(vec![
        Joint::new("hips", None, hips_local, hips_bind.inverse()),
        Joint::new("right_hand", Some(0), hand_local, hand_bind.inverse()),
    ])
    .expect("test skeleton should be valid")
}

fn make_hand_clip(name: &str, duration: f32, start_x: f32, end_x: f32) -> AnimationClip {
    let mut channels = BTreeMap::new();
    let mut hand_ch = JointChannel::new(1);
    hand_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, duration],
            vec![Vec3::new(start_x, 0.0, 0.0), Vec3::new(end_x, 0.0, 0.0)],
            Interpolation::Linear,
        )
        .expect("hand track"),
    );
    channels.insert(1, hand_ch);
    AnimationClip::new(name, duration, channels).expect("clip")
}

fn build_locomotion_clips() -> Vec<AnimationClip> {
    let mut idle_clip = make_hand_clip("idle", 1.0, 0.5, 0.5);
    idle_clip.add_event(
        AnimationEventMarker::new(0.15, "idle_breathe")
            .with_payload(AnimEventPayload::tag("sfx_idle")),
    );

    let mut run_clip = make_hand_clip("run", 1.0, 0.5, 1.5);
    run_clip.add_event(
        AnimationEventMarker::new(0.25, "footstep_run")
            .with_payload(AnimEventPayload::tag("sfx_step")),
    );
    run_clip.add_notify_state(
        AnimationNotifyState::new(101, 0.1, 0.4, "run_dust_trail")
            .with_payload(AnimEventPayload::tag("vfx_dust")),
    );

    let mut attack_clip = make_hand_clip("attack", 0.5, 2.0, 2.4);
    attack_clip.add_event(
        AnimationEventMarker::new(0.2, "sword_hit")
            .with_payload(AnimEventPayload::from_vec3([0.0, 0.0, 5.0])),
    );
    attack_clip.add_notify_state(
        AnimationNotifyState::new(202, 0.1, 0.35, "attack_hitbox")
            .with_payload(AnimEventPayload::int(42)),
    );

    vec![idle_clip, run_clip, attack_clip]
}

fn build_locomotion_state_machine() -> AnimStateMachine {
    let mut sm = AnimStateMachine::new();
    sm.add_state(AnimStateNode::new("idle", 0).with_duration(1.0))
        .add_state(AnimStateNode::new("run", 1).with_duration(1.0))
        .add_state(
            AnimStateNode::new("attack", 2)
                .with_looping(false)
                .with_duration(0.5),
        )
        .add_rule(
            AnimTransitionRule::new("idle", "run")
                .with_priority(10)
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::Greater,
                    0.5,
                )),
        )
        .add_rule(
            AnimTransitionRule::new("run", "idle")
                .with_priority(8)
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::LessOrEqual,
                    0.2,
                )),
        )
        .add_rule(
            AnimTransitionRule::new("run", "attack")
                .with_priority(20)
                .with_crossfade(0.15)
                .with_interruptible(true)
                .with_condition(TransitionCondition::bool_equals("attack", true)),
        )
        .add_rule(
            AnimTransitionRule::new("attack", "idle")
                .with_priority(5)
                .with_crossfade(0.1)
                .with_exit_time(0.95),
        );
    sm
}

fn legacy_animation_runtime_state_hash_without_state_machine(world: &World) -> u64 {
    let mut hasher = DeterministicHasher::new();

    let anim_entities = world.query_entities_sorted::<&AnimatedSkeleton>();
    hasher.write_u64(anim_entities.len() as u64);
    for entity in anim_entities {
        hasher.write_u64(entity.to_bits().get());
        if let Ok(anim) = world.get::<AnimatedSkeleton>(entity) {
            hasher.write_u64(anim.pose.state_hash());
            hasher.write_u64(anim.player.layers().len() as u64);
            for layer in anim.player.layers() {
                hasher.write_f32(layer.weight);
                hasher.write_u32(match layer.blend_mode {
                    LayerBlendMode::Override => 0,
                    LayerBlendMode::Additive => 1,
                });
                hasher.write_u64(layer.slots().len() as u64);
                for slot in layer.slots() {
                    hasher.write_u64(slot.clip_index as u64);
                    hasher.write_f32(slot.time);
                    hasher.write_f32(slot.weight);
                    hasher.write_u32(u32::from(slot.is_fading_out()));
                    let active_notifies = slot.event_cursor().active_notifies();
                    hasher.write_u64(active_notifies.len() as u64);
                    for &notify_id in active_notifies {
                        hasher.write_u64(notify_id);
                    }
                }
            }
            hasher.write_vec3(anim.last_root_motion.delta_translation);
            hasher.write_f32(anim.last_root_motion.delta_yaw);
            hasher.write_u64(anim.sockets.len() as u64);
            for (name, socket) in anim.sockets.sockets() {
                hasher.write_u64(name.len() as u64);
                hasher.write_bytes(name.as_bytes());
                for val in socket.world_matrix().to_cols_array() {
                    hasher.write_f32(val);
                }
            }
        }
    }

    let tween_entities = world.query_entities_sorted::<&TweenPlayer>();
    hasher.write_u64(tween_entities.len() as u64);
    for entity in tween_entities {
        hasher.write_u64(entity.to_bits().get());
        if let Ok(tween_player) = world.get::<TweenPlayer>(entity) {
            hasher.write_u64(tween_player.tweens().len() as u64);
            for tween in tween_player.tweens() {
                hasher.write_f32(tween.progress());
                hasher.write_u32(u32::from(tween.is_finished()));
            }
        }
    }

    hasher.finish()
}

#[test]
fn state_machine_runtime_param_transition_drives_crossfade_events_and_notify_state() {
    let skeleton = make_test_skeleton();
    let player = AnimationPlayer::new(build_locomotion_clips());
    let mut sm = build_locomotion_state_machine();
    sm.set_float("speed", 0.0);
    sm.set_bool("attack", false);

    let animated = AnimatedSkeleton::new(skeleton, player).with_state_machine(sm);

    let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
    app.add_plugin(AnimationPlugin);
    let entity = app.world_mut().spawn((Transform::IDENTITY, animated));
    app.initialize();

    let mut events: Vec<EntityAnimationEvent> = Vec::new();
    for _ in 0..3 {
        app.step_frame(0.1);
        events.extend(
            app.events()
                .read::<EntityAnimationEvent>()
                .into_iter()
                .cloned(),
        );
    }

    {
        let anim = app
            .world()
            .get::<AnimatedSkeleton>(entity)
            .expect("animated skeleton");
        assert_eq!(
            anim.state_machine()
                .and_then(AnimStateMachine::current_state),
            Some(&AnimStateId::from("idle"))
        );
        assert_eq!(anim.player.layers()[0].slots().len(), 1);
        assert_eq!(anim.player.layers()[0].slots()[0].clip_index, 0);
    }
    assert!(events.iter().any(|ev| {
        ev.entity == entity
            && ev.event_id == "idle_breathe"
            && ev.phase == AnimNotifyPhase::Instant
            && ev.payload == AnimEventPayload::tag("sfx_idle")
    }));

    {
        let mut anim = app
            .world_mut()
            .get_mut::<AnimatedSkeleton>(entity)
            .expect("animated skeleton");
        anim.state_machine_mut()
            .expect("state machine")
            .set_float("speed", 3.0);
    }

    app.step_frame(0.1);
    events.extend(
        app.events()
            .read::<EntityAnimationEvent>()
            .into_iter()
            .cloned(),
    );

    {
        let anim = app
            .world()
            .get::<AnimatedSkeleton>(entity)
            .expect("animated skeleton");
        let sm_ref = anim.state_machine().expect("state machine");
        assert_eq!(sm_ref.current_state(), Some(&AnimStateId::from("run")));
        assert_eq!(sm_ref.transition_count(), 1);
        assert_eq!(anim.player.layers()[0].slots().len(), 2);
        assert_eq!(anim.player.layers()[0].slots()[0].clip_index, 0);
        assert!(anim.player.layers()[0].slots()[0].is_fading_out());
        assert_eq!(anim.player.layers()[0].slots()[1].clip_index, 1);
    }

    for _ in 0..5 {
        app.step_frame(0.1);
        events.extend(
            app.events()
                .read::<EntityAnimationEvent>()
                .into_iter()
                .cloned(),
        );
    }

    {
        let anim = app
            .world()
            .get::<AnimatedSkeleton>(entity)
            .expect("animated skeleton");
        assert_eq!(anim.player.layers()[0].slots().len(), 1);
        assert_eq!(anim.player.layers()[0].slots()[0].clip_index, 1);
    }

    assert!(events.iter().any(|ev| {
        ev.entity == entity
            && ev.clip_index == 1
            && ev.event_id == "footstep_run"
            && ev.phase == AnimNotifyPhase::Instant
            && ev.payload == AnimEventPayload::tag("sfx_step")
    }));
    assert!(events.iter().any(|ev| {
        ev.entity == entity
            && ev.clip_index == 1
            && ev.event_id == "run_dust_trail"
            && ev.phase == AnimNotifyPhase::Begin { notify_id: 101 }
            && ev.payload == AnimEventPayload::tag("vfx_dust")
    }));
    assert!(events.iter().any(|ev| {
        ev.entity == entity
            && ev.clip_index == 1
            && ev.event_id == "run_dust_trail"
            && ev.phase
                == AnimNotifyPhase::End {
                    notify_id: 101,
                    reason: NotifyEndReason::Completed,
                }
    }));

    {
        let mut anim = app
            .world_mut()
            .get_mut::<AnimatedSkeleton>(entity)
            .expect("animated skeleton");
        let sm_mut = anim.state_machine_mut().expect("state machine");
        sm_mut.set_float("speed", 0.0);
        sm_mut.set_bool("attack", true);
    }

    for _ in 0..8 {
        app.step_frame(0.1);
        events.extend(
            app.events()
                .read::<EntityAnimationEvent>()
                .into_iter()
                .cloned(),
        );
    }

    assert!(events.iter().any(|ev| {
        ev.entity == entity
            && ev.clip_index == 2
            && ev.event_id == "sword_hit"
            && ev.phase == AnimNotifyPhase::Instant
            && ev.payload == AnimEventPayload::from_vec3([0.0, 0.0, 5.0])
    }));
    assert!(events.iter().any(|ev| {
        ev.entity == entity
            && ev.clip_index == 2
            && ev.event_id == "attack_hitbox"
            && ev.phase == AnimNotifyPhase::Begin { notify_id: 202 }
            && ev.payload == AnimEventPayload::int(42)
    }));
    assert!(events.iter().any(|ev| {
        ev.entity == entity
            && ev.clip_index == 2
            && ev.event_id == "attack_hitbox"
            && ev.phase
                == AnimNotifyPhase::End {
                    notify_id: 202,
                    reason: NotifyEndReason::Completed,
                }
    }));

    let anim = app
        .world()
        .get::<AnimatedSkeleton>(entity)
        .expect("animated skeleton");
    assert_eq!(
        anim.state_machine()
            .and_then(AnimStateMachine::current_state),
        Some(&AnimStateId::from("idle"))
    );
    assert_eq!(anim.player.layers()[0].slots().len(), 1);
    assert_eq!(anim.player.layers()[0].slots()[0].clip_index, 0);
}

#[test]
fn state_machine_runtime_instant_transition_flushes_active_notify_state() {
    let skeleton = make_test_skeleton();
    let mut run_clip = make_hand_clip("run", 1.0, 0.5, 1.5);
    run_clip.add_notify_state(AnimationNotifyState::new(303, 0.05, 0.8, "sprint_aura"));
    let attack_clip = make_hand_clip("attack", 0.5, 2.0, 2.2);

    let mut sm = AnimStateMachine::new();
    sm.add_state(AnimStateNode::new("run", 0).with_duration(1.0))
        .add_state(AnimStateNode::new("attack", 1).with_duration(0.5))
        .add_rule(
            AnimTransitionRule::new("run", "attack")
                .with_crossfade(0.0)
                .with_condition(TransitionCondition::bool_equals("strike", true)),
        );
    sm.set_bool("strike", false);

    let animated =
        AnimatedSkeleton::new(skeleton, AnimationPlayer::new(vec![run_clip, attack_clip]))
            .with_state_machine(sm);

    let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
    app.add_plugin(AnimationPlugin);
    let entity = app.world_mut().spawn((Transform::IDENTITY, animated));
    app.initialize();

    let mut events = Vec::new();
    for _ in 0..2 {
        app.step_frame(0.1);
        events.extend(
            app.events()
                .read::<EntityAnimationEvent>()
                .into_iter()
                .cloned(),
        );
    }
    assert!(events.iter().any(|ev| {
        ev.entity == entity
            && ev.event_id == "sprint_aura"
            && ev.phase == AnimNotifyPhase::Begin { notify_id: 303 }
    }));

    {
        let mut anim = app
            .world_mut()
            .get_mut::<AnimatedSkeleton>(entity)
            .expect("animated skeleton");
        anim.state_machine_mut()
            .expect("state machine")
            .set_bool("strike", true);
    }

    app.step_frame(0.1);
    let transition_tick_events: Vec<EntityAnimationEvent> = app
        .events()
        .read::<EntityAnimationEvent>()
        .into_iter()
        .cloned()
        .collect();
    assert!(transition_tick_events.iter().any(|ev| {
        ev.entity == entity
            && ev.event_id == "sprint_aura"
            && ev.phase
                == AnimNotifyPhase::End {
                    notify_id: 303,
                    reason: NotifyEndReason::StateExited,
                }
    }));
}

#[test]
fn state_machine_runtime_pie_snapshot_reset_restore_and_dual_run_determinism() {
    let run_dual = || -> (u64, Vec<EntityAnimationEvent>) {
        let skeleton = make_test_skeleton();

        let mut sm_a = build_locomotion_state_machine();
        sm_a.set_float("speed", 0.0);
        sm_a.set_bool("attack", false);
        let anim_a = AnimatedSkeleton::new(
            skeleton.clone(),
            AnimationPlayer::new(build_locomotion_clips()),
        )
        .with_root_motion(RootMotionConfig::new(0))
        .with_state_machine(sm_a);

        let mut sm_b = build_locomotion_state_machine();
        sm_b.set_float("speed", 2.0);
        sm_b.set_bool("attack", false);
        let anim_b =
            AnimatedSkeleton::new(skeleton, AnimationPlayer::new(build_locomotion_clips()))
                .with_state_machine(sm_b);

        let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
        app.add_plugin(AnimationPlugin);
        let entity_a = app.world_mut().spawn((Transform::IDENTITY, anim_a));
        let _entity_b = app.world_mut().spawn((
            Transform::from_translation(Vec3::new(3.0, 0.0, 0.0)),
            anim_b,
        ));
        app.initialize();

        let mut recorded = Vec::new();
        for tick in 0..12 {
            if tick == 2 {
                let mut anim = app
                    .world_mut()
                    .get_mut::<AnimatedSkeleton>(entity_a)
                    .expect("entity_a");
                anim.state_machine_mut()
                    .expect("sm_a")
                    .set_float("speed", 4.0);
            }
            if tick == 6 {
                let mut anim = app
                    .world_mut()
                    .get_mut::<AnimatedSkeleton>(entity_a)
                    .expect("entity_a");
                anim.state_machine_mut()
                    .expect("sm_a")
                    .set_bool("attack", true);
            }
            app.step_frame(0.1);
            recorded.extend(
                app.events()
                    .read::<EntityAnimationEvent>()
                    .into_iter()
                    .cloned(),
            );
        }

        (animation_runtime_state_hash(app.world()), recorded)
    };

    let (hash_a, events_a) = run_dual();
    let (hash_b, events_b) = run_dual();
    assert_eq!(hash_a, hash_b);
    assert_eq!(events_a, events_b);
    assert!(!events_a.is_empty());

    let skeleton = make_test_skeleton();
    let mut sm = build_locomotion_state_machine();
    sm.set_float("speed", 0.25);
    sm.set_bool("attack", false);

    let mut animated = AnimatedSkeleton::new(
        skeleton.clone(),
        AnimationPlayer::new(build_locomotion_clips()),
    )
    .with_state_machine(sm);
    animated.sockets.attach(BoneSocket::new(
        "weapon_grip",
        "right_hand",
        JointTransform::IDENTITY,
    ));
    animated
        .sockets
        .update_all(&skeleton, &animated.pose)
        .expect("initial socket sync");

    let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
    app.add_plugin(AnimationPlugin);
    let entity = app.world_mut().spawn((Transform::IDENTITY, animated));
    app.initialize();

    let pre_pie_hash = animation_runtime_state_hash(app.world());
    capture_animation_pie_snapshot(app.world_mut());

    {
        let mut anim = app
            .world_mut()
            .get_mut::<AnimatedSkeleton>(entity)
            .expect("animated");
        anim.state_machine_mut()
            .expect("state machine")
            .set_float("speed", 5.0);
    }
    for _ in 0..8 {
        app.step_frame(0.1);
    }

    let mid_pie_hash = animation_runtime_state_hash(app.world());
    assert_ne!(mid_pie_hash, pre_pie_hash);

    reset_animation_pie_state(app.world_mut());
    {
        let anim = app
            .world()
            .get::<AnimatedSkeleton>(entity)
            .expect("animated after reset");
        assert_eq!(anim.player.active_slot_count(), 0);
        let sm_ref = anim.state_machine().expect("state machine");
        assert_eq!(sm_ref.current_state(), Some(&AnimStateId::from("idle")));
        assert_eq!(sm_ref.transition_count(), 0);
        assert!(sm_ref.params().is_empty());
    }

    restore_animation_pie_snapshot(app.world_mut());
    {
        let anim = app
            .world()
            .get::<AnimatedSkeleton>(entity)
            .expect("animated after restore");
        let sm_ref = anim.state_machine().expect("state machine");
        assert_eq!(sm_ref.param("speed"), Some(AnimParamValue::Float(0.25)));
        assert_eq!(sm_ref.param("attack"), Some(AnimParamValue::Bool(false)));
        assert_eq!(sm_ref.current_state(), Some(&AnimStateId::from("idle")));
        assert_eq!(sm_ref.transition_count(), 0);
    }
    assert_eq!(animation_runtime_state_hash(app.world()), pre_pie_hash);
}

#[test]
fn animation_runtime_state_hash_zero_drift_guard_without_or_with_empty_state_machine() {
    let build_world = |attach_state_machine: Option<AnimStateMachine>| -> EngineApp {
        let skeleton = make_test_skeleton();
        let mut player = AnimationPlayer::new(build_locomotion_clips());
        player
            .play(0, 0, PlaybackMode::Loop, 1.0)
            .expect("play idle");

        let mut animated = AnimatedSkeleton::new(skeleton.clone(), player)
            .with_root_motion(RootMotionConfig::new(0));
        animated.sockets.attach(BoneSocket::new(
            "grip",
            "right_hand",
            JointTransform::from_trs(Vec3::new(0.0, 0.2, 0.0), Quat::IDENTITY, Vec3::ONE),
        ));
        animated
            .sockets
            .update_all(&skeleton, &animated.pose)
            .expect("socket sync");
        if let Some(sm) = attach_state_machine {
            animated = animated.with_state_machine(sm);
        }

        let mut tween_player = TweenPlayer::new();
        tween_player.add(
            Tween::new(
                TweenTarget::MaterialOpacity,
                TweenValue::Scalar(1.0),
                TweenValue::Scalar(0.5),
                1.0,
                unbound_engine_animation::Ease::Linear,
                TweenLoopMode::Once,
            )
            .expect("tween"),
        );

        let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
        app.add_plugin(AnimationPlugin);
        let _entity = app
            .world_mut()
            .spawn((Transform::IDENTITY, tween_player, animated));
        app.initialize();
        app
    };

    let mut app_none = build_world(None);
    let mut app_empty = build_world(Some(AnimStateMachine::new()));
    let mut app_active = build_world(Some(build_locomotion_state_machine()));

    for _ in 0..6 {
        let hash_none = animation_runtime_state_hash(app_none.world());
        let hash_empty = animation_runtime_state_hash(app_empty.world());
        let hash_legacy =
            legacy_animation_runtime_state_hash_without_state_machine(app_none.world());
        let hash_active = animation_runtime_state_hash(app_active.world());

        assert_eq!(hash_none, hash_legacy);
        assert_eq!(hash_empty, hash_legacy);
        assert_ne!(hash_active, hash_legacy);

        app_none.step_frame(0.1);
        app_empty.step_frame(0.1);
        app_active.step_frame(0.1);
    }
}
