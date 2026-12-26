use std::collections::BTreeMap;

use glam::{Mat4, Quat, Vec3};
use unbound_engine_animation::{
    AnimEventPayload, AnimNotifyPhase, AnimStateId, AnimStateMachine, AnimStateNode,
    AnimTransitionRule, AnimatedSkeleton, AnimationClip, AnimationEventMarker,
    AnimationNotifyState, AnimationPlayer, AnimationPlugin, AnimationTimeMachineParticipant,
    BoneSocket, CompareOp, Ease, EntityAnimationEvent, Interpolation, Joint, JointChannel,
    JointTransform, NotifyEndReason, PlaybackMode, RootMotionConfig, Skeleton, TransitionCondition,
    Tween, TweenLoopMode, TweenPlayer, TweenTarget, TweenValue, Vec3Track,
    animation_runtime_state_hash, animation_world_state_hash_blake3,
    capture_animation_world_snapshot_blob, restore_animation_world_snapshot_blob,
};
use unbound_engine_core::time_machine::{
    EvictionPolicy, SnapshotTimeline, TimeMachineError, TimeMachineParticipant, TimelineConfig,
    capture_keyframe_from_participants, restore_keyframe_to_participants,
};
use unbound_engine_core::{EngineApp, FixedTimestepClock, HashLayer, PieParticipant, Transform};

fn make_skeleton() -> Skeleton {
    let hips_local = JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE);
    let hand_local = JointTransform::from_trs(Vec3::new(0.5, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE);
    let hips_bind = hips_local.to_matrix();
    let hand_bind = hips_bind * hand_local.to_matrix();

    Skeleton::new(vec![
        Joint::new("hips", None, hips_local, hips_bind.inverse()),
        Joint::new("right_hand", Some(0), hand_local, hand_bind.inverse()),
    ])
    .expect("valid test skeleton")
}

fn make_clips() -> Vec<AnimationClip> {
    let mut idle_ch = BTreeMap::new();
    let mut idle_hand = JointChannel::new(1);
    idle_hand.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.5, 0.0, 0.0), Vec3::new(0.5, 0.1, 0.0)],
            Interpolation::Linear,
        )
        .expect("idle track"),
    );
    idle_ch.insert(1, idle_hand);
    let mut idle = AnimationClip::new("idle", 1.0, idle_ch).expect("idle clip");
    idle.add_event(
        AnimationEventMarker::new(0.2, "idle_breath")
            .with_payload(AnimEventPayload::tag("sfx_breath")),
    );

    let mut run_ch = BTreeMap::new();
    let mut run_root = JointChannel::new(0);
    run_root.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.0, 1.0, 0.0), Vec3::new(0.0, 1.0, 2.0)],
            Interpolation::Linear,
        )
        .expect("run root track"),
    );
    let mut run_hand = JointChannel::new(1);
    run_hand.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(0.5, 0.0, 0.0), Vec3::new(1.5, 0.2, 0.0)],
            Interpolation::Linear,
        )
        .expect("run hand track"),
    );
    run_ch.insert(0, run_root);
    run_ch.insert(1, run_hand);
    let mut run = AnimationClip::new("run", 1.0, run_ch).expect("run clip");
    run.add_event(
        AnimationEventMarker::new(0.25, "footstep").with_payload(AnimEventPayload::int(1)),
    );
    run.add_notify_state(
        AnimationNotifyState::new(501, 0.05, 0.65, "sprint_trail")
            .with_payload(AnimEventPayload::tag("vfx_trail")),
    );

    let mut attack_ch = BTreeMap::new();
    let mut attack_hand = JointChannel::new(1);
    attack_hand.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 0.5],
            vec![Vec3::new(1.0, 0.0, 0.0), Vec3::new(2.2, 0.3, 0.0)],
            Interpolation::Linear,
        )
        .expect("attack hand track"),
    );
    attack_ch.insert(1, attack_hand);
    let mut attack = AnimationClip::new("attack", 0.5, attack_ch).expect("attack clip");
    attack.add_notify_state(
        AnimationNotifyState::new(602, 0.05, 0.35, "sword_hitbox")
            .with_payload(AnimEventPayload::int(99)),
    );

    vec![idle, run, attack]
}

fn make_state_machine_with_events() -> AnimStateMachine {
    let mut sm = AnimStateMachine::new().with_min_transition_interval(0.05);
    sm.add_state(
        AnimStateNode::new("idle", 0)
            .with_duration(1.0)
            .with_enter_event("enter_idle", AnimEventPayload::tag("state_idle"))
            .with_exit_event("exit_idle", AnimEventPayload::tag("leave_idle")),
    )
    .add_state(
        AnimStateNode::new("run", 1)
            .with_duration(1.0)
            .with_enter_event("enter_run", AnimEventPayload::int(10))
            .with_exit_event("exit_run", AnimEventPayload::int(11)),
    )
    .add_state(
        AnimStateNode::new("attack", 2)
            .with_looping(false)
            .with_duration(0.5)
            .with_enter_event("enter_attack", AnimEventPayload::from_f32(1.5))
            .with_exit_event("exit_attack", AnimEventPayload::from_f32(0.0)),
    )
    .add_rule(
        AnimTransitionRule::new("idle", "run")
            .with_priority(10)
            .with_crossfade(0.25)
            .with_condition(TransitionCondition::float_compare(
                "speed",
                CompareOp::Greater,
                0.5,
            )),
    )
    .add_rule(
        AnimTransitionRule::new("run", "attack")
            .with_priority(20)
            .with_crossfade(0.0)
            .with_condition(TransitionCondition::bool_equals("attack", true)),
    )
    .add_rule(
        AnimTransitionRule::new("attack", "idle")
            .with_priority(5)
            .with_crossfade(0.15)
            .with_exit_time(0.95),
    );
    sm
}

fn step_participant_one_tick(participant: &mut AnimationTimeMachineParticipant, dt: f32) {
    for tween in &mut participant.tweens {
        tween.advance_all(dt);
    }
    for anim in &mut participant.skeletons {
        if let Some(sm) = anim.state_machine.as_mut() {
            if anim.player.layers()[anim.state_machine_layer]
                .slots()
                .is_empty()
                && let Some(node) = sm.current_node().cloned()
            {
                let mode = if node.looping {
                    PlaybackMode::Loop
                } else {
                    PlaybackMode::OnceClamp
                };
                let _ =
                    anim.player
                        .play(anim.state_machine_layer, node.clip_index, mode, node.speed);
            }
            if let Some(tr) = sm.step(dt)
                && let Some(target) = sm.node(&tr.to).cloned()
            {
                let mode = if target.looping {
                    PlaybackMode::Loop
                } else {
                    PlaybackMode::OnceClamp
                };
                let _ = anim.player.crossfade(
                    anim.state_machine_layer,
                    target.clip_index,
                    tr.duration,
                    mode,
                    target.speed,
                );
            }
        }
        if let Ok((_, rm)) = anim.player.step_fixed_with_root_motion(
            dt,
            &anim.skeleton,
            &mut anim.pose,
            Mat4::IDENTITY,
            anim.root_motion_config,
        ) {
            anim.last_root_motion = rm;
        }
        let _ = anim.sockets.update_all(&anim.skeleton, &anim.pose);
    }
}

#[test]
fn time_machine_participant_multi_frame_snapshot_rewind_and_bit_exact_rerun() {
    let skeleton = make_skeleton();
    let mut sm = make_state_machine_with_events();
    sm.set_float("speed", 0.0);
    sm.set_bool("attack", false);

    let mut animated = AnimatedSkeleton::new(skeleton, AnimationPlayer::new(make_clips()))
        .with_root_motion(RootMotionConfig::new(0))
        .with_state_machine(sm);
    animated.sockets.attach(BoneSocket::new(
        "weapon_grip",
        "right_hand",
        JointTransform::from_trs(Vec3::new(0.0, 0.2, 0.0), Quat::IDENTITY, Vec3::ONE),
    ));

    let mut tween_player = TweenPlayer::new();
    tween_player.add(
        Tween::new(
            TweenTarget::MaterialOpacity,
            TweenValue::Scalar(1.0),
            TweenValue::Scalar(0.2),
            1.0,
            Ease::QuadOut,
            TweenLoopMode::Once,
        )
        .expect("tween"),
    );

    let mut participant = AnimationTimeMachineParticipant::new()
        .with_skeleton(animated)
        .with_tween_player(tween_player);
    assert_eq!(participant.hash_layer(), HashLayer::Animation);

    let cfg = TimelineConfig::new(4, 16, 1024 * 1024, EvictionPolicy::RingOldest, true);
    let mut timeline = SnapshotTimeline::new(1, cfg).expect("timeline");

    let dt = 0.1_f32;
    for tick in 0..4u64 {
        if tick == 2 {
            participant.skeletons[0]
                .state_machine_mut()
                .expect("sm")
                .set_float("speed", 3.0);
        }
        step_participant_one_tick(&mut participant, dt);
        let kf = capture_keyframe_from_participants(tick, &mut [&mut participant])
            .expect("capture keyframe");
        let _ = timeline.record_keyframe(kf).expect("record keyframe");
    }

    let snap_tick = 3u64;
    let snap_hash = participant.state_hash();
    let snap_sm = participant.skeletons[0]
        .state_machine()
        .expect("sm")
        .clone();
    assert_eq!(snap_sm.current_state(), Some(&AnimStateId::from("run")));
    assert!(snap_sm.active_transition().is_some());
    assert!(
        participant.skeletons[0].player.layers()[0]
            .slots()
            .iter()
            .any(|s| s.event_cursor().active_notifies().contains(&501))
    );

    for tick in 4..10u64 {
        if tick == 6 {
            participant.skeletons[0]
                .state_machine_mut()
                .expect("sm")
                .set_bool("attack", true);
        }
        step_participant_one_tick(&mut participant, dt);
    }
    let forward_final_hash = participant.state_hash();
    assert_ne!(forward_final_hash, snap_hash);

    let keyframe = timeline
        .nearest_keyframe_at_or_before(snap_tick)
        .expect("keyframe at snap_tick")
        .clone();
    let restored_world_hash =
        restore_keyframe_to_participants(&keyframe, &mut [&mut participant]).expect("restore");
    assert_eq!(restored_world_hash, keyframe.world_hash);
    assert_eq!(participant.state_hash(), snap_hash);
    assert_eq!(
        participant.skeletons[0]
            .state_machine()
            .expect("sm")
            .state_hash(),
        snap_sm.state_hash()
    );
    assert!(
        participant.skeletons[0].player.layers()[0]
            .slots()
            .iter()
            .any(|s| s.event_cursor().active_notifies().contains(&501))
    );

    for tick in 4..10u64 {
        if tick == 6 {
            participant.skeletons[0]
                .state_machine_mut()
                .expect("sm")
                .set_bool("attack", true);
        }
        step_participant_one_tick(&mut participant, dt);
    }
    assert_eq!(participant.state_hash(), forward_final_hash);
}

#[test]
fn ecs_world_animation_binary_snapshot_rewind_preserves_state_machine_notifies_and_hash() {
    let skeleton = make_skeleton();
    let mut sm = make_state_machine_with_events();
    sm.set_float("speed", 0.0);
    sm.set_bool("attack", false);

    let mut animated = AnimatedSkeleton::new(skeleton, AnimationPlayer::new(make_clips()))
        .with_root_motion(RootMotionConfig::new(0))
        .with_state_machine(sm);
    animated.sockets.attach(BoneSocket::new(
        "weapon_grip",
        "right_hand",
        JointTransform::from_trs(Vec3::new(0.0, 0.25, 0.0), Quat::IDENTITY, Vec3::ONE),
    ));

    let mut tween_player = TweenPlayer::new();
    tween_player.add(
        Tween::new(
            TweenTarget::MaterialOpacity,
            TweenValue::Scalar(1.0),
            TweenValue::Scalar(0.0),
            1.0,
            Ease::Linear,
            TweenLoopMode::Once,
        )
        .expect("tween"),
    );

    let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
    app.add_plugin(AnimationPlugin);
    let entity = app
        .world_mut()
        .spawn((Transform::IDENTITY, tween_player, animated));
    app.initialize();

    for tick in 0..4u64 {
        if tick == 2 {
            app.world_mut()
                .get_mut::<AnimatedSkeleton>(entity)
                .expect("anim")
                .state_machine_mut()
                .expect("sm")
                .set_float("speed", 3.0);
        }
        app.step_frame(0.1);
    }

    let snapshot_blob = capture_animation_world_snapshot_blob(app.world());
    let snap_u64 = animation_runtime_state_hash(app.world());
    let snap_blake3 = animation_world_state_hash_blake3(app.world());

    let mut first_run_events: Vec<(usize, usize, String, AnimEventPayload, AnimNotifyPhase)> =
        Vec::new();
    for tick in 4..10u64 {
        if tick == 6 {
            app.world_mut()
                .get_mut::<AnimatedSkeleton>(entity)
                .expect("anim")
                .state_machine_mut()
                .expect("sm")
                .set_bool("attack", true);
        }
        app.step_frame(0.1);
        for ev in app.events().read::<EntityAnimationEvent>() {
            first_run_events.push((
                ev.layer_index,
                ev.clip_index,
                ev.event_id.clone(),
                ev.payload.clone(),
                ev.phase,
            ));
        }
    }
    let first_final_u64 = animation_runtime_state_hash(app.world());
    let first_final_blake3 = animation_world_state_hash_blake3(app.world());
    assert_ne!(first_final_u64, snap_u64);
    assert_ne!(first_final_blake3, snap_blake3);

    restore_animation_world_snapshot_blob(app.world_mut(), &snapshot_blob)
        .expect("restore world animation snapshot");
    assert_eq!(animation_runtime_state_hash(app.world()), snap_u64);
    assert_eq!(animation_world_state_hash_blake3(app.world()), snap_blake3);

    let mut second_run_events: Vec<(usize, usize, String, AnimEventPayload, AnimNotifyPhase)> =
        Vec::new();
    for tick in 4..10u64 {
        if tick == 6 {
            app.world_mut()
                .get_mut::<AnimatedSkeleton>(entity)
                .expect("anim")
                .state_machine_mut()
                .expect("sm")
                .set_bool("attack", true);
        }
        app.step_frame(0.1);
        for ev in app.events().read::<EntityAnimationEvent>() {
            second_run_events.push((
                ev.layer_index,
                ev.clip_index,
                ev.event_id.clone(),
                ev.payload.clone(),
                ev.phase,
            ));
        }
    }

    assert_eq!(animation_runtime_state_hash(app.world()), first_final_u64);
    assert_eq!(
        animation_world_state_hash_blake3(app.world()),
        first_final_blake3
    );
    assert_eq!(second_run_events, first_run_events);
}

#[test]
fn state_machine_enter_exit_anim_event_payload_and_notify_state_bridging() {
    let skeleton = make_skeleton();
    let mut sm = make_state_machine_with_events();
    sm.set_float("speed", 0.0);
    sm.set_bool("attack", false);

    let animated =
        AnimatedSkeleton::new(skeleton, AnimationPlayer::new(make_clips())).with_state_machine(sm);

    let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.1, 0.5));
    app.add_plugin(AnimationPlugin);
    let entity = app.world_mut().spawn((Transform::IDENTITY, animated));
    app.initialize();

    let mut events = Vec::new();
    app.step_frame(0.1);
    events.extend(
        app.events()
            .read::<EntityAnimationEvent>()
            .into_iter()
            .cloned(),
    );
    assert!(events.iter().any(|ev| {
        ev.entity == entity
            && ev.event_id == "enter_idle"
            && ev.payload == AnimEventPayload::tag("state_idle")
            && ev.phase == AnimNotifyPhase::Instant
    }));

    app.world_mut()
        .get_mut::<AnimatedSkeleton>(entity)
        .expect("anim")
        .state_machine_mut()
        .expect("sm")
        .set_float("speed", 3.0);

    for _ in 0..3 {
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
            && ev.event_id == "exit_idle"
            && ev.payload == AnimEventPayload::tag("leave_idle")
            && ev.phase == AnimNotifyPhase::Instant
    }));
    assert!(events.iter().any(|ev| {
        ev.entity == entity
            && ev.event_id == "enter_run"
            && ev.payload == AnimEventPayload::int(10)
            && ev.phase == AnimNotifyPhase::Instant
    }));
    assert!(events.iter().any(|ev| {
        ev.entity == entity
            && ev.event_id == "sprint_trail"
            && ev.phase == AnimNotifyPhase::Begin { notify_id: 501 }
    }));

    app.world_mut()
        .get_mut::<AnimatedSkeleton>(entity)
        .expect("anim")
        .state_machine_mut()
        .expect("sm")
        .set_bool("attack", true);

    app.step_frame(0.1);
    let switch_events: Vec<EntityAnimationEvent> = app
        .events()
        .read::<EntityAnimationEvent>()
        .into_iter()
        .cloned()
        .collect();

    assert!(switch_events.iter().any(|ev| {
        ev.entity == entity
            && ev.event_id == "exit_run"
            && ev.payload == AnimEventPayload::int(11)
            && ev.phase == AnimNotifyPhase::Instant
    }));
    assert!(switch_events.iter().any(|ev| {
        ev.entity == entity
            && ev.event_id == "sprint_trail"
            && ev.phase
                == AnimNotifyPhase::End {
                    notify_id: 501,
                    reason: NotifyEndReason::StateExited,
                }
    }));
    assert!(switch_events.iter().any(|ev| {
        ev.entity == entity
            && ev.event_id == "enter_attack"
            && ev.payload == AnimEventPayload::from_f32(1.5)
            && ev.phase == AnimNotifyPhase::Instant
    }));
}

#[test]
fn time_machine_snapshot_rejects_corrupted_truncated_and_trailing_blobs() {
    let skeleton = make_skeleton();
    let sm = make_state_machine_with_events();
    let mut animated =
        AnimatedSkeleton::new(skeleton, AnimationPlayer::new(make_clips())).with_state_machine(sm);

    let blob = animated.encode_snapshot_blob();
    assert!(animated.decode_snapshot_blob(&blob).is_ok());

    let truncated = &blob[..blob.len() / 2];
    assert!(matches!(
        animated.decode_snapshot_blob(truncated),
        Err(TimeMachineError::ParticipantDecodeFailed { .. })
    ));

    let mut bad_magic = blob.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        animated.decode_snapshot_blob(&bad_magic),
        Err(TimeMachineError::ParticipantDecodeFailed { .. })
    ));

    let mut with_trailing = blob;
    with_trailing.push(0x01);
    assert!(matches!(
        animated.decode_snapshot_blob(&with_trailing),
        Err(TimeMachineError::ParticipantDecodeFailed { .. })
    ));
}
