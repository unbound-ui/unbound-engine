use std::f32::consts::TAU;

use unbound_engine_core::math::{Vec2, Vec3};
use unbound_engine_nav::{
    AvoidanceAgentState, AvoidanceExtConfig, AvoidancePriority, PriorityAvoidanceScratch,
    solve_priority_avoidance, solve_priority_avoidance_into,
};

fn preferred_velocity_toward(position: Vec3, goal: Vec3, desired_speed: f32) -> Vec3 {
    let delta = Vec2::new(goal.x - position.x, goal.z - position.z);
    let dist = delta.length();
    if dist <= 0.05 {
        return Vec3::ZERO;
    }
    let speed = desired_speed.min(dist * 4.0);
    let dir = delta / dist;
    Vec3::new(dir.x * speed, 0.0, dir.y * speed)
}

#[test]
fn higher_priority_holds_course_while_lower_priority_yields() {
    let cfg = AvoidanceExtConfig {
        dt: 1.0 / 60.0,
        ..AvoidanceExtConfig::default()
    };

    let mut high = AvoidanceAgentState::new(
        10,
        Vec3::new(-4.0, 0.0, 0.0),
        Vec3::new(3.0, 0.0, 0.0),
        Vec3::new(3.0, 0.0, 0.0),
        0.45,
        4.0,
        24.0,
        AvoidancePriority::High,
    );
    let mut yielding = AvoidanceAgentState::new(
        20,
        Vec3::new(4.0, 0.0, 0.0),
        Vec3::new(-3.0, 0.0, 0.0),
        Vec3::new(-3.0, 0.0, 0.0),
        0.45,
        4.0,
        24.0,
        AvoidancePriority::Yielding,
    );

    let goal_high = Vec3::new(4.0, 0.0, 0.0);
    let goal_yielding = Vec3::new(-4.0, 0.0, 0.0);

    let mut max_high_z = 0.0_f32;
    let mut max_yielding_z = 0.0_f32;
    let mut min_dist = f32::MAX;

    for _ in 0..300 {
        high.preferred_velocity = preferred_velocity_toward(high.position, goal_high, 3.0);
        yielding.preferred_velocity =
            preferred_velocity_toward(yielding.position, goal_yielding, 3.0);

        let outcomes = solve_priority_avoidance(&[high, yielding], cfg);
        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[0].agent_id, 10);
        assert_eq!(outcomes[1].agent_id, 20);

        high.velocity = outcomes[0].velocity;
        yielding.velocity = outcomes[1].velocity;
        high.position += high.velocity * cfg.dt;
        yielding.position += yielding.velocity * cfg.dt;

        max_high_z = max_high_z.max(high.position.z.abs());
        max_yielding_z = max_yielding_z.max(yielding.position.z.abs());

        let dist = Vec2::new(
            high.position.x - yielding.position.x,
            high.position.z - yielding.position.z,
        )
        .length();
        min_dist = min_dist.min(dist);

        if high.position.distance(goal_high) < 0.2
            && yielding.position.distance(goal_yielding) < 0.2
        {
            break;
        }
    }

    assert!(
        max_yielding_z > max_high_z * 2.0,
        "expected yielding agent to deflect much more than high priority: yielding={max_yielding_z}, high={max_high_z}"
    );
    assert!(
        min_dist >= (high.radius + yielding.radius) * 0.92,
        "high and yielding agents penetrated: min_dist={min_dist}"
    );
    assert!(
        high.position.distance(goal_high) < 0.35,
        "high priority agent did not reach goal: pos={:?}",
        high.position
    );
    assert!(
        yielding.position.distance(goal_yielding) < 0.35,
        "yielding agent did not reach goal: pos={:?}",
        yielding.position
    );

    let immovable = AvoidanceAgentState::new(
        1,
        Vec3::new(0.0, 0.0, 0.0),
        Vec3::ZERO,
        Vec3::ZERO,
        0.5,
        3.0,
        20.0,
        AvoidancePriority::Immovable,
    );
    let mover = AvoidanceAgentState::new(
        2,
        Vec3::new(-1.2, 0.0, 0.0),
        Vec3::new(2.5, 0.0, 0.0),
        Vec3::new(2.5, 0.0, 0.0),
        0.4,
        3.5,
        20.0,
        AvoidancePriority::Normal,
    );
    let pair = solve_priority_avoidance(&[mover, immovable], cfg);
    assert_eq!(pair[0].agent_id, 1);
    assert_eq!(pair[0].velocity, Vec3::ZERO);
    assert!(!pair[0].deadlock_perturbed);
    assert_eq!(pair[1].agent_id, 2);
    assert!(pair[1].velocity.z.abs() > 0.05);
}

#[test]
fn symmetric_corridor_head_on_pair_breaks_deadlock_deterministically() {
    let cfg = AvoidanceExtConfig {
        dt: 1.0 / 60.0,
        ..AvoidanceExtConfig::default()
    };

    let mut a = AvoidanceAgentState::new(
        101,
        Vec3::new(-3.5, 0.0, 0.0),
        Vec3::new(3.0, 0.0, 0.0),
        Vec3::new(3.0, 0.0, 0.0),
        0.4,
        4.0,
        24.0,
        AvoidancePriority::Normal,
    );
    let mut b = AvoidanceAgentState::new(
        102,
        Vec3::new(3.5, 0.0, 0.0),
        Vec3::new(-3.0, 0.0, 0.0),
        Vec3::new(-3.0, 0.0, 0.0),
        0.4,
        4.0,
        24.0,
        AvoidancePriority::Normal,
    );

    let goal_a = Vec3::new(3.5, 0.0, 0.0);
    let goal_b = Vec3::new(-3.5, 0.0, 0.0);

    let mut saw_deadlock_perturbation = false;
    let mut min_dist = f32::MAX;
    let mut reached = false;

    for _ in 0..360 {
        a.preferred_velocity = preferred_velocity_toward(a.position, goal_a, 3.0);
        b.preferred_velocity = preferred_velocity_toward(b.position, goal_b, 3.0);

        let outcomes = solve_priority_avoidance(&[a, b], cfg);
        if outcomes[0].deadlock_perturbed || outcomes[1].deadlock_perturbed {
            saw_deadlock_perturbation = true;
        }

        a.velocity = outcomes[0].velocity;
        b.velocity = outcomes[1].velocity;
        a.position += a.velocity * cfg.dt;
        b.position += b.velocity * cfg.dt;
        a.position.z = a.position.z.clamp(-1.4, 1.4);
        b.position.z = b.position.z.clamp(-1.4, 1.4);

        let dist = Vec2::new(a.position.x - b.position.x, a.position.z - b.position.z).length();
        min_dist = min_dist.min(dist);

        if a.position.distance(goal_a) < 0.25 && b.position.distance(goal_b) < 0.25 {
            reached = true;
            break;
        }
    }

    assert!(
        saw_deadlock_perturbation,
        "expected head-on symmetric corridor pair to trigger deadlock breaker"
    );
    assert!(
        reached,
        "symmetric head-on corridor pair failed to pass each other: a={:?}, b={:?}",
        a.position, b.position
    );
    assert!(
        min_dist >= (a.radius + b.radius) * 0.92,
        "corridor pair penetrated during crossing: min_dist={min_dist}"
    );
}

#[test]
fn eight_agent_antipodal_circle_converges_without_penetration() {
    const COUNT: usize = 8;
    const CIRCLE_RADIUS: f32 = 6.0;
    const AGENT_RADIUS: f32 = 0.4;

    let cfg = AvoidanceExtConfig {
        dt: 1.0 / 60.0,
        time_horizon: 2.5,
        neighbor_distance: 8.0,
        max_neighbors: 16,
        min_clearance_margin: 0.08,
        ..AvoidanceExtConfig::default()
    };

    let mut agents = Vec::with_capacity(COUNT);
    let mut goals = Vec::with_capacity(COUNT);

    for i in 0..COUNT {
        let angle = (i as f32) * (TAU / COUNT as f32);
        let start = Vec3::new(
            angle.cos() * CIRCLE_RADIUS,
            0.0,
            angle.sin() * CIRCLE_RADIUS,
        );
        let goal = Vec3::new(-start.x, 0.0, -start.z);
        let init_pref = preferred_velocity_toward(start, goal, 3.0);
        agents.push(AvoidanceAgentState::new(
            (i + 1) as u64,
            start,
            init_pref,
            init_pref,
            AGENT_RADIUS,
            3.8,
            20.0,
            AvoidancePriority::Normal,
        ));
        goals.push(goal);
    }

    let mut scratch = PriorityAvoidanceScratch::new();
    let mut outcomes = Vec::with_capacity(COUNT);
    let mut min_pair_dist = f32::MAX;
    let mut all_converged = false;

    for _ in 0..600 {
        for (agent, &goal) in agents.iter_mut().zip(goals.iter()) {
            agent.preferred_velocity = preferred_velocity_toward(agent.position, goal, 3.0);
        }

        solve_priority_avoidance_into(&agents, cfg, &mut scratch, &mut outcomes);
        assert_eq!(outcomes.len(), COUNT);

        for (agent, outcome) in agents.iter_mut().zip(outcomes.iter()) {
            assert_eq!(agent.agent_id, outcome.agent_id);
            assert!(outcome.velocity.is_finite());
            assert!(outcome.velocity.length() <= agent.max_speed + 1.0e-4);
            agent.velocity = outcome.velocity;
            agent.position += agent.velocity * cfg.dt;
        }

        for i in 0..COUNT {
            for j in (i + 1)..COUNT {
                let d = Vec2::new(
                    agents[i].position.x - agents[j].position.x,
                    agents[i].position.z - agents[j].position.z,
                )
                .length();
                min_pair_dist = min_pair_dist.min(d);
            }
        }

        if agents
            .iter()
            .zip(goals.iter())
            .all(|(a, &g)| a.position.distance(g) < 0.35)
        {
            all_converged = true;
            break;
        }
    }

    assert!(
        all_converged,
        "all 8 antipodal agents must converge to opposite goals"
    );
    assert!(
        min_pair_dist >= (AGENT_RADIUS * 2.0) * 0.9,
        "8-agent circle crossing penetrated: min_pair_dist={min_pair_dist}"
    );
}

#[test]
fn non_finite_inputs_sanitize_safely_and_respect_speed_and_acceleration_clamps() {
    let bad_cfg = AvoidanceExtConfig {
        time_horizon: f32::NAN,
        neighbor_distance: f32::INFINITY,
        max_neighbors: 8,
        min_clearance_margin: f32::NEG_INFINITY,
        dt: f32::NAN,
        deadlock_facing_threshold: f32::INFINITY,
        deadlock_speed_ratio: f32::NAN,
        deadlock_perturbation_strength: f32::NEG_INFINITY,
        penetration_stiffness: f32::NAN,
    };

    let agents = [
        AvoidanceAgentState::new(
            1,
            Vec3::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY),
            Vec3::new(f32::INFINITY, 0.0, f32::NAN),
            Vec3::new(f32::NAN, f32::NEG_INFINITY, 5.0),
            -2.0,
            f32::NAN,
            f32::NAN,
            AvoidancePriority::Normal,
        ),
        AvoidanceAgentState::new(
            2,
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(50.0, 0.0, 0.0),
            0.4,
            5.0,
            6.0,
            AvoidancePriority::High,
        ),
    ];

    let outcomes = solve_priority_avoidance(&agents, bad_cfg);
    assert_eq!(outcomes.len(), 2);
    assert_eq!(outcomes[0].agent_id, 1);
    assert_eq!(outcomes[0].velocity, Vec3::ZERO);

    let sanitized_dt = AvoidanceExtConfig::default().dt;
    let v2 = outcomes[1].velocity;
    assert!(v2.is_finite());
    assert!(v2.length() <= 5.0 + 1.0e-5);
    assert!(
        v2.length() <= 6.0 * sanitized_dt + 1.0e-4,
        "acceleration clamp violated: v2={v2:?}"
    );
}

#[test]
fn dual_run_and_permuted_input_are_bit_exact() {
    let cfg = AvoidanceExtConfig::default();
    let mut agents = Vec::with_capacity(12);
    for i in 0..12_u64 {
        let angle = (i as f32) * (TAU / 12.0);
        let pos = Vec3::new(angle.cos() * 4.5, 0.0, angle.sin() * 4.5);
        let pref = Vec3::new(-angle.cos() * 3.0, 0.0, -angle.sin() * 3.0);
        let priority = match i % 4 {
            0 => AvoidancePriority::Immovable,
            1 => AvoidancePriority::High,
            2 => AvoidancePriority::Normal,
            _ => AvoidancePriority::Yielding,
        };
        agents.push(AvoidanceAgentState::new(
            500 + ((i * 29) % 12),
            pos,
            pref * 0.5,
            pref,
            0.4,
            3.5,
            18.0,
            priority,
        ));
    }

    let run_a = solve_priority_avoidance(&agents, cfg);
    let run_b = solve_priority_avoidance(&agents, cfg);

    let mut reversed = agents.clone();
    reversed.reverse();
    let run_rev = solve_priority_avoidance(&reversed, cfg);

    assert_eq!(run_a.len(), 12);
    for idx in 0..12 {
        assert_eq!(run_a[idx].agent_id, run_b[idx].agent_id);
        assert_eq!(run_a[idx].agent_id, run_rev[idx].agent_id);
        assert_eq!(run_a[idx].deadlock_perturbed, run_b[idx].deadlock_perturbed);
        assert_eq!(
            run_a[idx].deadlock_perturbed,
            run_rev[idx].deadlock_perturbed
        );
        assert_eq!(
            run_a[idx].velocity.x.to_bits(),
            run_b[idx].velocity.x.to_bits()
        );
        assert_eq!(
            run_a[idx].velocity.y.to_bits(),
            run_b[idx].velocity.y.to_bits()
        );
        assert_eq!(
            run_a[idx].velocity.z.to_bits(),
            run_b[idx].velocity.z.to_bits()
        );
        assert_eq!(
            run_a[idx].velocity.x.to_bits(),
            run_rev[idx].velocity.x.to_bits()
        );
        assert_eq!(
            run_a[idx].velocity.y.to_bits(),
            run_rev[idx].velocity.y.to_bits()
        );
        assert_eq!(
            run_a[idx].velocity.z.to_bits(),
            run_rev[idx].velocity.z.to_bits()
        );
    }
}
