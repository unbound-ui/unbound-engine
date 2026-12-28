use unbound_engine_animation::{
    ProceduralRecoilSpringSolver, RecoilImpulse, RecoilRigId, RecoilSpringProfile,
};
use unbound_engine_core::PieParticipant;

#[test]
fn procedural_recoil_pie_participant_rollback_leaves_zero_residue() {
    let mut solver = ProceduralRecoilSpringSolver::new();
    let rig = RecoilRigId(303);
    solver
        .register_rig(rig, RecoilSpringProfile::default())
        .expect("register recoil rig");

    let pre_pie_hash = PieParticipant::state_hash(&solver);

    for _ in 0..2 {
        solver.capture_pie_snapshot();
        solver
            .apply_impulse(
                rig,
                RecoilImpulse {
                    linear_vel_um_s: [85_000, 42_000, -12_000],
                    angular_vel_mdeg_s: [30_000, 8_000, -3_000],
                },
            )
            .expect("apply recoil impulse");
        solver.step_all(48);
        assert_ne!(PieParticipant::state_hash(&solver), pre_pie_hash);

        solver.reset_pie_state();
        assert_eq!(solver.current_offset(rig), None);
        assert_eq!(
            solver.state_hash(),
            ProceduralRecoilSpringSolver::new().state_hash()
        );

        solver.restore_pie_snapshot();
        assert_eq!(solver.participant_name(), "procedural_recoil_spring_solver");
        assert_eq!(PieParticipant::state_hash(&solver), pre_pie_hash);
        assert_eq!(solver.is_settled(rig), Some(true));
    }
}
