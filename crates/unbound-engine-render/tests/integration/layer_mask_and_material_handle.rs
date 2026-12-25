//! `RetainedRenderWorld` 64 位 `RenderLayerMask` 与通用 `MaterialHandle` 增量同步、
//! 确定性状态哈希及 `PieParticipant` 零残留回滚纯 CPU 集成测试。

use unbound_engine_core::{DirtyDomain, EngineApp, PieParticipant, Transform};
use unbound_engine_render::{
    MaterialHandle, MeshId, RenderExtractPlugin, RenderLayer, RenderLayerMask, RenderMesh,
    RenderVisibility, RetainedRenderWorld,
};

#[test]
fn layer_mask_and_material_handle_sync_incrementally_and_handle_removal() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);

    // 1. 显式挂载 64 位 RenderLayerMask（包含高位第 40 层）与自定义 MaterialHandle(7)。
    let custom_mask = RenderLayerMask::layer(0) | RenderLayerMask::layer(40);
    let custom_mat = MaterialHandle::new(7);
    let e_explicit = app.world_mut().spawn((
        Transform::from_xyz(1.0, 2.0, 3.0),
        RenderMesh::new(MeshId::new(10)),
        custom_mask,
        custom_mat,
    ));

    // 2. 未显式挂载 RenderLayerMask，但挂载了 RenderVisibility::layers -> 无损升宽。
    let e_fallback_vis = app.world_mut().spawn((
        Transform::from_xyz(-2.0, 0.0, 0.0),
        RenderMesh::new(MeshId::new(11)),
        RenderVisibility::new().with_layers(RenderLayer::CHARACTERS | RenderLayer::EFFECTS),
    ));

    // 3. 均未挂载 -> 回退至 RenderLayerMask::DEFAULT 与 MaterialHandle::INVALID。
    let e_default = app
        .world_mut()
        .spawn((Transform::IDENTITY, RenderMesh::new(MeshId::new(12))));

    for e in [e_explicit, e_fallback_vis, e_default] {
        app.dirty_mut().mark(DirtyDomain::Render, e);
    }

    app.step_fixed_ticks(1);

    {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained render world");
        assert_eq!(retained.layer_mask_of(e_explicit), Some(custom_mask));
        assert_eq!(retained.material_handle_of(e_explicit), Some(custom_mat));
        let inst_explicit = retained.instance_of(e_explicit).expect("explicit instance");
        assert_eq!(inst_explicit.layer_mask, custom_mask);
        assert_eq!(inst_explicit.material_handle, custom_mat);

        let expected_vis_mask = RenderLayerMask::from_raw(u64::from(
            (RenderLayer::CHARACTERS | RenderLayer::EFFECTS).bits(),
        ));
        assert_eq!(
            retained.layer_mask_of(e_fallback_vis),
            Some(expected_vis_mask)
        );
        assert_eq!(
            retained.material_handle_of(e_fallback_vis),
            Some(MaterialHandle::INVALID)
        );

        assert_eq!(
            retained.layer_mask_of(e_default),
            Some(RenderLayerMask::DEFAULT)
        );
        assert_eq!(
            retained.material_handle_of(e_default),
            Some(MaterialHandle::INVALID)
        );

        // 按 64 位高位层掩码过滤可见实例：仅命中 e_explicit。
        let high_layer_hits = retained.visible_instances_in_layer(RenderLayerMask::layer(40));
        assert_eq!(high_layer_hits.len(), 1);
        assert_eq!(high_layer_hits[0].mesh_id, MeshId::new(10));
    }

    let hash_before_mutation = app
        .resources()
        .get::<RetainedRenderWorld>()
        .expect("retained")
        .state_hash();

    // 4. 增量修改 e_explicit 的 RenderLayerMask 与 MaterialHandle，仅标脏该实体。
    let updated_mask = RenderLayerMask::layer(63);
    let updated_mat = MaterialHandle::new(42);
    *app.world_mut()
        .get_mut::<RenderLayerMask>(e_explicit)
        .expect("layer mask") = updated_mask;
    *app.world_mut()
        .get_mut::<MaterialHandle>(e_explicit)
        .expect("material handle") = updated_mat;
    app.dirty_mut().mark(DirtyDomain::Render, e_explicit);

    app.step_fixed_ticks(1);

    let hash_after_mutation = {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        assert_eq!(retained.last_stats().dirty_entities_considered, 1);
        assert_eq!(retained.last_stats().synced_entities, 1);
        assert_eq!(retained.last_stats().updated_instances, 1);
        assert_eq!(retained.layer_mask_of(e_explicit), Some(updated_mask));
        assert_eq!(retained.material_handle_of(e_explicit), Some(updated_mat));
        assert!(
            retained
                .visible_instances_in_layer(RenderLayerMask::layer(40))
                .is_empty()
        );
        assert_eq!(
            retained
                .visible_instances_in_layer(RenderLayerMask::layer(63))
                .len(),
            1
        );
        retained.state_hash()
    };
    assert_ne!(hash_before_mutation, hash_after_mutation);

    // 5. 移除 MaterialHandle 与 RenderLayerMask 组件并标脏 -> 回退默认值。
    let _ = app.world_mut().remove_one::<RenderLayerMask>(e_explicit);
    let _ = app.world_mut().remove_one::<MaterialHandle>(e_explicit);
    app.dirty_mut().mark(DirtyDomain::Render, e_explicit);
    app.step_fixed_ticks(1);
    {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        assert_eq!(
            retained.layer_mask_of(e_explicit),
            Some(RenderLayerMask::DEFAULT)
        );
        assert_eq!(
            retained.material_handle_of(e_explicit),
            Some(MaterialHandle::INVALID)
        );
    }

    // 6. 销毁实体并标脏 -> 保留表干净剔除。
    app.world_mut().despawn(e_explicit).expect("despawn");
    app.dirty_mut().mark(DirtyDomain::Render, e_explicit);
    app.step_fixed_ticks(1);
    {
        let retained = app
            .resources()
            .get::<RetainedRenderWorld>()
            .expect("retained");
        assert!(retained.instance_of(e_explicit).is_none());
        assert!(retained.layer_mask_of(e_explicit).is_none());
        assert!(retained.material_handle_of(e_explicit).is_none());
        assert_eq!(retained.len(), 2);
    }
}

#[test]
fn retained_render_world_pie_participant_restores_layer_mask_and_material_handle_zero_residue() {
    let mut app = EngineApp::new();
    app.add_plugin(RenderExtractPlugin);

    let baseline_mask = RenderLayerMask::layer(2) | RenderLayerMask::layer(33);
    let baseline_mat = MaterialHandle::new(5);
    let entity = app.world_mut().spawn((
        Transform::from_xyz(0.0, 1.0, 0.0),
        RenderMesh::new(MeshId::new(1)),
        baseline_mask,
        baseline_mat,
    ));
    app.dirty_mut().mark(DirtyDomain::Render, entity);
    app.step_fixed_ticks(1);

    let baseline_hash = {
        let retained = app
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained");
        assert_eq!(retained.participant_name(), "retained_render_world");
        let h = PieParticipant::state_hash(retained);
        retained.capture_pie_snapshot();
        h
    };

    // 模拟 PIE 试玩期修改层级掩码、材质句柄并新增试玩实体。
    *app.world_mut()
        .get_mut::<RenderLayerMask>(entity)
        .expect("layer mask") = RenderLayerMask::layer(60);
    *app.world_mut()
        .get_mut::<MaterialHandle>(entity)
        .expect("material handle") = MaterialHandle::new(999);
    let pie_temp = app.world_mut().spawn((
        Transform::from_xyz(5.0, 0.0, 0.0),
        RenderMesh::new(MeshId::new(2)),
        RenderLayerMask::layer(15),
        MaterialHandle::new(88),
    ));
    app.dirty_mut().mark(DirtyDomain::Render, entity);
    app.dirty_mut().mark(DirtyDomain::Render, pie_temp);
    app.step_fixed_ticks(1);

    {
        let retained = app
            .resources_mut()
            .get_mut::<RetainedRenderWorld>()
            .expect("retained");
        assert_ne!(PieParticipant::state_hash(retained), baseline_hash);
        assert_eq!(retained.len(), 2);

        // 先复位再恢复快照，断言零残留逐比特一致。
        retained.reset_pie_state();
        assert!(retained.is_empty());
        assert_ne!(PieParticipant::state_hash(retained), baseline_hash);

        retained.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(retained), baseline_hash);
        assert_eq!(retained.len(), 1);
        assert_eq!(retained.layer_mask_of(entity), Some(baseline_mask));
        assert_eq!(retained.material_handle_of(entity), Some(baseline_mat));
        assert!(retained.instance_of(pie_temp).is_none());
    }
}
