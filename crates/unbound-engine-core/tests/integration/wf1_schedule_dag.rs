use unbound_engine_core::{EngineApp, ScheduleDag, ScheduleDagError, ScheduleTieBreak, Stage};

#[derive(Default)]
struct DagExecTrace(Vec<&'static str>);

#[test]
fn diamond_dag_and_independent_multi_chains_partition_into_parallel_waves() {
    let mut dag = ScheduleDag::new();
    for name in [
        "root_a",
        "branch_left",
        "branch_right",
        "join_a",
        "chain_b_0",
        "chain_b_1",
        "isolated",
    ] {
        dag.add_system(name).expect("register system");
    }

    dag.add_edge("root_a", "branch_left")
        .add_edge("root_a", "branch_right")
        .add_edge("branch_left", "join_a")
        .add_edge("branch_right", "join_a")
        .add_edge("chain_b_0", "chain_b_1");

    let plan = dag.compile().expect("valid multi-chain dag");
    assert_eq!(plan.system_count(), 7);
    assert_eq!(plan.wave_count(), 3);
    assert_eq!(plan.max_parallelism(), 3);

    assert_eq!(plan.waves[0].depth, 0);
    assert_eq!(
        plan.waves[0].systems,
        vec!["chain_b_0", "isolated", "root_a"]
    );

    assert_eq!(plan.waves[1].depth, 1);
    assert_eq!(
        plan.waves[1].systems,
        vec!["branch_left", "branch_right", "chain_b_1"]
    );

    assert_eq!(plan.waves[2].depth, 2);
    assert_eq!(plan.waves[2].systems, vec!["join_a"]);

    let pos = |target: &str| {
        plan.ordered_systems
            .iter()
            .position(|item| item == target)
            .expect("system in plan")
    };
    assert!(pos("root_a") < pos("branch_left"));
    assert!(pos("root_a") < pos("branch_right"));
    assert!(pos("branch_left") < pos("join_a"));
    assert!(pos("branch_right") < pos("join_a"));
    assert!(pos("chain_b_0") < pos("chain_b_1"));
}

#[test]
fn lexicographical_compilation_is_invariant_across_node_and_edge_insertion_orders() {
    let nodes_forward = ["sys_a", "sys_b", "sys_c", "sys_d", "sys_e", "sys_f"];
    let nodes_reverse = ["sys_f", "sys_e", "sys_d", "sys_c", "sys_b", "sys_a"];
    let nodes_shuffled = ["sys_d", "sys_a", "sys_f", "sys_b", "sys_e", "sys_c"];

    let edges_forward = [
        ("sys_a", "sys_c"),
        ("sys_a", "sys_d"),
        ("sys_b", "sys_d"),
        ("sys_c", "sys_e"),
        ("sys_d", "sys_e"),
        ("sys_e", "sys_f"),
    ];
    let edges_reverse = [
        ("sys_e", "sys_f"),
        ("sys_d", "sys_e"),
        ("sys_c", "sys_e"),
        ("sys_b", "sys_d"),
        ("sys_a", "sys_d"),
        ("sys_a", "sys_c"),
    ];

    let build_plan = |nodes: &[&str], edges: &[(&str, &str)]| {
        let mut dag = ScheduleDag::new();
        for &node in nodes {
            dag.add_system(node).expect("add node");
        }
        for &(from, to) in edges {
            dag.add_edge(from, to);
        }
        dag.compile_with_tie_break(ScheduleTieBreak::Lexicographical)
            .expect("compile")
    };

    let plan_a = build_plan(&nodes_forward, &edges_forward);
    let plan_b = build_plan(&nodes_reverse, &edges_reverse);
    let plan_c = build_plan(&nodes_shuffled, &edges_reverse);

    assert_eq!(plan_a, plan_b);
    assert_eq!(plan_a, plan_c);
    assert_eq!(plan_a.plan_hash(), plan_b.plan_hash());
    assert_eq!(plan_a.plan_hash(), plan_c.plan_hash());
}

#[test]
fn cycle_detection_reports_canonical_path_regardless_of_insertion_order() {
    let build_cycle_err = |nodes: &[&str], edges: &[(&str, &str)]| {
        let mut dag = ScheduleDag::new();
        for &node in nodes {
            dag.add_system(node).expect("add node");
        }
        for &(from, to) in edges {
            dag.add_edge(from, to);
        }
        dag.compile().expect_err("must detect cycle")
    };

    let err_a = build_cycle_err(
        &["entry", "gamma", "alpha", "beta", "tail"],
        &[
            ("entry", "gamma"),
            ("gamma", "alpha"),
            ("alpha", "beta"),
            ("beta", "gamma"),
            ("beta", "tail"),
        ],
    );
    let err_b = build_cycle_err(
        &["tail", "beta", "alpha", "gamma", "entry"],
        &[
            ("beta", "tail"),
            ("beta", "gamma"),
            ("alpha", "beta"),
            ("gamma", "alpha"),
            ("entry", "gamma"),
        ],
    );

    assert_eq!(err_a, err_b);
    assert_eq!(
        err_a,
        ScheduleDagError::CycleDetected {
            cycle: vec![
                "alpha".to_string(),
                "beta".to_string(),
                "gamma".to_string(),
                "alpha".to_string(),
            ]
        }
    );
    assert!(
        err_a
            .to_string()
            .contains("alpha -> beta -> gamma -> alpha")
    );
}

#[test]
fn self_loop_missing_nodes_empty_graph_and_duplicate_edges_behave_deterministically() {
    let empty = ScheduleDag::new().compile().expect("empty graph");
    assert!(empty.is_empty());
    assert_eq!(empty.waves.len(), 0);

    let mut missing_from = ScheduleDag::new();
    missing_from.add_system("dst").expect("add dst");
    missing_from.add_edge("missing_src", "dst");
    assert_eq!(
        missing_from.compile(),
        Err(ScheduleDagError::MissingDependencyNode {
            from: "missing_src".to_string(),
            to: "dst".to_string(),
            missing: "missing_src".to_string(),
        })
    );

    let mut self_loop = ScheduleDag::new();
    self_loop.add_system("loop_node").expect("add loop_node");
    self_loop.add_edge("loop_node", "loop_node");
    assert_eq!(
        self_loop.compile(),
        Err(ScheduleDagError::SelfDependency {
            system: "loop_node".to_string(),
        })
    );

    let mut dedup = ScheduleDag::new();
    dedup.add_system("first").expect("add first");
    dedup.add_system("second").expect("add second");
    assert!(dedup.add_dependency("first", "second"));
    assert!(!dedup.add_dependency("first", "second"));
    assert!(!dedup.add_dependency("first", "second"));
    assert_eq!(dedup.edge_count(), 1);
    assert_eq!(dedup.deduplicated_edge_count(), 2);
    let plan = dedup.compile().expect("dedup graph compiles");
    assert_eq!(plan.deduplicated_edges, 2);
    assert_eq!(plan.ordered_systems, vec!["first", "second"]);
}

#[test]
fn engine_app_integrates_schedule_dag_and_preserves_legacy_stage_execution() {
    let mut app = EngineApp::new();
    app.insert_resource(DagExecTrace::default())
        .add_system(Stage::FixedUpdate, "apply_damage", |ctx| {
            ctx.resources
                .get_mut::<DagExecTrace>()
                .expect("trace")
                .0
                .push("apply_damage");
        })
        .add_system(Stage::FixedUpdate, "resolve_collisions", |ctx| {
            ctx.resources
                .get_mut::<DagExecTrace>()
                .expect("trace")
                .0
                .push("resolve_collisions");
        })
        .add_system(Stage::FixedUpdate, "integrate_motion", |ctx| {
            ctx.resources
                .get_mut::<DagExecTrace>()
                .expect("trace")
                .0
                .push("integrate_motion");
        })
        .add_system(Stage::FixedUpdate, "ai_think", |ctx| {
            ctx.resources
                .get_mut::<DagExecTrace>()
                .expect("trace")
                .0
                .push("ai_think");
        })
        .add_system_dependency(Stage::FixedUpdate, "integrate_motion", "resolve_collisions")
        .add_system_dependency(Stage::FixedUpdate, "ai_think", "resolve_collisions")
        .add_system_dependency(Stage::FixedUpdate, "resolve_collisions", "apply_damage");

    let plan = app
        .apply_stage_schedule_dag(Stage::FixedUpdate, ScheduleTieBreak::Lexicographical)
        .expect("apply stage schedule dag");
    assert_eq!(plan.wave_count(), 3);
    assert_eq!(plan.waves[0].systems, vec!["ai_think", "integrate_motion"]);
    assert_eq!(plan.waves[1].systems, vec!["resolve_collisions"]);
    assert_eq!(plan.waves[2].systems, vec!["apply_damage"]);

    app.step_fixed_ticks(1);
    let trace = &app.resources().get::<DagExecTrace>().expect("trace").0;
    assert_eq!(
        trace.as_slice(),
        &[
            "ai_think",
            "integrate_motion",
            "resolve_collisions",
            "apply_damage",
        ]
    );
}

#[test]
fn engine_app_schedule_dag_failure_is_atomic_and_leaves_existing_order_intact() {
    let mut app = EngineApp::new();
    app.insert_resource(DagExecTrace::default())
        .add_system(Stage::Update, "first", |ctx| {
            ctx.resources
                .get_mut::<DagExecTrace>()
                .expect("trace")
                .0
                .push("first");
        })
        .add_system(Stage::Update, "second", |ctx| {
            ctx.resources
                .get_mut::<DagExecTrace>()
                .expect("trace")
                .0
                .push("second");
        })
        .add_system_dependency(Stage::Update, "first", "second")
        .add_system_dependency(Stage::Update, "second", "first");

    let before_names = app.stage_system_names(Stage::Update);
    let err = app
        .apply_stage_schedule_dag(Stage::Update, ScheduleTieBreak::RegistrationOrder)
        .expect_err("cycle must fail");
    assert!(matches!(err, ScheduleDagError::CycleDetected { .. }));
    assert_eq!(app.stage_system_names(Stage::Update), before_names);

    app.step_fixed_ticks(1);
    let trace = &app.resources().get::<DagExecTrace>().expect("trace").0;
    assert_eq!(trace.as_slice(), &["first", "second"]);
}
