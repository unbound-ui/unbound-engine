use unbound_engine_core::PieParticipant;
use unbound_engine_ui::{
    GridItemId, GridItemSpec, GridPlacement, INVENTORY_GRID_TETRIS_PACKER_PIE_PARTICIPANT_NAME,
    INVENTORY_GRID_TETRIS_PACKER_STATE_HASH_DOMAIN, InventoryGridError, InventoryGridTetrisPacker,
};

#[test]
fn grid_dimension_and_item_size_validation_is_fail_fast_zero_panic() {
    assert_eq!(
        InventoryGridTetrisPacker::new(0, 6),
        Err(InventoryGridError::InvalidDimensions)
    );
    assert_eq!(
        InventoryGridTetrisPacker::new(6, 0),
        Err(InventoryGridError::InvalidDimensions)
    );
    assert_eq!(
        InventoryGridTetrisPacker::new(0, 0),
        Err(InventoryGridError::InvalidDimensions)
    );
    assert_eq!(
        InventoryGridTetrisPacker::new(u16::MAX, u16::MAX),
        Err(InventoryGridError::InvalidDimensions)
    );

    let mut packer = InventoryGridTetrisPacker::new(8, 6).expect("valid 8x6 grid");
    assert_eq!(packer.cols(), 8);
    assert_eq!(packer.rows(), 6);
    assert_eq!(packer.total_cells(), 48);
    assert_eq!(packer.free_cells(), 48);
    assert_eq!(packer.occupied_cells(), 0);
    assert!(packer.is_empty());

    assert_eq!(
        packer.place_at(GridItemSpec::new(GridItemId(1), 0, 1, false), 0, 0, false),
        Err(InventoryGridError::InvalidItemSize(GridItemId(1)))
    );
    assert_eq!(
        packer.place_at(GridItemSpec::new(GridItemId(2), 1, 0, true), 0, 0, false),
        Err(InventoryGridError::InvalidItemSize(GridItemId(2)))
    );
    assert_eq!(
        packer.auto_insert(GridItemSpec::new(GridItemId(3), 0, 0, true)),
        Err(InventoryGridError::InvalidItemSize(GridItemId(3)))
    );
    assert_eq!(
        packer.place_at(GridItemSpec::new(GridItemId(4), 2, 3, false), 0, 0, true),
        Err(InventoryGridError::RotationNotAllowed(GridItemId(4)))
    );
    assert_eq!(
        packer.place_at(
            GridItemSpec::new(GridItemId(5), 2, 2, true),
            u16::MAX,
            u16::MAX,
            false
        ),
        Err(InventoryGridError::OutOfBounds)
    );
    assert!(packer.is_empty());
}

#[test]
fn place_at_auto_insert_and_remove_maintain_strict_non_overlap_invariant() {
    let mut packer = InventoryGridTetrisPacker::new(6, 4).expect("valid 6x4 grid");

    let sword = packer
        .place_at(GridItemSpec::new(GridItemId(101), 1, 4, true), 0, 0, false)
        .expect("sword at col 0");
    assert_eq!(
        sword,
        GridPlacement {
            id: GridItemId(101),
            x: 0,
            y: 0,
            width: 1,
            height: 4,
            rotated: false,
        }
    );

    let armor = packer
        .auto_insert(GridItemSpec::new(GridItemId(102), 2, 3, true))
        .expect("armor auto-inserted unrotated");
    assert_eq!(
        (armor.x, armor.y, armor.width, armor.height, armor.rotated),
        (1, 0, 2, 3, false)
    );

    let rifle = packer
        .auto_insert(GridItemSpec::new(GridItemId(103), 4, 1, true))
        .expect("rifle rotates into col 3");
    assert_eq!(
        (rifle.x, rifle.y, rifle.width, rifle.height, rifle.rotated),
        (3, 0, 1, 4, true)
    );

    assert_eq!(
        packer.place_at(GridItemSpec::new(GridItemId(104), 2, 2, false), 2, 2, false),
        Err(InventoryGridError::Overlap(GridItemId(102)))
    );
    assert_eq!(
        packer.auto_insert(GridItemSpec::new(GridItemId(105), 3, 3, true)),
        Err(InventoryGridError::NoSpace)
    );

    assert_eq!(packer.item_at(0, 3), Some(GridItemId(101)));
    assert_eq!(packer.item_at(2, 2), Some(GridItemId(102)));
    assert_eq!(packer.item_at(3, 3), Some(GridItemId(103)));
    assert_eq!(packer.item_at(5, 3), None);
    assert_eq!(packer.item_at(6, 0), None);
    assert_eq!(packer.occupied_cells(), 4 + 6 + 4);
    assert_eq!(packer.free_cells(), 24 - 14);

    let removed = packer.remove_item(GridItemId(102)).expect("remove armor");
    assert_eq!(removed, armor);
    assert_eq!(packer.remove_item(GridItemId(102)), None);
    assert_eq!(packer.occupied_cells(), 8);
    assert_eq!(packer.item_at(1, 0), None);
}

#[test]
fn move_and_swap_are_atomic_and_preserve_state_on_conflict() {
    let mut packer = InventoryGridTetrisPacker::new(6, 4).expect("valid 6x4 grid");
    let a = GridItemSpec::new(GridItemId(1), 2, 2, true);
    let b = GridItemSpec::new(GridItemId(2), 2, 2, true);
    let c = GridItemSpec::new(GridItemId(3), 1, 3, false);

    packer.place_at(a, 0, 0, false).expect("place a");
    packer.place_at(b, 3, 0, false).expect("place b");
    packer.place_at(c, 5, 0, false).expect("place c");

    let moved_a = packer
        .move_item(GridItemId(1), 1, 0, false)
        .expect("self-overlapping slide succeeds");
    assert_eq!((moved_a.x, moved_a.y), (1, 0));
    assert_eq!(packer.item_at(0, 0), None);
    assert_eq!(packer.item_at(2, 1), Some(GridItemId(1)));

    let hash_before_conflict = packer.state_hash();
    assert_eq!(
        packer.move_item(GridItemId(1), 2, 0, false),
        Err(InventoryGridError::Overlap(GridItemId(2)))
    );
    assert_eq!(
        packer.move_item(GridItemId(3), 0, 3, true),
        Err(InventoryGridError::RotationNotAllowed(GridItemId(3)))
    );
    assert_eq!(
        packer.move_item(GridItemId(999), 0, 0, false),
        Err(InventoryGridError::UnknownItem(GridItemId(999)))
    );
    assert_eq!(packer.state_hash(), hash_before_conflict);

    let (swapped_a, swapped_b) = packer
        .swap_items(GridItemId(1), GridItemId(2))
        .expect("equal-sized swap succeeds");
    assert_eq!((swapped_a.x, swapped_a.y), (3, 0));
    assert_eq!((swapped_b.x, swapped_b.y), (1, 0));
    assert_eq!(packer.item_at(3, 0), Some(GridItemId(1)));
    assert_eq!(packer.item_at(1, 0), Some(GridItemId(2)));

    let hash_before_bad_swap = packer.state_hash();
    assert_eq!(
        packer.swap_items(GridItemId(1), GridItemId(3)),
        Err(InventoryGridError::OutOfBounds)
    );
    assert_eq!(packer.state_hash(), hash_before_bad_swap);
}

#[test]
fn insertion_order_independence_and_auto_sort_determinism() {
    let items = [
        (GridItemSpec::new(GridItemId(30), 1, 1, false), 5, 3, false),
        (GridItemSpec::new(GridItemId(10), 2, 3, true), 0, 0, false),
        (GridItemSpec::new(GridItemId(20), 3, 1, true), 2, 2, false),
    ];

    let mut forward = InventoryGridTetrisPacker::new(6, 4).expect("grid");
    for &(spec, x, y, rot) in &items {
        forward.place_at(spec, x, y, rot).expect("forward place");
    }

    let mut reverse = InventoryGridTetrisPacker::new(6, 4).expect("grid");
    for &(spec, x, y, rot) in items.iter().rev() {
        reverse.place_at(spec, x, y, rot).expect("reverse place");
    }

    assert_eq!(forward.state_hash(), reverse.state_hash());
    assert_eq!(forward.state_hash_hex(), reverse.state_hash_hex());
    assert_eq!(forward.placements(), reverse.placements());

    let sorted_forward = forward.auto_sort();
    let sorted_reverse = reverse.auto_sort();
    assert_eq!(sorted_forward, sorted_reverse);
    assert_eq!(forward.state_hash(), reverse.state_hash());
    assert_eq!(
        forward.get_placement(GridItemId(10)).map(|p| (p.x, p.y)),
        Some((0, 0))
    );
    assert_eq!(
        forward.get_placement(GridItemId(20)).map(|p| (p.x, p.y)),
        Some((2, 0))
    );
    assert_eq!(
        forward.get_placement(GridItemId(30)).map(|p| (p.x, p.y)),
        Some((5, 0))
    );
}

#[test]
fn auto_sort_rolls_back_atomically_when_greedy_repack_cannot_fit_pinwheel_layout() {
    let mut packer = InventoryGridTetrisPacker::new(5, 5).expect("5x5 grid");
    packer
        .place_at(GridItemSpec::new(GridItemId(1), 3, 2, false), 0, 0, false)
        .expect("top-left");
    packer
        .place_at(GridItemSpec::new(GridItemId(2), 2, 3, false), 3, 0, false)
        .expect("top-right");
    packer
        .place_at(GridItemSpec::new(GridItemId(3), 2, 3, false), 0, 2, false)
        .expect("bottom-left");
    packer
        .place_at(GridItemSpec::new(GridItemId(4), 3, 2, false), 2, 3, false)
        .expect("bottom-right");
    packer
        .place_at(GridItemSpec::new(GridItemId(5), 1, 1, false), 2, 2, false)
        .expect("center");

    let before_hash = packer.state_hash();
    let before_placements = packer.placements();
    let result = packer.auto_sort();

    assert_eq!(result, before_placements);
    assert_eq!(packer.state_hash(), before_hash);
    assert_eq!(packer.item_count(), 5);
    assert_eq!(packer.occupied_cells(), 25);
}

#[test]
fn pie_participant_snapshot_reset_and_restore_leave_zero_residue() {
    assert_eq!(
        INVENTORY_GRID_TETRIS_PACKER_STATE_HASH_DOMAIN,
        b"unbound.ui.inventory_grid_tetris_packer.v1"
    );

    let mut packer = InventoryGridTetrisPacker::new(5, 5).expect("5x5 grid");
    assert_eq!(
        packer.participant_name(),
        INVENTORY_GRID_TETRIS_PACKER_PIE_PARTICIPANT_NAME
    );

    let empty_hash = packer.state_hash();
    packer
        .auto_insert(GridItemSpec::new(GridItemId(1), 2, 2, true))
        .expect("item 1");
    packer
        .auto_insert(GridItemSpec::new(GridItemId(2), 3, 1, true))
        .expect("item 2");

    let author_hash = packer.state_hash();
    assert_ne!(author_hash, empty_hash);

    packer.capture_pie_snapshot();
    assert_eq!(packer.state_hash(), author_hash);

    packer
        .auto_insert(GridItemSpec::new(GridItemId(3), 2, 3, true))
        .expect("pie transient item");
    assert_ne!(packer.state_hash(), author_hash);

    packer.reset_pie_state();
    assert!(packer.is_empty());
    assert_eq!(packer.occupied_cells(), 0);
    assert_eq!(packer.state_hash(), empty_hash);

    packer.restore_pie_snapshot();
    assert_eq!(packer.state_hash(), author_hash);
    assert_eq!(packer.item_count(), 2);
    assert_eq!(packer.occupied_cells(), 7);
    assert_eq!(packer.get_placement(GridItemId(3)), None);
}
