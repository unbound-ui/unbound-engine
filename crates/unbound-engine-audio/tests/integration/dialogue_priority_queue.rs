use unbound_engine_audio::{
    DIALOGUE_PRIORITY_QUEUE_HASH_DOMAIN, DialogueCueRequest, DialogueEvent,
    DialogueInterruptPolicy, DialoguePriorityQueue, DialogueQueueConfig,
    MAX_CONCURRENT_GLOBAL_LIMIT, MAX_PENDING_CUES_LIMIT,
};
use unbound_engine_core::PieParticipant;

struct CueBuilder(DialogueCueRequest);

impl CueBuilder {
    fn new(cue_id: u64, speaker_id: u32, priority: u8) -> Self {
        Self(DialogueCueRequest {
            cue_id,
            speaker_id,
            category_id: 1,
            priority,
            duration_ms: 1_000,
            max_wait_ms: 5_000,
            cooldown_ms: 0,
            interrupt_policy: DialogueInterruptPolicy::Never,
        })
    }

    fn category(mut self, category_id: u16) -> Self {
        self.0.category_id = category_id;
        self
    }

    fn duration(mut self, duration_ms: u32) -> Self {
        self.0.duration_ms = duration_ms;
        self
    }

    fn max_wait(mut self, max_wait_ms: u32) -> Self {
        self.0.max_wait_ms = max_wait_ms;
        self
    }

    fn cooldown(mut self, cooldown_ms: u32) -> Self {
        self.0.cooldown_ms = cooldown_ms;
        self
    }

    fn policy(mut self, interrupt_policy: DialogueInterruptPolicy) -> Self {
        self.0.interrupt_policy = interrupt_policy;
        self
    }

    fn build(self) -> DialogueCueRequest {
        self.0
    }
}

#[test]
fn dialogue_priority_queue_same_speaker_exclusivity_and_interrupt_policies() {
    let mut queue = DialoguePriorityQueue::new(DialogueQueueConfig {
        max_concurrent_global: 2,
        max_pending_cues: 16,
        min_gap_between_cues_ms: 0,
        same_speaker_exclusive: true,
    });

    assert_eq!(queue.enqueue(CueBuilder::new(1, 100, 50).build(), 0), None);
    assert_eq!(
        queue.tick(0),
        vec![DialogueEvent::Started {
            cue_id: 1,
            speaker_id: 100,
            started_at_ms: 0,
            ends_at_ms: 1_000,
        }]
    );

    assert_eq!(
        queue.enqueue(
            CueBuilder::new(2, 100, 90)
                .category(2)
                .duration(500)
                .build(),
            100,
        ),
        None
    );
    assert!(queue.tick(100).is_empty());
    assert_eq!(queue.active_count(), 1);
    assert_eq!(queue.pending_count(), 1);

    assert_eq!(
        queue.enqueue(
            CueBuilder::new(3, 100, 50)
                .category(3)
                .duration(500)
                .policy(DialogueInterruptPolicy::HigherPriorityOnly)
                .build(),
            200,
        ),
        None
    );
    assert!(queue.tick(200).is_empty());
    assert_eq!(queue.active_cues()[0].cue_id, 1);

    assert_eq!(
        queue.enqueue(
            CueBuilder::new(4, 100, 10)
                .category(4)
                .duration(400)
                .policy(DialogueInterruptPolicy::AlwaysForSameSpeaker)
                .build(),
            300,
        ),
        None
    );
    assert_eq!(
        queue.tick(300),
        vec![
            DialogueEvent::Interrupted {
                cue_id: 1,
                by_cue_id: 4,
            },
            DialogueEvent::Started {
                cue_id: 4,
                speaker_id: 100,
                started_at_ms: 300,
                ends_at_ms: 700,
            },
        ]
    );
    assert_eq!(queue.active_count(), 1);
    assert_eq!(queue.active_cues()[0].cue_id, 4);
}

#[test]
fn dialogue_priority_queue_global_preemption_picks_weakest_active_victim() {
    let mut queue = DialoguePriorityQueue::new(DialogueQueueConfig {
        max_concurrent_global: 2,
        max_pending_cues: 16,
        min_gap_between_cues_ms: 0,
        same_speaker_exclusive: true,
    });

    queue.enqueue(CueBuilder::new(10, 1, 30).duration(2_000).build(), 0);
    queue.enqueue(CueBuilder::new(11, 2, 20).duration(2_000).build(), 0);
    let started = queue.tick(0);
    assert_eq!(started.len(), 2);

    queue.enqueue(
        CueBuilder::new(12, 3, 25)
            .policy(DialogueInterruptPolicy::HigherPriorityOnly)
            .build(),
        100,
    );
    let events = queue.tick(100);
    assert_eq!(
        events,
        vec![
            DialogueEvent::Interrupted {
                cue_id: 11,
                by_cue_id: 12,
            },
            DialogueEvent::Started {
                cue_id: 12,
                speaker_id: 3,
                started_at_ms: 100,
                ends_at_ms: 1_100,
            },
        ]
    );
    assert_eq!(queue.active_count(), 2);
}

#[test]
fn dialogue_priority_queue_ttl_expiration_and_min_gap_spacing() {
    let mut queue = DialoguePriorityQueue::new(DialogueQueueConfig {
        max_concurrent_global: 1,
        max_pending_cues: 8,
        min_gap_between_cues_ms: 200,
        same_speaker_exclusive: true,
    });

    queue.enqueue(CueBuilder::new(1, 1, 10).build(), 0);
    assert_eq!(
        queue.tick(0),
        vec![DialogueEvent::Started {
            cue_id: 1,
            speaker_id: 1,
            started_at_ms: 0,
            ends_at_ms: 1_000,
        }]
    );

    queue.enqueue(
        CueBuilder::new(2, 2, 10)
            .duration(500)
            .max_wait(600)
            .build(),
        500,
    );
    queue.enqueue(
        CueBuilder::new(3, 3, 10)
            .duration(500)
            .max_wait(1_000)
            .build(),
        500,
    );

    assert_eq!(
        queue.tick(1_000),
        vec![DialogueEvent::Finished { cue_id: 1 }]
    );
    assert_eq!(queue.active_count(), 0);
    assert_eq!(queue.pending_count(), 2);

    assert_eq!(
        queue.tick(1_100),
        vec![DialogueEvent::Expired { cue_id: 2 }]
    );
    assert_eq!(queue.active_count(), 0);
    assert_eq!(queue.pending_count(), 1);

    assert_eq!(
        queue.tick(1_200),
        vec![DialogueEvent::Started {
            cue_id: 3,
            speaker_id: 3,
            started_at_ms: 1_200,
            ends_at_ms: 1_700,
        }]
    );
}

#[test]
fn dialogue_priority_queue_cooldown_rejection_same_tick_and_expiry() {
    let mut queue = DialoguePriorityQueue::new(DialogueQueueConfig {
        max_concurrent_global: 2,
        max_pending_cues: 8,
        min_gap_between_cues_ms: 0,
        same_speaker_exclusive: false,
    });

    queue.enqueue(
        CueBuilder::new(1, 7, 10)
            .category(42)
            .duration(300)
            .max_wait(1_000)
            .cooldown(1_000)
            .build(),
        100,
    );
    queue.enqueue(
        CueBuilder::new(5, 7, 9)
            .category(42)
            .duration(300)
            .max_wait(1_000)
            .cooldown(1_000)
            .build(),
        100,
    );
    assert_eq!(
        queue.tick(100),
        vec![
            DialogueEvent::Started {
                cue_id: 1,
                speaker_id: 7,
                started_at_ms: 100,
                ends_at_ms: 400,
            },
            DialogueEvent::DroppedCooldown { cue_id: 5 },
        ]
    );
    assert!(queue.is_on_cooldown(7, 42, 500));
    assert_eq!(queue.cooldown_until_ms(7, 42), Some(1_100));

    assert_eq!(
        queue.enqueue(
            CueBuilder::new(2, 7, 99)
                .category(42)
                .duration(300)
                .max_wait(1_000)
                .cooldown(500)
                .policy(DialogueInterruptPolicy::HigherPriorityOnly)
                .build(),
            500,
        ),
        Some(DialogueEvent::DroppedCooldown { cue_id: 2 })
    );

    assert_eq!(
        queue.enqueue(
            CueBuilder::new(3, 7, 10)
                .category(43)
                .duration(300)
                .max_wait(1_000)
                .build(),
            500,
        ),
        None
    );

    let events = queue.tick(1_100);
    assert!(events.contains(&DialogueEvent::Finished { cue_id: 1 }));
    assert!(!queue.is_on_cooldown(7, 42, 1_100));

    assert_eq!(
        queue.enqueue(
            CueBuilder::new(4, 7, 10)
                .category(42)
                .duration(300)
                .max_wait(1_000)
                .cooldown(500)
                .build(),
            1_100,
        ),
        None
    );
    assert_eq!(
        queue.tick(1_100),
        vec![DialogueEvent::Started {
            cue_id: 4,
            speaker_id: 7,
            started_at_ms: 1_100,
            ends_at_ms: 1_400,
        }]
    );
}

#[test]
fn dialogue_priority_queue_full_evicts_weakest_deterministically() {
    let mut queue = DialoguePriorityQueue::new(DialogueQueueConfig {
        max_concurrent_global: 1,
        max_pending_cues: 3,
        min_gap_between_cues_ms: 0,
        same_speaker_exclusive: true,
    });

    assert_eq!(
        queue.enqueue(CueBuilder::new(10, 1, 10).duration(500).build(), 100),
        None
    );
    assert_eq!(
        queue.enqueue(CueBuilder::new(11, 2, 10).duration(500).build(), 200),
        None
    );
    assert_eq!(
        queue.enqueue(CueBuilder::new(12, 3, 10).duration(500).build(), 200),
        None
    );

    assert_eq!(
        queue.enqueue(CueBuilder::new(13, 4, 10).duration(500).build(), 250),
        Some(DialogueEvent::DroppedQueueFull { cue_id: 13 })
    );

    assert_eq!(
        queue.enqueue(CueBuilder::new(14, 5, 50).duration(500).build(), 250),
        Some(DialogueEvent::DroppedQueueFull { cue_id: 12 })
    );
    assert_eq!(queue.pending_count(), 3);
    assert_eq!(queue.pending_cues()[0].request.cue_id, 14);
}

#[test]
fn dialogue_priority_queue_edge_cases_zero_panic_no_overflow() {
    let mut zero_slots = DialoguePriorityQueue::new(DialogueQueueConfig {
        max_concurrent_global: 0,
        max_pending_cues: 4,
        min_gap_between_cues_ms: 0,
        same_speaker_exclusive: true,
    });
    assert_eq!(
        zero_slots.enqueue(
            CueBuilder::new(1, 1, 100)
                .duration(500)
                .max_wait(100)
                .policy(DialogueInterruptPolicy::HigherPriorityOnly)
                .build(),
            0,
        ),
        None
    );
    assert!(zero_slots.tick(50).is_empty());
    assert_eq!(
        zero_slots.tick(100),
        vec![DialogueEvent::Expired { cue_id: 1 }]
    );

    let mut zero_pending = DialoguePriorityQueue::new(DialogueQueueConfig {
        max_concurrent_global: 1,
        max_pending_cues: 0,
        min_gap_between_cues_ms: 0,
        same_speaker_exclusive: true,
    });
    assert_eq!(
        zero_pending.enqueue(CueBuilder::new(9, 1, 100).build(), 0),
        Some(DialogueEvent::DroppedQueueFull { cue_id: 9 })
    );

    let mut queue = DialoguePriorityQueue::new(DialogueQueueConfig {
        max_concurrent_global: MAX_CONCURRENT_GLOBAL_LIMIT.saturating_add(50),
        max_pending_cues: MAX_PENDING_CUES_LIMIT.saturating_add(50),
        min_gap_between_cues_ms: u32::MAX,
        same_speaker_exclusive: true,
    });
    assert_eq!(
        queue.config().max_concurrent_global,
        MAX_CONCURRENT_GLOBAL_LIMIT
    );
    assert_eq!(queue.config().max_pending_cues, MAX_PENDING_CUES_LIMIT);

    let zero_dur = CueBuilder::new(100, 1, 10)
        .duration(0)
        .max_wait(10)
        .cooldown(10)
        .build();
    assert_eq!(queue.enqueue(zero_dur, u64::MAX - 5), None);
    assert_eq!(queue.enqueue(zero_dur, u64::MAX - 5), None);
    let events = queue.tick(u64::MAX - 5);
    assert_eq!(
        events,
        vec![
            DialogueEvent::Started {
                cue_id: 100,
                speaker_id: 1,
                started_at_ms: u64::MAX - 5,
                ends_at_ms: u64::MAX - 5,
            },
            DialogueEvent::Finished { cue_id: 100 },
        ]
    );

    let regressed_events = queue.tick(0);
    assert!(regressed_events.is_empty());
    assert_eq!(queue.last_tick_ms(), Some(u64::MAX - 5));

    let max_events = queue.tick(u64::MAX);
    assert!(max_events.is_empty());

    let mut zero_wait = DialoguePriorityQueue::default();
    assert_eq!(
        zero_wait.enqueue(
            CueBuilder::new(200, 2, 10)
                .duration(500)
                .max_wait(0)
                .build(),
            50,
        ),
        None
    );
    assert_eq!(
        zero_wait.tick(50),
        vec![DialogueEvent::Expired { cue_id: 200 }]
    );
}

#[test]
fn dialogue_priority_queue_determinism_hash_and_pie_zero_residue() {
    assert_eq!(
        DIALOGUE_PRIORITY_QUEUE_HASH_DOMAIN,
        b"unbound.audio.dialogue_priority_queue.v1"
    );

    let cfg = DialogueQueueConfig {
        max_concurrent_global: 2,
        max_pending_cues: 16,
        min_gap_between_cues_ms: 150,
        same_speaker_exclusive: true,
    };

    let mut q_a = DialoguePriorityQueue::new(cfg);
    let mut q_b = DialoguePriorityQueue::new(cfg);
    let empty_baseline = q_a.state_hash();
    assert_eq!(empty_baseline, q_b.state_hash());

    let batch_a = [
        CueBuilder::new(1, 1, 10)
            .max_wait(3_000)
            .cooldown(500)
            .build(),
        CueBuilder::new(2, 2, 40)
            .duration(800)
            .max_wait(3_000)
            .cooldown(400)
            .policy(DialogueInterruptPolicy::HigherPriorityOnly)
            .build(),
        CueBuilder::new(3, 3, 40)
            .category(2)
            .duration(600)
            .max_wait(2_000)
            .cooldown(300)
            .policy(DialogueInterruptPolicy::HigherPriorityOnly)
            .build(),
        CueBuilder::new(4, 1, 80)
            .category(2)
            .duration(500)
            .max_wait(2_000)
            .cooldown(200)
            .policy(DialogueInterruptPolicy::AlwaysForSameSpeaker)
            .build(),
    ];
    let batch_b = [batch_a[3], batch_a[1], batch_a[0], batch_a[2]];

    for cue in batch_a {
        let _ = q_a.enqueue(cue, 100);
    }
    for cue in batch_b {
        let _ = q_b.enqueue(cue, 100);
    }
    assert_eq!(q_a.state_hash(), q_b.state_hash());

    for &t in &[100_u64, 300, 600, 1_000, 1_500, 2_500] {
        let ev_a = q_a.tick(t);
        let ev_b = q_b.tick(t);
        assert_eq!(ev_a, ev_b);
        assert_eq!(q_a.state_hash(), q_b.state_hash());
    }

    q_a.capture_pie_snapshot();
    let before_pie_run = q_a.state_hash();

    let _ = q_a.enqueue(
        CueBuilder::new(99, 9, 90)
            .category(9)
            .duration(2_000)
            .cooldown(4_000)
            .policy(DialogueInterruptPolicy::HigherPriorityOnly)
            .build(),
        2_600,
    );
    let _ = q_a.tick(2_600);
    assert_ne!(q_a.state_hash(), before_pie_run);

    q_a.reset_pie_state();
    assert_eq!(q_a.state_hash(), empty_baseline);
    assert_eq!(q_a.active_count(), 0);
    assert_eq!(q_a.pending_count(), 0);

    q_a.restore_pie_snapshot();
    assert_eq!(q_a.state_hash(), before_pie_run);

    q_a.reset_for_pie();
    assert_eq!(q_a.state_hash(), empty_baseline);
}
