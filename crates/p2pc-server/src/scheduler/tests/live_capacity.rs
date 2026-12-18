// SPDX-License-Identifier: AGPL-3.0-only

//! Live capacity on the hub (H2 §8.10, SI-H2-24): a node that offers the memory that is free right now, and pauses on
//! battery. The scheduler stops new placements there and says why a job waits; it never touches what runs, and
//! frequent `InventoryUpdate`s never start offer storms. Time moves only when a test moves the clock.

use p2pc_proto::api::{Inventory, MemoryLimitedBy, reason_code};

use super::*;

impl Fx {
    /// What the gateway does with an `InventoryUpdate` of `node`: its inventory after `edit` is validated, stored, and
    /// re-arms the offer cap or not ([`inventory_updated`]).
    pub(crate) async fn update_inventory(&self, node: NodeId, edit: impl FnOnce(&mut Inventory)) {
        let mut conn = self.db.acquire().await.unwrap();
        let mut inv = nodes::get(&mut conn, self.account, node)
            .await
            .unwrap()
            .unwrap()
            .inventory;
        edit(&mut inv);
        p2pc_proto::protocol::validate_inventory(&inv).unwrap();
        let update = nodes::update_inventory(&mut conn, node, &inv).await.unwrap().unwrap();
        drop(conn);
        inventory_updated(&self.db, &Kick::default(), self.account, update).await;
    }

    /// `node` in the `available` memory mode: it could offer `cap` MiB, and offers `offered` now.
    pub(crate) async fn offer_memory(&self, node: NodeId, cap: u64, offered: u64, why: MemoryLimitedBy) {
        self.update_inventory(node, |inv| {
            inv.memory_cap_mb = Some(cap);
            inv.offered.memory_mb = offered;
            inv.memory_limited_by = Some(why);
            inv.battery_paused.get_or_insert(false);
        })
        .await;
    }

    async fn on_battery(&self, node: NodeId, paused: bool) {
        self.update_inventory(node, |inv| inv.battery_paused = Some(paused))
            .await;
    }

    async fn owner_paused(&self, node: NodeId, paused: bool) {
        self.update_inventory(node, |inv| inv.owner_paused = Some(paused)).await;
    }
}

// SI-H2-24, H2 §8.10 "Why a queued job waits": the two codes, their texts word for word, and their place in the order
// (`node_busy`, then `node_memory_low`, then `node_paused` or else `node_on_battery`, then `no_node_online`).
mt_test!(a_job_says_when_its_pc_is_short_of_free_memory_or_on_battery, async {
    let fx = Fx::new().await;
    let node = fx.node(4.0, 8192, 0).await;
    // The owner uses the memory: the node offers 2 GiB of its 8 GiB cap.
    fx.offer_memory(node, 8192, 2048, MemoryLimitedBy::FreeMemory).await;
    let job = fx.job(1.0, 4096, 0).await;
    fx.sched.tick().await.clean();
    assert!(fx.sent().leases.is_empty(), "nothing is placed above the live offer");
    let row = fx.row(job).await;
    assert_eq!(row.status, JobStatus::Queued);
    assert_eq!(row.reason_code.as_deref(), Some(reason_code::NODE_MEMORY_LOW));
    assert_eq!(
        row.reason.as_deref(),
        Some("the PCs that could run it are short of free memory right now; it starts when their owners free some")
    );
    assert_eq!(row.to_job().reason_code.as_deref(), Some("node_memory_low"));
    // A job that fits what is free now is still placed there.
    let small = fx.job(1.0, 1024, 0).await;
    assert_eq!(fx.sched.tick().await.clean().offered, 1);
    let sent = fx.sent().leases;
    assert_eq!(fx.lease(sent[0].1).await.job_id, small);
    fx.accept(node, sent[0].1, sent[0].2).await;
    // The node goes on battery as well: no placement at all; memory is back, so the battery is what it waits for.
    fx.on_battery(node, true).await;
    fx.offer_memory(node, 8192, 8192, MemoryLimitedBy::Share).await;
    fx.sched.tick().await.clean();
    assert!(fx.sent().leases.is_empty(), "a node on battery gets no new lease");
    let row = fx.row(job).await;
    assert_eq!(row.reason_code.as_deref(), Some(reason_code::NODE_ON_BATTERY));
    assert_eq!(
        row.reason.as_deref(),
        Some("the PC that could run it is on battery; it starts about a minute after it is plugged in")
    );
    // Paused by its owner too: that is named first, with no text, as before.
    fx.owner_paused(node, true).await;
    fx.sched.tick().await.clean();
    let row = fx.row(job).await;
    assert_eq!(row.reason_code.as_deref(), Some(reason_code::NODE_PAUSED));
    assert_eq!(row.reason, None);
    // Off: the offline code, whatever the pauses.
    fx.link.disconnect(node);
    fx.sched.tick().await.clean();
    assert_eq!(
        fx.row(job).await.reason_code.as_deref(),
        Some(reason_code::NO_NODE_ONLINE)
    );
    // Back, resumed and on power: placed, and both the code and the text are gone.
    fx.link.connect(node);
    fx.owner_paused(node, false).await;
    fx.on_battery(node, false).await;
    assert_eq!(fx.sched.tick().await.clean().offered, 1);
    let row = fx.row(job).await;
    assert_eq!((row.reason_code, row.reason), (None, None));
});

// SI-H2-24: a node short of memory is named after a busy one and before an offline one, and a busy node stays
// `node_busy`.
mt_test!(a_busy_node_is_named_before_one_short_of_memory, async {
    let fx = Fx::new().await;
    // A node whose own lease holds all its CPU.
    let busy = fx.node(1.0, 8192, 0).await;
    let filler = fx
        .job_with(serde_json::json!({
            "image": "docker.io/library/alpine:3", "command": ["true"],
            "resources": {"cpu": 1.0, "memory_mb": 512, "gpu": 0}, "timeout_s": 3600}))
        .await;
    fx.running(filler).await;
    // A second one whose owner uses the memory.
    let low = fx.node(4.0, 8192, 0).await;
    fx.offer_memory(low, 8192, 1024, MemoryLimitedBy::FreeMemory).await;
    let job = fx.job(1.0, 4096, 0).await;
    fx.sched.tick().await.clean();
    assert!(fx.sent().leases.is_empty());
    let row = fx.row(job).await;
    assert_eq!(row.reason_code.as_deref(), Some(reason_code::NODE_BUSY));
    assert_eq!(row.reason, None, "busy has no text, as before");
    // The busy node goes off: what is left is short of memory, which is named before an offline node.
    fx.link.disconnect(busy);
    fx.sched.tick().await.clean();
    let row = fx.row(job).await;
    assert_eq!(row.reason_code.as_deref(), Some(reason_code::NODE_MEMORY_LOW));
    assert_eq!(row.reason.as_deref(), Some(REASON_NODE_MEMORY_LOW));
    // Back: busy again, and the memory text goes with its code.
    fx.link.connect(busy);
    fx.sched.tick().await.clean();
    let row = fx.row(job).await;
    assert_eq!(row.reason_code.as_deref(), Some(reason_code::NODE_BUSY));
    assert_eq!(row.reason, None);
});

// SI-H2-24 "it never touches what runs": the offer falls below what a running lease reserved, pressure takes it to 0
// and the node goes on battery. No `Cancel` is sent, the lease keeps its state and its reservation, and the job ends
// `succeeded`.
mt_test!(
    a_falling_offer_or_a_battery_pause_never_touches_a_running_lease,
    async {
        let fx = Fx::new().await;
        let node = fx.node(4.0, 8192, 0).await;
        fx.offer_memory(node, 8192, 8192, MemoryLimitedBy::Share).await;
        let job = fx.job(1.0, 4096, 0).await;
        let (n, lease, epoch) = fx.running(job).await;
        assert_eq!(n, node);
        let reserved = fx.lease(lease).await.reserved.clone();
        for (offered, why, battery) in [
            (2048, MemoryLimitedBy::FreeMemory, false),
            (0, MemoryLimitedBy::MemoryPressure, false),
            (0, MemoryLimitedBy::MemoryPressure, true),
            (4096, MemoryLimitedBy::WindowsFreeMemory, true),
        ] {
            fx.offer_memory(node, 8192, offered, why).await;
            fx.on_battery(node, battery).await;
            fx.sched.tick().await.clean();
            fx.heartbeat(node, &[(lease, epoch)]).await;
            fx.advance(5);
            fx.sched.tick().await.clean();
            let sent = fx.sent();
            assert!(sent.cancels.is_empty(), "a cancel was sent: {:?}", sent.cancels);
            assert!(sent.leases.is_empty() && sent.others.is_empty(), "{:?}", sent.others);
            let l = fx.lease(lease).await;
            assert_eq!(l.state, LeaseState::Running);
            assert_eq!(l.reserved, reserved, "the reservation is what it was");
            assert_eq!(fx.status(job).await, JobStatus::Running);
            assert_eq!(fx.held(node).await, 1);
        }
        fx.finish(node, lease, epoch, Outcome::Exited, Some(0)).await;
        assert_eq!(fx.status(job).await, JobStatus::Succeeded);
    }
);

// SI-H2-24, H2 §8.10 "Lease acceptance": `memory_unavailable` is a rejected offer, never an attempt; the pair cools
// for 60 s like any other.
mt_test!(memory_unavailable_is_a_rejected_offer_never_an_attempt, async {
    let fx = Fx::new().await;
    let a = fx.node(4.0, 8192, 0).await;
    let job = fx.job(1.0, 1024, 0).await;
    fx.sched.tick().await.clean();
    let (_, lease, epoch) = fx.sent().leases[0];
    fx.msg(
        a,
        AgentMsg::LeaseRejected {
            lease_id: lease,
            epoch,
            reason: LeaseRejectReason::MemoryUnavailable,
        },
    )
    .await;
    let row = fx.row(job).await;
    assert_eq!(
        (row.status, row.attempt),
        (JobStatus::Queued, 1),
        "no attempt is counted"
    );
    assert_eq!(fx.lease(lease).await.state, LeaseState::Revoked);
    assert_eq!(fx.held(a).await, 0, "a refused offer holds nothing");
    let mut conn = fx.db.acquire().await.unwrap();
    assert!(leases::attempts(&mut conn, job).await.unwrap().is_empty());
    drop(conn);
    assert_eq!(
        fx.offer_count(job).await,
        1,
        "it counts as a failed offer, like any rejection"
    );
    fx.advance(59);
    fx.sched.tick().await.clean();
    assert!(
        fx.sent().leases.is_empty(),
        "the same node is not offered it again for 60 s"
    );
    fx.advance(1);
    assert_eq!(fx.sched.tick().await.clean().offered, 1);
});

/// Parks `job` at the offer cap by hand (an agent that refused it ten times).
async fn park(fx: &Fx, job: JobId) {
    sqlx::query("UPDATE jobs SET offer_count = ?, reason = 'no node accepted the job: x' WHERE job_id = ?")
        .bind(i64::from(OFFER_CAP))
        .bind(job.to_string())
        .execute(&fx.db)
        .await
        .unwrap();
}

// SI-H2-24, H2 §8.10 "Scheduler": an `InventoryUpdate` re-arms the offer cap only when it raises an offered figure or
// ends a pause on a node that is not draining. A fall, or a change of `memory_limited_by` alone, only stores it.
mt_test!(only_a_rise_or_a_pause_ending_re_arms_the_offer_cap, async {
    let fx = Fx::new().await;
    let node = fx.node(4.0, 8192, 0).await;
    let cap = i64::from(OFFER_CAP);
    fx.offer_memory(node, 8192, 6144, MemoryLimitedBy::FreeMemory).await;
    let job = fx.job(1.0, 1024, 0).await;
    park(&fx, job).await;

    fx.offer_memory(node, 8192, 4096, MemoryLimitedBy::FreeMemory).await;
    assert_eq!(fx.offer_count(job).await, cap, "a fall re-arms nothing");
    fx.offer_memory(node, 8192, 4096, MemoryLimitedBy::WindowsFreeMemory)
        .await;
    assert_eq!(
        fx.offer_count(job).await,
        cap,
        "`memory_limited_by` alone re-arms nothing"
    );
    fx.offer_memory(node, 8192, 0, MemoryLimitedBy::MemoryPressure).await;
    assert_eq!(fx.offer_count(job).await, cap);
    fx.on_battery(node, true).await;
    assert_eq!(fx.offer_count(job).await, cap, "a pause starting re-arms nothing");
    fx.offer_memory(node, 8192, 6144, MemoryLimitedBy::FreeMemory).await;
    assert_eq!(
        fx.offer_count(job).await,
        cap,
        "a rise on a paused node re-arms nothing"
    );
    // The stored inventory is the last one all the same.
    let mut conn = fx.db.acquire().await.unwrap();
    let inv = nodes::get(&mut conn, fx.account, node)
        .await
        .unwrap()
        .unwrap()
        .inventory;
    drop(conn);
    assert_eq!((inv.offered.memory_mb, inv.is_battery_paused()), (6144, true));

    fx.on_battery(node, false).await;
    assert_eq!(fx.offer_count(job).await, 0, "the battery pause ended");
    assert_eq!(fx.row(job).await.reason, None, "the cap reason goes with the count");
    park(&fx, job).await;
    fx.offer_memory(node, 8192, 6400, MemoryLimitedBy::FreeMemory).await;
    assert_eq!(fx.offer_count(job).await, 0, "the offer rose");
    park(&fx, job).await;
    fx.update_inventory(node, |inv| inv.memory_cap_mb = Some(10_240)).await;
    assert_eq!(fx.offer_count(job).await, 0, "the cap rose");
    park(&fx, job).await;
    fx.owner_paused(node, true).await;
    assert_eq!(fx.offer_count(job).await, cap);
    fx.owner_paused(node, false).await;
    assert_eq!(fx.offer_count(job).await, 0, "the owner's pause ended");
    // A draining node re-arms nothing, whatever it sends.
    park(&fx, job).await;
    let mut conn = fx.db.acquire().await.unwrap();
    nodes::set_draining(&mut conn, fx.account, node, true).await.unwrap();
    drop(conn);
    fx.offer_memory(node, 10_240, 10_240, MemoryLimitedBy::Share).await;
    assert_eq!(fx.offer_count(job).await, cap, "draining");
});

// SI-H2-24: a lease that ends on a node paused on battery frees nothing an offer can use, as on a node its owner
// paused: the cap is re-armed when the pause ends.
mt_test!(a_lease_ending_on_a_node_on_battery_does_not_re_arm_the_cap, async {
    let fx = Fx::new().await;
    let a = fx.node(4.0, 8192, 0).await;
    let job = fx.job(4.0, 1024, 0).await;
    let (_, lease, epoch) = fx.running(job).await;
    let parked = fx.job(1.0, 1024, 0).await;
    park(&fx, parked).await;
    fx.on_battery(a, true).await;
    fx.finish(a, lease, epoch, Outcome::Exited, Some(0)).await;
    assert_eq!(
        fx.status(job).await,
        JobStatus::Succeeded,
        "a running job finishes on battery"
    );
    assert_eq!(fx.offer_count(parked).await, i64::from(OFFER_CAP));
    fx.on_battery(a, false).await;
    assert_eq!(fx.offer_count(parked).await, 0);
});

// SI-H2-24 "no offer storms": a node whose offer moves with every 5 s sample (each rise re-arms the cap) and that
// refuses the job each time is still offered it at most once per 60 s.
mt_test!(frequent_inventory_updates_cannot_become_an_offer_storm, async {
    let fx = Fx::new().await;
    let a = fx.node(4.0, 8192, 0).await;
    fx.offer_memory(a, 8192, 4096, MemoryLimitedBy::FreeMemory).await;
    let job = fx.job(1.0, 1024, 0).await;
    let mut offered_at = Vec::new();
    // 300 s, one `InventoryUpdate` every 5 s (the most an agent sends), up and down by 2 GiB.
    for i in 0..60 {
        let offer = if i % 2 == 0 { 6144 } else { 4096 };
        fx.offer_memory(a, 8192, offer, MemoryLimitedBy::FreeMemory).await;
        for _ in 0..5 {
            fx.sched.tick().await.clean();
            for (n, lease, epoch) in fx.sent().leases {
                assert_eq!((n, fx.lease(lease).await.job_id), (a, job));
                offered_at.push(fx.now());
                fx.msg(
                    a,
                    AgentMsg::LeaseRejected {
                        lease_id: lease,
                        epoch,
                        reason: LeaseRejectReason::MemoryUnavailable,
                    },
                )
                .await;
            }
            fx.advance(1);
        }
    }
    assert!(offered_at.len() >= 2, "it is offered again: {offered_at:?}");
    for w in offered_at.windows(2) {
        assert!(
            w[1] - w[0] >= OFFER_COOLDOWN,
            "offers {} and {} are less than 60 s apart",
            w[0],
            w[1]
        );
    }
    assert!(
        offered_at.len() <= 6,
        "300 s allow at most 5 or 6 offers: {offered_at:?}"
    );
    assert_eq!(fx.row(job).await.attempt, 1, "no attempt was ever counted");
});

// H2 §8.10 "Scheduler" (SI-H2-24): the `feasible` of `POST /v1/estimate` goes by the cap, `would_queue` by the live
// offer.
mt_test!(
    the_estimate_is_feasible_by_the_cap_and_queues_by_the_live_offer,
    async {
        let fx = Fx::new().await;
        let node = fx.node(4.0, 8192, 0).await;
        let spec: JobSpec = serde_json::from_value(serde_json::json!({"image": "docker.io/library/alpine:3",
        "command": ["true"], "resources": {"cpu": 1, "memory_mb": 4096}}))
        .unwrap();
        fx.offer_memory(node, 8192, 2048, MemoryLimitedBy::FreeMemory).await;
        let m = fx.sched.match_spec(fx.account, &spec).await.unwrap();
        assert_eq!(
            (m.matching_nodes, m.free_nodes),
            (1, 0),
            "it could run there; it would wait for memory"
        );
        fx.offer_memory(node, 8192, 4096, MemoryLimitedBy::FreeMemory).await;
        let m = fx.sched.match_spec(fx.account, &spec).await.unwrap();
        assert_eq!((m.matching_nodes, m.free_nodes), (1, 1));
        // Above the cap: never, whatever is free.
        fx.offer_memory(node, 3072, 3072, MemoryLimitedBy::Share).await;
        let m = fx.sched.match_spec(fx.account, &spec).await.unwrap();
        assert_eq!((m.matching_nodes, m.free_nodes), (0, 0));
        // On battery: it could, and it would wait.
        fx.offer_memory(node, 8192, 8192, MemoryLimitedBy::Share).await;
        fx.on_battery(node, true).await;
        let m = fx.sched.match_spec(fx.account, &spec).await.unwrap();
        assert_eq!((m.matching_nodes, m.free_nodes), (1, 0));
    }
);
