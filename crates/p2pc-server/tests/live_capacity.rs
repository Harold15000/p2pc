// SPDX-License-Identifier: AGPL-3.0-only

//! Live capacity on the hub, over the wire (H2 spec §8.10, SI-H2-24): a node that declared `live_capacity` sends
//! `memory_cap_mb`, `memory_limited_by` and `battery_paused` in its inventory.
//! - A job above what the node offers now, within its cap, waits with `node_memory_low` and is placed when the offer
//!   rises; a job that runs there keeps running and ends `succeeded`.
//! - A node on battery gets no lease, and its job says `node_on_battery`; power back places it.
//! - `memory_unavailable` is a rejected offer, never an attempt.
//! - An inventory whose offer is above its cap, or whose cap is above the hardware, is refused.
//! - The offer cap is re-armed only by an update that raises an offered figure or ends a pause.
//!
//! The server runs as `serve` wires it, with fake agents over loopback iroh connections (relays disabled). Nothing
//! sleeps to synchronise: an agent's `sync` returns once the hub handled what it sent.

// Helpers are not `#[test]` functions, so `allow-unwrap-in-tests` does not cover them.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::fleet::{FakeAgent, Fleet, NowForTests};
use p2pc_proto::api::{Inventory, MemoryLimitedBy};
use p2pc_proto::protocol::{AgentMsg, LeaseRejectReason, ServerMsg};
use serde_json::{Value, json};
use time::Duration;

/// The fixture's node (16 384 MiB, a fixed share of 12 288) in the `available` memory mode: it offers `offered` MiB
/// now.
fn live(offered: u64, why: MemoryLimitedBy) -> Inventory {
    let mut inv = common::inventory("node");
    inv.offered.memory_mb = offered;
    inv.memory_cap_mb = Some(12_288);
    inv.memory_limited_by = Some(why);
    inv.battery_paused = Some(false);
    inv
}

/// A node whose agent declared `live_capacity`, with `inventory`.
async fn live_node(fleet: &Fleet, inventory: Inventory) -> FakeAgent {
    let agent = fleet.agent().await;
    let mut agent = fleet.restart_with(agent, &["share_update", "live_capacity"]).await;
    update(&mut agent, inventory).await;
    agent
}

async fn update(agent: &mut FakeAgent, inventory: Inventory) {
    agent.send(&AgentMsg::InventoryUpdate { inventory }).await;
    let other = agent.sync().await;
    assert!(other.is_empty(), "an InventoryUpdate was answered with {other:?}");
}

fn batch(memory_mb: u64) -> Value {
    json!({"image": "docker.io/library/alpine:3", "command": ["true"],
        "resources": {"cpu": 1, "memory_mb": memory_mb}})
}

async fn get(fleet: &Fleet, path: &str) -> Value {
    fleet.app.get(path, &fleet.app.admin).await.json()
}

async fn job(fleet: &Fleet, id: &str) -> Value {
    get(fleet, &format!("/v1/jobs/{id}")).await
}

async fn offer_count(fleet: &Fleet, job_id: &str) -> i64 {
    sqlx::query_scalar("SELECT offer_count FROM jobs WHERE job_id = ?")
        .bind(job_id)
        .fetch_one(&fleet.app.db)
        .await
        .unwrap()
}

/// SI-H2-24, H2 §8.10: the node's offer falls while a job runs there. The running job is sent nothing and ends
/// `succeeded`; a job that no longer fits waits with `node_memory_low` (the node stays eligible by its cap); the offer rising
/// again places it.
#[tokio::test]
async fn a_job_above_the_live_offer_waits_and_the_running_one_is_never_touched() {
    let fleet = Fleet::start().await;
    let mut agent = live_node(&fleet, live(12_288, MemoryLimitedBy::Share)).await;
    let node = agent.node_id.unwrap();
    let (running, lease_id, epoch) = fleet
        .running_with(&mut agent, json!({"resources": {"cpu": 1, "memory_mb": 4096}}))
        .await;

    // The owner opens a game: 4 GiB less is free, and the offer falls below what the next job asks for.
    update(&mut agent, live(6_144, MemoryLimitedBy::FreeMemory)).await;
    let n = get(&fleet, &format!("/v1/nodes/{node}")).await;
    assert_eq!(n["inventory"]["offered"]["memory_mb"], 6_144);
    assert_eq!(n["inventory"]["memory_cap_mb"], 12_288);
    assert_eq!(n["inventory"]["memory_limited_by"], "free_memory");
    assert_eq!(n["inventory"]["battery_paused"], false);
    assert_eq!(n["free"]["memory_mb"], 2_048, "free = offered − reservations (H1 §8)");

    let waiting = fleet.submit(batch(4_096)).await;
    let tick = fleet.scheduler.tick().await;
    assert_eq!((tick.offered, tick.errors), (0, 0));
    let sent = agent.sync().await;
    assert!(sent.is_empty(), "the node was sent {sent:?}");
    let j = job(&fleet, &waiting).await;
    assert_eq!(j["status"], "queued");
    assert_eq!(j["reason_code"], "node_memory_low");
    assert_eq!(
        j["reason"],
        "the PCs that could run it are short of free memory right now; it starts when their owners free some"
    );
    // Even an offer of 0 (memory pressure) sends the running job nothing: no cancel, no drain.
    update(&mut agent, live(0, MemoryLimitedBy::MemoryPressure)).await;
    assert_eq!(fleet.scheduler.tick().await.errors, 0);
    let sent = agent.heartbeat_listing(&[(lease_id, epoch)]).await;
    assert!(sent.is_empty(), "the node was sent {sent:?}");
    assert_eq!(job(&fleet, &running).await["status"], "running");
    assert_eq!(job(&fleet, &waiting).await["reason_code"], "node_memory_low");

    // The running job ends by itself.
    agent.finished(lease_id, epoch, 0, Vec::new()).await;
    assert_eq!(job(&fleet, &running).await["status"], "succeeded");
    // The memory is free again: the waiting job is placed, and its code and text are gone.
    update(&mut agent, live(12_288, MemoryLimitedBy::Share)).await;
    assert_eq!(fleet.scheduler.tick().await.offered, 1);
    agent.next_lease().await;
    let j = job(&fleet, &waiting).await;
    assert_eq!(
        (j["reason_code"].clone(), j["reason"].clone()),
        (Value::Null, Value::Null)
    );
}

/// SI-H2-24, H2 §8.10: a node with `battery_paused` is treated as paused by its owner, with its own code; a job that
/// runs there finishes, and the next one is placed when power is back.
#[tokio::test]
async fn a_node_on_battery_gets_no_lease_until_power_is_back() {
    let fleet = Fleet::start().await;
    let mut agent = live_node(&fleet, live(12_288, MemoryLimitedBy::Share)).await;
    let (running, lease_id, epoch) = fleet.running(&mut agent).await;

    let mut on_battery = live(12_288, MemoryLimitedBy::Share);
    on_battery.battery_paused = Some(true);
    update(&mut agent, on_battery.clone()).await;
    let id = fleet.submit(batch(256)).await;
    let tick = fleet.scheduler.tick().await;
    assert_eq!((tick.offered, tick.errors), (0, 0));
    let sent = agent.heartbeat_listing(&[(lease_id, epoch)]).await;
    assert!(sent.is_empty(), "the node was sent {sent:?}");
    let j = job(&fleet, &id).await;
    assert_eq!(j["reason_code"], "node_on_battery");
    assert_eq!(
        j["reason"],
        "the PC that could run it is on battery; it starts about a minute after it is plugged in"
    );
    // Paused by its owner as well: that one is named.
    let mut both = on_battery.clone();
    both.owner_paused = Some(true);
    update(&mut agent, both).await;
    assert_eq!(fleet.scheduler.tick().await.offered, 0);
    assert_eq!(job(&fleet, &id).await["reason_code"], "node_paused");
    update(&mut agent, on_battery).await;

    // The running job finishes on battery.
    assert_eq!(job(&fleet, &running).await["status"], "running");
    agent.finished(lease_id, epoch, 0, Vec::new()).await;
    assert_eq!(job(&fleet, &running).await["status"], "succeeded");
    assert_eq!(fleet.scheduler.tick().await.offered, 0, "still on battery");

    update(&mut agent, live(12_288, MemoryLimitedBy::Share)).await;
    assert_eq!(fleet.scheduler.tick().await.offered, 1);
    agent.next_lease().await;
    assert_eq!(job(&fleet, &id).await["reason_code"], Value::Null);
}

/// SI-H2-24, H2 §8.10 "Lease acceptance": `LeaseRejected{memory_unavailable}` is a rejected offer. The job stays
/// `queued` on its first attempt, the pair cools for 60 s, and the job is offered again afterwards.
#[tokio::test]
async fn memory_unavailable_requeues_the_job_without_an_attempt() {
    let fleet = Fleet::start().await;
    let mut agent = live_node(&fleet, live(8_192, MemoryLimitedBy::FreeMemory)).await;
    let id = fleet.submit(batch(4_096)).await;
    assert_eq!(fleet.scheduler.tick().await.offered, 1);
    let (lease_id, epoch) = agent.next_lease().await;
    // The node's free memory fell since the offer it last sent: it refuses, then says what it offers now.
    agent
        .send(&AgentMsg::LeaseRejected {
            lease_id,
            epoch,
            reason: LeaseRejectReason::MemoryUnavailable,
        })
        .await;
    update(&mut agent, live(2_048, MemoryLimitedBy::FreeMemory)).await;
    let j = job(&fleet, &id).await;
    assert_eq!((j["status"].clone(), j["attempt"].clone()), (json!("queued"), json!(1)));
    let attempts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM job_attempts WHERE job_id = ?")
        .bind(&id)
        .fetch_one(&fleet.app.db)
        .await
        .unwrap();
    assert_eq!(attempts, 0, "no attempt was recorded");
    assert_eq!(offer_count(&fleet, &id).await, 1);
    assert_eq!(fleet.scheduler.tick().await.offered, 0);
    assert_eq!(job(&fleet, &id).await["reason_code"], "node_memory_low");
    // Memory comes back within the cooldown of the pair: the job waits for that, then is offered again.
    update(&mut agent, live(8_192, MemoryLimitedBy::FreeMemory)).await;
    assert_eq!(fleet.scheduler.tick().await.offered, 0);
    assert_eq!(job(&fleet, &id).await["reason_code"], "offer_cooldown");
    fleet.app.clock.advance(Duration::seconds(61));
    assert_eq!(fleet.scheduler.tick().await.offered, 1);
    let (lease_id, epoch) = agent.next_lease().await;
    agent.send(&AgentMsg::LeaseAccepted { lease_id, epoch }).await;
    agent
        .send(&AgentMsg::JobStarted {
            lease_id,
            epoch,
            started_at: fleet.app.clock.now_for_tests(),
        })
        .await;
    agent.finished(lease_id, epoch, 0, Vec::new()).await;
    let j = job(&fleet, &id).await;
    assert_eq!(
        (j["status"].clone(), j["attempt"].clone()),
        (json!("succeeded"), json!(1))
    );
}

/// SI-H2-24, H2 §8.10 "Protocol": the hub refuses an inventory whose offer is above its cap, or whose cap is above
/// the hardware, as it does for `offered` (H1 §6): the connection is closed and nothing is stored. A
/// `memory_limited_by` it does not know is read as absent, and stored.
#[tokio::test]
async fn an_inventory_that_breaks_the_cap_bounds_is_refused() {
    for breaks in [
        |inv: &mut Inventory| inv.memory_cap_mb = Some(16_385),
        |inv: &mut Inventory| inv.offered.memory_mb = 12_289,
    ] {
        let fleet = Fleet::start().await;
        let mut agent = live_node(&fleet, live(8_192, MemoryLimitedBy::FreeMemory)).await;
        let node = agent.node_id.unwrap();
        let mut bad = live(8_192, MemoryLimitedBy::FreeMemory);
        breaks(&mut bad);
        agent.send(&AgentMsg::InventoryUpdate { inventory: bad }).await;
        assert_eq!(agent.recv().await, None, "the hub closes the connection");
        let n = get(&fleet, &format!("/v1/nodes/{node}")).await;
        assert_eq!(n["inventory"]["offered"]["memory_mb"], 8_192, "nothing was stored");
        assert_eq!(n["inventory"]["memory_cap_mb"], 12_288);
    }
    let fleet = Fleet::start().await;
    let mut agent = live_node(&fleet, live(8_192, MemoryLimitedBy::FreeMemory)).await;
    let node = agent.node_id.unwrap();
    let mut newer = serde_json::to_value(live(4_096, MemoryLimitedBy::FreeMemory)).unwrap();
    newer["memory_limited_by"] = json!("swap_storm");
    agent
        .send(&json!({"type": "inventory_update", "inventory": newer}))
        .await;
    let other = agent.sync().await;
    assert!(other.is_empty(), "{other:?}");
    let n = get(&fleet, &format!("/v1/nodes/{node}")).await;
    assert_eq!(n["inventory"]["offered"]["memory_mb"], 4_096);
    assert_eq!(
        n["inventory"].get("memory_limited_by"),
        None,
        "an unknown reason is absent: {n}"
    );
}

/// SI-H2-24, H2 §8.10 "Scheduler": over the wire, an `InventoryUpdate` re-arms the offer cap only when it raises an
/// offered figure or ends a pause. A job at the cap stays there through falls, a pause starting and a change of
/// `memory_limited_by` alone, and through the `Hello` of a node on battery.
#[tokio::test]
async fn only_a_rise_or_a_pause_ending_re_arms_the_cap_over_the_wire() {
    let fleet = Fleet::start().await;
    let mut agent = live_node(&fleet, live(8_192, MemoryLimitedBy::FreeMemory)).await;
    let id = fleet.submit(batch(1_024)).await;
    let cap = i64::from(p2pc_server::scheduler::OFFER_CAP);
    // The node refuses the job up to the cap.
    for _ in 0..cap {
        assert_eq!(fleet.scheduler.tick().await.offered, 1);
        let (lease_id, epoch) = agent.next_lease().await;
        agent
            .send(&AgentMsg::LeaseRejected {
                lease_id,
                epoch,
                reason: LeaseRejectReason::MemoryUnavailable,
            })
            .await;
        agent.sync().await;
        fleet.app.clock.advance(Duration::seconds(61));
    }
    assert_eq!(offer_count(&fleet, &id).await, cap);
    assert_eq!(fleet.scheduler.tick().await.offered, 0, "capped");
    assert_eq!(
        job(&fleet, &id).await["reason"],
        "no node accepted the job: memory_unavailable"
    );

    update(&mut agent, live(6_144, MemoryLimitedBy::FreeMemory)).await;
    assert_eq!(offer_count(&fleet, &id).await, cap, "a fall");
    update(&mut agent, live(6_144, MemoryLimitedBy::WindowsFreeMemory)).await;
    assert_eq!(offer_count(&fleet, &id).await, cap, "the reason alone");
    let mut on_battery = live(6_144, MemoryLimitedBy::WindowsFreeMemory);
    on_battery.battery_paused = Some(true);
    update(&mut agent, on_battery.clone()).await;
    assert_eq!(offer_count(&fleet, &id).await, cap, "a pause starting");
    // A node on battery that reconnects is not an eligible node changing.
    let mut agent = fleet
        .reconnect_as(agent, &["share_update", "live_capacity"], &[], on_battery)
        .await;
    assert_eq!(offer_count(&fleet, &id).await, cap, "the Hello of a node on battery");
    assert_eq!(fleet.scheduler.tick().await.offered, 0);
    let sent = agent.sync().await;
    assert!(!sent.iter().any(|m| matches!(m, ServerMsg::Lease { .. })), "{sent:?}");

    // Power is back: the pause ended.
    update(&mut agent, live(6_144, MemoryLimitedBy::WindowsFreeMemory)).await;
    assert_eq!(offer_count(&fleet, &id).await, 0);
    assert_eq!(fleet.scheduler.tick().await.offered, 1);
    agent.next_lease().await;
}
