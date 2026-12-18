// SPDX-License-Identifier: AGPL-3.0-only

//! Why a queued job waits (T2-19, `Job.reason_code`; H2 §9.4): every pass writes the code of each queued job it
//! cannot place, beside the H1 `reason` (which is unchanged), and placing the job clears it. Time moves only when a
//! test moves the clock.

use p2pc_proto::api::reason_code;

use super::*;

impl Fx {
    async fn code(&self, job: JobId) -> Option<String> {
        self.row(job).await.reason_code
    }

    async fn set_draining(&self, node: NodeId) {
        sqlx::query("UPDATE nodes SET draining = 1 WHERE id = ?")
            .bind(node.to_string())
            .execute(&self.db)
            .await
            .unwrap();
    }
}

mt_test!(a_gpu_job_says_whether_its_gpu_pc_is_off_or_busy, async {
    let fx = Fx::new().await;
    let node = fx.node(4.0, 8192, 1).await;
    fx.link.disconnect(node);
    let first = fx.job(1.0, 1024, 1).await;
    fx.sched.tick().await.clean();
    let row = fx.row(first).await;
    assert_eq!(row.reason_code.as_deref(), Some(reason_code::NO_GPU_NODE_ONLINE));
    assert_eq!(row.reason, None, "the H1 reason is unchanged");
    assert_eq!(
        row.to_job().reason_code,
        row.reason_code,
        "GET /v1/jobs/{{id}} shows it"
    );
    // The PC comes back: the job is offered, and the code is gone.
    fx.link.connect(node);
    assert_eq!(fx.sched.tick().await.clean().offered, 1);
    assert_eq!(fx.code(first).await, None);
    // A second GPU job waits for the GPU that the first one's lease holds.
    let second = fx.job(1.0, 1024, 1).await;
    fx.sched.tick().await.clean();
    assert_eq!(fx.code(second).await.as_deref(), Some(reason_code::GPU_BUSY));
    // A CPU job that does not fit beside it waits for room on the node.
    let big = fx.job(4.0, 1024, 0).await;
    fx.sched.tick().await.clean();
    assert_eq!(fx.code(big).await.as_deref(), Some(reason_code::NODE_BUSY));
    // A pass that finds the same reasons writes nothing new.
    fx.sched.tick().await.clean();
    assert_eq!(fx.code(second).await.as_deref(), Some(reason_code::GPU_BUSY));
    // Cancelled while it waits: the code goes with the state.
    let mut conn = fx.db.acquire().await.unwrap();
    let row = fx.row(second).await;
    transition(&mut conn, &row, JobStatus::Cancelled, "cancelled", fx.now())
        .await
        .unwrap();
    drop(conn);
    assert_eq!(fx.code(second).await, None);
});

mt_test!(a_job_says_why_no_node_takes_it, async {
    let fx = Fx::new().await;
    let job = fx.job(1.0, 1024, 0).await;
    fx.sched.tick().await.clean();
    assert_eq!(
        fx.code(job).await.as_deref(),
        Some(reason_code::NO_MATCHING_NODE),
        "no node at all"
    );
    // A node that only needs approval: the code, beside the H1 text.
    let node = fx.node(4.0, 8192, 0).await;
    fx.set_approval(node, false).await;
    fx.sched.tick().await.clean();
    let row = fx.row(job).await;
    assert_eq!(row.reason_code.as_deref(), Some(reason_code::PENDING_APPROVAL));
    assert_eq!(row.reason.as_deref(), Some(REASON_WAITING_FOR_APPROVAL));
    // Approved, but draining: it is on, and takes no new work.
    fx.set_approval(node, true).await;
    fx.set_draining(node).await;
    fx.sched.tick().await.clean();
    let row = fx.row(job).await;
    assert_eq!(row.reason_code.as_deref(), Some(reason_code::NODE_PAUSED));
    assert_eq!(row.reason, None, "the approval text is gone with the approval");
    // Off.
    fx.link.disconnect(node);
    fx.sched.tick().await.clean();
    assert_eq!(fx.code(job).await.as_deref(), Some(reason_code::NO_NODE_ONLINE));
});

/// SI-H2-23 (H2 §11.6 "Scheduler", §7.2): a job that asks for `kvm` is never offered to a node whose agent did not
/// declare `job_devices`, nor to one that does not offer the device. Among nodes that only lack the device it waits
/// with `device_not_offered` and the §11.6 `reason`; a list from an agent without the capability is not believed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_job_says_no_node_offers_its_device() {
    let fx = Fx::new().await;
    let node = fx.node(4.0, 8192, 0).await;
    let job = fx
        .job_with(serde_json::json!({
            "image": "docker.io/library/alpine:3", "command": ["true"],
            "resources": {"cpu": 1, "memory_mb": 512, "devices": ["kvm"]},
        }))
        .await;
    // An older agent: the capability comes first (H2 §7.2).
    assert_eq!(fx.sched.tick().await.clean().offered, 0);
    assert_eq!(fx.code(job).await.as_deref(), Some(reason_code::MISSING_CAPABILITY));
    // A list from an agent that never declared the capability is ignored.
    fx.set_devices(node, false, &["kvm"]).await;
    assert_eq!(fx.sched.tick().await.clean().offered, 0);
    assert_eq!(fx.code(job).await.as_deref(), Some(reason_code::MISSING_CAPABILITY));
    // The agent declares it, and its owner has not turned `kvm` on.
    fx.set_devices(node, true, &[]).await;
    assert_eq!(fx.sched.tick().await.clean().offered, 0);
    let row = fx.row(job).await;
    assert_eq!(row.reason_code.as_deref(), Some(reason_code::DEVICE_NOT_OFFERED));
    assert_eq!(
        row.reason.as_deref(),
        Some("no node offers device `kvm`: turn it on for a node with `p2pc-agent share set --devices kvm`")
    );
    assert_eq!(
        row.to_job().reason_code,
        row.reason_code,
        "GET /v1/jobs/{{id}} shows it"
    );
    assert!(fx.sent().leases.is_empty(), "nothing was offered");
    // A name the hub does not know does not stand in for the one asked for.
    fx.set_devices(node, true, &["fuse"]).await;
    assert_eq!(fx.sched.tick().await.clean().offered, 0);
    assert_eq!(fx.code(job).await.as_deref(), Some(reason_code::DEVICE_NOT_OFFERED));
    // A job that asks for no device runs on that node all the while.
    let plain = fx.job(1.0, 512, 0).await;
    assert_eq!(fx.sched.tick().await.clean().offered, 1);
    assert_eq!(fx.code(plain).await, None);
    // The owner turns it on: the job is offered, and the code and the text are gone.
    fx.set_devices(node, true, &["kvm"]).await;
    assert_eq!(fx.sched.tick().await.clean().offered, 1);
    let row = fx.row(job).await;
    assert_eq!((row.reason_code, row.reason), (None, None));
}
