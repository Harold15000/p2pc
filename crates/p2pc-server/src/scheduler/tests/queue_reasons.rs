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
