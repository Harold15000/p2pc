// SPDX-License-Identifier: Apache-2.0
//
// `/jobs` (H2 §9.2): the read-only list of the recent jobs this device can see, newest first, with their state in
// words: with the default profile, the template jobs it launched and the shared `singleton` instances (its template
// view, §5.5). It asks the hub again every 15 s while it is shown; "Show more" reads a longer list, up to the hub's
// largest page. Every name comes from the hub and is shown as text.

import type { JSX } from "preact";
import { useState } from "preact/hooks";

import { type Job, type JobPage, MAX_PAGE, type Node } from "../cloud/api";
import { usePoll } from "../cloud/poll";
import type { PageDef, PageProps } from "../shell/pages";
import { ago, jobStateWords, queuedReason, readFailed } from "../ui/messages";

const EVERY_MS = 15_000;
const PAGE = 20;

function JobsPage({ app }: PageProps): JSX.Element {
  const [limit, setLimit] = useState(PAGE);
  const jobs = usePoll<JobPage>(app, (api) => api.jobs({ limit }), EVERY_MS);
  // The PCs explain why a job waits and where it runs; a device that may not see them still sees its jobs.
  const nodes = usePoll<Node[] | null>(app, (api) => api.nodes().catch(() => null), EVERY_MS);
  const more = (): void => {
    setLimit((shown) => Math.min(shown + PAGE, MAX_PAGE));
    jobs.refresh();
  };
  return (
    <div>
      <h1>Jobs</h1>
      <JobList page={jobs.value} error={jobs.error} nodes={nodes.value ?? null} now={app.clock.now()} />
      {jobs.value !== null && jobs.value.next !== null && jobs.value.items.length >= limit && (
        <div class="row">
          {limit < MAX_PAGE ? (
            <button type="button" class="secondary" onClick={more}>
              Show more
            </button>
          ) : (
            <p class="muted">Only the {MAX_PAGE} most recent jobs are shown</p>
          )}
        </div>
      )}
    </div>
  );
}

function JobList(props: { page: JobPage | null; error: unknown; nodes: Node[] | null; now: number }): JSX.Element {
  const { page, error, nodes, now } = props;
  if (page === null) {
    if (error !== null) return <p class="muted no-jobs">{readFailed(error)}</p>;
    return (
      <p class="muted" role="status">
        Loading...
      </p>
    );
  }
  if (page.items.length === 0) return <p class="muted no-jobs">No jobs yet</p>;
  return (
    <ul class="cards jobs">
      {page.items.map((job) => (
        <li key={job.id}>
          <strong class="card-title">{job.name ?? job.template?.id ?? job.id}</strong>
          <span>
            {jobStateWords(job)}
            {where(job, nodes)}
          </span>
          {job.status === "queued" && <span class="muted">{queuedReason(job, nodes)}</span>}
          <span class="muted">{details(job, now)}</span>
        </li>
      ))}
    </ul>
  );
}

/** " on <PC>" while a job has a PC this device can see. */
function where(job: Job, nodes: Node[] | null): string {
  if (job.nodeId === null || nodes === null) return "";
  const node = nodes.find((n) => n.id === job.nodeId);
  return node === undefined ? "" : ` on ${node.name}`;
}

/** The model a template job downloaded, and when it started or ended. */
function details(job: Job, now: number): string {
  const parts: string[] = [];
  if (job.template?.pull != null) parts.push(job.template.pull);
  if (job.finishedAt !== null) parts.push(`Ended ${ago(job.finishedAt, now)}`);
  else if (job.startedAt !== null) parts.push(`Started ${ago(job.startedAt, now)}`);
  else parts.push(`Created ${ago(job.createdAt, now)}`);
  return parts.join(" · ");
}

export const page: PageDef = { path: "/jobs", title: "Jobs", nav: 30, component: JobsPage };
