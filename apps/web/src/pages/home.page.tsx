// SPDX-License-Identifier: Apache-2.0
//
// `/` (H2 §9.2): the hub's name and online state; the PCs (name, online, sharing or paused, GPU); the running template
// services this device can see (its template view, §5.5); and a shortcut to each template's page. It asks the hub again
// every 30 s while it is shown. Every name comes from the hub and is shown as text.

import type { JSX } from "preact";

import { ApiError, type Job, type Node, type Template, isTerminal } from "../cloud/api";
import { type Poll, usePoll } from "../cloud/poll";
import { serverOf } from "../hub/session";
import type { PageDef, PageProps } from "../shell/pages";
import { hashOf } from "../shell/router";
import {
  displayHubName,
  jobStateWords,
  pcGpus,
  pcOnline,
  pcSharing,
  queuedReason,
  readFailed,
  stateLabel,
} from "../ui/messages";
import { TRANSCRIBE_IN_A_SENTENCE } from "./transcribe.page";

const EVERY_MS = 30_000;

/** The page of a template's UI (§9.4), if the web app has one. */
function templatePage(ui: Template["ui"]): string | null {
  switch (ui) {
    case "chat":
      return "/chat";
    case "transcribe":
      return "/transcribe";
    case "none":
      return null;
  }
}

/**
 * The words under a template's shortcut. Transcription's description is technical (the model, measured timings, the
 * thread count), so its card says what it does in one plain sentence; the detail is on its page.
 */
function shortcutWords(template: Template): string {
  return template.ui === "transcribe" ? TRANSCRIBE_IN_A_SENTENCE : template.description;
}

function HomePage({ app }: PageProps): JSX.Element {
  const hubName = displayHubName(serverOf(app.state)?.hubName ?? app.device?.paired?.hubName, { capitalized: true });
  const nodes = usePoll(app, (api) => api.nodes(), EVERY_MS);
  const services = usePoll(app, (api) => api.liveJobs("service"), EVERY_MS);
  const templates = usePoll(app, (api) => api.templates(), EVERY_MS);
  return (
    <div class="home">
      <h1>{hubName}</h1>
      <p class="muted hub-state">{stateLabel(app.state)}</p>
      <section aria-labelledby="home-pcs">
        <h2 id="home-pcs">PCs</h2>
        <Pcs nodes={nodes} />
      </section>
      <section aria-labelledby="home-running">
        <h2 id="home-running">Running now</h2>
        <Running jobs={services} nodes={nodes.value} templates={templates.value?.templates ?? []} />
      </section>
      <section aria-labelledby="home-start">
        <h2 id="home-start">Start something</h2>
        <Shortcuts templates={templates} />
      </section>
    </div>
  );
}

function Loading(): JSX.Element {
  return (
    <p class="muted" role="status">
      Loading...
    </p>
  );
}

function Pcs({ nodes }: { nodes: Poll<Node[]> }): JSX.Element {
  if (nodes.value === null) {
    if (nodes.error === null) return <Loading />;
    const forbidden = nodes.error instanceof ApiError && nodes.error.status === 403;
    return <p class="muted">{forbidden ? "This device is not allowed to see your PCs" : readFailed(nodes.error)}</p>;
  }
  if (nodes.value.length === 0) return <p class="muted">No PC has joined your cloud yet</p>;
  return (
    <ul class="cards pcs">
      {nodes.value.map((node) => (
        <li key={node.id}>
          <strong class="card-title">{node.name}</strong>
          <span>
            {pcOnline(node)}
            {node.online || node.pendingApproval ? ` · ${pcSharing(node)}` : ""}
          </span>
          <span class="muted">{pcGpus(node)}</span>
        </li>
      ))}
    </ul>
  );
}

function Running(props: { jobs: Poll<Job[]>; nodes: Node[] | null; templates: Template[] }): JSX.Element {
  const { jobs, nodes, templates } = props;
  if (jobs.value === null) return jobs.error === null ? <Loading /> : <p class="muted">{readFailed(jobs.error)}</p>;
  const running = jobs.value.filter((job) => job.template !== null && !isTerminal(job.status));
  if (running.length === 0) return <p class="muted">Nothing is running</p>;
  return (
    <ul class="cards running">
      {running.map((job) => {
        const template = templates.find((t) => t.id === job.template?.id);
        const page = template === undefined ? null : templatePage(template.ui);
        return (
          <li key={job.id}>
            <strong class="card-title">{job.name ?? template?.title ?? job.template?.id ?? job.id}</strong>
            <span>{jobStateWords(job)}</span>
            {job.status === "queued" && <span class="muted">{queuedReason(job, nodes)}</span>}
            {page === "/chat" && <a href={hashOf(page)}>Open the chat</a>}
            {page !== null && page !== "/chat" && <a href={hashOf(page)}>Open</a>}
          </li>
        );
      })}
    </ul>
  );
}

function Shortcuts({ templates }: { templates: Poll<{ templates: Template[]; bundleError: string | null }> }) {
  const list = templates.value;
  if (list === null) {
    return templates.error === null ? <Loading /> : <p class="muted">{readFailed(templates.error)}</p>;
  }
  if (list.bundleError !== null && list.templates.length === 0) {
    return <p class="muted">Your hub cannot offer templates right now</p>;
  }
  const offered = list.templates.flatMap((template) => {
    const page = templatePage(template.ui);
    return page === null ? [] : [{ template, page }];
  });
  if (offered.length === 0) return <p class="muted">Your hub offers no template this app can run</p>;
  return (
    <ul class="cards shortcuts">
      {offered.map(({ template, page }) => (
        <li key={template.id}>
          <a class="card-title" href={hashOf(page)}>
            {template.title}
          </a>
          <span class="muted">{shortcutWords(template)}</span>
        </li>
      ))}
    </ul>
  );
}

export const page: PageDef = { path: "/", title: "Home", nav: 0, component: HomePage };
