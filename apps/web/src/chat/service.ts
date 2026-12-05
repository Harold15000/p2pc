// SPDX-License-Identifier: Apache-2.0
//
// The private chat's service as the chat page follows it (H2 §9.4, §7.6): the template, the instance this device can
// see (its template view, §5.5) — the live one, looked up by its state, else the newest that ended — and, while it
// waits, the PCs. They are read again every 5 s while the service moves along and every 30 s otherwise. "Restart"
// stops a live instance and launches a new one once it has ended: a launch while an instance is live would return
// that instance (`singleton`).

import { useEffect, useRef, useState } from "preact/hooks";

import { ApiError, HubApi, type Job, type Node, type Setup, type Template, isTerminal } from "../cloud/api";
import { type Poll, usePoll } from "../cloud/poll";
import type { AppContext } from "../shell/context";

export const CHAT_TEMPLATE = "private-chat";
const LIVE_MS = 5_000;
const IDLE_MS = 30_000;
const TEMPLATES_MS = 60_000;

/** Where the service is, for the page. */
export type Phase =
  | { kind: "stopped" }
  | { kind: "queued"; job: Job }
  | { kind: "starting"; job: Job }
  | { kind: "unhealthy"; job: Job }
  | { kind: "downloading"; job: Job; setup: Setup }
  | { kind: "setup_failed"; job: Job; setup: Setup }
  | { kind: "stopping"; job: Job }
  | { kind: "ready"; job: Job };

export function phaseOf(job: Job | null): Phase {
  if (job === null || isTerminal(job.status)) return { kind: "stopped" };
  if (job.cancelRequested) return { kind: "stopping", job };
  if (job.status === "queued") return { kind: "queued", job };
  const health = job.service?.health ?? null;
  if (job.status === "assigned" || health === null || health === "starting") return { kind: "starting", job };
  if (health === "unhealthy") return { kind: "unhealthy", job };
  // The hub downloads the launch's model once the service is healthy (§7.6); a job without one has no setup.
  const setup = job.service?.setup ?? null;
  if (job.template?.pull != null) {
    if (setup === null) return { kind: "starting", job };
    if (setup.state === "pulling") return { kind: "downloading", job, setup };
    if (setup.state === "failed") return { kind: "setup_failed", job, setup };
  }
  return { kind: "ready", job };
}

/** Whether `job` ended without being stopped by a user: the page then says why (§9.4). */
export function endedBySelf(job: Job | null): boolean {
  if (job === null || !isTerminal(job.status)) return false;
  return !(job.status === "cancelled" && (job.reason === null || job.reason === "stopped"));
}

/** The values of the template's model parameter (`target = "pull"`), and its default. */
export function modelParam(template: Template | null): { name: string; values: string[]; default: string | null } | null {
  for (const param of template?.params ?? []) {
    if (param.target === "pull" && param.type === "enum") {
      return { name: param.name, values: param.values, default: param.default };
    }
  }
  return null;
}

/** What the last action came to, when it did not go as asked. */
export type Notice = { kind: "other_model" } | { kind: "launch_refused"; error: ApiError } | { kind: "failed"; error: unknown };

export interface ChatService {
  templates: Poll<{ templates: Template[]; bundleError: string | null }>;
  template: Template | null;
  instance: Poll<{ job: Job | null; nodes: Node[] | null }>;
  job: Job | null;
  nodes: Node[] | null;
  phase: Phase;
  /** An action is on its way. */
  busy: boolean;
  notice: Notice | null;
  start(model: string): void;
  stop(): void;
  restart(): void;
}

const isChat = (job: Job): boolean => job.template?.id === CHAT_TEMPLATE;

async function readInstance(api: HubApi): Promise<{ job: Job | null; nodes: Node[] | null }> {
  // The live instance, however many services ended since it started; else the newest that ended, to say why.
  const live = (await api.liveJobs("service")).find(isChat) ?? null;
  const latest = live ?? (await api.jobs({ kind: "service", limit: 50 })).items.find(isChat) ?? null;
  if (latest === null) return { job: null, nodes: null };
  // The list leaves out the service view: a live instance is read whole.
  const job = isTerminal(latest.status) ? latest : await api.job(latest.id);
  const nodes = job.status === "queued" ? await api.nodes().catch(() => null) : null;
  return { job, nodes };
}

/** A key that makes a retried launch the same launch (§7). */
function idempotencyKey(): string {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  return `web-chat-${[...bytes].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

export function useChatService(app: AppContext): ChatService {
  const templates = usePoll(app, (api) => api.templates(), TEMPLATES_MS);
  const [everyMs, setEveryMs] = useState(LIVE_MS);
  const instance = usePoll(app, readInstance, everyMs);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  /** The instance that Restart stopped, and the model to launch once it has ended. */
  const restarting = useRef<{ jobId: string; model: string } | null>(null);

  const template = templates.value?.templates.find((t) => t.id === CHAT_TEMPLATE) ?? null;
  const job = instance.value?.job ?? null;
  const phase = phaseOf(job);
  const pace = phase.kind === "stopped" || phase.kind === "ready" ? IDLE_MS : LIVE_MS;
  useEffect(() => {
    if (pace !== everyMs) setEveryMs(pace);
  }, [pace, everyMs]);

  const api = (): HubApi | null => (app.session === null ? null : new HubApi(app.session));

  const launch = async (model: string): Promise<void> => {
    const hub = api();
    if (hub === null) return;
    setBusy(true);
    setNotice(null);
    try {
      const param = modelParam(template);
      await hub.launch(CHAT_TEMPLATE, param === null ? {} : { [param.name]: model }, idempotencyKey());
    } catch (error) {
      if (error instanceof ApiError && error.code === "singleton_running") setNotice({ kind: "other_model" });
      else if (error instanceof ApiError) setNotice({ kind: "launch_refused", error });
      else setNotice({ kind: "failed", error });
    } finally {
      setBusy(false);
      instance.refresh();
    }
  };

  const stop = async (): Promise<void> => {
    const hub = api();
    if (hub === null || job === null) return;
    setBusy(true);
    setNotice(null);
    try {
      await hub.cancel(job.id);
    } catch (error) {
      restarting.current = null;
      setNotice({ kind: "failed", error });
    } finally {
      setBusy(false);
      instance.refresh();
    }
  };

  // Restart's second step: the instance it stopped has ended.
  useEffect(() => {
    const pending = restarting.current;
    if (pending === null || job === null) return;
    if (job.id !== pending.jobId) {
      // Another instance came meanwhile: the page follows that one.
      restarting.current = null;
    } else if (isTerminal(job.status)) {
      restarting.current = null;
      void launch(pending.model);
    }
  });

  return {
    templates,
    template,
    instance,
    job,
    nodes: instance.value?.nodes ?? null,
    phase,
    busy: busy || restarting.current !== null,
    notice,
    start: (model) => void launch(model),
    stop: () => void stop(),
    restart() {
      if (job === null) return;
      const model = job.template?.pull ?? modelParam(template)?.default ?? null;
      if (model === null) return;
      if (isTerminal(job.status)) {
        void launch(model);
        return;
      }
      restarting.current = { jobId: job.id, model };
      void stop();
    },
  };
}
