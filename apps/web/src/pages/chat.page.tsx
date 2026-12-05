// SPDX-License-Identifier: Apache-2.0
//
// `/chat` (H2 §9.2, §9.4): the private chat. It starts the `private-chat` template with the model chosen, says in words
// why it waits, shows the hub's model download, then lists the service's models and chats; it stops the service on
// request, and says why it ended when it ended by itself, with "Restart". The conversation stays on this device
// (src/chat/Conversation.tsx).

import type { JSX } from "preact";
import { useEffect, useState } from "preact/hooks";

import { Conversation } from "../chat/Conversation";
import { ChatError, OLLAMA_PORT, listModels } from "../chat/ollama";
import {
  type ChatService,
  type Notice,
  type Phase,
  endedBySelf,
  modelParam,
  useChatService,
} from "../chat/service";
import { type Job, type Node, type Template, isTerminal } from "../cloud/api";
import type { AppContext } from "../shell/context";
import type { PageDef, PageProps } from "../shell/pages";
import {
  chatEnded,
  chatFailed,
  downloadProgress,
  gigabytes,
  launchRefused,
  otherModelRunning,
  queuedReason,
  readFailed,
  setupFailed,
} from "../ui/messages";

interface Models {
  names: string[] | null;
  error: ChatError | null;
}

/** A failed listing of the models is tried again after this long. */
const MODELS_RETRY_MS = 15_000;

/** The models of the ready instance `job` (`GET /api/tags`): read once per instance, and again while it fails. */
function useModels(app: AppContext, job: Job | null): Models {
  const [read, setRead] = useState<(Models & { jobId: string }) | null>(null);
  const [attempt, setAttempt] = useState(0);
  const jobId = job?.id ?? null;
  const { session, clock } = app;
  useEffect(() => {
    if (jobId === null || session === null) return;
    let live = true;
    let cancel = (): void => {};
    listModels(() => session.openPort(jobId, OLLAMA_PORT, true)).then(
      (names) => {
        if (live) setRead({ jobId, names, error: null });
      },
      (error: unknown) => {
        if (!live) return;
        setRead({ jobId, names: null, error: error instanceof ChatError ? error : new ChatError("interrupted") });
        cancel = clock.after(MODELS_RETRY_MS, () => setAttempt((n) => n + 1));
      },
    );
    return () => {
      live = false;
      cancel();
    };
  }, [jobId, session, clock, attempt]);
  return read !== null && read.jobId === jobId ? read : { names: null, error: null };
}

/** The model to chat with: the one chosen, else the instance's own, else the first the service has. */
function chatModel(job: Job, models: Models, chosen: string | null): string | null {
  const names = models.names;
  if (chosen !== null && names?.includes(chosen)) return chosen;
  const pulled = job.template?.pull ?? null;
  if (pulled !== null && (names === null || names.includes(pulled))) return pulled;
  return names?.[0] ?? pulled;
}

function ChatPage({ app }: PageProps): JSX.Element {
  const service = useChatService(app);
  const ready = service.phase.kind === "ready" ? service.phase.job : null;
  const models = useModels(app, ready);
  const [chosen, setChosen] = useState<string | null>(null);
  const model = ready === null ? null : chatModel(ready, models, chosen);
  return (
    <div class="chat">
      <h1>Private chat</h1>
      <Status service={service} models={models} model={model} onChoose={setChosen} />
      <Conversation app={app} job={ready} model={model} />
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

function noticeWords(notice: Notice, job: Job | null, template: Template): string {
  switch (notice.kind) {
    case "other_model":
      return otherModelRunning(job !== null && !isTerminal(job.status) ? (job.template?.pull ?? null) : null);
    case "launch_refused":
      return launchRefused(notice.error, template.title);
    case "failed":
      return readFailed(notice.error);
  }
}

interface StatusProps {
  service: ChatService;
  models: Models;
  model: string | null;
  onChoose(model: string): void;
}

function Status({ service, models, model, onChoose }: StatusProps): JSX.Element {
  const { templates, template, instance, phase } = service;
  if (templates.value === null) {
    return templates.error === null ? <Loading /> : <p class="muted">{readFailed(templates.error)}</p>;
  }
  if (template === null) {
    const words =
      templates.value.bundleError !== null
        ? "Your hub cannot offer templates right now"
        : "Your hub does not offer the private chat";
    return <p class="muted">{words}</p>;
  }
  if (instance.value === null) {
    return instance.error === null ? <Loading /> : <p class="muted">{readFailed(instance.error)}</p>;
  }
  return (
    <section class="chat-service" aria-label="The chat service">
      {phase.kind === "stopped" ? (
        <StartForm key={service.job?.id ?? "none"} service={service} template={template} />
      ) : (
        <Live service={service} phase={phase} nodes={service.nodes} template={template} models={models} model={model} onChoose={onChoose} />
      )}
      {service.notice !== null && (
        <p class="error" role="alert">
          {noticeWords(service.notice, service.job, template)}
        </p>
      )}
    </section>
  );
}

function Download({ template }: { template: Template }): JSX.Element | null {
  if (template.downloadMb <= 0) return null;
  return <p class="muted">The first start downloads about {gigabytes(template.downloadMb)}</p>;
}

function StartForm({ service, template }: { service: ChatService; template: Template }): JSX.Element {
  const ended = endedBySelf(service.job) ? service.job : null;
  const param = modelParam(template);
  const before = ended?.template?.pull ?? null;
  const [model, setModel] = useState(
    before !== null && param?.values.includes(before) ? before : (param?.default ?? param?.values[0] ?? ""),
  );
  return (
    <>
      {ended !== null && <p class="warning">{chatEnded(ended)}</p>}
      {param !== null && param.values.length > 0 && (
        <p class="field">
          <label for="chat-model">Model</label>
          <select id="chat-model" value={model} onChange={(event) => setModel(event.currentTarget.value)}>
            {param.values.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </p>
      )}
      <Download template={template} />
      {template.licenses.length > 0 && <p class="muted">Licenses: {template.licenses.join("; ")}</p>}
      <div class="row">
        <button type="button" class="primary" disabled={service.busy} onClick={() => service.start(model)}>
          {ended !== null ? "Restart" : "Start the chat"}
        </button>
      </div>
    </>
  );
}

interface LiveProps extends StatusProps {
  phase: Exclude<Phase, { kind: "stopped" }>;
  nodes: Node[] | null;
  template: Template;
}

function Live({ service, phase, nodes, template, models, model, onChoose }: LiveProps): JSX.Element {
  const { job } = phase;
  return (
    <>
      {phase.kind === "queued" && (
        <>
          <p class="chat-state">Waiting for a PC</p>
          <p class="muted">{queuedReason(job, nodes)}</p>
        </>
      )}
      {phase.kind === "starting" && <p class="chat-state">Starting the chat service</p>}
      {phase.kind === "unhealthy" && <p class="chat-state">The chat service is not responding</p>}
      {phase.kind === "stopping" && <p class="chat-state">Stopping the chat service</p>}
      {phase.kind === "downloading" && (
        <>
          <p class="chat-state">{downloadProgress(phase.setup)}</p>
          {phase.setup.totalMb === null ? (
            <progress aria-label="Model download" />
          ) : (
            <progress aria-label="Model download" value={phase.setup.completedMb} max={phase.setup.totalMb} />
          )}
          <Download template={template} />
        </>
      )}
      {phase.kind === "setup_failed" && (
        <>
          <p class="warning">{setupFailed(phase.setup.reason)}</p>
          <div class="row">
            <button type="button" class="primary" disabled={service.busy} onClick={() => service.restart()}>
              Restart
            </button>
          </div>
        </>
      )}
      {phase.kind === "ready" && (
        <>
          <p class="chat-state">Ready</p>
          {models.names !== null && models.names.length > 1 ? (
            <p class="field">
              <label for="chat-with">Chat with</label>
              <select id="chat-with" value={model ?? ""} onChange={(event) => onChoose(event.currentTarget.value)}>
                {models.names.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </p>
          ) : (
            model !== null && <p class="muted">Model: {model}</p>
          )}
          {models.error !== null && <p class="muted">The models could not be listed: {chatFailed(models.error)}</p>}
        </>
      )}
      {job.gpu === 0 && <p class="muted">Running on CPU: slow</p>}
      {phase.kind !== "stopping" && (
        <div class="row">
          <button type="button" class="danger" disabled={service.busy} onClick={() => service.stop()}>
            Stop the chat service
          </button>
        </div>
      )}
    </>
  );
}

export const page: PageDef = { path: "/chat", title: "Chat", nav: 10, component: ChatPage };
