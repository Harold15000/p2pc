// SPDX-License-Identifier: Apache-2.0
// @vitest-environment happy-dom

import { options } from "preact";
import { afterEach, describe, expect, it } from "vitest";

import { ChatHistory, type ChatMessage } from "../chat/history";
import { Markdown } from "../markdown/Markdown";
import { DB_NAME, STORE_CHAT } from "../storage/db";
import type { Vault } from "../storage/vault";
import { type Harness, startApp } from "../testing/app-harness";
import { buttonsIn, settle } from "../testing/dom-wait";
import { FakeCloud, type JobJson, type SetupJson, gpuNode, serviceJson } from "../testing/fake-cloud";
import type { FakeHub } from "../testing/fake-hub";
import { FakeOllama } from "../testing/fake-ollama";
import { page as chatPage } from "./chat.page";
import { page as homePage } from "./home.page";

const LIVE_MS = 5_000;
const HOSTILE = `<img src=x onerror="globalThis.pwned=1"><script>globalThis.pwned=1</script>`;

let app: Harness | null = null;

afterEach(() => {
  app?.stop();
  app = null;
  Reflect.deleteProperty(globalThis, "pwned");
});

interface Chat {
  page: Harness;
  ollama: FakeOllama;
}

async function chat(
  prepare: (cloud: FakeCloud, hub: FakeHub) => void = () => {},
  options: { path?: string; wrapVault?: (vault: Vault) => Vault } = {},
): Promise<Chat> {
  let ollama: FakeOllama | null = null;
  const started = await startApp({
    path: options.path ?? "/chat",
    pages: { home: { page: homePage }, chat: { page: chatPage } },
    prepare: (cloud, hub) => {
      ollama = new FakeOllama(hub);
      prepare(cloud, hub);
    },
    wrapVault: options.wrapVault,
  });
  app = started;
  if (ollama === null) throw new Error("no service");
  return { page: started, ollama };
}

function setup(overrides: Partial<SetupJson> = {}): SetupJson {
  return { state: "done", completed_mb: 2290, total_mb: 2290, tries: 1, reason: null, ...overrides };
}

/** The chat service, running and ready on the GPU PC. */
function ready(cloud: FakeCloud, model = "qwen3:4b-instruct"): JobJson {
  cloud.nodes.push(gpuNode({ name: "gaming-pc" }));
  const job = cloud.addJob({
    status: "running",
    node_id: "node_gaming-pc",
    started_at: "2026-12-01T09:00:00Z",
    service: serviceJson({ health: "healthy", setup: setup() }),
  });
  if (job.spec.template !== undefined) job.spec.template.pull = model;
  return job;
}

const READY = (cloud: FakeCloud): void => void ready(cloud);

function messages(page: Harness): Array<{ from: string; text: string }> {
  return [...page.root.querySelectorAll(".messages > li")].map((li) => ({
    from: li.classList.contains("from-user") ? "user" : "model",
    text: li.querySelector(".message-text")?.textContent ?? "",
  }));
}

function lastAnswer(page: Harness): string {
  return messages(page).filter((m) => m.from === "model").at(-1)?.text ?? "";
}

async function whenReady(page: Harness): Promise<void> {
  await page.until(() => page.root.querySelector(".composer textarea") !== null, "the chat to be ready");
}

async function send(page: Harness, text: string): Promise<void> {
  page.type("Message", text);
  await page.until(() => !page.button("Send").disabled, "Send to be enabled");
  page.button("Send").click();
}

/** What the chat store holds, as stored. */
async function storedChat(idb: IDBFactory): Promise<unknown[]> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const request = idb.open(DB_NAME);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  try {
    return await new Promise((resolve, reject) => {
      const request = db.transaction(STORE_CHAT).objectStore(STORE_CHAT).getAll();
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  } finally {
    db.close();
  }
}

/** Reads the conversation stored on the device, as a next visit would, until `check` holds (at most 50 reads). */
async function storedUntil(
  page: Harness,
  check: (messages: ChatMessage[]) => boolean,
  what: string,
): Promise<ChatMessage[]> {
  for (let read = 0; read < 50; read++) {
    const history = await ChatHistory.open(await page.vault());
    try {
      const { messages } = await history.load();
      if (check(messages)) return messages;
    } finally {
      await history.close();
    }
    await settle();
  }
  throw new Error(`the device never held ${what}`);
}

describe("starting the chat (§9.4)", () => {
  it("offers the template's models, its first download and its licenses", async () => {
    const { page } = await chat();
    await page.shows("Start the chat");
    const select = page.field("Model") as HTMLSelectElement;
    expect([...select.options].map((o) => o.value)).toEqual(["qwen3:4b-instruct", "qwen3:1.7b"]);
    expect(select.value).toBe("qwen3:4b-instruct");
    expect(page.text()).toContain("The first start downloads about 7 GB");
    expect(page.text()).toContain("Ollama: MIT");
  });

  it("launches the chosen model, then says why it waits", async () => {
    const { page } = await chat((cloud) => {
      cloud.nodes.push(gpuNode({ name: "gaming-pc", state: "offline" }));
    });
    await page.shows("Start the chat");
    page.choose("Model", "qwen3:1.7b");
    await settle();
    page.button("Start the chat").click();
    await page.shows("Your GPU PC is off");
    expect(page.cloud.launches).toHaveLength(1);
    const body = page.cloud.launches[0]?.body as { params: unknown; idempotency_key: string };
    expect(page.cloud.launches[0]?.template).toBe("private-chat");
    expect(body.params).toEqual({ model: "qwen3:1.7b" });
    expect(body.idempotency_key).toMatch(/^[\x21-\x7e]{16,255}$/);
  });

  it("says which model runs when another model's instance is running (409 singleton_running)", async () => {
    const { page } = await chat();
    await page.shows("Start the chat");
    // Another device launched it meanwhile, with the other model.
    const other = page.cloud.addJob({ status: "running", service: serviceJson({ health: "starting" }) });
    if (other.spec.template !== undefined) other.spec.template.pull = "qwen3:1.7b";
    page.button("Start the chat").click();
    await page.shows("The chat service is already running with the model qwen3:1.7b");
  });

  it("says when the daily limit does not allow the chat (402 cap_exceeded)", async () => {
    const { page } = await chat((cloud) => {
      cloud.launchProblem = { status: 402, code: "cap_exceeded", detail: "needs 900 units, 120 left today" };
    });
    await page.shows("Start the chat");
    page.button("Start the chat").click();
    await page.shows("Your daily limit does not allow Private AI chat");
  });

  it("finds the running instance however many services ended since it started", async () => {
    const { page } = await chat((cloud) => {
      ready(cloud);
      // An admin device sees every service of its project: 60 newer ones have ended since.
      for (let i = 0; i < 60; i++) {
        const ended = cloud.addJob({ name: `Notebook ${i}`, status: "cancelled", reason: "stopped" });
        delete ended.spec.template;
      }
    });
    await whenReady(page);
    expect(page.text()).not.toContain("Start the chat");
  });

  it("says when the hub does not offer the chat", async () => {
    const { page } = await chat((cloud) => {
      cloud.templates = [];
    });
    await page.shows("Your hub does not offer the private chat");
    expect(page.root.querySelectorAll("main button")).toHaveLength(0);
  });
});

describe("while the chat service starts (§9.4, §7.6)", () => {
  it("shows the model download's progress", async () => {
    const { page } = await chat((cloud) => {
      const job = ready(cloud);
      if (job.service !== undefined) job.service.setup = setup({ state: "pulling", completed_mb: 1024, total_mb: 2290 });
    });
    await page.shows("Downloading the model: 1 GB of 2.2 GB");
    const progress = page.root.querySelector("progress");
    const read = (name: string): number =>
      Number(progress?.getAttribute(name) ?? (progress as unknown as Record<string, unknown> | null)?.[name]);
    expect([read("value"), read("max")]).toEqual([1024, 2290]);
    expect(page.root.querySelector(".composer textarea")).toBeNull();
  });

  it("follows the service until it is ready", async () => {
    const { page } = await chat((cloud) => {
      const job = ready(cloud);
      if (job.service !== undefined) Object.assign(job.service, { health: "starting", setup: setup({ state: "pulling", completed_mb: 0, total_mb: null, tries: 0 }) });
    });
    await page.shows("Starting the chat service");
    const [job] = page.cloud.jobs;
    page.cloud.update(job?.id ?? "", { service: { health: "healthy", setup: setup() } });
    page.clock.advance(LIVE_MS);
    await whenReady(page);
    expect(page.text()).toContain("qwen3:4b-instruct");
  });

  it("says why the model download failed and restarts: stop, then a new launch (§7.6)", async () => {
    const { page } = await chat((cloud) => {
      const job = ready(cloud);
      if (job.service !== undefined) job.service.setup = setup({ state: "failed", reason: "eof", tries: 2 });
    });
    await page.shows("The model download stopped before it finished");
    const [job] = page.cloud.jobs;
    page.button("Restart").click();
    await page.until(() => page.cloud.cancels.length === 1, "the stop");
    expect(page.cloud.cancels).toEqual([job?.id]);
    expect(page.cloud.launches).toHaveLength(0);
    page.cloud.update(job?.id ?? "", { status: "cancelled", reason: "stopped", finished_at: "2026-12-01T10:00:05Z" });
    page.clock.advance(LIVE_MS);
    await page.until(() => page.cloud.launches.length === 1, "the new launch");
    expect((page.cloud.launches[0]?.body as { params: unknown }).params).toEqual({ model: "qwen3:4b-instruct" });
  });

  it("says when the service runs without a GPU (requirements.gpu = preferred, §7.6)", async () => {
    const { page } = await chat((cloud) => {
      ready(cloud).spec.resources.gpu = 0;
    });
    await page.shows("Running on CPU: slow");
  });
});

describe("chatting (§9.4)", () => {
  it("lists the service's models, sends the conversation and shows the answer as it arrives", async () => {
    const { page, ollama } = await chat(READY);
    await whenReady(page);
    await page.until(() => ollama.received.some((r) => r.path === "/api/tags"), "the models");
    ollama.answers.push({ tokens: ["Hel", "lo", " there"], held: true });
    await send(page, "Say hello");
    await page.until(() => messages(page).length === 2, "the question and the answer");
    expect(messages(page)[0]).toEqual({ from: "user", text: "Say hello" });
    expect(page.button("Send").disabled).toBe(true);
    ollama.release();
    await page.until(() => lastAnswer(page) === "Hel", "the first token");
    // A piece shows at once when nothing was shown in the last 100 ms.
    page.clock.advance(100);
    ollama.release();
    await page.until(() => lastAnswer(page) === "Hello", "the second token");
    ollama.release();
    await page.until(() => lastAnswer(page) === "Hello there", "the whole answer");
    expect(ollama.chats).toEqual([
      { model: "qwen3:4b-instruct", messages: [{ role: "user", content: "Say hello" }], stream: true },
    ]);
    const [job] = page.cloud.jobs;
    expect(ollama.received.every((r) => r.jobId === job?.id && r.port === 11434 && r.waitReady)).toBe(true);
    await page.until(() => ollama.connections.size === 0, "the connections to close");
  });

  it("shows a streaming answer at most every 100 ms, and whole as soon as it ends", async () => {
    const { page, ollama } = await chat(READY);
    await whenReady(page);
    ollama.answers.push({ tokens: ["One", " two", " three"], held: true });
    await send(page, "Count");
    ollama.release();
    await page.until(() => lastAnswer(page) === "One", "the first piece, at once");
    ollama.release();
    await settle();
    // The second piece came within 100 ms of the first showing: it waits for the next one.
    expect(lastAnswer(page)).toBe("One");
    page.clock.advance(99);
    await settle();
    expect(lastAnswer(page)).toBe("One");
    page.clock.advance(1);
    await page.until(() => lastAnswer(page) === "One two", "the second piece, 100 ms after the first");
    ollama.release();
    await page.until(() => lastAnswer(page) === "One two three", "the whole answer, as it ends");
  });

  it("does not render the earlier messages again while an answer streams", async () => {
    const { page, ollama } = await chat(READY);
    await whenReady(page);
    ollama.answers.push({ tokens: ["Earlier answer"] }, { tokens: ["One", " two", " three"], held: true });
    await send(page, "First");
    await page.until(() => lastAnswer(page) === "Earlier answer", "the first answer");
    // From now on, note each answer the page renders (each Markdown element it makes).
    const rendered: string[] = [];
    const previous = options.vnode;
    options.vnode = (vnode) => {
      const props = vnode.props as Record<string, unknown>;
      if ((vnode.type as unknown) === Markdown && typeof props.text === "string") rendered.push(props.text);
      previous?.(vnode);
    };
    try {
      await send(page, "Second");
      ollama.release();
      await page.until(() => lastAnswer(page) === "One", "the first piece");
      page.clock.advance(100);
      ollama.release();
      await page.until(() => lastAnswer(page) === "One two", "the second piece");
      page.clock.advance(100);
      ollama.release();
      await page.until(() => lastAnswer(page) === "One two three", "the whole answer");
    } finally {
      options.vnode = previous;
    }
    expect(rendered).toContain("One two");
    expect(rendered).not.toContain("Earlier answer");
  });

  it("chats with the model chosen among the service's models", async () => {
    const { page, ollama } = await chat(READY);
    // An earlier instance pulled the other model into the same volume.
    ollama.models = ["qwen3:4b-instruct", "qwen3:1.7b"];
    await whenReady(page);
    await page.until(() => page.root.querySelector("#chat-with") !== null, "the models");
    const select = page.field("Chat with") as HTMLSelectElement;
    expect([...select.options].map((o) => o.value)).toEqual(["qwen3:4b-instruct", "qwen3:1.7b"]);
    expect(select.value).toBe("qwen3:4b-instruct");
    page.choose("Chat with", "qwen3:1.7b");
    await settle();
    ollama.answers.push({ tokens: ["Small"] });
    await send(page, "Which model?");
    await page.until(() => lastAnswer(page) === "Small", "the answer");
    expect(ollama.chats[0]?.model).toBe("qwen3:1.7b");
  });

  it("lists the models again 15 s after the hub refused it", async () => {
    const { page, ollama } = await chat(READY);
    ollama.models = ["qwen3:4b-instruct", "qwen3:1.7b"];
    ollama.refusal = { status: 503, code: "service_not_ready" };
    await page.shows("The models could not be listed: The chat service is still starting: try again in a moment");
    ollama.refusal = null;
    page.clock.advance(15_000);
    await page.until(() => page.root.querySelector("#chat-with") !== null, "the models");
    expect(page.text()).not.toContain("could not be listed");
  });

  it("sends the earlier turns with the next question", async () => {
    const { page, ollama } = await chat(READY);
    await whenReady(page);
    ollama.answers.push({ tokens: ["Paris"] }, { tokens: ["About 2 million"] });
    await send(page, "Capital of France?");
    await page.until(() => lastAnswer(page) === "Paris", "the first answer");
    await send(page, "Population?");
    await page.until(() => lastAnswer(page) === "About 2 million", "the second answer");
    expect(ollama.chats[1]?.messages).toEqual([
      { role: "user", content: "Capital of France?" },
      { role: "assistant", content: "Paris" },
      { role: "user", content: "Population?" },
    ]);
  });

  it("renders the answer's Markdown as inert nodes, and the question as text", async () => {
    const { page, ollama } = await chat(READY);
    await whenReady(page);
    ollama.answers.push({ tokens: ["**bold** ", HOSTILE, " [x](javascript:globalThis.pwned=1)"] });
    await send(page, HOSTILE);
    await page.until(() => lastAnswer(page).includes("(javascript:globalThis.pwned=1)"), "the whole answer");
    expect(page.root.querySelector(".from-model strong")?.textContent).toBe("bold");
    expect(messages(page)[0]?.text).toBe(HOSTILE);
    expect(page.root.querySelector("main script, main img, main iframe, main a[href^='javascript']")).toBeNull();
    expect((globalThis as { pwned?: unknown }).pwned).toBeUndefined();
  });

  it("leaves a leading reasoning block out of the answer", async () => {
    const { page, ollama } = await chat(READY);
    await whenReady(page);
    ollama.answers.push({ tokens: ["<think>", "The user wants a number.", "</think>", "\n\n42"] });
    await send(page, "A number?");
    await page.until(() => lastAnswer(page) === "42", "the answer");
    expect(page.text()).not.toContain("The user wants a number");
  });

  it("keeps an interrupted answer, marked, and Retry replaces it", async () => {
    const { page, ollama } = await chat(READY);
    await whenReady(page);
    ollama.answers.push({ tokens: ["Part", "ial", "never"], breakAfter: 2 }, { tokens: ["Whole answer"] });
    await send(page, "Tell me");
    await page.shows("Interrupted");
    expect(lastAnswer(page)).toBe("Partial");
    page.button("Retry").click();
    await page.until(() => lastAnswer(page) === "Whole answer", "the new answer");
    expect(page.text()).not.toContain("Interrupted");
    expect(messages(page)).toHaveLength(2);
    expect(ollama.chats[1]?.messages).toEqual([{ role: "user", content: "Tell me" }]);
  });

  it("says why an answer could not come, and offers Retry", async () => {
    const { page, ollama } = await chat(READY);
    await whenReady(page);
    ollama.answers.push({ tokens: ["Hm"], error: "out of memory" });
    await send(page, "Hi");
    await page.shows("The chat service reported an error: out of memory");
    expect(buttonsIn(page.root, "Retry")).toHaveLength(1);
    expect(lastAnswer(page)).toBe("Hm");
  });

  it("stops the answer, keeping it as interrupted, when the page is left", async () => {
    const { page, ollama } = await chat(READY);
    await whenReady(page);
    ollama.answers.push({ tokens: ["Hel", "lo"], held: true });
    await send(page, "Hi");
    ollama.release();
    await page.until(() => lastAnswer(page) === "Hel", "the first token");
    page.go("/");
    await page.until(() => ollama.connections.size === 0, "the stream to close");
    page.go("/chat");
    await page.shows("Interrupted");
    expect(lastAnswer(page)).toBe("Hel");
  });

  it("stops the answer on Stop, keeping what came as interrupted, and Retry asks again", async () => {
    const { page, ollama } = await chat(READY);
    await whenReady(page);
    ollama.answers.push({ tokens: ["Half", " an", " answer"], held: true }, { tokens: ["Whole answer"] });
    await send(page, "Tell me");
    ollama.release();
    await page.until(() => lastAnswer(page) === "Half", "the first token");
    page.button("Stop").click();
    await page.until(() => ollama.connections.size === 0, "the stream to close");
    await page.shows("Interrupted");
    // Stopped on request: nothing failed, so no reason is given.
    expect(page.root.querySelector(".interrupted p")?.textContent).toBe("Interrupted");
    expect(lastAnswer(page)).toBe("Half");
    expect(buttonsIn(page.root, "Stop")).toHaveLength(0);
    const stored = await storedUntil(page, (m) => m.at(-1)?.content === "Half", "the stopped answer");
    expect(stored.at(-1)).toEqual({ role: "assistant", content: "Half", model: "qwen3:4b-instruct", interrupted: true });
    page.button("Retry").click();
    await page.until(() => lastAnswer(page) === "Whole answer", "the answer asked again");
  });

  it("stops an answer whose stream is still opening: the question is not sent", async () => {
    const { page, ollama } = await chat(READY);
    await whenReady(page);
    await page.until(() => ollama.received.some((r) => r.path === "/api/tags"), "the models");
    // The hub holds the next port until the test lets it open, as it does while the service gets ready.
    const ports = page.hub.ports;
    if (ports === null) throw new Error("no port opener");
    let letOpen = (): void => {};
    const opening = new Promise<void>((resolve) => {
      letOpen = resolve;
    });
    let asked = false;
    page.hub.ports = async (jobId, port, waitReady) => {
      asked = true;
      await opening;
      return ports(jobId, port, waitReady);
    };
    await send(page, "Hi");
    await page.until(() => asked, "the answer's stream to be opening");
    page.button("Stop").click();
    letOpen();
    await page.shows("Interrupted");
    await page.until(() => ollama.connections.size === 0, "the late stream to close");
    expect(ollama.chats).toHaveLength(0);
    expect(page.root.querySelector(".interrupted p")?.textContent).toBe("Interrupted");
  });
});

describe("the history (§9.4)", () => {
  it("stays on the device, sealed, and comes back on the next visit", async () => {
    const { page, ollama } = await chat(READY);
    await whenReady(page);
    ollama.answers.push({ tokens: ["Kept on this phone"] });
    await send(page, "Remember the number 7316");
    await page.until(() => lastAnswer(page) === "Kept on this phone", "the answer");
    page.go("/");
    await page.until(() => page.root.querySelector(".messages") === null, "the home page");
    const stored = await storedChat(page.idb);
    expect(stored).toHaveLength(1);
    const sealed = stored[0] as { data: ArrayBuffer };
    expect(new TextDecoder("latin1").decode(sealed.data)).not.toContain("7316");
    page.go("/chat");
    await page.until(() => messages(page).length === 2, "the history");
    expect(messages(page)[0]?.text).toBe("Remember the number 7316");
  });

  it("keeps the answer so far every 2 s while it streams, so a closed tab loses little", async () => {
    const { page, ollama } = await chat(READY);
    await whenReady(page);
    ollama.answers.push({ tokens: ["Half", " way"], held: true });
    await send(page, "Go on");
    ollama.release();
    await page.until(() => lastAnswer(page) === "Half", "the first token");
    page.clock.advance(2_000);
    const stored = await storedUntil(page, (m) => m.at(-1)?.content === "Half", "the answer so far");
    expect(stored).toEqual([
      { role: "user", content: "Go on" },
      { role: "assistant", content: "Half", model: "qwen3:4b-instruct", interrupted: true },
    ]);
  });

  it("is not written over when the page is left while it is still being read", async () => {
    // The next vault the page opens holds its first read (the history's) and tells when it is closed.
    let release = (): void => {};
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const watched = { armed: false, reading: false, closed: false };
    const wrapVault = (vault: Vault): Vault => {
      if (!watched.armed) return vault;
      watched.armed = false;
      const unseal = vault.unseal.bind(vault);
      vault.unseal = async (purpose, sealed) => {
        watched.reading = true;
        await held;
        return unseal(purpose, sealed);
      };
      const close = vault.close.bind(vault);
      vault.close = () => {
        watched.closed = true;
        close();
      };
      return vault;
    };
    const { page } = await chat(undefined, { path: "/", wrapVault });
    const stored = await ChatHistory.open(await page.vault());
    await stored.save([
      { role: "user", content: "Kept question" },
      { role: "assistant", content: "Kept answer", model: "qwen3:4b-instruct" },
    ]);
    await stored.close();
    watched.armed = true;
    page.go("/chat");
    await page.until(() => watched.reading, "the history's read");
    page.go("/");
    await page.until(() => watched.closed, "the history to close");
    release();
    page.go("/chat");
    await page.until(() => messages(page).length === 2, "the stored conversation");
    expect(messages(page).map((m) => m.text)).toEqual(["Kept question", "Kept answer"]);
  });

  it("is deleted by Clear history, once confirmed", async () => {
    const { page, ollama } = await chat(READY);
    await whenReady(page);
    ollama.answers.push({ tokens: ["Hi"] });
    await send(page, "Hello");
    await page.until(() => lastAnswer(page) === "Hi", "the answer");
    page.button("Clear history").click();
    await page.shows("Delete the whole conversation from this device?");
    page.button("Cancel").click();
    await page.until(() => buttonsIn(page.root, "Clear history").length === 1, "the confirmation to go");
    expect(messages(page)).toHaveLength(2);
    page.button("Clear history").click();
    await page.until(() => buttonsIn(page.root, "Delete").length === 1, "the confirmation");
    page.button("Delete").click();
    await page.until(() => messages(page).length === 0, "the history to go");
    await settle();
    page.go("/");
    page.go("/chat");
    await whenReady(page);
    expect(messages(page)).toHaveLength(0);
    expect(await storedChat(page.idb)).toEqual([]);
  });
});

describe("stopping and ending (§9.4)", () => {
  it("stops the chat service on request", async () => {
    const { page } = await chat(READY);
    await whenReady(page);
    const [job] = page.cloud.jobs;
    page.button("Stop the chat service").click();
    await page.shows("Stopping the chat service");
    expect(page.cloud.cancels).toEqual([job?.id]);
    page.cloud.update(job?.id ?? "", { status: "cancelled", reason: "stopped", finished_at: "2026-12-01T10:00:05Z" });
    page.clock.advance(LIVE_MS);
    await page.shows("Start the chat");
    expect(page.text()).not.toContain("The chat service was stopped");
  });

  const ENDINGS: Array<[string, Partial<JobJson>]> = [
    ["The chat service ran for its 30-day limit", { status: "timed_out" }],
    ["Your daily limit was reached", { status: "cancelled", reason: "cap_reached" }],
    ["Your GPU PC kept going offline", { status: "lost", error: "restart_limit" }],
  ];

  for (const [words, ending] of ENDINGS) {
    it(`says why it ended by itself and offers Restart: "${words}"`, async () => {
      const { page } = await chat((cloud) => {
        const job = ready(cloud, "qwen3:1.7b");
        Object.assign(job, { finished_at: "2026-12-01T09:30:00Z", ...ending });
      });
      await page.shows(words);
      page.button("Restart").click();
      await page.until(() => page.cloud.launches.length === 1, "the new launch");
      expect((page.cloud.launches[0]?.body as { params: unknown }).params).toEqual({ model: "qwen3:1.7b" });
    });
  }
});
