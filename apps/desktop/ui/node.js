// SPDX-License-Identifier: Apache-2.0
//
// What the placeholder window offers once first run has finished (H2 T2-47): the share (§8.4), the web app's address
// and the hub's relays on the hub PC (§9.6 item 3), and the `join_pending` notice (§8.8). It calls only the app's own
// commands and writes text with `textContent` only, never HTML. Every decision is made in Rust: this page shows what
// the app says and sends the user's choices.

import { $, invoke, commandMessage, el, button } from "./common.js";

const GIB = 1024;

// The forms are filled once, and again after a change: the status refresh must not overwrite what is being typed.
let shareLoaded = false;
let webLoaded = false;

function say(id, text, className = "note") {
  const node = $(id);
  node.textContent = text ?? "";
  node.className = className;
  node.hidden = !text;
}

function numberField(label, min, max, value) {
  const input = el("input");
  input.type = "number";
  input.min = String(min);
  input.max = String(max);
  input.step = "1";
  input.value = String(value);
  const wrap = el("label", `${label} (${min} to ${max}): `);
  wrap.append(input);
  return { wrap, input };
}

// --- The share (§8.4) ---

// The limits and the share in force come from `setup_status` (`SetupView.share`, src/setup/flow.rs).
async function loadShare() {
  let view;
  try {
    view = await invoke("setup_status");
  } catch {
    shareLoaded = false;
    return;
  }
  const s = view.share;
  const form = $("share-form");
  form.replaceChildren();
  if (!s || !s.chosen) {
    $("share-section").hidden = true;
    return;
  }
  const cpu = numberField("CPU cores", 1, s.cpu_max, s.chosen.cpu);
  const memMax = Math.floor(s.memory_mb_max / GIB);
  const memory = numberField("RAM in GiB", 1, memMax, Math.min(memMax, Math.floor(s.chosen.memory_mb / GIB)));
  form.append(cpu.wrap, el("br"), memory.wrap, el("br"));
  let gpu = null;
  if (s.gpu_offerable) {
    gpu = el("input");
    gpu.type = "checkbox";
    gpu.checked = s.chosen.gpu;
    const label = el("label", " Share the GPU");
    label.prepend(gpu);
    form.append(label, el("br"));
  }
  // After first run the disk share can be kept or lowered: a larger one needs first run's disk check.
  const disk = numberField("Disk space for P2PC in GiB", 1, s.chosen.share_gib, s.chosen.share_gib);
  form.append(disk.wrap, el("br"));
  form.append(
    button("Apply", () =>
      applyShare({
        cpu: Number(cpu.input.value),
        memory_mb: Number(memory.input.value) * GIB,
        gpu: gpu ? gpu.checked : false,
        share_gib: Number(disk.input.value),
      }),
    ),
  );
  $("share-section").hidden = false;
}

async function applyShare(request) {
  say("share-note", "Applying the share…");
  try {
    await invoke("share_change", { request });
    await loadShare();
    say("share-note", "Applied. Work that already runs keeps what it has.");
  } catch (code) {
    say("share-note", commandMessage(code), "error");
  }
}

// --- The web app's address and the relays (§9.6 item 3; hub PC) ---

function showWebAccess(view) {
  $("web-origin").value = view.web_app_origin ?? "";
  $("web-relays").value = view.relays.join("\n");
  let text;
  if (!view.web_app_origin) {
    text = "No web app address is set: your cloud cannot add a phone until one is saved.";
  } else if (view.official) {
    text = "This is the P2PC web app of this release.";
  } else {
    // §9.6 item 2: an origin other than the official one cannot carry the release signature.
    text = "Not verified: self-built copy";
  }
  say("web-access-note", text);
  say("web-access-error", view.error, "error");
}

async function loadWebAccess() {
  try {
    showWebAccess(await invoke("web_access"));
    $("web-access").hidden = false;
  } catch {
    // Not the hub PC, or first run is not finished: there is nothing to set.
    $("web-access").hidden = true;
    webLoaded = false;
  }
}

async function saveWebAccess() {
  say("web-access-error", null);
  say("web-access-note", "Saving, and restarting your cloud…");
  try {
    const view = await invoke("set_web_access", {
      origin: $("web-origin").value,
      relays: $("web-relays").value.split("\n"),
    });
    if (view.error) {
      // Refused: the fields keep what was typed, and the reason is shown.
      say("web-access-note", null);
      say("web-access-error", view.error, "error");
    } else {
      showWebAccess(view);
    }
  } catch (code) {
    say("web-access-note", null);
    say("web-access-error", commandMessage(code), "error");
  }
}

// --- Called by main.js with every status ---

export function renderNode(status) {
  const ready = status.state !== "setup";

  // §8.8 `join_pending`: the fixed words, with the node phrase to compare on the hub PC.
  const pending = ready ? status.join_pending : null;
  $("join-pending").hidden = !pending;
  $("join-pending").textContent = pending
    ? pending.node_phrase
      ? `${pending.message}. This PC's phrase: ${pending.node_phrase}`
      : pending.message
    : "";

  // §8.8 `node_removed` on the hub PC: "Join again" (main.js runs it).
  $("rejoin").hidden = !(ready && status.node_removed);
  $("join-again").disabled = Boolean(status.busy);

  if (!ready) {
    $("share-section").hidden = true;
    $("web-access").hidden = true;
    shareLoaded = false;
    webLoaded = false;
    return;
  }
  if (!shareLoaded) {
    shareLoaded = true;
    loadShare();
  }
  if (status.role !== "hub") {
    $("web-access").hidden = true;
  } else if (!webLoaded) {
    webLoaded = true;
    loadWebAccess();
  }
}

$("web-access-save").addEventListener("click", saveWebAccess);
