// SPDX-License-Identifier: Apache-2.0
//
// "Add a PC" (H2 §5.4, §5.5). Every PC's window says how a PC joins: its own app makes the invite, which the paired
// phone scans. On the hub PC, whose app is an `admin` device, the page also shows what waits for the owner, over the
// app's own device connection (approvals.ts):
//
// - join requests (§5.4 step 5): "A new PC wants to join your cloud", the source device as the hub recorded it at
//   pairing, the time it was made and the approval phrase; "Approve" only for a `pending` request with its phrase,
//   "Reject" for it and for one still `awaiting_reveal`;
// - PCs that joined with an invite text and wait for approval (§5.5): "New PC waiting", the principal that made its
//   invite, its enrollment time and its node phrase; "Approve" only with the phrase, and "Remove";
// - "Copy invite" (§5.4 "Fallback: invite text"): a join token of 15 minutes, single use, whose PC waits for approval,
//   unless the owner checks the explicit, unchecked "Pre-approve", offered on the hub PC only. Each invite asks again.
//
// The page asks the hub again every few seconds while it is open, and closes its connection when it is left. What the
// hub sends (names that devices and PCs gave themselves, phrases) is shown as text.

import type { JSX } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";

import type { DeviceConnection } from "../../transport/types";
import type { DesktopContext, DesktopPageDef, DesktopPageProps } from "../context";
import {
  ADD_PC_ACTIONS,
  ADD_PC_HOW,
  ADD_PC_ON_HUB,
  APPROVE_ONLY_IF_SAME,
  ASKING_HUB,
  INVITE_COPIED,
  INVITE_HINT,
  INVITE_LABEL,
  INVITE_NOT_COPIED,
  INVITE_PRE_APPROVED,
  INVITE_TITLE,
  INVITE_WAITS,
  JOIN_REQUEST_TITLE,
  NODE_APPROVED,
  NODE_REMOVED,
  NOTHING_WAITING,
  NO_NODE_PHRASE,
  PRE_APPROVE,
  REQUEST_APPROVED,
  REQUEST_REJECTED,
  WAITING_FOR_WORDS,
  WAITING_TITLE,
  askedAgo,
  hubFailed,
  inviteMadeBy,
  joinedAgo,
  nodeWaiting,
  principalName,
  requestFrom,
  timeAgo,
} from "../messages";
import { Phrase } from "../Phrase";
import { Approvals, type DeviceName, type JoinRequest, type WaitingNode } from "./approvals";

/** How often the hub PC's page asks the hub again: a join request is open for 15 minutes, and the owner waits for it. */
export const ADD_PC_POLL_MS = 3000;

export const page: DesktopPageDef = {
  path: "/add-pc",
  title: "Add a PC",
  // Between "This PC" (1) and Settings (2).
  nav: 1.5,
  component: AddPc,
};

function AddPc({ desktop }: DesktopPageProps): JSX.Element {
  return (
    <section>
      <h1>Add a PC</h1>
      <p>{ADD_PC_HOW}</p>
      {desktop.status.role === "hub" ? <OnHub desktop={desktop} /> : <p>{ADD_PC_ON_HUB}</p>}
    </section>
  );
}

/**
 * The page's device connection to the hub: opened at the first call, opened again by the next call if it failed, and
 * closed when the page is left. Calls run one at a time, in order, so that a list read after an action shows it.
 */
class HubLink {
  readonly #open: () => Promise<DeviceConnection>;
  #approvals: Promise<Approvals> | null = null;
  #connection: DeviceConnection | null = null;
  #queue: Promise<void> = Promise.resolve();
  #queued = 0;
  #closed = false;

  constructor(open: () => Promise<DeviceConnection>) {
    this.#open = open;
  }

  /** The page was left. */
  get closed(): boolean {
    return this.#closed;
  }

  /** No call runs or waits. */
  get idle(): boolean {
    return this.#queued === 0;
  }

  run<T>(call: (approvals: Approvals) => Promise<T>): Promise<T> {
    this.#queued += 1;
    const next = this.#queue.then(async () => {
      try {
        return await call(await this.#connected());
      } finally {
        this.#queued -= 1;
      }
    });
    this.#queue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  #connected(): Promise<Approvals> {
    // A call queued before the page was left opens nothing.
    if (this.#closed) return Promise.reject(new Error("the page was left"));
    if (this.#approvals === null) {
      const attempt = this.#open().then((connection) => {
        if (this.#closed) {
          void connection.close().catch(() => {});
          throw new Error("the page was left");
        }
        this.#connection = connection;
        return new Approvals(connection);
      });
      attempt.catch(() => {
        if (this.#approvals === attempt) this.#approvals = null;
      });
      this.#approvals = attempt;
    }
    return this.#approvals;
  }

  close(): void {
    this.#closed = true;
    const connection = this.#connection;
    this.#connection = null;
    void connection?.close().catch(() => {});
  }
}

interface Waiting {
  requests: JoinRequest[];
  nodes: WaitingNode[];
  devices: ReadonlyMap<string, DeviceName>;
}

interface Outcome {
  text: string;
  error: boolean;
}

/** The hub PC's part: what waits for the owner, and "Copy invite". */
function OnHub({ desktop }: { desktop: DesktopContext }): JSX.Element {
  const link = useRef<HubLink | null>(null);
  if (link.current === null) link.current = new HubLink(() => desktop.device());
  const hub = link.current;
  // The devices as the hub listed them, read again only for a device it did not list yet.
  const devices = useRef<ReadonlyMap<string, DeviceName>>(new Map());
  const [waiting, setWaiting] = useState<Waiting | null>(null);
  // Why the last look at the hub failed; cleared by the next one that works.
  const [trouble, setTrouble] = useState<string | null>(null);
  // What the owner's last action did.
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  // The action that runs, by its words.
  const [action, setAction] = useState<string | null>(null);

  async function look(approvals: Approvals): Promise<void> {
    const [requests, nodes] = await Promise.all([approvals.openJoinRequests(), approvals.waitingNodes()]);
    const named = [...requests.map((r) => r.requestedBy), ...nodes.map((n) => n.enrolledBy)];
    if (named.some((p) => p?.kind === "device" && !devices.current.has(p.id))) {
      devices.current = await approvals.devices();
    }
    if (hub.closed) return;
    setWaiting({ requests, nodes, devices: devices.current });
    setTrouble(null);
  }

  function refresh(): Promise<void> {
    return hub.run(look).catch((reason: unknown) => {
      if (!hub.closed) setTrouble(hubFailed(reason));
    });
  }

  useEffect(() => {
    void refresh();
    const stop = desktop.every(ADD_PC_POLL_MS, () => {
      // A look that still runs, or an action, is enough.
      if (hub.idle) void refresh();
    });
    return () => {
      stop();
      hub.close();
    };
  }, []);

  function act(words: string, call: (approvals: Approvals) => Promise<void>, done: string): void {
    setAction(words);
    setOutcome(null);
    void hub
      .run(async (approvals) => {
        try {
          await call(approvals);
          if (!hub.closed) setOutcome({ text: done, error: false });
        } catch (reason) {
          if (!hub.closed) setOutcome({ text: hubFailed(reason), error: true });
        }
        // The lists as the hub has them now, whether the action took or not.
        await look(approvals);
      })
      .catch((reason: unknown) => {
        if (!hub.closed) setTrouble(hubFailed(reason));
      })
      .finally(() => {
        if (!hub.closed) setAction(null);
      });
  }

  const busy = action !== null;
  const now = Date.now();
  let list: JSX.Element | null;
  if (waiting === null) {
    list =
      trouble === null ? (
        <p class="muted" role="status">
          {ASKING_HUB}
        </p>
      ) : null;
  } else if (waiting.requests.length === 0 && waiting.nodes.length === 0) {
    list = <p class="muted">{NOTHING_WAITING}</p>;
  } else {
    list = (
      <ul class="cards">
        {waiting.requests.map((request) => (
          <RequestCard
            key={request.id}
            request={request}
            from={principalName(request.requestedBy, waiting.devices)}
            now={now}
            busy={busy}
            onApprove={() =>
              act(ADD_PC_ACTIONS.approving, (a) => a.approveRequest(request.id), REQUEST_APPROVED)
            }
            onReject={() => act(ADD_PC_ACTIONS.rejecting, (a) => a.rejectRequest(request.id), REQUEST_REJECTED)}
          />
        ))}
        {waiting.nodes.map((node) => (
          <NodeCard
            key={node.id}
            node={node}
            madeBy={principalName(node.enrolledBy, waiting.devices)}
            now={now}
            busy={busy}
            onApprove={() => act(ADD_PC_ACTIONS.approving, (a) => a.approveNode(node.id), NODE_APPROVED)}
            onRemove={() => act(ADD_PC_ACTIONS.removing, (a) => a.removeNode(node.id), NODE_REMOVED)}
          />
        ))}
      </ul>
    );
  }

  return (
    <>
      <section>
        <h2>{WAITING_TITLE}</h2>
        {trouble !== null && (
          <p class="error" role="alert">
            {trouble}
          </p>
        )}
        {list}
        {action !== null && (
          <p class="muted" role="status">
            {action}
          </p>
        )}
        {outcome !== null && (
          <p class={outcome.error ? "error" : "muted"} role={outcome.error ? "alert" : "status"}>
            {outcome.text}
          </p>
        )}
      </section>
      <InviteText hub={hub} />
    </>
  );
}

function RequestCard(props: {
  request: JoinRequest;
  from: string;
  now: number;
  busy: boolean;
  onApprove: () => void;
  onReject: () => void;
}): JSX.Element {
  const { request } = props;
  // §5.4 step 5: no phrase, no approval.
  const phrase = request.state === "pending" ? request.approvalPhrase : null;
  return (
    <li>
      <span class="card-title">{JOIN_REQUEST_TITLE}</span>
      <span>{requestFrom(props.from)}</span>
      <span class="muted">{askedAgo(timeAgo(request.createdAt, props.now))}</span>
      {phrase === null ? (
        <p class="muted">{WAITING_FOR_WORDS}</p>
      ) : (
        <>
          <Phrase words={phrase} label="The approval phrase" />
          <p class="warning">{APPROVE_ONLY_IF_SAME}</p>
        </>
      )}
      <p class="row">
        {phrase !== null && (
          <button type="button" class="primary" disabled={props.busy} onClick={props.onApprove}>
            Approve
          </button>
        )}
        <button type="button" disabled={props.busy} onClick={props.onReject}>
          Reject
        </button>
      </p>
    </li>
  );
}

function NodeCard(props: {
  node: WaitingNode;
  madeBy: string;
  now: number;
  busy: boolean;
  onApprove: () => void;
  onRemove: () => void;
}): JSX.Element {
  const { node } = props;
  return (
    <li>
      <span class="card-title">{nodeWaiting(node.name)}</span>
      <span>{inviteMadeBy(props.madeBy)}</span>
      <span class="muted">{joinedAgo(timeAgo(node.createdAt, props.now))}</span>
      {node.nodePhrase === null ? (
        <p class="warning">{NO_NODE_PHRASE}</p>
      ) : (
        <>
          <Phrase words={node.nodePhrase} label="The node phrase" />
          <p class="warning">{APPROVE_ONLY_IF_SAME}</p>
        </>
      )}
      <p class="row">
        {node.nodePhrase !== null && (
          <button type="button" class="primary" disabled={props.busy} onClick={props.onApprove}>
            Approve
          </button>
        )}
        <button type="button" disabled={props.busy} onClick={props.onRemove}>
          Remove
        </button>
      </p>
    </li>
  );
}

interface Invite {
  text: string;
  preApproved: boolean;
  copied: boolean;
}

/** Puts `text` on the clipboard; false if the browser refused. */
async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/** "Copy invite" (§5.4 "Fallback: invite text"), with its "Pre-approve" option. */
function InviteText({ hub }: { hub: HubLink }): JSX.Element {
  // Unchecked by default, and again after each invite.
  const [preApprove, setPreApprove] = useState(false);
  const [making, setMaking] = useState(false);
  const [invite, setInvite] = useState<Invite | null>(null);
  const [error, setError] = useState<string | null>(null);
  const field = useRef<HTMLTextAreaElement>(null);

  // Not on the clipboard: the text is selected, for the owner to copy.
  useEffect(() => {
    if (invite !== null && !invite.copied) field.current?.select();
  }, [invite]);

  async function make(): Promise<void> {
    const preApproved = preApprove;
    setPreApprove(false);
    setMaking(true);
    setError(null);
    setInvite(null);
    try {
      const made = await hub.run((approvals) => approvals.invite(preApproved));
      const copied = await copyText(made.text);
      if (!hub.closed) setInvite({ text: made.text, preApproved, copied });
    } catch (reason) {
      if (!hub.closed) setError(hubFailed(reason));
    } finally {
      if (!hub.closed) setMaking(false);
    }
  }

  return (
    <section>
      <h2>{INVITE_TITLE}</h2>
      <p class="muted">{INVITE_HINT}</p>
      <p>
        <label class="pc-check">
          <input
            type="checkbox"
            checked={preApprove}
            disabled={making}
            onChange={(event) => setPreApprove(event.currentTarget.checked)}
          />{" "}
          {PRE_APPROVE}
        </label>
      </p>
      <p class="row">
        <button type="button" disabled={making} onClick={() => void make()}>
          Copy invite
        </button>
      </p>
      {making && (
        <p class="muted" role="status">
          {ADD_PC_ACTIONS.inviting}
        </p>
      )}
      {error !== null && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
      {invite !== null && (
        <>
          <p class="field">
            <label>
              {INVITE_LABEL}
              <textarea
                ref={field}
                class="pc-invite-text"
                rows={3}
                readOnly
                value={invite.text}
                autocomplete="off"
                spellcheck={false}
              />
            </label>
          </p>
          <p role="status">{invite.copied ? INVITE_COPIED : INVITE_NOT_COPIED}</p>
          <p class={invite.preApproved ? "warning" : "muted"}>
            {invite.preApproved ? INVITE_PRE_APPROVED : INVITE_WAITS}
          </p>
          <p class="row">
            <button type="button" onClick={() => setInvite(null)}>
              Done
            </button>
          </p>
        </>
      )}
    </section>
  );
}
