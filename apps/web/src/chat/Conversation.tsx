// SPDX-License-Identifier: Apache-2.0
//
// The conversation of the private chat (H2 §9.4). The history comes from this device (history.ts) and is saved as it
// changes: a question at once, the answer while it streams (every 2 s on the shell's clock) and when it ends. Each
// answer streams in its own port connection; it shows as it arrives (at most every 100 ms on the shell's clock),
// through the Markdown renderer (§9.5); the earlier messages are not rendered again meanwhile. An answer that stops
// early keeps what came, marked "interrupted", and the last one offers "Retry", which asks again and replaces it.
// Leaving the page, or "Stop", closes the stream and keeps the answer so far as interrupted.

import { Component, type JSX } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";

import type { Job } from "../cloud/api";
import { SessionBlocked } from "../hub/session";
import { Markdown } from "../markdown/Markdown";
import type { AppContext } from "../shell/context";
import type { PortStream } from "../transport/types";
import { chatFailed } from "../ui/messages";
import { ChatHistory, type ChatMessage } from "./history";
import { ChatError, OLLAMA_PORT, fitTurns, streamChat } from "./ollama";
import { visibleAnswer } from "./think";

/** A question is at most this long. */
const MAX_QUESTION_CHARS = 100_000;
/** While an answer streams, it is saved this often. */
const SAVE_EVERY_MS = 2_000;
/** While an answer streams, it is shown at most this often: each showing parses the whole answer so far. */
const SHOW_EVERY_MS = 100;

interface MessageProps {
  message: ChatMessage;
  /** The answer streams into this message now. */
  live: boolean;
  /** The model is still thinking (the live message only). */
  thinking: boolean;
  /** Why the last answer stopped early, when something failed. */
  failure: ChatError | null;
  /** Asks again for the last answer, once it was interrupted and the chat can answer. */
  onRetry: (() => void) | null;
}

/** One message. It renders again only when its props change (a memo): while an answer streams, only the last does. */
class Message extends Component<MessageProps> {
  override shouldComponentUpdate(next: MessageProps): boolean {
    const now = this.props;
    return (
      next.message !== now.message ||
      next.live !== now.live ||
      next.thinking !== now.thinking ||
      next.failure !== now.failure ||
      next.onRetry !== now.onRetry
    );
  }

  override render(): JSX.Element {
    const { message, live, thinking, failure, onRetry } = this.props;
    return (
      <li class={message.role === "user" ? "message from-user" : "message from-model"}>
        {message.role === "user" ? (
          <p class="message-text">{message.content}</p>
        ) : (
          <div class="message-text">
            <Markdown text={message.content} />
          </div>
        )}
        {live && thinking && <p class="muted">Thinking...</p>}
        {live && !thinking && message.content === "" && <p class="muted">Waiting for the answer...</p>}
        {message.role === "assistant" && message.interrupted === true && !live && (
          <div class="interrupted">
            <p>
              Interrupted
              {failure !== null ? `: ${chatFailed(failure)}` : ""}
            </p>
            {onRetry !== null && (
              <button type="button" class="secondary" onClick={onRetry}>
                Retry
              </button>
            )}
          </div>
        )}
      </li>
    );
  }
}

interface Props {
  app: AppContext;
  /** The instance to ask, once it is ready; `null` while the chat cannot answer. */
  job: Job | null;
  /** The model to ask. */
  model: string | null;
}

export function Conversation({ app, job, model }: Props): JSX.Element {
  const [history, setHistory] = useState<ChatHistory | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [unreadable, setUnreadable] = useState(false);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [draft, setDraft] = useState("");
  const [streaming, setStreaming] = useState(false);
  const [thinking, setThinking] = useState(false);
  const [failure, setFailure] = useState<ChatError | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  /** The conversation as it is now, for the saves. */
  const current = useRef<ChatMessage[]>([]);
  /** The answer's stream while one is open. */
  const stream = useRef<PortStream | null>(null);
  /** Stop was asked for the answer that streams now. */
  const stopped = useRef(false);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    let opened: ChatHistory | null = null;
    /** The stored conversation was read: before that, a save would write over it. */
    let loaded = false;
    void (async () => {
      try {
        const chat = await ChatHistory.open(await app.openVault());
        if (!mounted.current) {
          await chat.close();
          return;
        }
        opened = chat;
        const stored = await chat.load();
        if (!mounted.current) return;
        current.current = stored.messages;
        loaded = true;
        setMessages(stored.messages);
        setUnreadable(stored.unreadable);
        setHistory(chat);
      } catch {
        if (mounted.current) setUnreadable(true);
      } finally {
        if (mounted.current) setLoaded(true);
      }
    })();
    return () => {
      mounted.current = false;
      stream.current?.close();
      stream.current = null;
      if (opened !== null) {
        // The answer so far stays, as interrupted: it was saved so marked.
        if (loaded) void opened.save(current.current).catch(() => {});
        void opened.close();
      }
    };
    // The history opens once per visit of the page.
  }, []);

  const save = (): void => {
    void history?.save(current.current).catch(() => {});
  };

  const ask = async (conversation: ChatMessage[]): Promise<void> => {
    if (job === null || model === null || app.session === null) return;
    const session = app.session;
    const asked: ChatMessage = { role: "assistant", content: "", model, interrupted: true };
    const show = (answer: ChatMessage): void => {
      current.current = [...conversation, answer];
      if (mounted.current) setMessages(current.current);
    };
    show(asked);
    save();
    stopped.current = false;
    setStreaming(true);
    setFailure(null);
    setThinking(false);
    let raw = "";
    /** The save that is due while the answer streams. */
    const due: { cancel: (() => void) | null } = { cancel: null };
    /** The next showing that is due while the answer streams, whether a piece came since the last, and thinking. */
    const paced: { cancel: (() => void) | null; behind: boolean; thinking: boolean } = {
      cancel: null,
      behind: false,
      thinking: false,
    };
    const showPaced = (): void => {
      paced.behind = false;
      if (mounted.current) {
        setThinking(paced.thinking);
        setMessages(current.current);
      }
      paced.cancel = app.clock.after(SHOW_EVERY_MS, () => {
        paced.cancel = null;
        if (paced.behind) showPaced();
      });
    };
    const open = async (): Promise<PortStream> => {
      const opened = await session.openPort(job.id, OLLAMA_PORT, true);
      // Left or stopped while the port opened: the question is not sent.
      if (!mounted.current || stopped.current) {
        opened.close();
        throw new SessionBlocked("offline");
      }
      stream.current = opened;
      return opened;
    };
    try {
      const turns = fitTurns(
        model,
        conversation.map(({ role, content }) => ({ role, content })),
      );
      await streamChat(open, { model, turns }, (text) => {
        raw = text;
        const shown = visibleAnswer(raw, false);
        current.current = [...conversation, { ...asked, content: shown.text }];
        paced.thinking = shown.thinking;
        // Shown at once after a quiet SHOW_EVERY_MS, else with the next showing.
        if (paced.cancel === null) showPaced();
        else paced.behind = true;
        due.cancel ??= app.clock.after(SAVE_EVERY_MS, () => {
          due.cancel = null;
          save();
        });
      });
      show({ role: "assistant", content: visibleAnswer(raw, true).text, model });
    } catch (error) {
      show({ ...asked, content: visibleAnswer(raw, true).text });
      // Stopped on request, the answer is cut short but nothing failed: no reason is given.
      const why = stopped.current ? null : error instanceof ChatError ? error : new ChatError("interrupted");
      if (mounted.current) setFailure(why);
    } finally {
      due.cancel?.();
      paced.cancel?.();
      stream.current = null;
      if (mounted.current) {
        setStreaming(false);
        setThinking(false);
        save();
      }
    }
  };

  const send = (): void => {
    const question = draft.trim();
    if (question === "" || streaming) return;
    setDraft("");
    void ask([...current.current, { role: "user", content: question }]);
  };

  /** Stops the answer that streams: what came stays, as interrupted. */
  const stop = (): void => {
    stopped.current = true;
    stream.current?.close();
  };

  const retry = (): void => {
    const last = current.current.at(-1);
    if (streaming || last?.role !== "assistant" || last.interrupted !== true) return;
    void ask(current.current.slice(0, -1));
  };

  const clear = (): void => {
    setConfirmClear(false);
    setFailure(null);
    current.current = [];
    setMessages([]);
    void history?.clear().catch(() => {});
  };

  const canAsk = loaded && job !== null && model !== null;
  return (
    <section class="conversation" aria-label="Conversation">
      {unreadable && <p class="warning">Your earlier conversation could not be read on this device</p>}
      {messages.length > 0 && (
        <ol class="messages">
          {messages.map((message, i) => {
            const last = i === messages.length - 1;
            const live = last && streaming;
            return (
              <Message
                key={i}
                message={message}
                live={live}
                thinking={live && thinking}
                failure={last ? failure : null}
                onRetry={last && canAsk && message.interrupted === true ? retry : null}
              />
            );
          })}
        </ol>
      )}
      {canAsk && (
        <div class="composer">
          <label for="chat-input">Message</label>
          <textarea
            id="chat-input"
            rows={3}
            maxLength={MAX_QUESTION_CHARS}
            value={draft}
            disabled={streaming}
            onInput={(event) => setDraft(event.currentTarget.value)}
          />
          <div class="row">
            <button type="button" class="primary" disabled={streaming || draft.trim() === ""} onClick={send}>
              Send
            </button>
            {streaming && (
              <button type="button" class="secondary" onClick={stop}>
                Stop
              </button>
            )}
          </div>
        </div>
      )}
      {messages.length > 0 &&
        !streaming &&
        (confirmClear ? (
          <div class="confirm" role="group" aria-label="Clear history">
            <p>Delete the whole conversation from this device?</p>
            <button type="button" class="danger" onClick={clear}>
              Delete
            </button>
            <button type="button" class="secondary" onClick={() => setConfirmClear(false)}>
              Cancel
            </button>
          </div>
        ) : (
          <div class="row">
            <button type="button" class="secondary" onClick={() => setConfirmClear(true)}>
              Clear history
            </button>
          </div>
        ))}
    </section>
  );
}
