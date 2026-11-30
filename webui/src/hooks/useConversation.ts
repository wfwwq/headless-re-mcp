import { useCallback, useEffect, useRef } from "react";
import type { Dispatch } from "react";
import { api, streamEvents } from "../api/client";
import { describeError } from "../api/errors";
import type { AgentState, AgentAction, Message, RunEvent, Thread } from "../agent/state";
import type { useSessions } from "./useSessions";

type ThreadResponse = { thread: Thread; messages: Message[]; events?: RunEvent[] };

type Params = {
  state: AgentState;
  dispatch: Dispatch<AgentAction>;
  sessions: ReturnType<typeof useSessions>;
  onError: (message: string) => void;
};

/**
 * Conversations, their messages, and the run that streams into them. A thread
 * switch aborts the stream first: the reducer is shared, so a live run would
 * otherwise paint thread A's deltas into thread B.
 */
export function useConversation({ state, dispatch, sessions, onError }: Params) {
  const abortRef = useRef<AbortController | null>(null);
  const cursorRef = useRef(0);
  const threadRef = useRef<string | null>(state.selectedThread);

  useEffect(() => {
    threadRef.current = state.selectedThread;
  }, [state.selectedThread]);

  const loadThreads = useCallback(async (): Promise<Thread[]> => {
    const result = await api<{ threads?: Thread[] }>("/api/agent/threads");
    const threads = Array.isArray(result.threads) ? result.threads : [];
    dispatch({ type: "threads", threads });
    return threads;
  }, [dispatch]);

  const consume = useCallback(async (runId: string, initialAfter = 0) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    cursorRef.current = initialAfter;
    dispatch({ type: "connected", value: true });

    for (let retries = 0; retries < 4 && !controller.signal.aborted; retries += 1) {
      try {
        await streamEvents(runId, cursorRef.current, ({ type, data }) => {
          if (type === "heartbeat") return;
          const parsed = JSON.parse(data) as RunEvent;
          cursorRef.current = Math.max(cursorRef.current, parsed.seq);
          window.history.replaceState({ ...(window.history.state ?? {}), activeRun: runId, runSeq: cursorRef.current }, "");
          dispatch({ type: "event", event: parsed });
        }, controller.signal);
        break;
      } catch (error) {
        if (controller.signal.aborted) return;
        if (retries === 3 && !sessions.lost) onError(describeError(error));
        await new Promise((resolve) => setTimeout(resolve, 400 * (retries + 1)));
      }
    }

    if (controller.signal.aborted) return;
    dispatch({ type: "connected", value: false });
    window.history.replaceState({ ...(window.history.state ?? {}), activeRun: null, runSeq: cursorRef.current }, "");
    dispatch({ type: "stream_ended", runId });
    const threadId = threadRef.current;
    if (!threadId) return;
    const result = await api<ThreadResponse>(`/api/agent/threads/${encodeURIComponent(threadId)}`).catch(() => null);
    if (result) dispatch({ type: "messages", messages: result.messages });
  }, [dispatch, onError, sessions.lost]);

  const resume = useCallback(async (runId: string, after: number) => {
    try {
      const history = await api<{ events: RunEvent[] }>(`/api/agent/runs/${encodeURIComponent(runId)}/events/history?after=0`);
      dispatch({ type: "run", runId });
      history.events.forEach((event) => dispatch({ type: "event", event }));
      void consume(runId, after);
    } catch {
      window.history.replaceState({ ...(window.history.state ?? {}), activeRun: null }, "");
    }
  }, [consume, dispatch]);

  const abort = useCallback(() => {
    abortRef.current?.abort();
  }, []);

  const selectThread = useCallback(async (id: string) => {
    // Re-picking the thread that is already streaming would abort its own feed.
    if (id === threadRef.current && state.activeRun) return;
    abort();
    try {
      const result = await api<ThreadResponse>(`/api/agent/threads/${encodeURIComponent(id)}`);
      dispatch({ type: "select", threadId: id, messages: result.messages, events: result.events ?? [] });
      const bound = result.thread.session_id ?? "";
      let listed = sessions.sessions;
      if (bound && !listed.some((session) => session.id === bound)) {
        listed = await sessions.load();
      }
      if (bound && !listed.some((session) => session.id === bound)) {
        sessions.adopt(bound);
        await sessions.markLost(bound, id);
        return;
      }
      sessions.adopt(bound);
    } catch (reason) {
      onError(describeError(reason));
    }
  }, [abort, dispatch, onError, sessions, state.activeRun]);

  const createThread = useCallback(async (): Promise<string | null> => {
    try {
      const result = await api<{ thread: Thread }>("/api/agent/threads", {
        method: "POST",
        body: JSON.stringify({ title: "分析对话", session_id: sessions.lost ? null : (sessions.sessionId || null) }),
      });
      await loadThreads();
      await selectThread(result.thread.id);
      return result.thread.id;
    } catch (reason) {
      onError(describeError(reason));
      return null;
    }
  }, [loadThreads, onError, selectThread, sessions.lost, sessions.sessionId]);

  const removeThread = useCallback(async (id: string) => {
    try {
      await api(`/api/agent/threads/${encodeURIComponent(id)}`, { method: "DELETE" });
    } catch (reason) {
      onError(describeError(reason));
      return;
    }
    const remaining = (Array.isArray(state.threads) ? state.threads : []).filter((thread) => thread.id !== id);
    dispatch({ type: "threads", threads: remaining });
    if (state.selectedThread !== id) return;
    const next = remaining[0];
    if (next) {
      await selectThread(next.id);
      return;
    }
    abort();
    dispatch({ type: "select", threadId: null, messages: [] });
    sessions.adopt("");
  }, [abort, dispatch, onError, selectThread, sessions, state.selectedThread, state.threads]);

  const renameThread = useCallback(async (id: string, title: string) => {
    const next = title.trim().slice(0, 60);
    if (!next) return;
    try {
      await api(`/api/agent/threads/${encodeURIComponent(id)}`, {
        method: "PATCH",
        body: JSON.stringify({ title: next }),
      });
      dispatch({
        type: "threads",
        threads: (Array.isArray(state.threads) ? state.threads : []).map((thread) =>
          thread.id === id ? { ...thread, title: next } : thread,
        ),
      });
    } catch (reason) {
      onError(describeError(reason));
    }
  }, [dispatch, onError, state.threads]);

  const send = useCallback(async (text: string): Promise<boolean> => {
    const body = text.trim();
    if (!body) return false;
    let selected = state.selectedThread;
    if (!selected) {
      try {
        const created = await api<{ thread: Thread }>("/api/agent/threads", {
          method: "POST",
          body: JSON.stringify({ title: body.slice(0, 60), session_id: sessions.lost ? null : (sessions.sessionId || null) }),
        });
        selected = created.thread.id;
        await loadThreads();
        dispatch({ type: "select", threadId: selected, messages: [] });
      } catch (reason) {
        onError(describeError(reason));
        return false;
      }
    }
    try {
      const result = await api<{ run_id: string }>("/api/agent/runs", {
        method: "POST",
        body: JSON.stringify({ thread_id: selected, message: body }),
      });
      window.history.replaceState({ ...(window.history.state ?? {}), activeRun: result.run_id, runSeq: 0 }, "");
      dispatch({ type: "run", runId: result.run_id, userMessage: body });
      void consume(result.run_id);
      return true;
    } catch (reason) {
      onError(describeError(reason));
      return false;
    }
  }, [consume, dispatch, loadThreads, onError, sessions.lost, sessions.sessionId, state.selectedThread]);

  const cancelRun = useCallback(async () => {
    const runId = state.activeRun;
    if (!runId) return;
    try {
      await api(`/api/agent/runs/${encodeURIComponent(runId)}/cancel`, { method: "POST" });
    } catch (reason) {
      onError(describeError(reason));
    }
  }, [onError, state.activeRun]);

  return { loadThreads, selectThread, createThread, removeThread, renameThread, send, cancelRun, resume, abort };
}
