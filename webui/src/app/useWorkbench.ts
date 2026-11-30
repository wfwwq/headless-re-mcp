import { useCallback, useEffect, useReducer, useRef, useState } from "react";
import { api, bootstrapToken } from "../api/client";
import { describeError } from "../api/errors";
import { initialState, reducer } from "../agent/state";
import { useApprovalPolicy } from "../hooks/useApprovalPolicy";
import { useConversation } from "../hooks/useConversation";
import { useSessions } from "../hooks/useSessions";
import { useWorkspaceProfile } from "../hooks/useWorkspaceProfile";
import { openTargetCopy } from "../lib/openTargetCopy";
import { subscribeToHash, threadIdFromHash, writeThreadHash } from "../lib/hashRoute";
import { boundSessionId } from "../lib/threadBadge";

/**
 * Composition root. Each concern lives in its own hook; this file only wires
 * them together and keeps the latest reducer state available to callbacks that
 * fire from timers or event handlers.
 */
export function useWorkbench() {
  const [state, dispatch] = useReducer(reducer, initialState);
  const workspace = useWorkspaceProfile();
  const [personaTitle, setPersonaTitle] = useState("");
  const [hashReady, setHashReady] = useState(false);
  const bootedRef = useRef(false);

  const stateRef = useRef(state);
  useEffect(() => {
    stateRef.current = state;
  }, [state]);

  const profileRef = useRef(workspace.profile);
  profileRef.current = workspace.profile;

  const onError = useCallback((message: string) => dispatch({ type: "error", message }), []);
  const clearError = useCallback(() => dispatch({ type: "error", message: null }), []);

  const sessions = useSessions({
    dispatch,
    onError,
    getThread: () => stateRef.current.selectedThread,
    getRun: () => stateRef.current.activeRun,
    getProfile: () => profileRef.current,
  });

  const conversation = useConversation({ state, dispatch, sessions, onError });

  const approval = useApprovalPolicy({
    dispatch,
    onError,
    getRun: () => stateRef.current.activeRun,
    getApprovals: () => stateRef.current.approvals,
  });

  useEffect(() => {
    if (bootedRef.current) return;
    bootedRef.current = true;
    bootstrapToken();
    void (async () => {
      try {
        const threads = await conversation.loadThreads();
        await sessions.load();
        await api<{ current?: string; personas?: { id: string; title: string; current?: boolean }[] }>("/api/agent/personas")
          .then((listed) => {
            const current = listed.personas?.find((item) => item.current)
              ?? listed.personas?.find((item) => item.id === listed.current);
            setPersonaTitle(current?.title ?? "");
          })
          .catch(() => undefined);
        await approval.refresh();
        const deepLinked = threadIdFromHash(window.location.hash);
        if (deepLinked && threads.some((thread) => thread.id === deepLinked)) {
          await conversation.selectThread(deepLinked);
        }
        const resumeRun = window.history.state?.activeRun;
        if (typeof resumeRun === "string") {
          await conversation.resume(resumeRun, Number(window.history.state?.runSeq ?? 0));
        }
      } catch (reason) {
        onError(describeError(reason));
      } finally {
        setHashReady(true);
      }
    })();
    return () => conversation.abort();
    // Boot only once: these callbacks are recreated every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const selectRef = useRef(conversation.selectThread);
  useEffect(() => {
    selectRef.current = conversation.selectThread;
  }, [conversation.selectThread]);

  useEffect(() => subscribeToHash((id) => {
    if (id !== stateRef.current.selectedThread) void selectRef.current(id);
  }), []);

  useEffect(() => {
    // Writing before boot read the fragment would erase a deep link.
    if (hashReady) writeThreadHash(state.selectedThread);
  }, [hashReady, state.selectedThread]);

  const refreshSessions = useCallback(() => {
    void sessions.load().catch((reason) => onError(describeError(reason)));
  }, [onError, sessions]);

  const liveSessionId = boundSessionId(sessions.sessionId, sessions.sessions);
  const liveSession = sessions.sessions.find((session) => session.id === liveSessionId) ?? null;
  const copy = openTargetCopy({
    profile: workspace.profile,
    binaryPath: sessions.binaryPath,
    liveSessionId,
    opening: sessions.opening,
    lostName: sessions.lost?.name ?? null,
  });

  return {
    state,
    clearError,
    personaTitle,
    workspace,
    sessions: { ...sessions, refresh: refreshSessions },
    thread: {
      load: conversation.loadThreads,
      select: conversation.selectThread,
      create: conversation.createThread,
      remove: conversation.removeThread,
      rename: conversation.renameThread,
    },
    run: {
      send: conversation.send,
      cancel: conversation.cancelRun,
      resume: conversation.resume,
    },
    approval: {
      view: approval.view,
      busy: approval.busy,
      deciding: approval.deciding,
      decide: approval.decide,
      change: approval.change,
      refresh: approval.refresh,
    },
    live: {
      sessionId: liveSessionId,
      session: liveSession,
      copy,
    },
  };
}
