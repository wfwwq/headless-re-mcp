import { useCallback, useRef, useState } from "react";
import type { Dispatch } from "react";
import { api } from "../api/client";
import { describeError } from "../api/errors";
import type { AgentAction } from "../agent/state";
import { usePolling } from "./usePolling";
import { createTargetForProfile, type WorkspaceProfile } from "../lib/inspectorSurface";
import { asFileName, readSession, type ListedSession } from "../lib/sessionLabel";
import { recallSample, rememberSample } from "../lib/sampleMemory";
import type { LostSample } from "../components/SessionReconnect";

type Session = ListedSession;
type SessionsResponse = { data?: { sessions?: Session[] } };
type SessionCreateResponse = { ok?: boolean; data?: { session?: Session }; error?: { message?: string } };
type PickFileResponse = {
  ok?: boolean;
  data?: { path?: string | null; cancelled?: boolean; available?: boolean; busy?: boolean; error?: string | null };
};
type LastKnownResponse = { ok?: boolean; data?: { live?: boolean; binary?: string } };
type UncleanResponse = { ok?: boolean; data?: { sessions?: { id?: string; binary?: string }[] } };

type Params = {
  dispatch: Dispatch<AgentAction>;
  onError: (message: string) => void;
  getThread: () => string | null;
  getRun: () => string | null;
  getProfile: () => WorkspaceProfile | null;
};

/**
 * Everything around the native session: listing, binding to a conversation,
 * recovering a lost one, and opening/picking a new target. The conversation
 * side only reads this; it never reaches into the API for sessions itself.
 */
export function useSessions({ dispatch, onError, getThread, getRun, getProfile }: Params) {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [sessionId, setSessionId] = useState("");
  const [binaryPath, setBinaryPath] = useState("");
  const [opening, setOpening] = useState(false);
  const [picking, setPicking] = useState(false);
  const [lost, setLost] = useState<LostSample | null>(null);

  const sessionsRef = useRef(sessions);
  const lostRef = useRef<LostSample | null>(null);
  const sessionIdRef = useRef(sessionId);
  const openingRef = useRef(false);

  const load = useCallback(async (): Promise<Session[]> => {
    const result = await api<SessionsResponse>("/api/sessions");
    const listed = (result.data?.sessions ?? []).map(readSession).filter((item): item is Session => item !== null);
    sessionsRef.current = listed;
    setSessions(listed);
    return listed;
  }, []);

  const bind = useCallback(async (threadId: string, next: string, refresh = true) => {
    await api(`/api/agent/threads/${encodeURIComponent(threadId)}`, {
      method: "PATCH",
      body: JSON.stringify({ session_id: next || null }),
    });
    if (refresh) {
      const threads = await api<{ threads: never[] }>("/api/agent/threads");
      dispatch({ type: "threads", threads: Array.isArray(threads.threads) ? threads.threads : [] });
    }
  }, [dispatch]);

  const markLost = useCallback(async (id: string, threadId: string | null) => {
    if (!id || lostRef.current?.sessionId === id) return;
    const listed = sessionsRef.current.find((session) => session.id === id);
    const recalled = recallSample(threadId, id);
    let path = listed?.binary || listed?.locator || recalled?.path || "";
    if (!path) {
      try {
        const known = await api<LastKnownResponse>(`/api/sessions/${encodeURIComponent(id)}/last-known`);
        if (known.ok) path = known.data?.binary || "";
      } catch { /* process came back without this id */ }
    }
    if (!path) {
      try {
        const unclean = await api<UncleanResponse>("/api/sessions/unclean?limit=20");
        path = (unclean.data?.sessions ?? []).find((row) => row.id === id)?.binary || "";
      } catch { /* optional */ }
    }
    const next: LostSample = { sessionId: id, path, name: asFileName(path) || recalled?.name || "sample" };
    lostRef.current = next;
    setLost(next);
    if (path) setBinaryPath(path);
    sessionsRef.current = sessionsRef.current.filter((session) => session.id !== id);
    setSessions(sessionsRef.current);
    if (path) rememberSample({ threadId, sessionId: id, path });
  }, []);

  const adopt = useCallback((next: string) => {
    lostRef.current = null;
    setLost(null);
    sessionIdRef.current = next;
    setSessionId(next);
  }, []);

  const forgetLost = useCallback(() => {
    lostRef.current = null;
    setLost(null);
  }, []);

  const change = useCallback(async (next: string) => {
    if (getRun()) {
      onError("本轮还在运行，先停止再切换会话。");
      return false;
    }
    const previous = sessionIdRef.current;
    lostRef.current = null;
    setLost(null);
    sessionIdRef.current = next;
    setSessionId(next);
    const threadId = getThread();
    if (!threadId) return true;
    try {
      await bind(threadId, next);
      return true;
    } catch (reason) {
      sessionIdRef.current = previous;
      setSessionId(previous);
      onError(describeError(reason));
      return false;
    }
  }, [bind, getRun, getThread, onError]);

  const noteMissing = useCallback((id: string) => {
    if (!id || lostRef.current?.sessionId === id) return;
    void markLost(id, getThread());
  }, [getThread, markLost]);

  const noteClosed = useCallback((id: string) => {
    if (!id) return;
    lostRef.current = null;
    setLost(null);
    sessionIdRef.current = sessionIdRef.current === id ? "" : sessionIdRef.current;
    setSessionId((current) => (current === id ? "" : current));
    const threadId = getThread();
    if (threadId) void bind(threadId, "", true).catch((reason) => onError(describeError(reason)));
    void load().catch((reason) => onError(describeError(reason)));
  }, [bind, getThread, load, onError]);

  const openPath = useCallback(async (path: string) => {
    const binary = path.trim();
    if (!binary || openingRef.current) return false;
    openingRef.current = true;
    setOpening(true);
    try {
      const target = createTargetForProfile(getProfile(), binary);
      const body: Record<string, unknown> = { binary };
      if (target !== "pe") body.target = target;
      const result = await api<SessionCreateResponse>("/api/sessions", { method: "POST", body: JSON.stringify(body) });
      const created = readSession(result.data?.session);
      if (!result.ok || !created?.id) throw new Error(result.error?.message ?? "打开会话失败");
      const listed = await load();
      if (!listed.some((item) => item.id === created.id)) {
        sessionsRef.current = [created, ...listed];
        setSessions(sessionsRef.current);
      }
      lostRef.current = null;
      setLost(null);
      sessionIdRef.current = created.id;
      setSessionId(created.id);
      rememberSample({ threadId: getThread(), sessionId: created.id, path: created.binary || created.locator || binary });
      const threadId = getThread();
      if (threadId) await bind(threadId, created.id);
      setBinaryPath("");
      return true;
    } catch (reason) {
      onError(describeError(reason));
      return false;
    } finally {
      openingRef.current = false;
      setOpening(false);
    }
  }, [bind, getProfile, getThread, load, onError]);

  const pick = useCallback(async () => {
    if (picking || openingRef.current) return;
    setPicking(true);
    try {
      const result = await api<PickFileResponse>("/api/ui/pick-file", { method: "POST", body: "{}" });
      const picked = result.data;
      if (picked?.path) {
        setBinaryPath(picked.path);
        await openPath(picked.path);
        return;
      }
      if (picked?.busy) {
        onError("文件对话框还在打开，先关掉再选。");
        return;
      }
      if (picked?.error) {
        onError(`无法打开系统文件框：${picked.error}`);
        return;
      }
      if (picked?.available === false) onError("本机没有系统文件对话框，请粘贴路径。");
    } catch (reason) {
      onError(describeError(reason));
    } finally {
      setPicking(false);
    }
  }, [onError, openPath, picking]);

  const reopen = useCallback(() => {
    const path = lost?.path || binaryPath.trim();
    if (!path) return;
    void openPath(path);
  }, [binaryPath, lost, openPath]);

  const lastMarkRef = useRef<string | null>(null);
  const tick = useCallback(async () => {
    const response = await fetch("/healthz");
    if (!response.ok) return;
    const body = (await response.json()) as { started_at?: string };
    const mark = String(body.started_at || "");
    if (!mark) return;
    if (!lastMarkRef.current) {
      lastMarkRef.current = mark;
      return;
    }
    if (lastMarkRef.current === mark) {
      await load();
      return;
    }
    lastMarkRef.current = mark;
    const listed = await load();
    const current = sessionIdRef.current;
    if (current && !listed.some((session) => session.id === current)) {
      void markLost(current, getThread());
      return;
    }
    if (lostRef.current && current && listed.some((session) => session.id === current)) forgetLost();
  }, [forgetLost, getThread, load, markLost]);

  usePolling(tick, 4000);

  return {
    sessions,
    sessionId,
    binaryPath,
    setBinaryPath,
    opening,
    picking,
    lost,
    load,
    bind,
    change,
    markLost,
    adopt,
    noteMissing,
    noteClosed,
    openPath,
    pick,
    reopen,
    forgetLost,
  };
}
