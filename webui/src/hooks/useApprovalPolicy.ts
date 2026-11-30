import { useCallback, useEffect, useRef, useState } from "react";
import type { Dispatch } from "react";
import { api } from "../api/client";
import { describeError } from "../api/errors";
import { readApproval, type ApprovalMode, type ApprovalView, type AutonomyResponse } from "../agent/autonomy";
import type { AgentAction, Approval } from "../agent/state";

const EMPTY: ApprovalView = { state: "request", grants: { tools: 0, effects: [], unattended: false } };

type Params = {
  dispatch: Dispatch<AgentAction>;
  onError: (message: string) => void;
  getRun: () => string | null;
  getApprovals: () => Approval[];
};

/**
 * The approval policy and the pending requests it governs. Changing a mode
 * rewrites the whole policy on the backend, so the UI reads the full response
 * back instead of assuming the two switches describe it.
 */
export function useApprovalPolicy({ dispatch, onError, getRun, getApprovals }: Params) {
  const [view, setView] = useState<ApprovalView>(EMPTY);
  const [busy, setBusy] = useState(false);
  const [deciding, setDeciding] = useState<string | null>(null);
  const viewRef = useRef(view);
  const decidingRef = useRef<string | null>(null);

  useEffect(() => {
    viewRef.current = view;
  }, [view]);

  const apply = useCallback((response: AutonomyResponse) => {
    const next = readApproval(response);
    viewRef.current = next;
    setView(next);
    return next;
  }, []);

  const refresh = useCallback(async () => {
    try {
      apply(await api<AutonomyResponse>("/api/agent/autonomy"));
    } catch (reason) {
      onError(describeError(reason));
    }
  }, [apply, onError]);

  const decide = useCallback(async (toolCallId: string, argsHash: string, approved: boolean, remember?: "tool" | "effect") => {
    const runId = getRun();
    if (!runId || decidingRef.current === toolCallId) return;
    decidingRef.current = toolCallId;
    setDeciding(toolCallId);
    try {
      const result = await api<AutonomyResponse>(
        `/api/agent/runs/${encodeURIComponent(runId)}/tool-calls/${encodeURIComponent(toolCallId)}/${approved ? "approve" : "reject"}`,
        { method: "POST", body: JSON.stringify({ args_sha256: argsHash, remember }) },
      );
      if (result.policy) apply(result);
      dispatch({ type: "approval_done", toolCallId });
    } catch (reason) {
      onError(describeError(reason));
    } finally {
      decidingRef.current = null;
      setDeciding(null);
    }
  }, [apply, dispatch, getRun, onError]);

  const change = useCallback(async (mode: ApprovalMode) => {
    if (busy) return;
    if (viewRef.current.state === mode) return;
    const previous = viewRef.current;
    const optimistic = { ...previous, state: mode };
    viewRef.current = optimistic;
    setView(optimistic);
    setBusy(true);
    try {
      const listed = await api<AutonomyResponse>("/api/agent/autonomy", { method: "PUT", body: JSON.stringify({ mode }) });
      apply(listed);
      if (mode === "full_access" && getRun()) {
        for (const item of [...getApprovals()]) {
          await decide(item.tool_call_id, item.args_sha256, true);
        }
      }
    } catch (reason) {
      viewRef.current = previous;
      setView(previous);
      onError(describeError(reason));
    } finally {
      setBusy(false);
    }
  }, [apply, busy, decide, getApprovals, getRun, onError]);

  return { view, busy, deciding, refresh, decide, change };
}
