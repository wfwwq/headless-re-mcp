import { renderHook } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock } from "vitest";
import { api, streamEvents } from "../api/client";
import { ApiError } from "../api/errors";
import { initialState, type AgentState } from "../agent/state";
import { useConversation } from "./useConversation";

vi.mock("../api/client", () => ({ api: vi.fn(), streamEvents: vi.fn() }));

const apiMock = api as unknown as Mock;
const streamMock = streamEvents as unknown as Mock;

function sessionsStub(overrides: Record<string, unknown> = {}) {
  return {
    sessions: [],
    sessionId: "",
    lost: null,
    load: vi.fn(async () => []),
    adopt: vi.fn(),
    markLost: vi.fn(async () => undefined),
    forgetLost: vi.fn(),
    change: vi.fn(async () => true),
    ...overrides,
  };
}

function setup(state: Partial<AgentState> = {}, sessions = sessionsStub()) {
  const dispatch = vi.fn();
  const onError = vi.fn();
  const merged = { ...initialState, ...state };
  const { result } = renderHook(() => useConversation({ state: merged, dispatch, sessions: sessions as never, onError }));
  return { result, dispatch, onError, sessions };
}

describe("useConversation", () => {
  beforeEach(() => {
    apiMock.mockReset();
    streamMock.mockReset();
    streamMock.mockResolvedValue(undefined);
  });

  it("reports a rejected run and keeps the text", async () => {
    apiMock.mockRejectedValueOnce(new ApiError("连不上本机服务，控制台可能已经退出。", { retryable: true }));
    const { result, dispatch, onError } = setup({ selectedThread: "t1" });
    const ok = await result.current.send("  hello  ");
    expect(ok).toBe(false);
    expect(onError).toHaveBeenCalledWith("连不上本机服务，控制台可能已经退出。");
    expect(dispatch.mock.calls.some(([action]) => action.type === "run")).toBe(false);
  });

  it("starts the run only after the backend accepted it", async () => {
    apiMock.mockImplementation(async (path: string) => {
      if (path === "/api/agent/runs") return { run_id: "r1" };
      return { thread: { id: "t1", title: "t", session_id: null, created_at: "", updated_at: "" }, messages: [] };
    });
    const { result, dispatch } = setup({ selectedThread: "t1" });
    const ok = await result.current.send("hello");
    expect(ok).toBe(true);
    expect(dispatch).toHaveBeenCalledWith({ type: "run", runId: "r1", userMessage: "hello" });
  });

  it("creates a thread when none is selected", async () => {
    apiMock.mockImplementation(async (path: string, init?: RequestInit) => {
      if (path === "/api/agent/threads" && init?.method === "POST") {
        return { thread: { id: "new", title: "hello", session_id: null, created_at: "", updated_at: "" } };
      }
      if (path === "/api/agent/runs") return { run_id: "r2" };
      if (path === "/api/agent/threads") return { threads: [] };
      return { thread: { id: "new", title: "hello", session_id: null, created_at: "", updated_at: "" }, messages: [] };
    });
    const { result, dispatch } = setup({});
    const ok = await result.current.send("hello");
    expect(ok).toBe(true);
    expect(dispatch).toHaveBeenCalledWith({ type: "select", threadId: "new", messages: [] });
  });

  it("adopts the bound session and marks it lost when the process is gone", async () => {
    apiMock.mockResolvedValueOnce({
      thread: { id: "t1", title: "t", session_id: "gone", created_at: "", updated_at: "" },
      messages: [],
      events: [],
    });
    const sessions = sessionsStub({ load: vi.fn(async () => []) });
    const { result, dispatch } = setup({ selectedThread: "t0" }, sessions);
    await result.current.selectThread("t1");
    expect(dispatch).toHaveBeenCalledWith({ type: "select", threadId: "t1", messages: [], events: [] });
    expect(sessions.adopt).toHaveBeenCalledWith("gone");
    expect(sessions.markLost).toHaveBeenCalledWith("gone", "t1");
  });

  it("adopts a live bound session without marking it lost", async () => {
    apiMock.mockResolvedValueOnce({
      thread: { id: "t1", title: "t", session_id: "live-1", created_at: "", updated_at: "" },
      messages: [],
      events: [],
    });
    const sessions = sessionsStub({ sessions: [{ id: "live-1" }], load: vi.fn(async () => [{ id: "live-1" }]) });
    const { result } = setup({}, sessions);
    await result.current.selectThread("t1");
    expect(sessions.adopt).toHaveBeenCalledWith("live-1");
    expect(sessions.markLost).not.toHaveBeenCalled();
  });
});
