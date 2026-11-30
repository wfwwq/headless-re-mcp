import { renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { usePolling } from "./usePolling";

describe("usePolling", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("runs immediately and then on the interval", async () => {
    const task = vi.fn().mockResolvedValue(undefined);
    renderHook(() => usePolling(task, 1000));
    await vi.advanceTimersByTimeAsync(0);
    expect(task).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1000);
    expect(task).toHaveBeenCalledTimes(2);
  });

  it("backs off after a failure instead of retrying every tick", async () => {
    const task = vi.fn().mockRejectedValueOnce(new Error("boom")).mockResolvedValue(undefined);
    renderHook(() => usePolling(task, 1000));
    await vi.advanceTimersByTimeAsync(0);
    expect(task).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1500);
    expect(task).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(500);
    expect(task).toHaveBeenCalledTimes(2);
  });

  it("skips ticks while the tab is hidden", async () => {
    const original = Object.getOwnPropertyDescriptor(Document.prototype, "hidden");
    Object.defineProperty(document, "hidden", { configurable: true, get: () => true });
    const task = vi.fn().mockResolvedValue(undefined);
    renderHook(() => usePolling(task, 1000));
    await vi.advanceTimersByTimeAsync(3000);
    expect(task).not.toHaveBeenCalled();
    if (original) Object.defineProperty(Document.prototype, "hidden", original);
    else delete (document as unknown as Record<string, unknown>).hidden;
  });

  it("stops when disabled", async () => {
    const task = vi.fn().mockResolvedValue(undefined);
    renderHook(() => usePolling(task, 1000, { enabled: false }));
    await vi.advanceTimersByTimeAsync(3000);
    expect(task).not.toHaveBeenCalled();
  });
});
