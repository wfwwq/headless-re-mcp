import { useEffect, useRef } from "react";

type Options = { enabled?: boolean; immediate?: boolean };

/**
 * Runs an async task on an interval, pausing while the tab is hidden and
 * backing off when it fails. Panels poll every second or two, so without this
 * a hidden tab keeps hammering the local service and a dying backend gets a
 * request every tick forever.
 */
export function usePolling(task: () => Promise<unknown>, intervalMs: number, options: Options = {}): void {
  const { enabled = true, immediate = true } = options;
  const taskRef = useRef(task);

  useEffect(() => {
    taskRef.current = task;
  }, [task]);

  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    let timer = 0;
    let delay = intervalMs;

    const schedule = (wait: number) => {
      if (cancelled) return;
      timer = window.setTimeout(() => void run(), wait);
    };

    const run = async () => {
      if (cancelled) return;
      if (typeof document !== "undefined" && document.hidden) {
        schedule(intervalMs);
        return;
      }
      try {
        await taskRef.current();
        delay = intervalMs;
      } catch {
        delay = Math.min(Math.max(delay * 2, intervalMs), 30_000);
      }
      schedule(delay);
    };

    const onVisibility = () => {
      if (typeof document !== "undefined" && document.hidden) return;
      window.clearTimeout(timer);
      delay = intervalMs;
      void run();
    };

    if (immediate) void run();
    else schedule(intervalMs);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [enabled, immediate, intervalMs]);
}
