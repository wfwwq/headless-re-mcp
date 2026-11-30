const PATTERN = /^#\/thread\/([A-Za-z0-9_-]+)$/;

export function threadIdFromHash(hash: string): string | null {
  return PATTERN.exec(hash)?.[1] ?? null;
}

export function threadHash(threadId: string | null): string {
  return threadId ? `#/thread/${threadId}` : "#/";
}

export function writeThreadHash(threadId: string | null): void {
  const next = threadHash(threadId);
  if (window.location.hash === next) return;
  window.history.replaceState({ ...(window.history.state ?? {}), threadHash: next }, "", next);
}

export function subscribeToHash(onChange: (threadId: string) => void): () => void {
  const handler = () => {
    const id = threadIdFromHash(window.location.hash);
    if (id) onChange(id);
  };
  window.addEventListener("hashchange", handler);
  return () => window.removeEventListener("hashchange", handler);
}
