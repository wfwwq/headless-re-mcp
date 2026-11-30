import { useEffect, useState } from "react";

export function useMediaQuery(query: string): boolean {
  const read = () => (typeof window === "undefined" ? true : window.matchMedia?.(query).matches ?? true);
  const [matches, setMatches] = useState<boolean>(read);

  useEffect(() => {
    const list = window.matchMedia?.(query);
    if (!list) return;
    const onChange = (event: MediaQueryListEvent) => setMatches(event.matches);
    setMatches(list.matches);
    list.addEventListener("change", onChange);
    return () => list.removeEventListener("change", onChange);
  }, [query]);

  return matches;
}
