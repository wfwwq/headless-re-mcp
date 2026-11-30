import { useCallback, useState } from "react";
import type { WorkspaceProfile } from "../lib/inspectorSurface";

const KEY = "headless_ws_profile";

function readProfile(): WorkspaceProfile | null {
  if (typeof window === "undefined") return null;
  return (window.localStorage.getItem(KEY) as WorkspaceProfile | null) ?? null;
}

export function useWorkspaceProfile() {
  const [profile, setProfile] = useState<WorkspaceProfile | null>(readProfile);
  const [landingOpen, setLandingOpen] = useState(() => readProfile() === null);

  const choose = useCallback((next: WorkspaceProfile) => {
    try {
      window.localStorage.setItem(KEY, next);
    } catch {
      /* the choice still applies for this visit */
    }
    setProfile(next);
    setLandingOpen(false);
  }, []);

  const open = useCallback(() => setLandingOpen(true), []);

  return { profile, landingOpen, choose, open };
}
