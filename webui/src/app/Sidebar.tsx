import type { Thread } from "../agent/state";
import type { ListedSession } from "../lib/sessionLabel";
import type { LostSample } from "../components/SessionReconnect";
import type { WorkspaceProfile } from "../lib/inspectorSurface";
import type { OpenTargetCopy } from "../lib/openTargetCopy";
import { PROFILE_LABEL } from "../lib/inspectorSurface";
import { OpenTarget } from "../components/OpenTarget";
import { SessionRail } from "../components/SessionRail";
import { ThreadList } from "../components/ThreadList";

type Props = {
  profile: WorkspaceProfile | null;
  threads: Thread[];
  selectedThread: string | null;
  sessions: ListedSession[];
  sessionId: string;
  lost: LostSample | null;
  binaryPath: string;
  opening: boolean;
  picking: boolean;
  copy: OpenTargetCopy;
  liveSessionId: string;
  onPathChange: (value: string) => void;
  onSelectThread: (id: string) => void;
  onCreateThread: () => void;
  onRemoveThread: (id: string) => void;
  onRenameThread: (id: string, title: string) => void;
  onSelectSession: (id: string) => void;
  onRefreshSessions: () => void;
  onPick: () => void;
  onOpen: () => void;
  onClose?: () => void;
};

export function Sidebar({
  profile,
  threads,
  selectedThread,
  sessions,
  sessionId,
  lost,
  binaryPath,
  opening,
  picking,
  copy,
  liveSessionId,
  onPathChange,
  onSelectThread,
  onCreateThread,
  onRemoveThread,
  onRenameThread,
  onSelectSession,
  onRefreshSessions,
  onPick,
  onOpen,
  onClose,
}: Props) {
  return (
    <aside className="navpane" aria-label="对话与会话">
      <div className="navpane-brand">
        <span className="brand-mark" aria-hidden="true">
          <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
            <path d="M2.5 3.5 7 8l-4.5 4.5" />
            <path d="M8.5 12.5h5" />
          </svg>
        </span>
        <div className="navpane-brand-copy">
          <strong>Headless RE-MCP</strong>
          <small>{profile ? PROFILE_LABEL[profile] : "未选方向"}</small>
        </div>
        {onClose && (
          <button type="button" className="icon-btn navpane-close" aria-label="关闭侧栏" onClick={onClose}>×</button>
        )}
      </div>
      <ThreadList
        threads={threads}
        selectedId={selectedThread}
        sessions={sessions}
        lost={lost}
        onSelect={onSelectThread}
        onRemove={onRemoveThread}
        onRename={onRenameThread}
        onCreate={onCreateThread}
      />
      <SessionRail
        sessions={sessions}
        selectedId={sessionId}
        unlinkLabel={copy.unlinkLabel}
        onSelect={onSelectSession}
        onRefresh={onRefreshSessions}
      />
      <OpenTarget
        formMode={copy.formMode}
        pathLabel={copy.pathLabel}
        pathPlaceholder={copy.pathPlaceholder}
        binaryPath={binaryPath}
        onPathChange={onPathChange}
        picking={picking}
        opening={opening}
        pendingName={copy.pendingName}
        liveSessionId={liveSessionId}
        openHint={copy.hint}
        onPick={onPick}
        onOpen={onOpen}
      />
    </aside>
  );
}
