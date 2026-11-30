import { useState } from "react";
import { Drawer } from "../components/Dialog";
import { Inspector } from "../components/Inspector";
import { McpExportModal } from "../components/McpExportModal";
import { SettingsModal } from "../components/SettingsModal";
import { WorkspaceLanding } from "../components/WorkspaceLanding";
import { useMediaQuery } from "../hooks/useMediaQuery";
import { useTheme } from "../lib/theme";
import { ConversationPane } from "./ConversationPane";
import { Sidebar } from "./Sidebar";
import { useWorkbench } from "./useWorkbench";

export function App() {
  const wb = useWorkbench();
  const { theme, toggle } = useTheme();
  const wide = useMediaQuery("(min-width: 1240px)");
  const medium = useMediaQuery("(min-width: 900px)");
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [mcpOpen, setMcpOpen] = useState(false);

  if (wb.workspace.landingOpen) {
    return <WorkspaceLanding onChoose={wb.workspace.choose} />;
  }

  const sidebar = (onClose?: () => void) => (
    <Sidebar
      profile={wb.workspace.profile}
      threads={wb.state.threads}
      selectedThread={wb.state.selectedThread}
      sessions={wb.sessions.sessions}
      sessionId={wb.sessions.sessionId}
      lost={wb.sessions.lost}
      binaryPath={wb.sessions.binaryPath}
      opening={wb.sessions.opening}
      picking={wb.sessions.picking}
      copy={wb.live.copy}
      liveSessionId={wb.live.sessionId}
      onPathChange={wb.sessions.setBinaryPath}
      onSelectThread={(id) => void wb.thread.select(id)}
      onCreateThread={() => void wb.thread.create()}
      onRemoveThread={(id) => void wb.thread.remove(id)}
      onRenameThread={(id, title) => void wb.thread.rename(id, title)}
      onSelectSession={(id) => void wb.sessions.change(id)}
      onRefreshSessions={() => void wb.sessions.load().catch(() => undefined)}
      onPick={() => void wb.sessions.pick()}
      onOpen={() => void wb.sessions.openPath(wb.sessions.binaryPath)}
      onClose={onClose}
    />
  );

  const inspector = (onClose?: () => void) => (
    <Inspector
      events={wb.state.events}
      sessionId={wb.live.sessionId}
      profile={wb.workspace.profile}
      sessionTarget={wb.live.session?.target}
      sessionState={wb.live.session?.state}
      locator={wb.live.session?.locator || wb.live.session?.binary}
      sessionRestored={Boolean(wb.live.session?.metadata?.restored)}
      disconnected={wb.sessions.lost && !wb.live.sessionId ? wb.sessions.lost : null}
      onSessionMissing={wb.sessions.noteMissing}
      onSessionClosed={wb.sessions.noteClosed}
      onReopen={wb.sessions.reopen}
      onClose={onClose}
    />
  );

  return (
    <div className="agent">
      {medium && sidebar()}
      {!medium && sidebarOpen && (
        <Drawer side="left" label="对话与会话" onClose={() => setSidebarOpen(false)}>
          {sidebar(() => setSidebarOpen(false))}
        </Drawer>
      )}

      <ConversationPane
        state={wb.state}
        personaTitle={wb.personaTitle}
        approvalView={wb.approval.view}
        approvalBusy={wb.approval.busy}
        deciding={wb.approval.deciding}
        onApprovalChange={(mode) => void wb.approval.change(mode)}
        onDecide={(id, hash, approved, remember) => void wb.approval.decide(id, hash, approved, remember)}
        send={wb.run.send}
        cancel={wb.run.cancel}
        session={wb.live.session}
        lost={wb.sessions.lost}
        opening={wb.sessions.opening}
        onReopen={wb.sessions.reopen}
        theme={theme}
        onToggleTheme={toggle}
        onOpenLanding={wb.workspace.open}
        onOpenSettings={() => setSettingsOpen(true)}
        onOpenMcp={() => setMcpOpen(true)}
        onToggleInspector={() => setInspectorOpen(true)}
        onToggleSidebar={() => setSidebarOpen(true)}
        showSidebarToggle={!medium}
        showInspectorToggle={!wide}
        onClearError={wb.clearError}
      />

      {wide && inspector()}
      {!wide && inspectorOpen && (
        <Drawer side="right" label="调试面板" onClose={() => setInspectorOpen(false)}>
          {inspector(() => setInspectorOpen(false))}
        </Drawer>
      )}

      {settingsOpen && (
        <SettingsModal
          approvalState={wb.approval.view.state}
          approvalGrants={wb.approval.view.grants}
          approvalBusy={wb.approval.busy}
          onApprovalModeChange={(mode) => void wb.approval.change(mode)}
          onClose={() => setSettingsOpen(false)}
        />
      )}
      {mcpOpen && <McpExportModal onClose={() => setMcpOpen(false)} />}
    </div>
  );
}
