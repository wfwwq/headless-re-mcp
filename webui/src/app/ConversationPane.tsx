import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import type { AgentState } from "../agent/state";
import type { ApprovalMode, ApprovalView } from "../agent/autonomy";
import type { ListedSession } from "../lib/sessionLabel";
import type { Theme } from "../lib/theme";
import type { LostSample } from "../components/SessionReconnect";
import { approvalSummary } from "../lib/approvalSummary";
import { sessionName, sessionStateLabel } from "../lib/sessionLabel";
import { dormantHint } from "../lib/sessionGone";
import { ApprovalCard } from "../components/ApprovalCard";
import { ApprovalModeControl } from "../components/ApprovalModeControl";
import { ChatMessage, ThinkingMessage } from "../components/ChatMessage";
import { RunProgress } from "../components/RunProgress";
import { SessionReconnect } from "../components/SessionReconnect";
import { ThemeToggle } from "../components/ThemeToggle";

const PAGE = 80;

type Props = {
  state: AgentState;
  personaTitle: string;
  approvalView: ApprovalView;
  approvalBusy: boolean;
  deciding: string | null;
  onApprovalChange: (mode: ApprovalMode) => void;
  onDecide: (toolCallId: string, hash: string, approved: boolean, remember?: "tool" | "effect") => void;
  send: (text: string) => Promise<boolean>;
  cancel: () => Promise<void>;
  session: ListedSession | null;
  lost: LostSample | null;
  opening: boolean;
  onReopen: () => void;
  theme: Theme;
  onToggleTheme: () => void;
  onOpenLanding: () => void;
  onOpenSettings: () => void;
  onOpenMcp: () => void;
  onToggleInspector: () => void;
  onToggleSidebar: () => void;
  showSidebarToggle: boolean;
  showInspectorToggle: boolean;
  onClearError: () => void;
};

export function ConversationPane({
  state,
  personaTitle,
  approvalView,
  approvalBusy,
  deciding,
  onApprovalChange,
  onDecide,
  send,
  cancel,
  session,
  lost,
  opening,
  onReopen,
  theme,
  onToggleTheme,
  onOpenLanding,
  onOpenSettings,
  onOpenMcp,
  onToggleInspector,
  onToggleSidebar,
  showSidebarToggle,
  showInspectorToggle,
  onClearError,
}: Props) {
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [limit, setLimit] = useState(PAGE);
  const bottomRef = useRef<HTMLDivElement | null>(null);
  const selectedThread = (Array.isArray(state.threads) ? state.threads : []).find((thread) => thread.id === state.selectedThread);

  useEffect(() => {
    setLimit(PAGE);
  }, [state.selectedThread]);

  const visibleMessages = state.messages.slice(-limit);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ block: "end" });
  }, [visibleMessages.length, state.streamingText, state.approvals.length, state.error]);

  const submit = async () => {
    const text = draft;
    if (!text.trim() || sending) return;
    setSending(true);
    const ok = await send(text);
    if (ok) setDraft("");
    setSending(false);
  };

  const onComposerKey = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      void submit();
    }
  };

  const empty = visibleMessages.length === 0 && !state.streamingText && !state.activeRun;

  return (
    <section className="conversation" aria-label="对话">
      <header className="chat-head">
        {showSidebarToggle && (
          <button type="button" className="icon-btn menu-btn" aria-label="打开侧栏" onClick={onToggleSidebar}>
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
              <path d="M4 6h16M4 12h16M4 18h16" />
            </svg>
          </button>
        )}
        <div className="chat-head-copy">
          <h1>{selectedThread?.title || "新对话"}</h1>
          <p>
            {personaTitle || "分析助手"}
            {" · "}
            {state.connected ? "已连接" : "本机"}
            {" · "}
            {approvalSummary(approvalView)}
          </p>
        </div>
        {session && (
          <span className={`specimen-tag${session.metadata?.restored ? " dormant" : ""}`}>
            {sessionName(session)}
            <small>{session.metadata?.restored ? "休眠" : sessionStateLabel(session)}</small>
          </span>
        )}
        <div className="chat-head-actions">
          {showInspectorToggle && (
            <button type="button" className="ghost-btn" aria-label="打开调试面板" onClick={onToggleInspector}>面板</button>
          )}
          <button type="button" className="ghost-btn" onClick={onOpenLanding}>方向</button>
          {state.activeRun && (
            <button className="cancel" type="button" onClick={() => void cancel()}>停止</button>
          )}
          <button type="button" className="ghost-btn" onClick={onOpenSettings}>设置</button>
          <button type="button" className="ghost-btn" onClick={onOpenMcp}>MCP</button>
          <ThemeToggle theme={theme} onToggle={onToggleTheme} />
        </div>
      </header>

      <div className="transcript" role="log">
        {empty && (
          <div className="empty">
            <h2>有什么想分析的？</h2>
            <p>在左侧打开或选择会话，然后直接提问。控制台重启后，同一会话还会在。</p>
          </div>
        )}
        {state.messages.length > limit && (
          <div className="transcript-more">
            <button type="button" onClick={() => setLimit((current) => current + PAGE)}>
              加载更早的 {Math.min(PAGE, state.messages.length - limit)} 条
            </button>
            <span>共 {state.messages.length} 条，当前显示最近 {limit} 条</span>
          </div>
        )}
        {visibleMessages.map((message) => (
          <ChatMessage key={message.id} role={message.role} content={message.content} />
        ))}
        {state.activeRun && <ThinkingMessage text={state.streamingReasoning} />}
        {state.streamingText && (
          <ChatMessage role="assistant" content={state.streamingText} streaming={Boolean(state.activeRun)} />
        )}
        {state.approvals.map((approval) => (
          <ApprovalCard
            key={approval.tool_call_id}
            approval={approval}
            busy={deciding === approval.tool_call_id}
            onDecision={(approved, remember) => onDecide(approval.tool_call_id, approval.args_sha256, approved, remember)}
          />
        ))}
        {session?.metadata?.restored && !lost && <div className="dormant-banner">{dormantHint()}</div>}
        {lost && !session && <SessionReconnect lost={lost} busy={opening} onReopen={onReopen} />}
        {state.error && !(lost && !session) && (
          <div className="error" role="alert">
            <span>{state.error}</span>
            <button type="button" className="error-dismiss" onClick={onClearError}>知道了</button>
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      <div className="composer-dock">
        {(state.activeRun || state.events.length > 0) && <RunProgress events={state.events} rounds={1} />}
        <div className="composer-row">
          <form className="composer" onSubmit={(event) => { event.preventDefault(); void submit(); }}>
            <textarea
              aria-label="消息"
              value={draft}
              onChange={(event) => setDraft(event.target.value)}
              onKeyDown={onComposerKey}
              placeholder="询问这个样本，或让助手执行下一步。Enter 发送，Shift+Enter 换行"
              rows={3}
            />
            {state.activeRun
              ? <button type="button" className="composer-stop" onClick={() => void cancel()}>停止</button>
              : <button type="submit" disabled={!draft.trim() || sending}>{sending ? "发送中…" : "发送"}</button>}
          </form>
          <ApprovalModeControl
            state={approvalView.state}
            grants={approvalView.grants}
            busy={approvalBusy}
            onChange={onApprovalChange}
          />
        </div>
      </div>
    </section>
  );
}
