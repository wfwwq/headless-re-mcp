import { useState } from "react";
import type { Thread } from "../agent/state";
import type { LostSample } from "./SessionReconnect";
import { threadBadge } from "../lib/threadBadge";
import type { ListedSession } from "../lib/sessionLabel";

type Props = {
  threads: Thread[];
  selectedId: string | null;
  sessions: ListedSession[];
  lost: LostSample | null;
  onSelect: (id: string) => void;
  onRemove: (id: string) => void;
  onRename: (id: string, title: string) => void;
  onCreate: () => void;
};

export function ThreadList({ threads, selectedId, sessions, lost, onSelect, onRemove, onRename, onCreate }: Props) {
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<{ id: string; title: string } | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);

  const terms = query.trim().toLowerCase();
  const shown = terms ? threads.filter((thread) => thread.title.toLowerCase().includes(terms)) : threads;

  const commit = () => {
    if (editing && editing.title.trim() && editing.title !== threads.find((t) => t.id === editing.id)?.title) {
      onRename(editing.id, editing.title);
    }
    setEditing(null);
  };

  return (
    <section className="thread-panel">
      <div className="rail-heading">
        <span>对话 <em>{threads.length}</em></span>
        <button type="button" className="new-thread" onClick={onCreate}>新对话</button>
      </div>
      {threads.length > 6 && (
        <input
          className="rail-search"
          type="search"
          value={query}
          aria-label="搜索对话"
          placeholder="搜索对话"
          onChange={(event) => setQuery(event.target.value)}
        />
      )}
      {threads.length === 0 ? (
        <p className="rail-empty">还没有对话。发送第一条消息会自动创建。</p>
      ) : shown.length === 0 ? (
        <p className="rail-empty">没有匹配「{query.trim()}」的对话。</p>
      ) : (
        <nav>
          {shown.map((thread) => {
            const isEditing = editing?.id === thread.id;
            const isConfirming = confirming === thread.id;
            return (
              <div className={thread.id === selectedId ? "thread-row active" : "thread-row"} key={thread.id}>
                {isEditing ? (
                  <input
                    className="thread-edit"
                    autoFocus
                    value={editing.title}
                    aria-label="对话标题"
                    onChange={(event) => setEditing({ id: thread.id, title: event.target.value })}
                    onBlur={commit}
                    onKeyDown={(event) => {
                      if (event.key === "Enter") { event.preventDefault(); commit(); }
                      if (event.key === "Escape") { event.preventDefault(); setEditing(null); }
                    }}
                  />
                ) : (
                  <button
                    className="thread"
                    type="button"
                    onClick={() => onSelect(thread.id)}
                    onDoubleClick={() => setEditing({ id: thread.id, title: thread.title })}
                    title="双击重命名"
                  >
                    <span>{thread.title}</span>
                    <small>{threadBadge(thread, sessions, lost)}</small>
                  </button>
                )}
                {isConfirming ? (
                  <span className="thread-confirm">
                    <button type="button" className="danger" onClick={() => { setConfirming(null); onRemove(thread.id); }}>删除</button>
                    <button type="button" onClick={() => setConfirming(null)}>取消</button>
                  </span>
                ) : (
                  !isEditing && (
                    <span className="thread-tools">
                      <button type="button" className="thread-rename" aria-label={`重命名 ${thread.title}`} onClick={() => setEditing({ id: thread.id, title: thread.title })}>重命名</button>
                      <button type="button" className="thread-delete" aria-label={`删除 ${thread.title}`} onClick={() => setConfirming(thread.id)}>×</button>
                    </span>
                  )
                )}
              </div>
            );
          })}
        </nav>
      )}
    </section>
  );
}
