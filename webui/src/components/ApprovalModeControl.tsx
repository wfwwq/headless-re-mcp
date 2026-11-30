import { useEffect, useId, useRef, useState } from "react";
import type { ApprovalGrants, ApprovalMode, ApprovalState } from "../agent/autonomy";

type Props = {
  state: ApprovalState;
  grants: ApprovalGrants;
  busy?: boolean;
  onChange: (mode: ApprovalMode) => void;
};

function HandIcon() {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
      <path d="M8 11.2V6.4a1.4 1.4 0 0 1 2.8 0V11" />
      <path d="M10.8 10.6V5.6a1.4 1.4 0 1 1 2.8 0V11" />
      <path d="M13.6 10.8V7.6a1.4 1.4 0 1 1 2.8 0V12" />
      <path d="M7.8 11.2c-1.4-.9-3.1.1-3.1 1.8 0 1.2.4 2.3 1.4 3.6C7.6 18.4 9.4 20 12 20c3.3 0 5.8-2.1 5.8-5.1v-3" />
    </svg>
  );
}

function ShieldIcon() {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 3.2 19 6.6v5.1c0 4.3-2.8 7.4-7 8.6-4.2-1.2-7-4.3-7-8.6V6.6L12 3.2z" />
      <path d="M12 8.2v4.6" />
      <circle cx="12" cy="15.6" r="0.85" fill="currentColor" stroke="none" />
    </svg>
  );
}

function SlidersIcon() {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
      <path d="M4 7h7" /><path d="M15 7h5" /><circle cx="13" cy="7" r="2" />
      <path d="M4 17h5" /><path d="M13 17h7" /><circle cx="11" cy="17" r="2" />
    </svg>
  );
}

function CheckIcon() {
  return (
    <svg className="approval-mode-check" viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M5 12.6 10 17.4 19 7" />
    </svg>
  );
}

const EFFECT_LABEL: Record<string, string> = {
  state_change: "状态变更",
  file_write: "写文件",
  network: "出网",
};

function grantSummary(grants: ApprovalGrants): string {
  const parts: string[] = [];
  if (grants.tools > 0) parts.push(`${grants.tools} 个写工具`);
  const effects = grants.effects.map((effect) => EFFECT_LABEL[effect] ?? effect).filter(Boolean);
  if (effects.length > 0) parts.push(effects.join("、"));
  return parts.join(" · ");
}

export function ApprovalModeOptions({
  state,
  grants,
  busy = false,
  onSelect,
}: {
  state: ApprovalState;
  grants: ApprovalGrants;
  busy?: boolean;
  onSelect: (mode: ApprovalMode) => void;
}) {
  const summary = grantSummary(grants);
  const options: { id: ApprovalMode; title: string; detail: string; icon: typeof HandIcon }[] = [
    {
      id: "request",
      title: "请求批准",
      detail: state === "custom"
        ? `当前有自定义放行（${summary}）。选它会清空这些放行，之后每次写操作都询问`
        : "写文件、改调试状态或访问外网时始终询问",
      icon: HandIcon,
    },
    {
      id: "full_access",
      title: "完全访问权限",
      detail: "写操作与外网访问不再询问，可直接改本机会话里的文件与状态",
      icon: ShieldIcon,
    },
  ];

  return (
    <div className="approval-mode-options" role="listbox" aria-label="批准模式">
      {options.map((option) => {
        const selected = state === option.id;
        const Icon = option.icon;
        return (
          <button
            key={option.id}
            type="button"
            role="option"
            aria-selected={selected}
            disabled={busy}
            className={`approval-mode-option${option.id === "full_access" ? " is-full" : ""}${selected ? " is-selected" : ""}`}
            onClick={() => onSelect(option.id)}
          >
            <span className="approval-mode-icon"><Icon /></span>
            <span className="approval-mode-copy">
              <b>{option.title}</b>
              <small>{option.detail}</small>
            </span>
            {selected ? <CheckIcon /> : <span className="approval-mode-check-slot" />}
          </button>
        );
      })}
    </div>
  );
}

export function ApprovalModeControl({ state, grants, busy = false, onChange }: Props) {
  const [open, setOpen] = useState(false);
  const [help, setHelp] = useState(false);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const menuId = useId();
  const full = state === "full_access";
  const custom = state === "custom";
  const Icon = full ? ShieldIcon : custom ? SlidersIcon : HandIcon;
  const label = full ? "完全访问" : custom ? "自定义放行" : "请求批准";
  const summary = grantSummary(grants);

  useEffect(() => {
    if (!open) return;
    const onPointer = (event: MouseEvent) => {
      if (!rootRef.current?.contains(event.target as Node)) setOpen(false);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onPointer);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onPointer);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  return (
    <div className="approval-mode" ref={rootRef}>
      <button
        type="button"
        className={`approval-mode-pill${full ? " is-full" : ""}${custom ? " is-custom" : ""}`}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={menuId}
        title={custom ? `自定义放行：${summary}` : undefined}
        disabled={busy}
        onClick={() => setOpen((value) => !value)}
      >
        <Icon />
        <span>{label}</span>
      </button>
      {open && (
        <div className="approval-mode-menu" id={menuId} role="dialog" aria-label="应如何批准 Agent 操作？">
          <header>
            <span>应如何批准 Agent 操作？</span>
            <button type="button" className="approval-mode-more" onClick={() => setHelp((value) => !value)}>
              了解更多
            </button>
          </header>
          {custom && (
            <p className="approval-mode-grants" role="status">
              当前不是两个开关之一：配置里已放行 <b>{summary}</b>，这些操作不会询问。
            </p>
          )}
          {help && (
            <p className="approval-mode-help">
              只读分析始终自动执行。此设置只影响会改状态、写文件或出网的工具。没有「帮我批准」中间档；
              配置文件里的自定义放行会显示为「自定义放行」，选择任一模式都会覆盖它。
            </p>
          )}
          <ApprovalModeOptions
            state={state}
            grants={grants}
            busy={busy}
            onSelect={(next) => {
              onChange(next);
              setOpen(false);
            }}
          />
        </div>
      )}
    </div>
  );
}
