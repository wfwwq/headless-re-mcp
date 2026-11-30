import type { ApprovalView } from "../agent/autonomy";

export function approvalSummary(view: ApprovalView): string {
  if (view.state === "full_access") return "完全访问";
  if (view.state === "custom") return `自定义放行 ${view.grants.tools} 项`;
  return "写操作需批准";
}

export function approvalDetail(view: ApprovalView): string {
  if (view.state !== "custom") return approvalSummary(view);
  const effects = view.grants.effects.length > 0 ? ` · ${view.grants.effects.join("、")}` : "";
  const unattended = view.grants.unattended ? " · 无人值守" : "";
  return `${view.grants.tools} 个写工具${effects} 不会询问${unattended}`;
}
