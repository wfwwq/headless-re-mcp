import { describe, expect, it } from "vitest";
import { approvalDetail, approvalSummary } from "./approvalSummary";

describe("approvalSummary", () => {
  it("names the two switches", () => {
    expect(approvalSummary({ state: "request", grants: { tools: 0, effects: [], unattended: false } })).toBe("写操作需批准");
    expect(approvalSummary({ state: "full_access", grants: { tools: 0, effects: [], unattended: true } })).toBe("完全访问");
  });

  it("reports a partial grant as custom instead of pretending request", () => {
    expect(approvalSummary({ state: "custom", grants: { tools: 32, effects: ["state_change"], unattended: false } }))
      .toBe("自定义放行 32 项");
    expect(approvalDetail({ state: "custom", grants: { tools: 32, effects: ["state_change"], unattended: false } }))
      .toBe("32 个写工具 · state_change 不会询问");
  });
});
