import { fireEvent, render, screen } from "@testing-library/react";
import { ApprovalModeControl } from "./ApprovalModeControl";

const NO_GRANTS = { tools: 0, effects: [], unattended: false };

describe("ApprovalModeControl", () => {
  it("shows the current mode on the pill and opens the two options", () => {
    const onChange = vi.fn();
    render(<ApprovalModeControl state="full_access" grants={NO_GRANTS} onChange={onChange} />);

    fireEvent.click(screen.getByRole("button", { name: "完全访问" }));
    expect(screen.getByText("应如何批准 Agent 操作？")).toBeInTheDocument();
    expect(screen.getByRole("option", { name: /请求批准/ })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: /完全访问权限/ })).toBeInTheDocument();
    expect(screen.queryByText("帮我批准")).toBeNull();

    fireEvent.click(screen.getByRole("option", { name: /请求批准/ }));
    expect(onChange).toHaveBeenCalledWith("request");
  });

  it("shows what a custom policy has already let through", () => {
    const onChange = vi.fn();
    render(
      <ApprovalModeControl
        state="custom"
        grants={{ tools: 32, effects: ["state_change"], unattended: true }}
        onChange={onChange}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "自定义放行" }));
    expect(screen.getByRole("status")).toHaveTextContent("32 个写工具");
    expect(screen.getByRole("status")).toHaveTextContent("状态变更");

    // Neither switch is the current state, so neither is marked selected.
    expect(screen.getByRole("option", { name: /请求批准/ })).toHaveAttribute("aria-selected", "false");
    expect(screen.getByRole("option", { name: /完全访问权限/ })).toHaveAttribute("aria-selected", "false");

    // Choosing request from custom is an explicit "clear the grants" action.
    expect(screen.getByRole("option", { name: /请求批准/ })).toHaveTextContent("清空这些放行");
    fireEvent.click(screen.getByRole("option", { name: /请求批准/ }));
    expect(onChange).toHaveBeenCalledWith("request");
  });

  it("explains the modes from 了解更多 without inventing an in-between switch", () => {
    render(<ApprovalModeControl state="request" grants={NO_GRANTS} onChange={() => undefined} />);
    fireEvent.click(screen.getByRole("button", { name: "请求批准" }));
    fireEvent.click(screen.getByRole("button", { name: "了解更多" }));
    expect(screen.getByText(/没有「帮我批准」中间档/)).toBeInTheDocument();
    expect(screen.getByRole("option", { name: /请求批准/ })).toHaveAttribute("aria-selected", "true");
  });
});
