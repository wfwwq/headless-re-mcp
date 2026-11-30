import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { Thread } from "../agent/state";
import { ThreadList } from "./ThreadList";

const thread = (id: string, title: string): Thread => ({
  id,
  title,
  session_id: null,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
});

function setup(count = 3) {
  const threads = Array.from({ length: count }, (_, i) => thread(`t${i}`, `样本 ${i}`));
  const handlers = {
    onSelect: vi.fn(),
    onRemove: vi.fn(),
    onRename: vi.fn(),
    onCreate: vi.fn(),
  };
  render(<ThreadList threads={threads} selectedId="t0" sessions={[]} lost={null} {...handlers} />);
  return handlers;
}

describe("ThreadList", () => {
  it("filters once the list is long enough for a search box", () => {
    setup(8);
    fireEvent.change(screen.getByRole("searchbox", { name: "搜索对话" }), { target: { value: "样本 6" } });
    expect(screen.getByText("样本 6")).toBeInTheDocument();
    expect(screen.queryByText("样本 1")).not.toBeInTheDocument();
  });

  it("renames through the inline editor", () => {
    const { onRename } = setup();
    fireEvent.click(screen.getByRole("button", { name: "重命名 样本 1" }));
    const input = screen.getByRole("textbox", { name: "对话标题" });
    fireEvent.change(input, { target: { value: "改名了" } });
    fireEvent.keyDown(input, { key: "Enter" });
    expect(onRename).toHaveBeenCalledWith("t1", "改名了");
  });

  it("cancels a rename with Escape", () => {
    const { onRename } = setup();
    fireEvent.click(screen.getByRole("button", { name: "重命名 样本 1" }));
    const input = screen.getByRole("textbox", { name: "对话标题" });
    fireEvent.change(input, { target: { value: "不要保存" } });
    fireEvent.keyDown(input, { key: "Escape" });
    expect(onRename).not.toHaveBeenCalled();
    expect(screen.getByText("样本 1")).toBeInTheDocument();
  });

  it("asks before deleting", () => {
    const { onRemove } = setup();
    fireEvent.click(screen.getByRole("button", { name: "删除 样本 2" }));
    expect(onRemove).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "删除" }));
    expect(onRemove).toHaveBeenCalledWith("t2");
  });

  it("can back out of the delete confirmation", () => {
    const { onRemove } = setup();
    fireEvent.click(screen.getByRole("button", { name: "删除 样本 2" }));
    fireEvent.click(screen.getByRole("button", { name: "取消" }));
    expect(onRemove).not.toHaveBeenCalled();
    expect(screen.getByText("样本 2")).toBeInTheDocument();
  });
});
