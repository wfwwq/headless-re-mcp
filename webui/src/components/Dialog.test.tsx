import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { Dialog } from "./Dialog";

describe("Dialog", () => {
  it("closes on Escape", () => {
    const onClose = vi.fn();
    render(<Dialog label="设置" onClose={onClose}><button type="button">保存</button></Dialog>);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("closes on a backdrop click but not on a click inside", () => {
    const onClose = vi.fn();
    const { container } = render(<Dialog label="设置" onClose={onClose}><button type="button">保存</button></Dialog>);
    fireEvent.mouseDown(screen.getByRole("dialog"));
    expect(onClose).not.toHaveBeenCalled();
    fireEvent.mouseDown(container.querySelector(".modal-backdrop")!);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("wraps Tab inside the dialog", () => {
    render(
      <Dialog label="设置" onClose={() => undefined}>
        <button type="button">第一个</button>
        <button type="button">最后一个</button>
      </Dialog>,
    );
    const [first, last] = screen.getAllByRole("button");
    last.focus();
    fireEvent.keyDown(document, { key: "Tab" });
    expect(document.activeElement).toBe(first);
    first.focus();
    fireEvent.keyDown(document, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(last);
  });

  it("labels itself and takes focus on open", () => {
    render(<Dialog label="模型与设置" onClose={() => undefined}><button type="button">保存</button></Dialog>);
    const dialog = screen.getByRole("dialog", { name: "模型与设置" });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "保存" }));
  });
});
