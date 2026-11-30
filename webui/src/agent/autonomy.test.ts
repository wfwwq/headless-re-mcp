import { readApproval } from "./autonomy";

describe("readApproval", () => {
  it("prefers the top-level full access mode", () => {
    expect(readApproval({ mode: "full_access", policy: { mode: "request" } }).state).toBe("full_access");
  });

  it("treats both write effect classes as full access when mode is missing", () => {
    expect(readApproval({
      policy: { auto_approve_effects: ["state_change", "file_write"] },
    }).state).toBe("full_access");
  });

  it("reports a partial grant as custom, not request", () => {
    // The shipped default allows state_change plus a list of file-write tools
    // while reporting mode=request. Calling that "request" told the operator
    // every write waits for them while 101 tools ran without asking.
    const view = readApproval({
      mode: "request",
      policy: {
        unattended: true,
        auto_approve_effects: ["state_change"],
        auto_approve_tools: ["dynamic.open", "modules.dump"],
      },
    });
    expect(view.state).toBe("custom");
    expect(view.grants.tools).toBe(2);
    expect(view.grants.effects).toEqual(["state_change"]);
    expect(view.grants.unattended).toBe(true);
  });

  it("reports request only when nothing is granted", () => {
    const view = readApproval({
      mode: "request",
      policy: { unattended: false, auto_approve_effects: [], auto_approve_tools: [] },
    });
    expect(view).toEqual({ state: "request", grants: { tools: 0, effects: [], unattended: false } });
    expect(readApproval(null).state).toBe("request");
  });
});
