import { describe, expect, it } from "vitest";
import { openTargetCopy } from "./openTargetCopy";

describe("openTargetCopy", () => {
  it("marks a lost session as disconnected", () => {
    const copy = openTargetCopy({ profile: "pe", binaryPath: "", liveSessionId: "", opening: false, lostName: "notepad.exe" });
    expect(copy.unlinkLabel).toBe("notepad.exe · 已断开");
    expect(copy.pathLabel).toBe("二进制路径");
  });

  it("keeps the pending-file hint for pe targets", () => {
    const copy = openTargetCopy({ profile: "pe", binaryPath: "C:\\samples\\a.exe", liveSessionId: "", opening: false, lostName: null });
    expect(copy.pendingName).toBe("a.exe");
    expect(copy.unlinkLabel).toBe("a.exe · 待打开");
    expect(copy.hint).toContain("不要把浅色提示当成已选文件");
  });

  it("switches labels for web and android", () => {
    const web = openTargetCopy({ profile: "web", binaryPath: "https://example.com/x", liveSessionId: "", opening: false, lostName: null });
    expect(web.formMode).toBe("url");
    expect(web.pathLabel).toBe("目标 URL");
    const apk = openTargetCopy({ profile: "android", binaryPath: "/tmp/app.apk", liveSessionId: "", opening: false, lostName: null });
    expect(apk.formMode).toBe("apk");
    expect(apk.pathLabel).toBe("APK 路径");
  });

  it("says the session is bound once one is live", () => {
    const copy = openTargetCopy({ profile: "full", binaryPath: "anything", liveSessionId: "session-1", opening: false, lostName: null });
    expect(copy.hint).toBe("已关联到当前对话。");
    expect(copy.unlinkLabel).toBe("未关联会话");
  });
});
