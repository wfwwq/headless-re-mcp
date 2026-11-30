import { asFileName } from "./sessionLabel";
import { openFormMode, type WorkspaceProfile } from "./inspectorSurface";

/**
 * The sidebar copy for the open-target form. It lived inside the workbench
 * hook, which meant state orchestration also owned product strings; here it is
 * a pure function that a test can pin down.
 */
export function openTargetCopy({
  profile,
  binaryPath,
  liveSessionId,
  opening,
  lostName,
}: {
  profile: WorkspaceProfile | null;
  binaryPath: string;
  liveSessionId: string;
  opening: boolean;
  lostName: string | null;
}) {
  const formMode = openFormMode(profile);
  const pendingName = binaryPath.trim() ? asFileName(binaryPath) : "";
  const unlinkLabel = lostName
    ? `${lostName} · 已断开`
    : pendingName && !liveSessionId
      ? `${pendingName} · 待打开`
      : "未关联会话";
  const pathLabel = formMode === "url" ? "目标 URL" : formMode === "apk" ? "APK 路径" : "二进制路径";
  const pathPlaceholder = formMode === "url"
    ? "https://example.com"
    : formMode === "apk"
      ? "粘贴 APK 路径，或点右侧浏览"
      : profile === "full"
        ? "本机路径或 http(s) URL"
        : "粘贴路径，或点右侧浏览";
  const hint = liveSessionId
    ? "已关联到当前对话。"
    : opening
      ? "正在打开会话…"
      : formMode === "url"
        ? (pendingName ? "URL 已填入。点打开会话。" : "粘贴 http(s) 地址后打开 Web 会话。")
        : pendingName
          ? "路径已填入。点打开会话，不要把浅色提示当成已选文件。"
          : formMode === "apk"
            ? "点浏览选本机 APK。"
            : "点浏览选本机文件。浅色提示不是已选路径，所以打开会话会是灰的。";
  return { formMode, pendingName, unlinkLabel, pathLabel, pathPlaceholder, hint };
}

export type OpenTargetCopy = ReturnType<typeof openTargetCopy>;
