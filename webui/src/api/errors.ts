const NETWORK_TEXT = "连不上本机服务，控制台可能已经退出。确认进程还在后重试。";
const TOKEN_TEXT = "缺少 Web 令牌，请用启动时带 token 的链接重新打开";

const CODE_TEXT: Record<string, string> = {
  thread_not_found: "这个对话不存在，可能已经被删除。",
  session_id_required: "缺少会话绑定。",
  invalid_session_id: "会话 ID 无效。",
  message_required: "消息不能为空。",
  unauthorized: "令牌无效或已过期，请用新的带 token 链接打开。",
  persona_not_found: "人设不存在，可能已经被删除。",
  persona_id_required: "请先选择一个人设。",
  persona_source_required: "请选择人设文件或粘贴内容。",
  missing_binary: "没有填写样本路径。",
  session_not_found: "这个会话已经不在了。",
};

export class ApiError extends Error {
  readonly status: number;
  readonly code: string | null;
  readonly retryable: boolean;
  readonly detail: string;

  constructor(message: string, options: { status?: number; code?: string | null; retryable?: boolean; detail?: string } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = options.status ?? 0;
    this.code = options.code ?? null;
    this.retryable = options.retryable ?? false;
    this.detail = options.detail ?? message;
  }
}

export function networkError(detail: string): ApiError {
  return new ApiError(NETWORK_TEXT, { retryable: true, detail });
}

export function tokenError(detail = TOKEN_TEXT): ApiError {
  return new ApiError(detail, { status: 401, code: "unauthorized", detail });
}

export function isAbort(reason: unknown): boolean {
  return (
    (reason instanceof DOMException && reason.name === "AbortError") ||
    (reason instanceof Error && /abort/i.test(reason.name))
  );
}

export function describeError(reason: unknown): string {
  if (reason instanceof ApiError) return reason.message;
  if (reason instanceof Error) {
    if (isAbort(reason)) return "请求已取消。";
    if (/failed to fetch|networkerror|load failed|fetch failed/i.test(reason.message)) {
      return NETWORK_TEXT;
    }
    if (/^SSE HTTP 503$/i.test(reason.message)) return "事件流暂不可用，正在重试。";
    return reason.message;
  }
  return String(reason);
}

export function errorFromResponse(status: number, payload: Record<string, unknown>): ApiError {
  const error = payload.error as Record<string, unknown> | undefined;
  const code = typeof error?.code === "string" ? error.code : null;
  const detail = String(error?.message ?? payload.detail ?? "").trim();
  if (status === 401) return tokenError(detail || TOKEN_TEXT);
  if (status >= 500) {
    return new ApiError(`服务端出错（${status}）${detail ? `：${detail}` : "。"}`, {
      status,
      retryable: true,
      detail,
    });
  }
  const known = (code && CODE_TEXT[code]) || CODE_TEXT[detail];
  if (known) return new ApiError(known, { status, code, detail });
  if (detail && /[\u4e00-\u9fa5]/.test(detail)) return new ApiError(detail, { status, code, detail });
  return new ApiError(detail || `请求失败（HTTP ${status}）`, { status, code, detail });
}
