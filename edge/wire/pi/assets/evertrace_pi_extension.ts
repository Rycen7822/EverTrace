// EVERTRACE-MANAGED-PI-EXTENSION v1
// DO NOT EDIT: managed by EverTrace; verified by SHA-256.
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";

const EVERTRACE_HOOK_EXECUTABLE: string = "__EVERTRACE_HOOK_EXECUTABLE__";
const EVERTRACE_RUNTIME_SNAPSHOT: string = "__EVERTRACE_RUNTIME_SNAPSHOT__";
const EVERTRACE_TOOL = "mcp__evertrace__evertrace";
const MAX_PAYLOAD_BYTES = 64 * 1024;
const MAX_HOOK_INPUT_BYTES = 1024 * 1024;
const VALID_START_REASONS = new Set(["startup", "new", "resume", "fork", "reload"]);
const FRESH_START_REASONS = new Set(["startup", "new", "fork"]);
const READ_ONLY_TOOLS = new Set(["read", "grep", "find", "ls"]);

interface PiContext {
  cwd?: string; model?: { provider?: string; id?: string };
  sessionManager?: { getSessionId?: () => string; getSessionFile?: () => string | undefined };
}
interface PiExtensionApi { on(event: string, handler: (event: Record<string, unknown>, ctx: PiContext) => unknown): void; }
interface SessionInfo { cwd: string; model: string; sessionId: string; sessionFile: string | null; }
interface HookResult { ok: boolean; out: Record<string, unknown> | null; }

function invokeHook(payload: unknown, timeoutMs: number): HookResult {
  try {
    const input = typeof payload === "string" ? payload : JSON.stringify(payload);
    const res = spawnSync(EVERTRACE_HOOK_EXECUTABLE, ["--runtime-snapshot", EVERTRACE_RUNTIME_SNAPSHOT], {
      input, encoding: "utf8", timeout: timeoutMs,
      maxBuffer: MAX_PAYLOAD_BYTES, stdio: ["pipe", "pipe", "ignore"], windowsHide: true,
    });
    const ok = !res.error && res.status === 0, text = (res.stdout ?? "").trim();
    if (!text) return { ok, out: null };
    const parsed: unknown = JSON.parse(text);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? { ok, out: parsed as Record<string, unknown> } : { ok: false, out: null };
  } catch { return { ok: false, out: null }; }
}
function hookSpecific(out: Record<string, unknown> | null): Record<string, unknown> | null {
  const s = out?.hookSpecificOutput;
  return s && typeof s === "object" && !Array.isArray(s) ? s as Record<string, unknown> : null;
}
function readContext(ctx: PiContext): SessionInfo | null {
  const cwd = typeof ctx?.cwd === "string" && ctx.cwd ? ctx.cwd : process.cwd();
  const sessionId = ctx?.sessionManager?.getSessionId?.() ?? "";
  if (!cwd.startsWith("/") || !sessionId) return null;
  const file = ctx?.sessionManager?.getSessionFile?.();
  const sessionFile = typeof file === "string" && file.startsWith("/") ? file : null;
  const rawModel = ctx?.model?.id ? (ctx.model.provider ? `${ctx.model.provider}/${ctx.model.id}` : ctx.model.id) : "unknown";
  return { cwd, model: rawModel.slice(0, 512), sessionId, sessionFile };
}
function baseEvent(info: SessionInfo, hookEventName: string): Record<string, unknown> {
  return {
    host_kind: "pi", cwd: info.cwd, hook_event_name: hookEventName, model: info.model,
    permission_mode: "default", session_id: info.sessionId, transcript_path: info.sessionFile,
  };
}

export default function evertracePiExtension(pi: PiExtensionApi): void {
  let turnId = "", turnIdFromPrompt = false, pendingFresh = false, pendingFreshSource = "startup", pendingFreshSessionId = "";
  const nextTurnId = (index: number): string => `turn-${index}-${randomUUID().slice(0, 8)}`;
  const ensureTurnId = (): string => (turnId || (turnId = nextTurnId(0)));
  const confirmFresh = (ctx: PiContext): void => {
    const info = pendingFresh ? readContext(ctx) : null;
    if (!info?.sessionFile || (pendingFreshSessionId && info.sessionId !== pendingFreshSessionId) || !existsSync(info.sessionFile)) return;
    if (invokeHook({ ...baseEvent(info, "SessionStart"), source: pendingFreshSource }, 500).ok) {
      pendingFresh = false; pendingFreshSessionId = "";
    }
  };
  pi.on("session_start", (event, ctx) => {
    turnId = ""; turnIdFromPrompt = false;
    const source = typeof event.reason === "string" && VALID_START_REASONS.has(event.reason) ? event.reason : "startup";
    const info = readContext(ctx), existed = Boolean(info?.sessionFile && existsSync(info.sessionFile));
    const ok = info?.sessionFile ? invokeHook({ ...baseEvent(info, "SessionStart"), source }, 500).ok : false;
    pendingFresh = Boolean(info?.sessionFile && FRESH_START_REASONS.has(source) && (!existed || !ok));
    pendingFreshSource = pendingFresh ? source : "startup"; pendingFreshSessionId = pendingFresh && info ? info.sessionId : "";
  });
  // D4: Zero Recall Cue injection — lightweight session notification only; always returns undefined.
  pi.on("before_agent_start", (event, ctx) => {
    if (event.messageType !== "user") return undefined;
    turnId = nextTurnId(0); turnIdFromPrompt = true;
    const info = readContext(ctx);
    if (info?.sessionFile) invokeHook({ ...baseEvent(info, "UserPromptSubmit"), turn_id: turnId, prompt: "" }, 500);
    return undefined;
  });
  pi.on("message_start", (_event, ctx) => confirmFresh(ctx));
  pi.on("turn_start", (event) => {
    const idx = typeof event.turnIndex === "number" && Number.isFinite(event.turnIndex) ? event.turnIndex : 0;
    if (idx === 0 && turnIdFromPrompt) { turnIdFromPrompt = false; return; }
    turnId = nextTurnId(idx); turnIdFromPrompt = false;
  });
  pi.on("tool_call", (event, ctx) => {
    confirmFresh(ctx);
    const info = readContext(ctx), toolName = typeof event.toolName === "string" ? event.toolName : "";
    const toolCallId = typeof event.toolCallId === "string" ? event.toolCallId : "";
    if (toolName !== EVERTRACE_TOOL || !info || !toolCallId) return undefined;
    const envelope = { ...baseEvent(info, "PreToolUse"), turn_id: ensureTurnId(), tool_name: toolName, tool_use_id: toolCallId };
    let payload = "";
    try { payload = JSON.stringify({ ...envelope, tool_input: event.input ?? {} }) ?? ""; } catch { payload = ""; }
    if (!payload) return { block: true, reason: "Blocked by EverTrace: invalid tool input" };
    const oversized = Buffer.byteLength(payload, "utf8") > MAX_HOOK_INPUT_BYTES;
    const { ok, out } = invokeHook(payload, 2000);
    const rec = hookSpecific(out);
    if (rec?.permissionDecision === "deny") {
      const reason = typeof rec.permissionDecisionReason === "string" && rec.permissionDecisionReason
        ? rec.permissionDecisionReason : "Blocked by EverTrace";
      return { block: true, reason };
    }
    if (oversized && !(ok && rec?.permissionDecision === "allow")) {
      return { block: true, reason: "Blocked by EverTrace: hook input exceeded size limit." };
    }
    const bound = (rec?.updatedInput as Record<string, unknown> | undefined)?.workspace;
    if (ok && typeof bound === "string" && bound.startsWith("@bound:v1:")
      && event.input && typeof event.input === "object" && !Array.isArray(event.input)) {
      (event.input as Record<string, unknown>).workspace = bound;
    }
    return undefined;
  });
  pi.on("tool_result", (event, ctx) => {
    const toolName = typeof event.toolName === "string" ? event.toolName : "";
    const toolCallId = typeof event.toolCallId === "string" ? event.toolCallId : "";
    if (!toolName || !toolCallId || toolName === EVERTRACE_TOOL || READ_ONLY_TOOLS.has(toolName)) return undefined;
    const info = readContext(ctx);
    if (!info?.sessionFile) return undefined;
    invokeHook({
      ...baseEvent(info, "PostToolUse"), turn_id: ensureTurnId(), tool_name: toolName, tool_use_id: toolCallId,
      tool_input: {}, tool_response: {},
    }, 500);
    return undefined;
  });
  const sendStop = (reason: string, ctx: PiContext): void => {
    const info = readContext(ctx);
    if (info?.sessionFile) invokeHook({ ...baseEvent(info, "Stop"), ...(turnId ? { turn_id: turnId } : {}), reason }, 500);
  };
  pi.on("agent_end", (_event, ctx) => sendStop("agent_end", ctx));
  pi.on("session_shutdown", (event, ctx) => {
    pendingFresh = false; pendingFreshSessionId = "";
    sendStop(typeof event.reason === "string" && event.reason ? event.reason.slice(0, 128) : "shutdown", ctx);
  });
}
