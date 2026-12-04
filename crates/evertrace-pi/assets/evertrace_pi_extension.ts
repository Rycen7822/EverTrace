// EVERTRACE-MANAGED-PI-EXTENSION v1
// DO NOT EDIT: managed by EverTrace; verified by SHA-256.
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";

const EVERTRACE_HOOK_EXECUTABLE: string = "__EVERTRACE_HOOK_EXECUTABLE__";
const EVERTRACE_RUNTIME_SNAPSHOT: string = "__EVERTRACE_RUNTIME_SNAPSHOT__";
const EVERTRACE_TOOL = "mcp__evertrace__evertrace";
const MAX_PAYLOAD_BYTES = 64 * 1024;
const MAX_ACTIVE_BASH_BYTES = 256 * 1024;
const MAX_TOOL_INPUT_BYTES = 16 * 1024;
const VALID_START_REASONS = new Set(["startup", "new", "resume", "fork", "reload"]);

interface PiContext {
  cwd?: string; model?: { provider?: string; id?: string };
  sessionManager?: { getSessionId?: () => string; getSessionFile?: () => string | undefined };
}
interface PiExtensionApi { on(event: string, handler: (event: Record<string, unknown>, ctx: PiContext) => unknown): void; }
interface SessionInfo { cwd: string; model: string; sessionId: string; sessionFile: string | null; }
interface HookResult { ok: boolean; out: Record<string, unknown> | null; }

function truncateUtf8(text: string, maxBytes: number): string {
  if (maxBytes <= 0 || !text) return "";
  if (Buffer.byteLength(text, "utf8") <= maxBytes) return text;
  let end = Math.min(text.length, maxBytes);
  while (end > 0 && Buffer.byteLength(text.slice(0, end), "utf8") > maxBytes) end = Math.floor(end * 0.85);
  if (end > 0 && text.charCodeAt(end - 1) >= 0xd800 && text.charCodeAt(end - 1) <= 0xdbff) end -= 1;
  return text.slice(0, end);
}
function boundJsonValue(value: unknown, maxBytes: number): unknown {
  const safe = value === undefined ? {} : value;
  try {
    const serialized = JSON.stringify(safe);
    if (serialized !== undefined && Buffer.byteLength(serialized, "utf8") <= maxBytes) return safe;
    return { _truncated: true, preview: truncateUtf8(serialized ?? "", Math.max(0, maxBytes - 128)) };
  } catch { return { _truncated: true }; }
}
function buildToolResponse(event: Record<string, unknown>): Record<string, unknown> {
  const parts: string[] = [];
  if (Array.isArray(event.content)) {
    for (const block of event.content) {
      if (!block || typeof block !== "object") continue;
      const rec = block as Record<string, unknown>;
      if (rec.type === "text" && typeof rec.text === "string") parts.push(rec.text);
      else if (rec.type === "image") parts.push("[image]");
    }
  }
  if (event.structuredContent !== undefined) {
    try { const s = JSON.stringify(event.structuredContent); if (s) parts.push(s); } catch {}
  }
  const isError = Boolean(event.isError);
  let limit = MAX_PAYLOAD_BYTES - 256, text = truncateUtf8(parts.join("\n"), limit);
  while (limit > 0) {
    const response = { isError, text };
    if (Buffer.byteLength(JSON.stringify(response), "utf8") <= MAX_PAYLOAD_BYTES) return response;
    limit = Math.floor(limit * 0.75);
    text = truncateUtf8(text, limit);
  }
  return { isError, text: "" };
}
function readRecoveryPolicy(): { active: boolean; timeoutMs: number } {
  const fallback = { active: false, timeoutMs: 2_000 };
  try {
    const buf = readFileSync(EVERTRACE_RUNTIME_SNAPSHOT);
    if (buf.length < 72 || buf.subarray(0, 8).toString("ascii") !== "ETRUN001" || buf.readUInt16BE(8) !== 4) return fallback;
    let off = 18;
    for (let i = 0; i < 3; i += 1) { if (off + 2 > buf.length) return fallback; off += 2 + buf.readUInt16BE(off); }
    off += 54;
    if (off + 3 > buf.length) return fallback;
    const gate = buf[off++], manifestLen = buf.readUInt16BE(off);
    off += 2 + manifestLen;
    if (off + 6 > buf.length) return fallback;
    off += 4 + 2 + buf.readUInt16BE(off + 4);
    if (off + 4 > buf.length) return fallback;
    const ms = buf.readUInt32BE(off);
    return { active: gate === 2 && manifestLen > 0, timeoutMs: ms > 0 && ms <= 120_000 ? ms : 15_000 };
  } catch { return fallback; }
}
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
function extractBlockDecision(out: Record<string, unknown> | null): { block: true; reason: string } | null {
  if (!out) return null;
  const pick = (...vals: unknown[]): string =>
    vals.find((v): v is string => typeof v === "string" && v.length > 0) ?? "Blocked by EverTrace recovery barrier";
  const specific = out.hookSpecificOutput;
  if (specific && typeof specific === "object" && !Array.isArray(specific)) {
    const rec = specific as Record<string, unknown>;
    if (rec.permissionDecision === "deny") return { block: true, reason: pick(rec.permissionDecisionReason, out.reason) };
  }
  if (out.decision === "block") return { block: true, reason: pick(out.reason) };
  if (out.continue === false) return { block: true, reason: pick(out.stopReason, out.reason) };
  return null;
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
  let turnId = "", turnIdFromPrompt = false, pendingFresh = false;
  const nextTurnId = (index: number): string => `turn-${index}-${randomUUID().slice(0, 8)}`;
  const ensureTurnId = (): string => (turnId || (turnId = nextTurnId(0)));
  const confirmFresh = (ctx: PiContext): void => {
    if (!pendingFresh) return;
    const info = readContext(ctx);
    if (info?.sessionFile && existsSync(info.sessionFile)) {
      pendingFresh = false;
      invokeHook({ ...baseEvent(info, "SessionStart"), source: "startup" }, 500);
    }
  };
  pi.on("session_start", (event, ctx) => {
    turnId = ""; turnIdFromPrompt = false;
    const source = typeof event.reason === "string" && VALID_START_REASONS.has(event.reason) ? event.reason : "startup";
    const info = readContext(ctx);
    pendingFresh = Boolean(info?.sessionFile && (source === "startup" || source === "new") && !existsSync(info.sessionFile));
    if (info) invokeHook({ ...baseEvent(info, "SessionStart"), source }, 500);
  });
  // D4: Zero Recall Cue injection — lightweight observation only; always returns undefined.
  pi.on("before_agent_start", (event, ctx) => {
    if (event.messageType !== "user") return undefined;
    turnId = nextTurnId(0); turnIdFromPrompt = true;
    const info = readContext(ctx);
    if (!info) return undefined;
    const prompt = typeof event.prompt === "string" ? truncateUtf8(event.prompt, MAX_PAYLOAD_BYTES) : "";
    invokeHook({ ...baseEvent(info, "UserPromptSubmit"), turn_id: turnId, prompt }, 500);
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
    if (!info || !toolName || !toolCallId) return undefined;
    const envelope = { ...baseEvent(info, "PreToolUse"), turn_id: ensureTurnId(), tool_name: toolName, tool_use_id: toolCallId };
    if (toolName === EVERTRACE_TOOL) {
      const { out } = invokeHook({ ...envelope, tool_input: event.input ?? {} }, 2000);
      const specific = out?.hookSpecificOutput as Record<string, unknown> | undefined;
      const bound = (specific?.updatedInput as Record<string, unknown> | undefined)?.workspace;
      if (typeof bound === "string" && bound.startsWith("@bound:v1:") && event.input && typeof event.input === "object") {
        (event.input as Record<string, unknown>).workspace = bound;
      }
      return undefined;
    }
    if (toolName === "bash") {
      const policy = readRecoveryPolicy();
      const timeoutMs = policy.active ? Math.min(125_000, Math.max(2_000, policy.timeoutMs + 2_000)) : 5_000;
      let payload: unknown = { ...envelope, tool_input: boundJsonValue(event.input, MAX_PAYLOAD_BYTES) };
      if (policy.active) {
        let serialized = "";
        try { serialized = JSON.stringify({ ...envelope, tool_input: event.input ?? {} }) ?? ""; } catch { serialized = ""; }
        if (!serialized || Buffer.byteLength(serialized, "utf8") > MAX_ACTIVE_BASH_BYTES) {
          return { block: true, reason: "Blocked by EverTrace recovery barrier: bash input exceeds preflight size limit" };
        }
        payload = serialized;
      }
      const res = invokeHook(payload, timeoutMs), decision = extractBlockDecision(res.out);
      if (decision) return decision;
      const specific = res.out?.hookSpecificOutput as Record<string, unknown> | undefined;
      if (policy.active && (!res.ok || specific?.permissionDecision !== "allow")) {
        return { block: true, reason: "Blocked by EverTrace recovery barrier: hook preflight did not confirm allow" };
      }
      return undefined;
    }
    invokeHook({ ...envelope, tool_input: boundJsonValue(event.input, MAX_TOOL_INPUT_BYTES) }, 500);
    return undefined;
  });
  pi.on("tool_result", (event, ctx) => {
    const toolName = typeof event.toolName === "string" ? event.toolName : "";
    const toolCallId = typeof event.toolCallId === "string" ? event.toolCallId : "";
    if (!toolName || !toolCallId || toolName === EVERTRACE_TOOL) return undefined;
    const info = readContext(ctx);
    if (!info) return undefined;
    invokeHook({
      ...baseEvent(info, "PostToolUse"), turn_id: ensureTurnId(), tool_name: toolName, tool_use_id: toolCallId,
      tool_input: boundJsonValue(event.input, MAX_TOOL_INPUT_BYTES), tool_response: buildToolResponse(event),
    }, 500);
    return undefined;
  });
  const sendStop = (reason: string, ctx: PiContext): void => {
    const info = readContext(ctx);
    if (info) invokeHook({ ...baseEvent(info, "Stop"), ...(turnId ? { turn_id: turnId } : {}), reason }, 500);
  };
  pi.on("agent_end", (_event, ctx) => sendStop("agent_end", ctx));
  pi.on("session_shutdown", (event, ctx) => {
    sendStop(typeof event.reason === "string" && event.reason ? event.reason.slice(0, 128) : "shutdown", ctx);
  });
}
