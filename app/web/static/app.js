const $ = (id) => document.getElementById(id);
const POLL_INTERVAL_MS = 10000;
const IMMUTABLE_EXPLORER_KINDS = new Set([
  "revision_proposal_revision",
  "semantic_digest",
  "work_episode",
  "source_observation",
  "source_receipt",
]);
let poller = null;
let backgroundFailures = 0;
const state = {
  csrf: null,
  active: false,
  route: "memories",
  query: {
    selection: { kind: "all" },
    include_global: false,
    kind: "all",
    order: "recorded_newest",
    epistemic_status: null,
    authority: null,
    atom_lifecycle: null,
    vitality: null,
    time_range: null,
  },
  after: null,
  pageStack: [],
  frontier: null,
  next: null,
  selected: null,
  content: null,
  revisions: null,
  links: null,
  acceptance: null,
  controller: null,
  renderedSelectionKey: null,
  exportSelections: [],
  configDirty: false,
  lastExport: null,
  systemTab: "overview",
  daemonMode: null,
  daemonConfigHash: "",
};
let restoreSourceControls = false;
let deepDreamInFlight = false;
let archive = null;
let episodePager = null;
let episodeController = null;
let episodeSeq = 0;
let lastSystemOverviewAt = 0;
const SYSTEM_OVERVIEW_MIN_INTERVAL_MS = 30000;
let search = null;
let sourceQuery = { session_id: null, source_instance_id: null, unassigned_only: false, include_subagents: false, imported_only: false };
const directory = {
  query: { parent: null, name: "" },
  after: null,
  pageStack: [],
  frontier: null,
  next: null,
  controller: null,
};
history.replaceState(null, "", "#memories");
const channel = new BroadcastChannel("evertrace-web-session");
function resetRendered(el) {
  el._lastHtml = null;
  el._lastDetailSig = null;
  el._lastDetailStableSig = null;
}
function clearRendered(el) {
  resetRendered(el);
  el.replaceChildren();
}
function setLoading(el, on) {
  if (el) el.classList.toggle("is-loading", Boolean(on));
}
function clear() {
  state.renderedSelectionKey = null;
  $("source-picked").textContent = "";
  $("source-clear").hidden = true;
  $("time-applied").textContent = "";
  setLoading($("memory-items"), false);
  setLoading($("detail-body"), false);
  clearRendered($("memory-items"));
  clearRendered($("detail-body"));
  resetRendered($("system-overview"));
  $("detail-ref").textContent = "";
  $("system-status").replaceChildren();
  $("page-count").textContent = "";
  $("first-page").disabled = true;
  $("prev-page").disabled = true;
  $("page-num").textContent = "";
  $("next-page").disabled = true;
  $("detail-back").hidden = true;
  $("atom-create-open").hidden = true;
}
function updateListPager() {
  const onFirst = state.pageStack.length === 0;
  $("first-page").disabled = onFirst;
  $("prev-page").disabled = onFirst;
  $("next-page").disabled = !state.next;
  $("page-num").textContent = onFirst ? "" : "第 " + (state.pageStack.length + 1) + " 页";
}
let overviewController = null;
function cancel() {
  state.controller?.abort();
  state.controller = null;
  overviewController?.abort();
  overviewController = null;
  episodeController?.abort();
  episodeController = null;
  setLoading($("memory-items"), false);
  setLoading($("detail-body"), false);
}
function notice(text, action = null) {
  const el = $("notice");
  const nextText = text || "";
  if (!action && !el._hasNoticeAction && el._lastNoticeText === nextText) return;
  el._lastNoticeText = nextText;
  el._hasNoticeAction = Boolean(action);
  el.replaceChildren();
  if (!nextText) {
    el.hidden = true;
    return;
  }
  el.append(document.createTextNode(nextText));
  if (action) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "text-button";
    btn.textContent = action.label;
    btn.onclick = action.onClick;
    el.append(" ", btn);
  }
  el.hidden = false;
}
function closed(text, broadcast = false) {
  routeCache.clear();
  archive = null;
  episodePager = null;
  search = null;
  $("search-form").reset();
  $("search-open").disabled = true;
  restoreSourceControls = false;
  sourceQuery = { session_id: null, source_instance_id: null, unassigned_only: false, include_subagents: false, imported_only: false };
  $("source-session").value = "";
  $("source-imported").checked = false;
  $("source-unassigned").checked = false;
  $("source-subagents").checked = false;
  cancel();
  clear();
  state.links = null;
  state.acceptance = null;
  showAcceptanceReceipt();
  clearInterval(poller);
  poller = null;
  backgroundFailures = 0;
  state.csrf = null;
  state.active = false;
  $("job-id").value = "";
  deepDreamInFlight = false;
  const dreamBtn = $("deep-dream-trigger");
  if (dreamBtn) {
    dreamBtn.hidden = true;
    dreamBtn.disabled = false;
    dreamBtn.textContent = "深度整理";
  }
  showDeepDreamStatus("");
  state.query = {
    ...state.query,
    selection: { kind: "all" },
    include_global: false,
    time_range: null,
  };
  $("time-from").value = "";
  $("time-until").value = "";
  $("time-from").setCustomValidity("");
  $("time-until").setCustomValidity("");
  $("time-basis").value = "recorded";
  updateScopeControls();
  clearDirectory();
  if ($("scope-dialog").open) $("scope-dialog").close();
  if ($("atom-create-dialog").open) $("atom-create-dialog").close();
  closeConfirmDialog();
  $("atom-create-body").replaceChildren();
  state.selected = null;
  state.content = null;
  state.revisions = null;
  state.after = null;
  state.pageStack = [];
  state.frontier = null;
  state.next = null;
  $("reader").hidden = true;
  $("system-status-bar").hidden = true;
  $("system-tabs").hidden = true;
  $("system-panel").hidden = true;
  $("system-overview").replaceChildren();
  state.exportSelections = [];
  state.configDirty = false;
  state.lastExport = null;
  state.systemTab = "overview";
  state.daemonMode = null;
  state.daemonConfigHash = "";
  notice(text);
  if (broadcast) channel.postMessage("closed");
}
channel.onmessage = () => closed("网页会话已结束；请重新运行 evertrace --web。");
const ROUTE_CACHE_MAX = 8;
const routeCache = new Map();
function routeCacheKey(name = state.route) {
  if (name === "memories") return "memories:" + JSON.stringify(state.query);
  if (name === "overview") {
    return "overview:" + JSON.stringify({
      selection: state.query.selection,
      include_global: state.query.include_global,
      time_range: state.query.time_range,
      limit: Number($("overview-limit")?.value || 8),
    });
  }
  if (name === "sources") {
    return "sources:" + JSON.stringify({ ...sourceQuery, selection: state.query.selection });
  }
  return null;
}
function saveRouteCache(key, entry) {
  if (!key) return;
  routeCache.delete(key);
  routeCache.set(key, entry);
  while (routeCache.size > ROUTE_CACHE_MAX) {
    routeCache.delete(routeCache.keys().next().value);
  }
}
function restoreRouteCache(name, cached) {
  state.frontier = cached.frontier;
  state.next = cached.next ?? null;
  if (cached.html !== undefined) updateListHtml(cached.html, 0);
  if (name === "overview" && cached.observedAtUs !== undefined) {
    const obsEl = $("memory-items").querySelector("[data-overview-observed]");
    if (obsEl) {
      obsEl.textContent = "更新于 " + cached.observedLabel;
      obsEl.title = "原生微秒 " + cached.observedAtUs + " µs";
    }
    $("page-count").textContent = "所选范围 · 当前修订";
  } else if (name === "memories") {
    $("page-count").textContent = cached.pageCount || "";
    $("atom-create-open").hidden = false;
    updateScopeControls();
    updateListPager();
  } else if (name === "sources") {
    $("page-count").textContent = cached.pageCount || "";
    $("source-picked").textContent = cached.picked || "";
    $("source-clear").hidden = !cached.picked;
    if (cached.detailHtml !== undefined) {
      patchHtml($("detail-body"), cached.detailHtml);
      initEpisodePagerFromDom();
    }
    updateListPager();
  }
}

async function api(path, body, signal, { keepSessionOnDisconnect = false } = {}) {
  if (body !== undefined && path !== "read" && path !== "search") {
    routeCache.clear();
  }
  const headers = { "X-EverTrace-Web": "1" };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    if (state.csrf) headers["X-EverTrace-CSRF"] = state.csrf;
  }
  let response;
  try {
    response = await fetch("/api/" + path, {
      method: body === undefined ? "GET" : "POST",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
      signal,
    });
  } catch (error) {
    if (error.name !== "AbortError" && !keepSessionOnDisconnect)
      closed("网页服务连接已断开，旧内容已清除；可刷新页面重新连接。");
    throw error;
  }
  if (response.status === 401) closed("网页会话已失效，旧内容已清除。", true);
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    const err = new Error(payload.error || "read unavailable");
    err.status = response.status;
    err.code = payload.error || "";
    throw err;
  }
  return response.json();
}
function htmlFragment(html) {
  const template = document.createElement("template");
  template.innerHTML = html;
  return template.content;
}
function summaryKey(detailsEl) {
  const text = detailsEl.querySelector(":scope > summary")?.textContent?.trim() || "";
  const base = text.split(/[（(]/, 1)[0].trim().slice(0, 24);
  if (!base) return "";
  const repoId = detailsEl.closest("[data-repo-id]")?.dataset.repoId;
  return repoId ? `${repoId}:${base}` : base;
}
function captureUiState(target) {
  const openDetails = new Set();
  for (const d of target.querySelectorAll("details[open]")) {
    const key = summaryKey(d);
    if (key) openDetails.add(key);
  }
  const metaToggle = target.querySelector("[data-archive-hide-meta]");
  return {
    openDetails,
    hideMeta: metaToggle ? metaToggle.checked : null,
  };
}
function restoreUiState(fragment, ui) {
  if (ui.openDetails.size > 0) {
    for (const d of fragment.querySelectorAll("details")) {
      const key = summaryKey(d);
      if (key && ui.openDetails.has(key)) d.open = true;
    }
  }
  if (ui.hideMeta !== null) {
    const metaToggle = fragment.querySelector("[data-archive-hide-meta]");
    const container = fragment.querySelector(".source-archive");
    if (metaToggle) metaToggle.checked = ui.hideMeta;
    if (container) container.dataset.hideMeta = ui.hideMeta ? "1" : "0";
  }
}
function fragmentInto(target, html) {
  const ui = captureUiState(target);
  const fresh = htmlFragment(html);
  restoreUiState(fresh, ui);
  target._lastHtml = html;
  target._lastDetailSig = null;
  target._lastDetailStableSig = null;
  target.replaceChildren(fresh);
}
function patchHtml(target, html) {
  if (target._lastHtml === html) return false;
  fragmentInto(target, html);
  return true;
}
function updateListHtml(html, scroll) {
  const changed = patchHtml($("memory-items"), html);
  if (changed) $("memory-items").scrollTop = scroll;
  markSelectedItem();
  return changed;
}
function markSelectedItem() {
  const anchor = state.selected?.path?.[0]?.item || state.selected;
  const sourceId = sourceQuery.source_instance_id;
  for (const row of $("memory-items").querySelectorAll(".memory-item")) {
    const match = Boolean(
      (anchor && (
        (row.dataset.key && row.dataset.key === anchor.key) ||
        (row.dataset.object && row.dataset.object === anchor.object && row.dataset.kind === anchor.kind)
      )) ||
      (state.route === "sources" && sourceId && row.dataset.catalogSource === sourceId)
    );
    row.classList.toggle("active", match);
    if (match) row.setAttribute("aria-current", "true");
    else row.removeAttribute("aria-current");
  }
}
function renderEmpty(target, title, desc = "") {
  if (target === $("detail-body")) {
    $("detail-ref").textContent = "";
    $("detail-back").hidden = true;
  }
  const sig = "empty:" + title + "\n" + desc;
  if (target._lastHtml === sig) return;
  target._lastHtml = sig;
  target._lastDetailSig = null;
  target._lastDetailStableSig = null;
  const box = document.createElement("div");
  box.className = "empty";
  const h = document.createElement("h2");
  h.textContent = title;
  box.appendChild(h);
  if (desc) {
    const p = document.createElement("p");
    p.textContent = desc;
    box.appendChild(p);
  }
  target.replaceChildren(box);
}
function errorHint(error, fallback) {
  if (error?.status === 413 || error?.code === "resource_exhausted") {
    return "关联记录数量或依赖体积超出单次读取上限，暂无法完整展开。";
  }
  if (error?.status === 400 || error?.code === "invalid_input") {
    return "输入的编号或参数格式无效，请核对后重试。";
  }
  if (error?.status === 404 || error?.code === "not_found") {
    return "未找到对应记录，可能已被清理或不存在。";
  }
  if (error?.status === 504 || error?.code === "read_deadline") {
    return "读取超时，后台服务当前繁忙，请稍后重试。";
  }
  return fallback;
}
function renderDetailError(title, desc, action = null) {
  const target = $("detail-body");
  resetRendered(target);
  $("detail-ref").textContent = "";
  const box = document.createElement("div");
  box.className = "empty";
  const h = document.createElement("h2");
  h.textContent = title;
  box.appendChild(h);
  if (desc) {
    const p = document.createElement("p");
    p.textContent = desc;
    box.appendChild(p);
  }
  if (action) {
    const row = document.createElement("div");
    row.className = "review-decision-bar";
    row.style.justifyContent = "center";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "button";
    btn.textContent = action.label;
    btn.onclick = action.onClick;
    row.appendChild(btn);
    box.appendChild(row);
  }
  target.replaceChildren(box);
  navigationControls();
}
function scrollDetailIfStacked() {
  if (window.innerWidth <= 760) {
    document.querySelector(".memory-detail")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}
function navigationControls() {
  const previous = state.selected?.path?.at(-1);
  const label = !previous
    ? "← 返回"
    : previous.search
      ? "← 返回搜索结果"
      : previous.catalog
        ? "← 返回来源片段"
        : previous.archive
          ? "← 返回归档记录"
          : "← 返回上一条记录";
  const topBack = $("detail-back");
  if (topBack) {
    topBack.hidden = !previous;
    topBack.textContent = label;
  }
  for (const button of $("detail-body").querySelectorAll("[data-nav-back]")) {
    button.hidden = !previous;
    button.textContent = label;
  }
}
$("detail-back").onclick = () => returnSource();

const detailDraftForms = ["[data-atom-correction]"];
const openDetailDrafts = detailDraftForms.map((selector) => `${selector}[open]`).join(", ");
const waitingCondition = "[data-proposal-waiting]";
function renderDetailDraft(body, html) {
  const fresh = htmlFragment(html);
  let restoreFocus;
  for (const selector of [...detailDraftForms, "[data-disposition-fields]"]) {
    const current = body.querySelector(selector), next = fresh.querySelector(selector);
    if (!current || !next) continue;
    const oldAction = current.querySelector("button[data-request-id]").dataset;
    const buttons = next.querySelectorAll("button[data-request-id]");
    const action = buttons[0]?.dataset;
    const tuple = ["frontier", "atomId", "revision", "validationRevision", "proposalId", "reviewDigest"];
    if (!action || !tuple.every((key) => oldAction[key] === action[key])) {
      const status = next.querySelector("[data-disposition-status]");
      if (status && current.querySelector(waitingCondition)?.value) {
        status.textContent = "审核基准已更新，原等待条件已清除；请重新选择。";
      }
      continue;
    }
    const fieldSelector = `input, textarea, ${waitingCondition}`;
    const oldFields = current.querySelectorAll(fieldSelector), fields = next.querySelectorAll(fieldSelector);
    if (fields.length !== oldFields.length || ![...fields].every((field, index) => field.name === oldFields[index].name)) continue;
    for (const button of buttons) button.dataset.requestId = oldAction.requestId;
    if (next instanceof HTMLDetailsElement) next.open = current.open;
    for (const [index, input] of fields.entries()) {
      const previous = oldFields[index];
      input.value = previous.value;
      if (previous === document.activeElement) {
        const { selectionStart, selectionEnd, selectionDirection } = previous;
        restoreFocus = () => {
          input.focus({ preventScroll: true });
          if (selectionStart != null) input.setSelectionRange(selectionStart, selectionEnd, selectionDirection);
        };
      }
    }
  }
  // Identical fresh evidence need not interrupt focus or an active text composition.
  if (body.childNodes.length === fresh.childNodes.length &&
    [...body.childNodes].every((node, index) => node.isEqualNode(fresh.childNodes[index]))) return;
  body.replaceChildren(fresh);
  restoreFocus?.();
}
function normalizeDetailHtml(html) {
  return String(html || "")
    .replace(/\sdata-request-id="[^"]*"/g, "")
    .replace(/\sdata-frontier="[^"]*"/g, "");
}
function syncDetailTokens(body, html) {
  const fresh = htmlFragment(html);
  const nextEls = fresh.querySelectorAll("[data-request-id], [data-frontier]");
  const curEls = body.querySelectorAll("[data-request-id], [data-frontier]");
  if (nextEls.length !== curEls.length) return false;
  for (let i = 0; i < curEls.length; i += 1) {
    if (curEls[i].tagName !== nextEls[i].tagName) return false;
    if (nextEls[i].hasAttribute("data-request-id")) curEls[i].dataset.requestId = nextEls[i].dataset.requestId;
    if (nextEls[i].hasAttribute("data-frontier")) curEls[i].dataset.frontier = nextEls[i].dataset.frontier;
  }
  return true;
}
async function detail(item, frontier, controller, scroll = 0, preserveDraft = false) {
  const request = item.kind === "job" && item.surface === "system"
    ? { kind: "job", job_id: item.key.slice("runtime:job:".length), frontier }
    : {
        kind: "detail",
        reference: item.surface === "inbox" && item.kind === "revision_proposal_revision" ? item.object : item.key,
        frontier: item.usagePage?.after ? item.usagePage.frontier : frontier,
        revision: item.revision || null,
        surface: item.surface || "explorer",
        object_kind: item.kind,
        ...(item.usagePage ? { usage_after: item.usagePage.after } : {}),
      };
  const result = await api("read", request, controller.signal);
  if (state.controller !== controller || document.hidden) return;
  const body = $("detail-body");
  if (result.conflict) {
    resetRendered(body);
    body.textContent = "记录已更新，请重新选择。";
    if (item.path?.length) {
      const back = document.createElement("button");
      back.type = "button";
      back.className = "text-button";
      back.dataset.navBack = "";
      back.textContent = "返回上一条记录";
      body.append(" ", back);
      navigationControls();
    }
    $("detail-ref").textContent = "";
    if (item.usagePage) state.selected = { ...state.selected, usagePage: null };
    return;
  }
  const detailSig = JSON.stringify([result.html, result.source_preview ?? null, result.semantic_text ?? null]);
  const stableSig = JSON.stringify([
    normalizeDetailHtml(result.html),
    result.source_preview ?? null,
    result.semantic_text ?? null,
  ]);
  let replaced = false;
  if (preserveDraft) {
    resetRendered(body);
    renderDetailDraft(body, result.html);
    replaced = true;
  } else if (body._lastDetailSig !== detailSig) {
    if (body._lastDetailStableSig === stableSig && syncDetailTokens(body, result.html)) {
      body._lastDetailSig = detailSig;
    } else {
      fragmentInto(body, result.html);
      body._lastDetailSig = detailSig;
      body._lastDetailStableSig = stableSig;
      replaced = true;
    }
  }
  // Native resolves exact public-ID aliases; keep its identity for subsequent navigation.
  if (result.selection) state.selected = { ...state.selected, ...result.selection };
  if (replaced) {
    const source = body.querySelector(".source-presentation");
    if (source) source.textContent = result.source_preview || "";
    const semantic = body.querySelector(".semantic-body");
    if (semantic && typeof result.semantic_text === "string") semantic.textContent = result.semantic_text;
    body.scrollTop = scroll;
  }
  navigationControls();
  $("detail-ref").textContent = item.surface && !result.selection ? "" : result.selection?.revision || item.revision || item.key;
  if (item.surface && !result.selection) {
    state.selected = null;
    state.renderedSelectionKey = null;
  } else {
    state.renderedSelectionKey = state.selected?.key || item.key;
  }
  markSelectedItem();
}
async function showProcedureUsagePage(button) {
  const item = state.selected, panel = button.closest("[data-procedure-usage]");
  if (!state.active || document.hidden || !item?.revision || !panel) return;
  const usagePage = { after: button.dataset.cursor || null, frontier: button.dataset.frontier || null };
  cancel();
  const controller = new AbortController();
  state.controller = controller;
  state.selected = { ...item, usagePage };
  panel.textContent = "正在复核使用台账…";
  try {
    await detail(state.selected, state.frontier, controller, $("detail-body").scrollTop);
    if (state.controller === controller && !document.hidden) {
      $("detail-body").querySelector("[data-procedure-usage]")?.focus({ preventScroll: true });
    }
  } catch {
    if (state.controller === controller && !controller.signal.aborted) panel.textContent = "无法读取使用台账；请重新选择记录。";
  } finally {
    if (state.controller === controller) state.controller = null;
  }
}
function checkProposal(button, signal) {
  const { proposalId, revision, frontier, reviewDigest } = button.dataset;
  return api("read", { kind: "proposal_confirmation", proposal_id: proposalId, revision, frontier, review_digest: reviewDigest }, signal);
}
async function refreshProposalDraft(controller) {
  const body = $("detail-body");
  const editor = body.querySelector("[data-proposal-draft]");
  if (!editor) return false;
  const button = editor.querySelector("[data-atom-edit-preview], [data-procedure-edit-preview]");
  const { confirmation, edit_available } = await checkProposal(button, controller.signal);
  if (state.controller !== controller || document.hidden) return true;
  if (confirmation !== "matches" || !edit_available) {
    state.selected = null;
    body.textContent = confirmation === "conflict" ? "提案或水位已变化，已清除旧编辑稿；请重新选择。"
      : "当前提案不再具备编辑条件，已清除旧编辑稿。";
    $("detail-ref").textContent = "";
  }
  return true;
}
async function confirmProposal(button) {
  const item = state.selected;
  if (!state.active || document.hidden || item?.surface !== "inbox" || item.kind !== "revision_proposal_revision") return;
  const { proposalId, revision } = button.dataset;
  if (proposalId !== item.object || revision !== item.revision) return;
  cancel();
  const controller = new AbortController();
  state.controller = controller;
  button.disabled = true;
  const feedback = button.closest("[data-proposal-review]")?.querySelector("[data-proposal-confirmation-result]");
  if (!feedback) {
    button.disabled = false;
    state.controller = null;
    return;
  }
  feedback.textContent = "正在复核…";
  let message = "暂时无法复核，已清除旧正文。";
  try {
    const { confirmation } = await checkProposal(button, controller.signal);
    if (state.controller !== controller || document.hidden) return;
    if (confirmation === "matches") {
      feedback.textContent = "当前提案与所读修订一致；未提交任何操作。";
      button.disabled = false;
      return;
    }
    if (confirmation === "conflict") message = "提案或数据已更新，请重新选择。";
  } catch {
    // Do not keep the old review body when current access could not be re-established.
  } finally {
    if (state.controller === controller) {
      state.controller = null;
      if (button.disabled && !document.hidden) {
        state.selected = null;
        $("detail-body").textContent = message;
        $("detail-ref").textContent = "";
      }
    }
  }
}
function readAtomEdit(editor) {
  const fields = [...editor.querySelectorAll("[name]")];
  if (fields.some((field) => !field.reportValidity())) return null;
  const edit = Object.fromEntries(fields.map(({ name, value }) => [name, value]));
  edit.object ||= null;
  return edit;
}
function readProcedureEdit(editor) {
  const fields = [...editor.querySelectorAll("[name]")];
  if (fields.some((field) => !field.reportValidity())) return null;
  const { title, summary, stages, success, abort, verify } = Object.fromEntries(fields.map(({ name, value }) => [name, value]));
  const lines = (text) => text.split("\n");
  return { title, summary, stages: lines(stages), done: { success: lines(success), abort: lines(abort), verify: lines(verify) } };
}
async function previewProposalEdit(button) {
  const { proposalId, revision, frontier, reviewDigest } = button.dataset;
  if (document.hidden || !state.active || proposalId !== state.selected?.object || revision !== state.selected?.revision) return;
  const kind = button.hasAttribute("data-atom-edit-preview") ? "atom" : "procedure";
  const editor = button.closest(`[data-${kind}-edit]`);
  const panel = editor.querySelector(`[data-${kind}-edit-content]`);
  const status = editor.querySelector(`[data-${kind}-edit-status]`);
  if (!editor.hasAttribute("data-proposal-draft")) {
    status.textContent = "请先修改至少一项内容，再预览确认稿。";
    return;
  }
  const edit = (kind === "atom" ? readAtomEdit : readProcedureEdit)(editor);
  if (!edit) return;
  cancel();
  const controller = new AbortController();
  state.controller = controller;
  panel.replaceChildren();
  button.disabled = true;
  status.textContent = "正在复核编辑稿…";
  try {
    const result = await api("read", {
      kind: `proposal_${kind}_edit`, proposal_id: proposalId, revision, frontier, review_digest: reviewDigest, [`${kind}_edit`]: edit,
    }, controller.signal);
    if (state.controller !== controller || document.hidden) return;
    if (result.conflict) {
      state.selected = null;
      $("detail-body").textContent = "提案或水位已变化，请重新选择；没有写入。";
      $("detail-ref").textContent = "";
      return;
    }
    if (result.html) fragmentInto(panel, result.html);
    status.textContent = result.html ? "已复核。继续编辑会清除这份确认稿。" : "当前提案不具备编辑条件。";
  } catch {
    if (state.controller === controller) status.textContent = "编辑未改变正文或内容无效，或暂时无法复核；没有写入。";
  } finally {
    if (state.controller === controller) {
      button.disabled = false;
      state.controller = null;
    }
  }
}
const reviewCoordinates = ["proposal_id", "revision", "frontier", "review_digest"];
const proposalOperations = {
  acceptance: ["接受提案", reviewCoordinates], disposition: ["延期 / 拒绝", [...reviewCoordinates, "decision"]],
  creation: ["提交新建提案", ["scope"]], correction: ["提交修正提案", ["atom_id", "base_revision_id"]],
  "procedure-suspend": ["停用方法", ["revision", "frontier"]],
  "negative-revision": ["请求修订", ["negative_evidence_id", "review_revision", "frontier"]],
  "negative-review": ["负面证据复核", ["negative_evidence_id", "review_revision", "frontier", "decision"]],
};
function proposalOperation(receipt) {
  if (receipt.operation) return receipt.operation;
  if (receipt.procedureSuspend) return "procedure-suspend";
  return receipt.authoring || (receipt.input.decision ? "disposition" : "acceptance");
}
function proposalActionPath(operation) {
  if (["procedure-suspend", "negative-revision", "negative-review"].includes(operation))
    return operation;
  return `proposal-${operation === "acceptance" ? "accept" : operation}`;
}
function acceptanceResultText({ status, input, result, reauthorize }, operation) {
  const applied = {
    acceptance: reauthorize ? "已再授权为新记录，原删除不变。" : "已接受。",
    disposition: input.decision?.kind === "defer" ? "已延期。" : "已拒绝。",
    creation: "已提交新建提案；请前往审核。", correction: "已提交修正提案；请前往审核。",
    "procedure-suspend": "已停用此方法修订。正文、支持合同与历史不变。",
    "negative-revision": "已提交待审修订提案。方法与负面证据未改。",
    "negative-review": ({
      resolve_as_ineffective: "已确认这次使用未达到预期效果。", dismiss_attribution: "已驳回归因。",
      confirm_harm: "已确认伤害并停用该方法修订。",
    })[input.decision],
  };
  return ({
    pending: "正在提交审核操作…", applied: applied[operation], no_delta: "此请求已处理；没有再次写入。",
    conflict: "目标或水位有变化；本请求未应用。",
    unavailable: "当前目标不具备此网页操作的条件；本请求未应用。",
    unknown: "结果未知；请刷新核对当前状态，不会自动重试。",
  }[status] || "结果未知；请刷新核对当前状态。") + " 请求：" + input.request_id
    + (result?.current_revision_ref ? (operation === "procedure-suspend" ? " 状态事件：" : " 后继修订：")
        + result.current_revision_ref : "")
    + (result?.audit_event_ref ? " 审计事件：" + result.audit_event_ref : "");
}
function showAcceptanceReceipt() {
  const receipt = state.acceptance;
  const el = $("acceptance-receipt");
  el.hidden = !receipt;
  const operation = receipt && proposalOperation(receipt);
  $("acceptance-status").textContent = receipt ? acceptanceResultText(receipt, operation) : "";
  if (receipt) el.scrollIntoView?.({ block: "nearest" });
}
async function resolveAcceptance(receipt) {
  const input = receipt.input;
  const operation = proposalOperation(receipt);
  const path = proposalActionPath(operation);
  const [, fields] = proposalOperations[operation];
  receipt.input = Object.fromEntries(["request_id", ...fields].map((key) => [key, input[key]]));
  receipt.status = "pending";
  showAcceptanceReceipt();
  try {
    receipt.result = await api(path, input, undefined, { keepSessionOnDisconnect: true });
    receipt.status = receipt.result.status;
  } catch {
    receipt.status = "unknown";
  } finally {
    if (state.acceptance === receipt) showAcceptanceReceipt();
    if (state.active && ["applied", "no_delta", "conflict", "unavailable"].includes(receipt.status)) {
      if (["applied", "no_delta"].includes(receipt.status)) {
        if (state.route === "review" && input.proposal_id) {
          for (const row of $("memory-items").querySelectorAll(".memory-item")) {
            if (row.dataset.object === input.proposal_id) row.remove();
          }
          $("memory-items")._lastHtml = null;
          const remaining = $("memory-items").querySelectorAll(".memory-item").length;
          $("page-count").textContent = "本页 " + remaining + " 条";
        }
        if (state.after) {
          state.after = null;
          state.pageStack = [];
        }
      }
      cancel();
      void refresh();
    }
  }
}
let confirmResolver = null;
function closeConfirmDialog(accepted = false) {
  const dialog = $("confirm-dialog");
  const resolve = confirmResolver;
  confirmResolver = null;
  if (dialog?.open) dialog.close();
  if (resolve) resolve(Boolean(accepted));
}
function confirmAction({ title = "确认操作", message, confirmLabel = "确认", tone = "primary" }) {
  const dialog = $("confirm-dialog");
  if (!dialog) return Promise.resolve(false);
  if (confirmResolver) closeConfirmDialog(false);
  $("confirm-title").textContent = title;
  $("confirm-message").textContent = message;
  const ok = $("confirm-ok");
  ok.textContent = confirmLabel;
  ok.className = tone === "danger"
    ? "button button-danger-solid"
    : tone === "primary"
      ? "button button-primary"
      : "button";
  return new Promise((resolve) => {
    confirmResolver = resolve;
    dialog.showModal();
    (tone === "danger" ? $("confirm-cancel") : ok).focus();
  });
}
$("confirm-ok").onclick = () => closeConfirmDialog(true);
$("confirm-cancel").onclick = () => closeConfirmDialog(false);
$("confirm-close").onclick = () => closeConfirmDialog(false);
$("confirm-dialog").onclose = () => closeConfirmDialog(false);
$("confirm-dialog").onclick = (event) => {
  if (event.target === $("confirm-dialog")) closeConfirmDialog(false);
};
const proposalConfirmMeta = {
  merge: ["确认接受提案", "合并并接受", "primary"],
  edit: ["确认接受提案", "编辑并接受", "primary"],
  declare_core_conflict: ["确认登记冲突", "登记冲突", "primary"],
  resolve_core_conflict: ["确认裁决冲突", "确认裁决", "primary"],
  withdraw_core: ["确认撤回授权", "确认撤回", "danger"],
  replace_core: ["确认替换 Core 规则", "确认替换", "primary"],
  create_global: ["确认授权 Global 记忆", "确认授权", "primary"],
  deprecate: ["确认弃用记录", "确认弃用", "danger"],
  support_replace: ["确认替换支持合同", "确认替换", "primary"],
  reauthorize: ["确认再授权提案", "确认再授权", "primary"],
};
async function actOnProposal(button) {
  const { proposalId, revision, frontier, reviewDigest, requestId, proposalDisposition } = button.dataset;
  if (document.hidden || !state.active || proposalId !== state.selected?.object || revision !== state.selected?.revision) return;
  if (
    state.acceptance?.status === "pending"
    || (state.acceptance?.status === "unknown" && state.acceptance?.input?.request_id === requestId)
  ) {
    showAcceptanceReceipt();
    return;
  }
  const input = { request_id: requestId, proposal_id: proposalId, revision, frontier, review_digest: reviewDigest };
  const action = button.dataset.proposalAccept;
  let [title, confirmLabel, tone] = proposalConfirmMeta[action] || ["确认接受提案", "确认接受", "primary"];
  let prompt = ({ merge: "合并并接受", edit: "编辑并接受" }[action] || "接受")
    + "刚才显示的提案修订 " + revision + "？";
  if (action === "declare_core_conflict") {
    prompt = "确认登记提案修订 " + revision + " 中两份 Global 规则的冲突，并创建待裁决提案？此步骤不选边。";
  }
  if (action === "resolve_core_conflict") {
    input.keep_core_atom = button.dataset.keepCoreAtom;
    prompt = "保留修订 " + input.keep_core_atom + "，并撤回另一侧的现行授权及 Core 成员关系？不会授予新权限。";
  }
  if (action === "withdraw_core") {
    prompt = "按提案修订 " + revision + " 明确撤回当前授权并移出 Core？历史不会改写。";
  }
  if (action === "replace_core") {
    prompt = "按提案修订 " + revision + " 撤回旧规则的现行授权，并以所显示的新规则替换同一个 Core 成员？历史不会改写。";
  }
  if (action === "create_global") {
    prompt = "确认将提案修订 " + revision + " 的内容授权为 Global Atom，并采用所列支持修订？来源范围不变。";
  }
  if (action === "deprecate") {
    prompt = button.dataset.targetKind === "procedure"
      ? "按提案修订 " + revision + " 弃用这份 Procedure？它将退出现行方法，原修订与历史保留。"
      : "按提案修订 " + revision + " 弃用这份 Atom？原正文与授权保留，依赖将重新校验。";
  }
  if (action === "support_replace") {
    prompt = "按提案修订 " + revision + " 替换支持并发布新合同？原正文与历史保留，依赖将重新校验。";
  }
  if (action === "edit") {
    if (button.dataset.atomEditValue) input.atom_edit = JSON.parse(button.dataset.atomEditValue);
    else input.procedure_edit = JSON.parse(button.dataset.procedureEditValue);
  }
  const reauthorize = action === "reauthorize";
  if (reauthorize) {
    input.reauthorize = true;
    prompt = "将提案修订 " + revision + " 再授权为新记录？原删除不变，不会恢复旧对象或来源。";
  }
  if (proposalDisposition === "defer") {
    const fields = button.closest("[data-disposition-fields]");
    const wait = fields.querySelector("[data-proposal-waiting]");
    if (!wait.value) {
      fields.querySelector("[data-disposition-status]").textContent = "请先选择等待条件。";
      wait.focus();
      return;
    }
    [title, confirmLabel, tone] = ["确认延期提案", "确认延期", "primary"];
    input.decision = { kind: "defer", waiting_on: wait.value };
    prompt = "延期提案修订 " + revision + "，等待「" + wait.selectedOptions[0].textContent + "」？";
  } else if (proposalDisposition === "reject") {
    [title, confirmLabel, tone] = ["确认拒绝提案", "确认拒绝", "danger"];
    input.decision = { kind: "reject" };
    prompt = "拒绝刚才显示的提案修订 " + revision + "？相同内容与证据不会重新提交审核。";
  }
  if (!(await confirmAction({ title, message: prompt, confirmLabel, tone }))) return;
  if (document.hidden || !state.active || proposalId !== state.selected?.object || revision !== state.selected?.revision) return;
  if (state.acceptance?.status === "pending") return;
  sendProposalAction({ input, reauthorize });
}
async function submitAtomCorrection(button) {
  const { atomId, revision, frontier, requestId } = button.dataset;
  if (document.hidden || !state.active || atomId !== state.selected?.object || revision !== state.selected?.revision) return;
  if (["pending", "unknown"].includes(state.acceptance?.status)) return;
  const content = readAtomEdit(button.closest("[data-atom-correction]"));
  if (!content) return;
  const ok = await confirmAction({
    title: "提交修正提案",
    message: "为所选修订提交修正提案？当前记忆不会改写。",
    confirmLabel: "确认提交",
  });
  if (!ok || document.hidden || !state.active || atomId !== state.selected?.object || revision !== state.selected?.revision) return;
  if (["pending", "unknown"].includes(state.acceptance?.status)) return;
  sendProposalAction({
    authoring: "correction", input: { request_id: requestId, atom_id: atomId, base_revision_id: revision, frontier, content },
  });
}
async function submitProcedureSuspend(button) {
  const { revision, frontier, requestId } = button.dataset;
  if (!state.active || document.hidden || state.selected?.kind !== "procedure_revision" || state.selected.revision !== revision
      || ["pending", "unknown"].includes(state.acceptance?.status)) return;
  const ok = await confirmAction({
    title: "停用方法修订",
    message: `停用方法修订 ${revision}？它将退出普通路由。正文、支持合同与历史保留。`,
    confirmLabel: "确认停用",
    tone: "danger",
  });
  if (!ok || !state.active || document.hidden || state.selected?.kind !== "procedure_revision" || state.selected.revision !== revision
      || ["pending", "unknown"].includes(state.acceptance?.status)) return;
  sendProposalAction({ procedureSuspend: true, input: { request_id: requestId, revision, frontier } });
}
async function reviewNegative(button) {
  const { negativeEvidenceId, reviewRevision, frontier, requestId, negativeDecision: decision } = button.dataset;
  const selectedKind = state.selected?.kind;
  const allowed = selectedKind === "procedure_revision"
    || (selectedKind === "procedure_negative_evidence" && state.selected.object === negativeEvidenceId);
  if (!state.active || document.hidden || !allowed || ["pending", "unknown"].includes(state.acceptance?.status)) return;
  const prompts = {
    resolve_as_ineffective: ["确认复核结论", "确认这次使用未达到预期效果并保留原记录？", "确认提交", "primary"],
    dismiss_attribution: ["驳回归因", "驳回这条归因并保留原观察？", "确认驳回", "primary"],
    confirm_harm: ["确认伤害并停用", "确认伤害并停用该方法修订？", "确认停用", "danger"],
    request_revision: ["提交修订提案", "为这条负面证据提交修订提案？不会直接改变方法或复核状态。", "确认提交", "primary"],
  };
  if (!Object.hasOwn(prompts, decision)) return;
  const [title, message, confirmLabel, tone] = prompts[decision];
  if (!(await confirmAction({ title, message, confirmLabel, tone }))) return;
  if (!state.active || document.hidden || ["pending", "unknown"].includes(state.acceptance?.status)) return;
  const input = { request_id: requestId, negative_evidence_id: negativeEvidenceId, review_revision: reviewRevision, frontier };
  if (decision !== "request_revision") input.decision = decision;
  sendProposalAction({ operation: decision === "request_revision" ? "negative-revision" : "negative-review", input });
}
function atomCreationScope() {
  const { kind, task_id, repository_id } = state.query.selection;
  if (kind === "task") return { kind, task_id };
  if (kind === "repository") return { kind, repository_instance_id: repository_id };
  return null;
}
$("atom-create-open").onclick = async () => {
  if (!state.active || document.hidden || state.route !== "memories") return;
  if (["pending", "unknown"].includes(state.acceptance?.status)) return;
  const scope = atomCreationScope();
  if (!scope) {
    cancel();
    clearDirectory();
    $("scope-dialog").showModal();
    await loadDirectory(false);
    $("scope-notice").textContent = "请先选择一个具体项目或任务范围，选定后即可新建提案。";
    return;
  }
  if (!state.frontier) return;
  const dialog = $("atom-create-dialog"), body = $("atom-create-body");
  cancel();
  const controller = new AbortController();
  state.controller = controller;
  body.textContent = "正在核对范围…";
  dialog.showModal();
  try {
    const result = await api("read", { kind: "proposal_creation_form", scope, frontier: state.frontier }, controller.signal);
    if (state.controller !== controller || !dialog.open || document.hidden) return;
    if (result.html) fragmentInto(body, result.html);
    else body.textContent = "所选范围已变化或不可新建；关闭后刷新再试。";
  } catch {
    if (state.controller === controller && dialog.open) body.textContent = "无法打开新建表单；没有写入。";
  } finally {
    if (state.controller === controller) state.controller = null;
  }
};
$("atom-create-close").onclick = () => $("atom-create-dialog").close();
$("atom-create-dialog").onclose = () => $("atom-create-body").replaceChildren();
$("atom-create-dialog").onclick = (event) => {
  if (event.target === $("atom-create-dialog")) $("atom-create-dialog").close();
};
const SEED_PRESETS = {
  build: {
    kind: "workflow",
    title: "仓库构建与最小验证闭环",
    description: "在本仓库修改代码后需要快速编译、格式化与运行定向测试时启用；不适用于纯文档或非本仓库任务。",
    excludes: "纯文档或外部无关仓库改动",
  },
  deploy: {
    kind: "workflow",
    title: "本地发布与常驻服务原子部署",
    description: "需要将本地变更构建发布并安全重启常驻服务时启用；不适用于开发期临时调试。",
    excludes: "仅跑单元测试不更新本地安装",
  },
  debug: {
    kind: "diagnostic",
    title: "高频故障诊断与恢复清单",
    description: "出现服务启动失败、队列停滞或关键测试回归时启用；不适用于常规新功能开发。",
    excludes: "常规功能开发与代码重构",
  },
};
$("atom-create-body").onchange = (event) => {
  const select = event.target.closest("[data-creation-kind]");
  if (!select) return;
  const form = select.form;
  const isSeed = select.value === "procedure_seed";
  const atomBox = form.querySelector("[data-creation-content]");
  const seedBox = form.querySelector("[data-procedure-seed-content]");
  if (atomBox) {
    atomBox.hidden = isSeed;
    atomBox.querySelectorAll("input,textarea").forEach((el) => { el.required = !isSeed && el.name !== "object"; });
  }
  if (seedBox) {
    seedBox.hidden = !isSeed;
    seedBox.querySelectorAll("input[name=seed_title],textarea[name=seed_description]").forEach((el) => { el.required = isSeed; });
  }
};
$("atom-create-body").onclick = (event) => {
  if (event.target.closest("[data-atom-create-cancel]")) {
    $("atom-create-dialog").close();
    return;
  }
  const btn = event.target.closest("[data-seed-preset]");
  if (!btn) return;
  const preset = SEED_PRESETS[btn.dataset.seedPreset];
  const form = btn.closest("form");
  if (!preset || !form) return;
  form.elements.procedure_kind.value = preset.kind;
  form.elements.seed_title.value = preset.title;
  form.elements.seed_description.value = preset.description;
  form.elements.seed_excludes.value = preset.excludes;
};
$("atom-create-body").onsubmit = async (event) => {
  event.preventDefault();
  const form = event.target;
  if (form.id !== "atom-creation-form" || !state.active || document.hidden || !$("atom-create-dialog").open) return;
  if (["pending", "unknown"].includes(state.acceptance?.status)) return;
  const scope = atomCreationScope();
  const formScope = JSON.parse(form.dataset.scope);
  if (!scope || scope.kind !== formScope.kind || (scope.task_id || scope.repository_instance_id)
    !== (formScope.task_id || formScope.repository_instance_id)) return;
  const kind = form.elements.kind.value;
  let content;
  if (kind === "procedure_seed") {
    const title = (form.elements.seed_title?.value || "").trim();
    const description = (form.elements.seed_description?.value || "").trim();
    if (!title || !description) return;
    const excludes = (form.elements.seed_excludes?.value || "").split("\n").map((s) => s.trim()).filter(Boolean);
    content = { kind: form.elements.procedure_kind.value, title, description, excludes };
  } else {
    content = readAtomEdit(form.querySelector("[data-creation-content]"));
    if (!content) return;
  }
  const ok = await confirmAction({
    title: "提交新建提案",
    message: kind === "procedure_seed"
      ? "在所选仓库提交主题方法种子提案？接受后后台将围绕该适用场景持续补全。"
      : "在所选范围内提交新建提案？此操作不会发布记忆。",
    confirmLabel: "确认提交",
  });
  if (!ok || !state.active || document.hidden || !$("atom-create-dialog").open) return;
  if (["pending", "unknown"].includes(state.acceptance?.status)) return;
  const input = { request_id: form.dataset.requestId, frontier: form.dataset.frontier, scope, kind, content };
  $("atom-create-dialog").close();
  sendProposalAction({ authoring: "creation", input });
};
function sendProposalAction(receipt) {
  cancel();
  state.selected = null;
  $("detail-body").replaceChildren();
  $("detail-ref").textContent = "";
  state.acceptance = receipt;
  void resolveAcceptance(receipt);
}
async function readSources(item, after, frontier, controller, scroll = 0) {
  const result = await api(
    "read",
    { kind: "sources", reference: item.key, revision: item.revision, frontier, after },
    controller.signal,
  );
  if (state.controller !== controller || document.hidden) return;
  if (result.conflict) {
    state.links = { after: null, frontier: null, next: null };
    $("detail-ref").textContent = "";
    fragmentInto(
      $("detail-body"),
      `<p>关联水位有更新；没有拼接旧页。</p>
      <button class="button" type="button" data-sources-open>从头读取关联</button>
      <button class="button" type="button" data-detail-open>← 返回记录详情</button>`,
    );
    navigationControls();
    return;
  }
  if (patchHtml($("detail-body"), result.html)) {
    $("detail-body").scrollTop = scroll;
  }
  navigationControls();
  $("detail-ref").textContent = item.revision;
  state.links = { after, frontier: result.frontier, next: result.next_cursor };
  const nextBtn = $("detail-body").querySelector("[data-sources-next]");
  if (nextBtn) nextBtn.disabled = !result.next_cursor;
}
async function openSources(after = null) {
  const item = state.selected;
  if (!item?.revision || !state.active || document.hidden) return;
  const frontier = after ? state.links?.frontier : state.frontier;
  if (frontier === null || frontier === undefined) return;
  cancel();
  const controller = new AbortController();
  state.controller = controller;
  state.content = null;
  state.revisions = null;
  state.links = { after, frontier, next: null };
  setLoading($("detail-body"), true);
  try {
    await readSources(item, after, frontier, controller);
  } catch (error) {
    if (state.controller === controller && !controller.signal.aborted) {
      state.links = null;
      const msg = errorHint(error, "来源关联暂不可读取，请稍后重试。");
      renderDetailError("来源关联暂不可读取", msg, { label: "← 返回记录详情", onClick: () => select(item) });
      notice(msg);
    }
  } finally {
    if (state.controller === controller) {
      state.controller = null;
      setLoading($("detail-body"), false);
    }
  }
}
function followRecord(item, restore = null) {
  const current = state.selected;
  if (!current) {
    if (state.route === "sources" && sourceQuery.source_instance_id) {
      const parent = {
        catalog: true,
        scroll: $("detail-body").scrollTop,
        episodePager: episodePager ? { ...episodePager, cursors: [...episodePager.cursors] } : null,
      };
      select({ ...item, path: [parent] }, restore);
      return;
    }
    select({ ...item, direct: true, path: [] }, restore);
    return;
  }
  const path = current.path || [];
  if (path.length >= 16) {
    notice("阅读路径已到上限，请先返回上一页。");
    return;
  }
  const parent = {
    item: {
      key: current.key,
      revision: current.revision,
      object: current.object,
      kind: current.kind,
      surface: current.surface,
      direct: current.direct,
      usagePage: current.usagePage ? { ...current.usagePage } : null,
    },
    scroll: $("detail-body").scrollTop,
    content: state.content
      ? { representation: state.content.representation, after: state.content.after }
      : null,
    links: state.links ? { after: state.links.after, frontier: state.links.frontier } : null,
    revisions: state.revisions
      ? { after: state.revisions.after, frontier: state.revisions.frontier }
      : null,
  };
  select({ ...item, direct: current.direct, path: [...path, parent] }, restore);
}
function followSource(button) {
  followRecord({
    key: button.dataset.linkKey,
    revision: button.dataset.revision,
    object: button.dataset.object,
    kind: button.dataset.kind,
  });
}
function returnSource() {
  const path = state.selected?.path || [];
  const previous = path.at(-1);
  if (!previous) return;
  if (previous.search) {
    state.selected = null;
    state.content = null;
    state.links = null;
    state.revisions = null;
    cancel();
    $("detail-ref").textContent = "";
    setLoading($("detail-body"), true);
    void refresh(previous);
    return;
  }
  if (previous.archive) {
    state.selected = null;
    state.content = null;
    state.links = null;
    state.revisions = null;
    archive = previous.archive;
    openArchive(
      archive.query,
      archive.after,
      archive.parent,
      previous.scroll,
      archive.frontier,
      archive.page || 1,
      archive.cursors || [null],
    );
    return;
  }
  if (previous.catalog) {
    state.selected = null;
    state.content = null;
    state.links = null;
    state.revisions = null;
    cancel();
    $("detail-ref").textContent = "";
    $("detail-back").hidden = true;
    setLoading($("detail-body"), true);
    void refresh(previous);
    return;
  }
  select({ ...previous.item, path: path.slice(0, -1) }, previous);
}
function initEpisodePagerFromDom() {
  const section = $("detail-body").querySelector("[data-session-episodes]");
  if (!section || section.dataset.timelineState !== "ready") {
    episodePager = null;
    return;
  }
  const nextBtn = section.querySelector("[data-session-episodes-next]");
  const nextCursor = nextBtn?.dataset.sessionEpisodesNext || null;
  const limit = Number(section.dataset.pageLimit) || 12;
  const totalCount = Number(section.dataset.totalCount) || 0;
  const initialCount = Number(section.dataset.initialCount) || Math.min(limit, totalCount);
  const descending = (section.dataset.order || "desc") === "desc";
  episodePager = {
    sessionId: section.dataset.sessionId || "",
    sourceId: section.dataset.sourceInstanceId || null,
    page: 1,
    limit,
    descending,
    cursors: nextCursor ? [null, nextCursor] : [null],
    offsets: [0, initialCount],
    counts: [initialCount],
    nextCursor,
    frontier: section.dataset.frontier || null,
    totalCount,
  };
  syncEpisodePagerDom(section);
}
function syncEpisodePagerDom(section) {
  if (!section || !episodePager) return;
  const before = episodePager.offsets?.[episodePager.page - 1] ?? (episodePager.page - 1) * episodePager.limit;
  const curCount = episodePager.counts?.[episodePager.page - 1] ?? 0;
  const remaining = Math.max(0, (episodePager.totalCount || 0) - (before + curCount));
  const totalPages = episodePager.nextCursor
    ? episodePager.page + Math.max(1, Math.ceil(remaining / episodePager.limit))
    : Math.max(1, episodePager.page);
  section.dataset.order = episodePager.descending ? "desc" : "asc";
  section.dataset.paginated = episodePager.page > 1 || episodePager.limit !== 12 || !episodePager.descending ? "1" : "0";
  section.dataset.sourceInstanceId = episodePager.sourceId || "";
  for (const btn of section.querySelectorAll("[data-session-episodes-first]")) {
    btn.disabled = episodePager.page <= 1;
  }
  for (const btn of section.querySelectorAll("[data-session-episodes-prev]")) {
    btn.disabled = episodePager.page <= 1;
  }
  for (const info of section.querySelectorAll("[data-session-episodes-page-info]")) {
    info.textContent = `第 ${episodePager.page} / ${totalPages} 页`;
  }
  for (const btn of section.querySelectorAll("[data-session-episodes-next], [data-session-episodes-next-btn]")) {
    btn.disabled = !episodePager.nextCursor;
    if (episodePager.nextCursor) {
      btn.setAttribute("data-session-episodes-next", episodePager.nextCursor);
      btn.removeAttribute("data-session-episodes-next-btn");
    } else {
      btn.removeAttribute("data-session-episodes-next");
      btn.setAttribute("data-session-episodes-next-btn", "");
    }
    btn.dataset.frontier = episodePager.frontier || "";
  }
  for (const sel of section.querySelectorAll("[data-session-episodes-limit]")) {
    sel.value = String(episodePager.limit);
  }
  for (const sel of section.querySelectorAll("[data-session-episodes-order]")) {
    sel.value = episodePager.descending ? "desc" : "asc";
  }
}
async function loadSessionEpisodesPage(targetPage, newLimit = null, restoreScroll = null, newDescending = null) {
  const section = $("detail-body").querySelector("[data-session-episodes]");
  if (!section) return;
  if (!episodePager || episodePager.sourceId !== (section.dataset.sourceInstanceId || null)) {
    initEpisodePagerFromDom();
  }
  if (!episodePager || !episodePager.sessionId) return;
  const limit = newLimit || episodePager.limit;
  const descending = newDescending === null ? Boolean(episodePager.descending) : Boolean(newDescending);
  if ((newLimit && newLimit !== episodePager.limit) || descending !== Boolean(episodePager.descending)) {
    episodePager = { ...episodePager, limit, descending, page: 1, cursors: [null], offsets: [0], counts: [] };
    targetPage = 1;
  }
  if (targetPage < 1) return;
  const cursor = targetPage === 1 ? null : episodePager.cursors[targetPage - 1] ?? null;
  if (targetPage > 1 && !cursor) return;
  const before = targetPage === 1 ? 0 : (episodePager.offsets?.[targetPage - 1] ?? (targetPage - 1) * limit);
  const startIndex = descending
    ? Math.max(1, (episodePager.totalCount || 1) - before)
    : before + 1;
  episodeController?.abort();
  const controller = new AbortController();
  episodeController = controller;
  const seq = ++episodeSeq;
  episodePager.pendingPage = targetPage;
  const list = section.querySelector("[data-session-episodes-list]");
  setLoading(list, true);
  try {
    const page = await api(
      "read",
      {
        kind: "session_episodes",
        session_id: episodePager.sessionId,
        source_instance_id: episodePager.sourceId,
        after: cursor,
        expected_frontier: null,
        limit,
        start_index: startIndex,
        descending,
      },
      controller.signal,
    );
    if (
      state.route !== "sources"
      || episodeController !== controller
      || seq !== episodeSeq
      || !section.isConnected
      || document.hidden
    ) return;
    if (page.conflict) {
      episodePager.pendingPage = null;
      notice("会话片段水位已变化；请刷新后重新读取。");
      refresh();
      return;
    }
    if (list) list.replaceChildren(htmlFragment(page.html || ""));
    const pageCount = Number.isFinite(Number(page.count))
      ? Number(page.count)
      : (list ? list.querySelectorAll("[data-episode-id], [data-digest-id]").length : 0);
    episodePager.page = targetPage;
    episodePager.pendingPage = null;
    episodePager.limit = limit;
    episodePager.descending = descending;
    episodePager.nextCursor = page.next_cursor || null;
    episodePager.frontier = page.frontier || episodePager.frontier;
    if (page.matching_count !== null && page.matching_count !== undefined) {
      episodePager.totalCount = Number(page.matching_count) || episodePager.totalCount;
    }
    episodePager.cursors[targetPage - 1] = cursor;
    episodePager.cursors[targetPage] = page.next_cursor || null;
    episodePager.offsets = episodePager.offsets || [0];
    episodePager.counts = episodePager.counts || [];
    episodePager.offsets[targetPage - 1] = before;
    episodePager.offsets[targetPage] = before + pageCount;
    episodePager.counts[targetPage - 1] = pageCount;
    syncEpisodePagerDom(section);
    const body = $("detail-body");
    if (restoreScroll !== null) body.scrollTop = restoreScroll;
    else body.scrollTop = Math.max(0, section.offsetTop - 12);
  } catch (error) {
    if (error.name !== "AbortError" && episodeController === controller && section.isConnected) {
      notice("读取片段页面失败，请稍后重试。");
    }
  } finally {
    if (episodeController === controller) {
      episodeController = null;
      setLoading(list, false);
    }
  }
}
async function readRevisions(item, after, frontier, controller, scroll = 0) {
  const result = await api(
    "read",
    { kind: "revisions", reference: item.key, revision: item.revision, frontier, after },
    controller.signal,
  );
  if (state.controller !== controller || document.hidden) return;
  if (result.conflict) {
    state.revisions = { after: null, frontier: null, next: null };
    $("detail-ref").textContent = "";
    fragmentInto(
      $("detail-body"),
      `<p>历史水位有更新；没有拼接两次结果。</p>
      <button class="button" type="button" data-revisions-open>从头读取历史</button>
      <button class="button" type="button" data-detail-open>← 返回记录详情</button>`,
    );
    navigationControls();
    return;
  }
  if (patchHtml($("detail-body"), result.html)) {
    $("detail-body").scrollTop = scroll;
  }
  navigationControls();
  $("detail-ref").textContent = item.revision;
  state.revisions = { after, frontier: result.frontier, next: result.next_cursor };
  const nextBtn = $("detail-body").querySelector("[data-revisions-next]");
  if (nextBtn) nextBtn.disabled = !result.next_cursor;
}
async function openRevisions(after = null) {
  const item = state.selected;
  if (!item?.revision || !state.active || document.hidden) return;
  const frontier = after ? state.revisions?.frontier : state.frontier;
  if (frontier === null || frontier === undefined) return;
  cancel();
  const controller = new AbortController();
  state.controller = controller;
  state.links = null;
  state.content = null;
  state.revisions = { after, frontier, next: null };
  setLoading($("detail-body"), true);
  try {
    await readRevisions(item, after, frontier, controller);
  } catch (error) {
    if (state.controller === controller && !controller.signal.aborted) {
      state.revisions = null;
      const msg = errorHint(error, "历史版本暂不可读取，请稍后重试。");
      renderDetailError("历史版本暂不可读取", msg, { label: "← 返回记录详情", onClick: () => select(item) });
      notice(msg);
    }
  } finally {
    if (state.controller === controller) {
      state.controller = null;
      setLoading($("detail-body"), false);
    }
  }
}
async function readContent(item, representation, after, controller, scroll = 0) {
  const query = {
    kind: "content", reference: item.key, revision: item.revision, frontier: state.frontier, representation, after,
  };
  const result = await api("read", query, controller.signal);
  if (state.controller !== controller || document.hidden) return;
  if (result.conflict) {
    state.content = null;
    $("detail-ref").textContent = "";
    fragmentInto(
      $("detail-body"),
      '<p>数据水位已更新，请返回重试。</p><button class="button" type="button" data-detail-open>← 返回记录详情</button>',
    );
    navigationControls();
    return;
  }
  const bodyEl = $("detail-body");
  const contentSig = JSON.stringify([result.html, result.text ?? null]);
  if (bodyEl._lastDetailSig !== contentSig) {
    fragmentInto(bodyEl, result.html);
    bodyEl._lastDetailSig = contentSig;
    const chunk = bodyEl.querySelector(".chunk-text");
    if (chunk) chunk.textContent = result.text;
    bodyEl.scrollTop = scroll;
  }
  navigationControls();
  // Retain only the requested identity/cursor for fresh authorization checks;
  // never retain text, previews, ranges or byte counts outside the DOM.
  state.content = {
    representation,
    after,
    previous: result.previous_cursor,
    next: result.next_cursor,
  };
  $("detail-ref").textContent = result.state === "ready" ? item.revision : "";
}
async function openContent(representation, after = null) {
  const item = state.selected;
  if (!item?.revision || !state.active || document.hidden) return;
  cancel();
  const controller = new AbortController();
  state.controller = controller;
  state.links = null;
  state.revisions = null;
  state.content = { representation, after };
  setLoading($("detail-body"), true);
  try {
    await readContent(item, representation, after, controller);
  } catch (error) {
    if (state.controller === controller && !controller.signal.aborted) {
      state.content = null;
      const msg = errorHint(error, "分段读取失败，请稍后重试。");
      renderDetailError("分段正文暂不可读取", msg, { label: "← 返回记录详情", onClick: () => select(item) });
      notice(msg);
    }
  } finally {
    if (state.controller === controller) {
      state.controller = null;
      setLoading($("detail-body"), false);
    }
  }
}
async function select(item, restore = null) {
  state.content = restore?.content || null;
  state.revisions = restore?.revisions || null;
  state.links = restore?.links || null;
  cancel();
  const controller = new AbortController();
  state.controller = controller;
  state.selected = item;
  markSelectedItem();
  setLoading($("detail-body"), true);
  try {
    await readSelection(item, controller, restore?.scroll || 0);
  } catch (error) {
    if (state.controller === controller && !controller.signal.aborted) {
      const msg = errorHint(error, "无法读取该记录，可能编号无效、已变更或本地服务繁忙。");
      renderDetailError("未能读取该记录", msg);
      notice(msg);
    }
  } finally {
    if (state.controller === controller) {
      state.controller = null;
      setLoading($("detail-body"), false);
    }
  }
}
async function readSelection(item, controller, scroll = 0) {
  // With no preceding list, an exact read has no minimum frontier. Continuations keep their pinned boundary.
  state.frontier ??= "0";
  if (item.surface === "inbox" || item.surface === "system")
    await detail(item, state.frontier, controller, scroll);
  else if (state.revisions)
    await readRevisions(
      item,
      state.revisions.after,
      state.revisions.after ? state.revisions.frontier : state.frontier,
      controller,
      scroll,
    );
  else if (state.content)
    await readContent(item, state.content.representation, state.content.after, controller, scroll);
  else if (state.links)
    await readSources(
      item,
      state.links.after,
      state.links.after ? state.links.frontier : state.frontier,
      controller,
      scroll,
    );
  else await detail(item, state.frontier, controller, scroll);
}
function syncArchivePagerDom() {
  const box = $("detail-body").querySelector(".source-archive");
  if (!box || !archive) return;
  const pageNum = archive.page || 1;
  const rawTotalPages = Math.max(1, Number(box.dataset.archiveTotalPages) || 1);
  const totalPages = archive.next ? Math.max(pageNum + 1, rawTotalPages) : Math.max(pageNum, rawTotalPages);
  const upLabel = archive.parent ? "← 返回版本列表" : "← 返回会话";
  for (const btn of box.querySelectorAll("[data-archive-up]")) btn.textContent = upLabel;
  for (const btn of box.querySelectorAll("[data-archive-first]")) btn.disabled = pageNum <= 1;
  for (const btn of box.querySelectorAll("[data-archive-prev]")) btn.disabled = pageNum <= 1;
  for (const info of box.querySelectorAll("[data-archive-page-info]")) {
    info.textContent = `第 ${pageNum} / ${totalPages} 页`;
  }
  for (const btn of box.querySelectorAll("[data-archive-next]")) btn.disabled = !archive.next;
}
async function readArchive(controller, scroll = 0, { background = false, retried = false } = {}) {
  const current = archive;
  const page = await api(
    "read",
    {
      kind: "source_archive",
      query: current.query,
      after: current.after,
      expected_frontier: null,
    },
    controller.signal,
  );
  if (state.controller !== controller || document.hidden || archive !== current) return;
  $("detail-ref").textContent = "";
  $("detail-back").hidden = true;
  if (page.conflict) {
    if (!current.after && !retried) {
      return readArchive(controller, scroll, { background, retried: true });
    }
    if (background) {
      notice("原始对话有新更新，点击「首页」查看最新记录。");
      return;
    }
    archive = { ...current, after: null, frontier: null, next: null, page: 1, cursors: [null] };
    fragmentInto(
      $("detail-body"),
      `<p>原始对话已更新，请回到首页重新读取。</p>
      <button class="button" type="button" data-archive-first>回到首页</button>
      <button class="button" type="button" data-archive-up>返回会话</button>`,
    );
    return;
  }
  const cursors = [...(current.cursors || [null])];
  const pageNum = current.page || 1;
  cursors[pageNum - 1] = current.after;
  cursors[pageNum] = page.next_cursor || null;
  archive = { ...current, query: page.query, frontier: page.frontier, next: page.next_cursor, page: pageNum, cursors };
  if (patchHtml($("detail-body"), page.html)) $("detail-body").scrollTop = scroll;
  syncArchivePagerDom();
}
async function openArchive(query, after = null, parent = null, scroll = 0, frontier = null, page = 1, cursors = [null]) {
  if (!state.active || document.hidden) return;
  cancel();
  const controller = new AbortController();
  state.controller = controller;
  state.selected = null;
  state.content = null;
  state.links = null;
  state.revisions = null;
  state.comparison = null;
  archive = { query, after, parent, frontier, next: null, page, cursors: [...cursors] };
  setLoading($("detail-body"), true);
  try {
    await readArchive(controller, scroll);
  } catch (error) {
    if (state.controller === controller && !controller.signal.aborted) {
      const msg = errorHint(error, "归档记录暂不可读，请返回会话或稍后重试。");
      renderDetailError("归档记录暂不可读", msg, { label: "← 返回会话", onClick: () => archiveUp() });
      notice(msg);
    }
  } finally {
    if (state.controller === controller) {
      state.controller = null;
      setLoading($("detail-body"), false);
    }
  }
}
function archiveUp() {
  if (archive?.parent) {
    const parent = archive.parent;
    openArchive(parent.query, parent.after, null, parent.scroll, parent.frontier, parent.page || 1, parent.cursors || [null]);
  } else {
    cancel();
    archive = null;
    state.selected = null;
    setLoading($("detail-body"), true);
    refresh();
  }
}
async function readCatalogue(controller, { background = false, retried = false, restore = null } = {}) {
  const page = await api(
    "read",
    {
      kind: "source_catalog",
      query: { ...sourceQuery, selection: state.query.selection },
      after: state.after,
      expected_frontier: state.after ? state.frontier : null,
    },
    controller.signal,
  );
  if (state.controller !== controller || document.hidden || state.route !== "sources") return;
  const listScroll = $("memory-items").scrollTop,
    detailScroll = $("detail-body").scrollTop;
  if (page.conflict) {
    if (!retried && (!state.after || !background)) {
      // A later page cannot be re-pinned; restart from the first page and keep the selected source.
      state.after = null;
      state.pageStack = [];
      state.frontier = null;
      state.next = null;
      return readCatalogue(controller, { background, retried: true, restore });
    }
    if (background) {
      notice("会话列表有新变化，点击「首页」或「刷新」查看最新内容。");
      return;
    }
    clear();
    state.after = null;
    state.pageStack = [];
    state.frontier = null;
    state.next = null;
    updateListPager();
    notice("会话列表已更新，请点击「刷新」重新加载。");
    return;
  }
  state.frontier = page.frontier;
  state.next = page.next_cursor;
  sourceQuery = page.query;
  if (restoreSourceControls) {
    $("source-session").value = page.query.session_id || "";
    $("source-imported").checked = Boolean(page.query.imported_only);
    $("source-unassigned").checked = page.query.unassigned_only;
    $("source-subagents").checked = Boolean(page.query.include_subagents);
    restoreSourceControls = false;
  }
  updateListHtml(page.html, listScroll);
  // A known exact source record need not belong to the current catalogue page.
  if (state.selected) await readSelection(state.selected, controller, detailScroll);
  else if (archive) await readArchive(controller, detailScroll, { background });
  else {
    $("detail-back").hidden = true;
    $("detail-ref").textContent = "";
    const body = $("detail-body");
    const paginated = body.querySelector("[data-session-episodes][data-paginated='1']");
    if (
      background
      && paginated
      && page.query.source_instance_id
      && paginated.dataset.sourceInstanceId === page.query.source_instance_id
    ) {
      const fresh = htmlFragment(page.detail_html);
      const freshBadges = fresh.querySelector(".episode-timeline-badges");
      const curBadges = paginated.querySelector(".episode-timeline-badges");
      if (freshBadges && curBadges) curBadges.replaceChildren(...freshBadges.childNodes);
      const freshSub = fresh.querySelector(".source-subtitle");
      const curSub = body.querySelector(".source-subtitle");
      if (freshSub && curSub) curSub.textContent = freshSub.textContent;
    } else {
      const replaced = patchHtml(body, page.detail_html);
      if (replaced || !episodePager || episodePager.sourceId !== (page.query.source_instance_id || null)) {
        initEpisodePagerFromDom();
      }
      if (
        restore?.catalog
        && restore.episodePager
        && restore.episodePager.sourceId === page.query.source_instance_id
        && (restore.episodePager.page > 1 || restore.episodePager.limit !== 12 || !restore.episodePager.descending)
      ) {
        episodePager = { ...restore.episodePager, cursors: [...restore.episodePager.cursors] };
        await loadSessionEpisodesPage(
          restore.episodePager.page,
          restore.episodePager.limit,
          restore.scroll,
          Boolean(restore.episodePager.descending),
        );
      } else if (replaced || restore?.catalog) {
        body.scrollTop = restore?.catalog ? restore.scroll : detailScroll;
      }
    }
  }
  const totalCount = page.matching_count === null ? null : Number(page.matching_count);
  $("page-count").textContent =
    totalCount === null
      ? `本页 ${page.count} 条`
      : totalCount === page.count && !state.after && !page.next_cursor
        ? `共 ${totalCount} 条`
        : `本页 ${page.count} / 共 ${totalCount} 条`;
  const conditions = [];
  if (page.query.session_id) conditions.push("会话 " + page.query.session_id);
  if (page.query.imported_only) conditions.push("已导入/追踪中");
  if (page.query.unassigned_only) conditions.push("未归属项目");
  if (page.query.include_subagents) conditions.push("含子会话");
  $("source-picked").textContent = conditions.length ? "已筛选：" + conditions.join(" · ") : "";
  $("source-clear").hidden = conditions.length === 0;
  updateListPager();
  notice(page.state === "ready" ? "" : `当前范围暂不可读取（${page.state}）。`);
  if (!state.after && page.state === "ready" && !state.selected && !archive) {
    saveRouteCache(routeCacheKey("sources"), {
      frontier: page.frontier,
      next: page.next_cursor,
      html: page.html,
      detailHtml: page.detail_html,
      pageCount: $("page-count").textContent,
      picked: $("source-picked").textContent,
    });
  }
}
// Selecting a source keeps the current list page; changing filters restarts from the first page.
function changeSourceQuery(patch, keepPage = false) {
  cancel();
  archive = null;
  episodePager = null;
  state.selected = null;
  state.content = null;
  state.links = null;
  state.revisions = null;
  sourceQuery = { ...sourceQuery, ...patch };
  if (!keepPage) {
    state.after = null;
    state.pageStack = [];
    state.frontier = null;
    state.next = null;
  }
  setLoading($("detail-body"), true);
  markSelectedItem();
  refresh();
}
const SOURCE_RECORD_KINDS = { "obs:": "source_observation", "src:": "source_receipt" };
function parseSessionFilterInput(raw) {
  const value = raw.trim();
  if (!value) return null;
  if (value.startsWith("session-") && value.includes(":")) {
    return value.split(":")[1] || value;
  }
  return value;
}
$("source-filter").onsubmit = (event) => {
  event.preventDefault();
  const value = $("source-session").value.trim();
  const recordKind = SOURCE_RECORD_KINDS[value.slice(0, 4)];
  if (recordKind) {
    archive = null;
    select({ key: value, kind: recordKind, revision: null, object: null, path: [] });
    return;
  }
  changeSourceQuery({
    session_id: parseSessionFilterInput(value),
    source_instance_id: null,
    imported_only: $("source-imported").checked,
    unassigned_only: $("source-unassigned").checked,
    include_subagents: $("source-subagents").checked,
  });
};
$("source-imported").onchange = () => $("source-filter").requestSubmit();
$("source-unassigned").onchange = () => $("source-filter").requestSubmit();
$("source-subagents").onchange = () => $("source-filter").requestSubmit();
$("source-session").addEventListener("search", (event) => {
  if (!event.target.value) $("source-filter").requestSubmit();
});
$("source-clear").onclick = () => {
  $("source-session").value = "";
  $("source-imported").checked = false;
  $("source-unassigned").checked = false;
  $("source-subagents").checked = false;
  changeSourceQuery({
    session_id: null,
    source_instance_id: null,
    imported_only: false,
    unassigned_only: false,
    include_subagents: false,
  });
};
$("proposal-history-lookup").onsubmit = (event) => {
  event.preventDefault();
  const value = $("proposal-history-revision").value.trim();
  if (!value) return;
  const revision = value.startsWith("proposal:") ? null : value;
  select({ key: value, kind: "revision_proposal_revision", revision, surface: "explorer", direct: true });
};
function genUuidV7() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  const ms = BigInt(Date.now());
  for (let i = 0; i < 6; i++) bytes[i] = Number((ms >> BigInt((5 - i) * 8)) & 0xffn);
  bytes[6] = (bytes[6] & 0x0f) | 0x70;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
async function apiStatus(path, body, signal) {
  const headers = { "X-EverTrace-Web": "1", "Content-Type": "application/json" };
  if (state.csrf) headers["X-EverTrace-CSRF"] = state.csrf;
  const response = await fetch("/api/" + path, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
    credentials: "same-origin",
    cache: "no-store",
    signal,
  });
  if (response.status === 401) closed("网页会话已失效，旧内容已清除。", true);
  const data = await response.json().catch(() => ({}));
  return { ok: response.ok, status: response.status, data };
}
function shortRefText(ref) {
  const s = String(ref || "");
  if (s.includes(":")) {
    const [p, rest] = s.split(":", 2);
    if (rest.length > 14) return `${p}:${rest.slice(0, 8)}`;
  }
  return s.length > 20 ? s.slice(0, 12) + "…" : s;
}
function formatBytes(num) {
  let val = Math.max(0, Number(num) || 0);
  for (const unit of ["B", "KB", "MB", "GB"]) {
    if (val < 1024 || unit === "GB") return unit === "B" ? `${Math.round(val)} B` : `${val.toFixed(1)} ${unit}`;
    val /= 1024;
  }
  return `${val.toFixed(1)} GB`;
}
const ACTION_STATUS_LABELS = {
  applied: "已执行",
  no_delta: "无需变更",
  conflict: "状态已变化，请刷新后重试",
  unavailable: "暂不可用",
  unknown: "结果待确认（连接中断）",
};
const CONFIG_OUTCOME_LABELS = {
  applied: "已保存并热加载生效",
  prepared: "已准备待生效",
  rejected: "配置校验未通过，原生效配置保持不变",
  restart_required: "已写入磁盘，需重启本地服务后生效",
};
const EXPORT_STATUS_LABELS = {
  published: "导出已完成",
  publication_uncertain: "导出状态待确认（请核对导出目录）",
  conflict: "导出冲突（对象版本已变化）",
  denied: "导出被拒绝",
  failed: "导出失败",
};
function syncSystemDaemonStatus() {
  const mode = state.daemonMode;
  const bar = $("system-status-bar");
  const statusEl = $("system-status");
  if (statusEl) {
    if (mode && mode !== "normal") {
      statusEl.textContent = mode === "maintenance"
        ? "本地服务当前处于维护模式，部分写入与后台整理任务暂不可用。"
        : `本地服务当前处于 ${mode} 模式。`;
      statusEl.title = state.daemonConfigHash ? "完整配置指纹：" + state.daemonConfigHash : "";
    } else {
      statusEl.textContent = "";
      statusEl.title = "";
    }
  }
  if (bar) bar.hidden = !state.active || state.route !== "system" || !mode || mode === "normal";
  const overview = $("system-overview");
  const deck = overview?.querySelector(".system-deck");
  const paused = deck?.dataset.schedulerPaused === "1";
  const modeNode = overview?.querySelector("[data-system-daemon-mode]");
  if (modeNode && mode) {
    modeNode.textContent = mode === "maintenance"
      ? "维护模式"
      : mode === "normal"
        ? (paused ? "运行中（仅浏览）" : "正常运行")
        : mode;
  }
  const dotNode = overview?.querySelector("[data-system-daemon-dot]");
  if (dotNode && mode) {
    dotNode.classList.toggle("gray", mode !== "normal");
    dotNode.classList.toggle("warn", mode === "normal" && paused);
  }
}
function formatTabCount(num) {
  if (num > 999) return "999+";
  return String(num);
}
function syncSystemBadges() {
  const deck = $("system-overview")?.querySelector(".system-deck");
  const repoCount = Number(deck?.dataset.repoCount || 0);
  const activeJobs = Number(deck?.dataset.activeJobs || 0);
  const exportCount = state.exportSelections.length;
  const values = {
    projects: repoCount > 0 ? [formatTabCount(repoCount), `共 ${repoCount} 个已登记项目`] : ["", ""],
    jobs: activeJobs > 0 ? [formatTabCount(activeJobs), `当前有 ${activeJobs.toLocaleString()} 个排队或执行中任务`] : ["", ""],
    maintenance: exportCount > 0 ? [`导出 ${exportCount}`, `导出清单已选 ${exportCount} 项`] : ["", ""],
  };
  for (const [key, [text, tip]] of Object.entries(values)) {
    const badge = document.querySelector(`[data-tab-badge="${key}"]`);
    if (!badge) continue;
    badge.textContent = text;
    badge.title = tip;
    badge.hidden = !text;
  }
}
function applySystemTab(tab, { load = true } = {}) {
  const valid = ["overview", "projects", "jobs", "maintenance"];
  const nextTab = valid.includes(tab) ? tab : "overview";
  state.systemTab = nextTab;
  const isSystem = state.active && state.route === "system";
  $("system-tabs").hidden = !isSystem;
  for (const btn of document.querySelectorAll("[data-system-tab]")) {
    const active = btn.dataset.systemTab === nextTab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.tabIndex = active ? 0 : -1;
  }
  if (isSystem) {
    $("reader").hidden = nextTab !== "jobs";
    $("system-panel").hidden = nextTab === "jobs";
    for (const panel of $("system-overview").querySelectorAll("[data-system-tab-panel]")) {
      panel.hidden = panel.dataset.systemTabPanel !== nextTab;
    }
    syncSystemDaemonStatus();
    syncSystemBadges();
    if (load) {
      if (nextTab === "jobs") {
        void refresh();
      } else if (!$("system-overview").querySelector(".system-deck")) {
        void loadSystemOverview(true);
      }
    }
  }
}
function renderExportQueue() {
  const list = $("export-selection-list");
  const emptyHint = $("export-empty-hint");
  const countBadge = $("export-queue-count");
  const submitBtn = $("export-submit");
  const clearBtn = $("export-clear-list");
  const count = state.exportSelections.length;
  if (countBadge) countBadge.textContent = `已选 ${count} / 64 项`;
  if (emptyHint) emptyHint.hidden = count > 0;
  if (submitBtn) submitBtn.disabled = count === 0;
  if (clearBtn) clearBtn.disabled = count === 0;
  if (list) {
    list.hidden = count === 0;
    list.replaceChildren();
    for (const [idx, item] of state.exportSelections.entries()) {
      const li = document.createElement("li");
      li.className = "export-queue-item";
      const span = document.createElement("span");
      span.className = "system-mono-id";
      const full = `${item.object_ref}${item.expected_revision_ref ? " @ " + item.expected_revision_ref : ""}`;
      span.title = full;
      span.textContent = shortRefText(item.object_ref)
        + (item.expected_revision_ref ? " @ " + shortRefText(item.expected_revision_ref) : "");
      const rm = document.createElement("button");
      rm.type = "button";
      rm.className = "button button-sm";
      rm.textContent = "移除";
      rm.onclick = () => {
        state.exportSelections.splice(idx, 1);
        renderExportQueue();
      };
      li.append(span, rm);
      list.appendChild(li);
    }
  }
  syncSystemBadges();
}
function renderExportResult() {
  const box = $("export-result");
  if (!box) return;
  box.replaceChildren();
  const res = state.lastExport;
  if (!res) return;
  const summary = document.createElement("p");
  const statusLabel = EXPORT_STATUS_LABELS[res.status] || `状态：${res.status}`;
  summary.textContent = `${statusLabel} · 共 ${res.object_count} 项 · ${formatBytes(res.total_bytes)}`
    + (res.reason ? ` · 说明：${res.reason}` : "");
  box.appendChild(summary);
  if (res.files?.length) {
    const actions = document.createElement("div");
    actions.className = "system-actions";
    for (const file of res.files) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "button";
      btn.dataset.exportDownload = file.file_name;
      btn.dataset.exportId = res.export_id;
      btn.textContent = `下载 ${file.file_name}（${formatBytes(file.size_bytes)}）`;
      actions.appendChild(btn);
    }
    box.appendChild(actions);
  }
}
function isEditingSystemOverview(container) {
  const active = document.activeElement;
  return Boolean(active && container.contains(active) && active.matches("input, textarea, select"));
}
async function loadSystemOverview(force = false) {
  if (!state.active || document.hidden || state.route !== "system") return;
  const container = $("system-overview");
  if (!force && (state.configDirty || isEditingSystemOverview(container))) return;
  if (!force && overviewController) return;
  if (!force && container.querySelector(".system-deck") && Date.now() - lastSystemOverviewAt < SYSTEM_OVERVIEW_MIN_INTERVAL_MS) return;
  if (force) {
    overviewController?.abort();
    overviewController = null;
  }
  const controller = new AbortController();
  overviewController = controller;
  try {
    const res = await api("read", { kind: "system_diagnostics" }, controller.signal);
    if (overviewController !== controller || !state.active || document.hidden || state.route !== "system") return;
    if (!force && (state.configDirty || isEditingSystemOverview(container))) return;
    lastSystemOverviewAt = Date.now();
    const saved = [
      "repo-access-status", "config-feedback", "maintenance-feedback",
    ].map((id) => {
      const el = $(id);
      return [id, el && el.childNodes.length ? [...el.childNodes] : []];
    });
    const unsavedConfig = state.configDirty && $("config-toml-editor")
      ? { value: $("config-toml-editor").value, fileHash: $("config-toml-editor").dataset.fileHash }
      : null;
    const restoreFeedback = (root) => {
      for (const [id, nodes] of saved) {
        const target = nodes.length ? root.querySelector(`#${id}`) : null;
        if (target) target.replaceChildren(...nodes);
      }
    };
    const restoreUnsavedConfig = (root) => {
      if (!unsavedConfig) return;
      const editor = root.querySelector("#config-toml-editor");
      if (editor) {
        editor.value = unsavedConfig.value;
        editor.dataset.fileHash = unsavedConfig.fileHash;
      }
      state.configDirty = true;
    };
    const existingDeck = container.querySelector(".system-deck");
    if (!force && existingDeck) {
      const fresh = htmlFragment(res.html);
      const nextDeck = fresh.querySelector(".system-deck");
      if (nextDeck) {
        existingDeck.dataset.systemFrontier = nextDeck.dataset.systemFrontier || "";
        existingDeck.dataset.repoCount = nextDeck.dataset.repoCount || "0";
        existingDeck.dataset.activeJobs = nextDeck.dataset.activeJobs || "0";
        existingDeck.dataset.schedulerPaused = nextDeck.dataset.schedulerPaused || "0";
        for (const nextCard of nextDeck.querySelectorAll("[data-system-card]")) {
          const cardId = nextCard.dataset.systemCard;
          const curCard = existingDeck.querySelector(`[data-system-card="${cardId}"]`);
          if (!curCard || !patchHtml(curCard, nextCard.innerHTML)) continue;
          if (cardId === "config") state.configDirty = false;
          restoreFeedback(curCard);
          if (cardId === "export") {
            renderExportQueue();
            renderExportResult();
          }
        }
        container._lastHtml = res.html;
      }
    } else if (patchHtml(container, res.html)) {
      for (const card of container.querySelectorAll("[data-system-card]")) {
        card._lastHtml = card.innerHTML;
      }
      if (unsavedConfig) restoreUnsavedConfig(container);
      else state.configDirty = false;
      restoreFeedback(container);
      renderExportQueue();
      renderExportResult();
    }
    applySystemTab(state.systemTab, { load: false });
  } catch (error) {
    if (error?.name === "AbortError") return;
    if (!container.querySelector(".system-deck")) {
      container.replaceChildren();
      const box = document.createElement("div");
      box.className = "empty system-empty";
      const h = document.createElement("h3");
      h.textContent = "系统信息暂未加载完成";
      const p = document.createElement("p");
      p.textContent = `后台服务当前繁忙或读取受限（${error?.message || "请稍后重试"}），点击下方按钮重新加载。`;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "button";
      btn.dataset.systemOverviewRetry = "1";
      btn.textContent = "重新加载";
      box.append(h, p, btn);
      container.appendChild(box);
    }
  } finally {
    if (overviewController === controller) overviewController = null;
  }
}
async function readObservations(controller, { background = false, retried = false, forceOverview = false } = {}) {
  const system = state.route === "system";
  if (system && state.systemTab !== "jobs") {
    const [health] = await Promise.all([
      api("status", undefined, controller.signal),
      loadSystemOverview(forceOverview || (!background && !$("system-overview").querySelector(".system-deck"))),
    ]);
    if (state.controller !== controller || document.hidden || state.route !== "system") return;
    state.daemonMode = health?.mode || "normal";
    state.daemonConfigHash = String(health?.config_hash || "");
    syncSystemDaemonStatus();
    notice("");
    return;
  }
  const view = $("review-view").value;
  const automatic = !system && view === "automatic";
  const pageReq = api(
    "read",
    {
      kind: system ? "jobs" : "inbox",
      ...(!system && { view }),
      after: state.after,
      expected_frontier: state.after ? state.frontier : null,
    },
    controller.signal,
  );
  const [page, health] = system
    ? await Promise.all([pageReq, api("status", undefined, controller.signal)])
    : [await pageReq, null];
  if (state.controller !== controller || document.hidden) return;
  const listScroll = $("memory-items").scrollTop,
    detailScroll = $("detail-body").scrollTop;
  if (system && health) {
    state.daemonMode = health.mode || "normal";
    state.daemonConfigHash = String(health.config_hash || "");
    syncSystemDaemonStatus();
    void loadSystemOverview(false);
  }
  if (page.conflict) {
    if (!retried && (!state.after || !background)) {
      state.after = null;
      state.pageStack = [];
      state.frontier = null;
      state.next = null;
      return readObservations(controller, { background, retried: true });
    }
    if (background) {
      notice("列表水位已更新；点击「刷新」读取最新列表。", { label: "刷新列表 →", onClick: () => refresh() });
      return;
    }
    clear();
    state.after = null;
    state.pageStack = [];
    state.frontier = null;
    state.next = null;
    state.selected = null;
    updateListPager();
    notice("列表水位已更新，未能完成读取。", { label: "重新加载首页 →", onClick: () => refresh() });
    return;
  }
  const prevFrontier = state.frontier;
  state.frontier = page.frontier;
  state.next = page.next_cursor;
  const listChanged = updateListHtml(page.html, listScroll);
  if (!system) $("records-title").textContent = automatic ? "已自动采纳记录" : "待处理条目";
  $("page-count").textContent = "本页 " + page.count + " 条";
  if (system) applyJobStatusFilter(page.count);
  updateListPager();
  if (page.degraded) {
    notice(
      "检测到历史后台任务有失败记录（不影响当前审核列表）。",
      !system ? { label: "查看系统后台任务 →", onClick: () => route("system", { systemTab: "jobs" }) } : null,
    );
  } else {
    notice("");
  }
  const selected = state.selected;
  if (
    selected &&
    (selected.direct ||
      selected.path?.length ||
      [...$("memory-items").querySelectorAll(".memory-item")].some((row) => row.dataset.key === selected.key))
  ) {
    if (
      !(
        background &&
        !system &&
        prevFrontier !== null &&
        String(page.frontier) === String(prevFrontier) &&
        !listChanged &&
        state.renderedSelectionKey === selected.key
      )
    ) {
      await readSelection(selected, controller, detailScroll);
    }
  } else {
    state.selected = null;
    renderEmpty(
      $("detail-body"),
      system ? "选择一个后台任务" : automatic ? "选择一条自动采纳记录" : "选择一条待审核提案",
      system
        ? "点击列表中的任务即可查看运行状态、结果与详情。"
        : automatic
          ? "点击列表中的记录即可查看自动采纳详情与来源。"
          : "点击列表中的待处理条目即可查看正文、依据与审核操作。",
    );
  }
}
$("review-view").onchange = () => route("review");
function showDeepDreamStatus(text, tone = "") {
  const el = $("deep-dream-status");
  if (!el) return;
  el.textContent = text || "";
  if (tone) el.dataset.tone = tone;
  else delete el.dataset.tone;
  el.hidden = !text;
}
async function triggerDeepDream() {
  const btn = $("deep-dream-trigger");
  if (!btn || !state.active || document.hidden || state.route !== "review" || deepDreamInFlight) return;
  const sel = state.query.selection;
  const repositoryId = sel.kind === "repository" && sel.repository_id ? sel.repository_id : null;
  deepDreamInFlight = true;
  btn.disabled = true;
  btn.textContent = "整理触发中…";
  showDeepDreamStatus(repositoryId ? "正在为当前项目提交深度整理任务…" : "正在提交深度整理任务…");
  try {
    const { ok, status, data } = await apiStatus("trigger-deep-dream", { repository_id: repositoryId });
    if (!state.active || state.route !== "review") return;
    if (!ok) {
      const errMap = {
        maintenance_mode: "当前处于维护模式，暂不可触发深度整理。",
        untrusted: "所选项目暂无读取授权，未触发深度整理。",
        not_found: "未找到所选项目，请重新选择范围。",
        invalid_input: "请求参数无效，未能触发深度整理。",
      };
      showDeepDreamStatus(errMap[data.error] || `触发深度整理失败（${data.error || status}），请确认后台服务正常。`, "error");
      return;
    }
    const count = Array.isArray(data.queued_job_ids) ? data.queued_job_ids.length : 0;
    const skipped = data.skipped_repositories ? `，跳过 ${data.skipped_repositories} 个项目` : "";
    if (data.status === "queued") {
      showDeepDreamStatus(`已排入 ${count} 个深度整理任务${skipped}，可在「系统」页查看进度。`, "ok");
      void refresh(null, { background: true });
    } else if (data.status === "already_active") {
      showDeepDreamStatus("深度整理任务已在排队或执行中，无需重复触发。", "warn");
    } else if (data.status === "no_eligible_repositories") {
      showDeepDreamStatus("当前没有符合条件的已授权项目可执行深度整理。", "warn");
    } else if (data.status === "llm_unavailable") {
      showDeepDreamStatus("大模型未启用或当前不可用，无法执行深度整理。", "warn");
    } else if (data.status === "unknown") {
      showDeepDreamStatus("提交结果未知，请前往「系统」页核对任务状态，勿盲目重试。", "error");
    } else {
      showDeepDreamStatus(`深度整理状态：${data.status || "unknown"}`);
    }
  } catch {
    if (state.active && state.route === "review") {
      showDeepDreamStatus("连接本地服务失败，结果未知，请刷新核对。", "error");
    }
  } finally {
    deepDreamInFlight = false;
    btn.textContent = "深度整理";
    btn.disabled = !state.active;
  }
}
$("deep-dream-trigger").onclick = () => void triggerDeepDream();
function applyJobStatusFilter(totalOnPage = null) {
  const filter = $("job-status-filter")?.value || "";
  const items = [...$("memory-items").querySelectorAll("[data-job-state]")];
  let visible = 0;
  for (const row of items) {
    const match = !filter || row.dataset.jobState === filter;
    row.hidden = !match;
    if (match) visible += 1;
  }
  const total = totalOnPage ?? items.length;
  if (state.route === "system" && state.systemTab === "jobs") {
    $("page-count").textContent = filter ? `当前状态 ${visible} / 本页 ${total} 条` : `本页 ${total} 条`;
  }
}
$("job-status-filter").onchange = () => applyJobStatusFilter();
$("job-lookup").onsubmit = async (event) => {
  event.preventDefault();
  if (!state.active || document.hidden || state.route !== "system") return;
  const jobId = $("job-id").value.trim();
  cancel();
  const controller = new AbortController();
  state.controller = controller;
  state.selected = null;
  setLoading($("detail-body"), true);
  try {
    const result = await api(
      "read",
      { kind: "job", job_id: jobId, frontier: state.frontier ?? "0" },
      controller.signal,
    );
    if (state.controller !== controller || document.hidden || state.route !== "system") return;
    if (result.conflict) {
      notice("任务状态已更新，请重试。", { label: "刷新任务列表 →", onClick: () => refresh() });
      return;
    }
    fragmentInto($("detail-body"), result.html);
    state.selected = result.selection ? { ...result.selection, direct: true } : null;
    $("detail-ref").textContent = state.selected?.key || "";
    markSelectedItem();
    notice(state.selected ? `已定位到任务 ${shortRefText(jobId)}，详情已展开。` : `未找到任务 ${shortRefText(jobId)}。`);
    scrollDetailIfStacked();
  } catch (error) {
    if (state.controller === controller && !controller.signal.aborted) {
      const msg = errorHint(error, "Job ID 格式无效或任务暂不可读。");
      renderDetailError("无法定位该任务", msg);
      notice(msg);
    }
  } finally {
    if (state.controller === controller) {
      state.controller = null;
      setLoading($("detail-body"), false);
    }
  }
};
async function readOverview(controller, { background = false, retried = false } = {}) {
  const selected = state.selected;
  const listScroll = $("memory-items").scrollTop,
    detailScroll = $("detail-body").scrollTop;
  const page = await api(
    "read",
    {
      kind: "overview",
      query: {
        selection: state.query.selection,
        include_global: state.query.include_global,
        time_range: state.query.time_range,
        limit: Number($("overview-limit").value),
      },
      expected_frontier: null,
    },
    controller.signal,
  );
  if (state.controller !== controller || document.hidden || state.route !== "overview") return;
  if (page.conflict) {
    if (!retried) {
      return readOverview(controller, { background, retried: true });
    }
    if (background) {
      notice("读取水位正在更新，稍后自动同步。");
      return;
    }
    clear();
    state.frontier = null;
    state.selected = null;
    notice("读取水位已变化，请重新加载。", { label: "重新加载 →", onClick: () => refresh() });
    return;
  }
  const prevFrontier = state.frontier;
  state.frontier = page.frontier;
  const listChanged = updateListHtml(page.html, listScroll);
  const obsEl = $("memory-items").querySelector("[data-overview-observed]");
  if (obsEl) {
    obsEl.textContent = "更新于 " + (page.observed_label || displayTime(page.observed_at_us));
    obsEl.title = "原生微秒 " + page.observed_at_us + " µs";
  }
  showTimeRange(
    page.query.time_range,
    page.query.time_range?.basis === "event" ? "event_newest" : "recorded_newest",
  );
  $("page-count").textContent = "所选范围 · 当前修订";
  saveRouteCache(routeCacheKey("overview"), {
    frontier: page.frontier,
    html: page.html,
    observedLabel: page.observed_label || displayTime(page.observed_at_us),
    observedAtUs: page.observed_at_us,
  });
  notice(
    !page.scope_available
      ? "所选范围当前不可用。"
      : !page.complete
        ? "部分记录未能完整读取。"
        : "",
  );
  const visible = selected && [...$("memory-items").querySelectorAll(".memory-item")]
    .some((row) => row.dataset.key === selected.key);
  if (selected && (selected.direct || selected.path?.length || visible)) {
    if (
      !(
        background &&
        prevFrontier !== null &&
        String(page.frontier) === String(prevFrontier) &&
        !listChanged &&
        state.renderedSelectionKey === selected.key
      )
    ) {
      await readSelection(selected, controller, detailScroll);
    }
  } else {
    state.selected = null;
    renderEmpty($("detail-body"), "选择一条记录", "点击列表中的任意条目即可查看详细内容与关联对话。");
  }
}
function searchTarget(button) {
  const { searchCitation: anchor, object, revision, kind } = button.dataset;
  return {
    key: object, object, revision, kind,
    path: [{ search: true, anchor, scroll: $("memory-items").scrollTop }],
  };
}

async function readSearch(controller, restore) {
  const current = search;
  if (!current || current.stale) return;
  const page = await api("search", { ...current.query, after: current.after }, controller.signal);
  if (state.controller !== controller || document.hidden || search !== current) return;
  const list = $("memory-items");
  const selected = state.selected;
  if (page.conflict) {
    clear();
    state.selected = null;
    search = { ...current, after: null, stale: true };
    notice("搜索数据或权限已变化，请重新搜索。");
    return;
  }
  state.frontier = page.frontier;
  state.next = page.next_cursor;
  const scroll = restore?.scroll ?? list.scrollTop;
  const fresh = htmlFragment(page.html);
  const evidence = fresh.querySelector(".search-evidence");
  if (evidence) evidence.open = list.querySelector(".search-evidence")?.open ?? evidence.open;
  if (list.childNodes.length !== fresh.childNodes.length ||
      [...list.childNodes].some((node, index) => !node.isEqualNode(fresh.childNodes[index]))) list.replaceChildren(fresh);
  list.scrollTop = scroll;
  updateListPager();
  $("page-count").textContent = page.count ? `本页 ${page.count} 条 · ${page.status}` : page.status;
  notice("搜索结果来自实时后端查询；修改条件后按回车或点击“搜索”更新。");
  const anchor = restore?.anchor || selected?.path?.[0]?.anchor;
  const previous = anchor && [...list.querySelectorAll("[data-search-citation]")].find(node => node.dataset.searchCitation === anchor);
  if (restore) previous?.focus({ preventScroll: true });
  if (selected && previous) {
    await readSelection(selected, controller, $("detail-body").scrollTop);
  } else {
    state.selected = null;
    $("detail-ref").textContent = "";
    renderEmpty(
      $("detail-body"),
      selected ? "原引用不再可读" : "选择一条搜索命中",
      selected ? "该记录可能已更新或权限变更，请重新选择。" : "点击列表中的「查看详情」或「查看原对话」即可打开。",
    );
  }
}

function showSearchPage(after = null) {
  if (!search || !state.active || state.route !== "search") return;
  cancel();
  if (after === null) state.pageStack = [];
  state.selected = null;
  state.content = null;
  state.links = null;
  state.revisions = null;
  search = { query: search.query, after, stale: false };
  notice("正在搜索…");
  void refresh();
}

$("search-open").onclick = () => {
  if (!state.active) return;
  route("search");
  $("search-form").elements.text.focus({ preventScroll: true });
};
$("search-clear").onclick = () => {
  $("search-form").reset();
  const more = $("search-form").querySelector("[data-search-more-filters]");
  if (more) more.open = false;
  cancel();
  search = null;
  state.selected = null;
  state.after = null;
  state.pageStack = [];
  state.next = null;
  clearRendered($("memory-items"));
  $("page-count").textContent = "";
  updateListPager();
  renderEmpty($("detail-body"), "搜索记忆、方法与来源", "输入关键词、报错、路径或编号，点击搜索即可查看结果与原对话。");
  notice("已清空搜索条件。");
  $("search-form").elements.text.focus({ preventScroll: true });
};
$("search-form").elements.answer_shape.onchange = (event) => {
  const shape = event.target.value;
  const more = $("search-form").querySelector("[data-search-more-filters]");
  if (more && (shape === "count" || shape === "temporal_comparison")) {
    more.open = true;
  }
};
$("search-form").onsubmit = (event) => {
  event.preventDefault();
  if (state.route !== "search" || !state.active) return;
  const fields = Object.fromEntries(new FormData(event.currentTarget));
  const { text, ...filters } = fields;
  const more = $("search-form").querySelector("[data-search-more-filters]");
  if (!text.trim() && !filters.targets.trim() && !filters.exact_identifiers.trim() && !filters.literals.trim()) {
    notice("请输入查询关键词或精确对象编号。");
    return;
  }
  if (filters.answer_shape === "count" && !filters.count_unit) {
    if (more) more.open = true;
    notice("选择「数量统计」时，请先在下方「更多筛选条件」中选择计数单位。");
    $("search-form").elements.count_unit?.focus();
    return;
  }
  if (filters.answer_shape === "temporal_comparison") {
    const targetLines = (filters.targets || "").split("\n").map((s) => s.trim()).filter(Boolean);
    if (targetLines.length !== 2 || !filters.time_domain) {
      if (more) more.open = true;
      notice("选择「双目标对比」时，请在「更多筛选条件」中填写 2 个对象编号（每行一个）并选择「时间依据」。");
      (targetLines.length !== 2 ? $("search-form").elements.targets : $("search-form").elements.time_domain)?.focus();
      return;
    }
  }
  if (state.query.selection.kind === "unassigned") {
    notice("请选择一个可搜索的范围；未归属目录不能用作搜索范围。");
    return;
  }
  try {
    for (const [field, id] of [["from_us", "search-from"], ["until_us", "search-until"], ["as_of_us", "search-as-of"]])
      filters[field] = timeInput(id);
  } catch {
    notice("无法读取所填时间，请重新选择。");
    return;
  }
  search = { query: { text, selection: state.query.selection,
    filters: Object.fromEntries(Object.entries(filters).filter(([, value]) => value?.trim())) } };
  showSearchPage();
};
$("search-form").oninput = () => {
  if (!search) return;
  search = { ...search, stale: true };
  notice("条件已变化，按回车或点击“搜索”刷新结果。");
};

async function refresh(restore = null, options = {}) {
  const background = Boolean(options?.background);
  if (!state.active || document.hidden || $("atom-create-dialog").open || $("confirm-dialog").open) return;
  if (background && state.acceptance?.status === "pending") return;
  if ($("scope-dialog").open) {
    await loadDirectory(true);
    return;
  }
  if (state.controller) {
    if (background) return;
    cancel();
  }
  const controller = new AbortController();
  state.controller = controller;
  let failed = false;
  try {
    if (state.route === "search") {
      await readSearch(controller, restore);
      return;
    }
    if (state.route === "review" && await refreshProposalDraft(controller)) return;
    const detailBody = $("detail-body");
    if (state.selected && (detailBody.querySelector(openDetailDrafts) || detailBody.querySelector(waitingCondition)?.value)) {
      await detail(state.selected, state.frontier, controller, detailBody.scrollTop, true);
      return;
    }
    if (state.route === "system" || state.route === "review") {
      await readObservations(controller, { background, forceOverview: Boolean(options?.forceOverview) });
      return;
    }
    if (state.route === "sources") {
      await readCatalogue(controller, { background, restore });
      return;
    }
    if (state.route === "overview") {
      await readOverview(controller, { background });
      return;
    }
    if (state.route !== "memories") return;
    let page = await api(
      "read",
      {
        kind: "list",
        query: state.query,
        after: state.after,
        expected_frontier: state.after ? state.frontier : null,
      },
      controller.signal,
    );
    if (state.controller !== controller || document.hidden) return;
    if (page.conflict && !state.after) {
      page = await api(
        "read",
        { kind: "list", query: state.query, after: null, expected_frontier: null },
        controller.signal,
      );
      if (state.controller !== controller || document.hidden) return;
    }
    const listScroll = $("memory-items").scrollTop,
      detailScroll = $("detail-body").scrollTop;
    if (page.conflict) {
      if (background) {
        notice("列表水位已更新；点击「刷新」读取最新列表。", { label: "刷新列表 →", onClick: () => refresh() });
        return;
      }
      if (state.after) {
        state.after = null;
        state.pageStack = [];
        state.frontier = null;
        state.next = null;
        page = await api(
          "read",
          { kind: "list", query: state.query, after: null, expected_frontier: null },
          controller.signal,
        );
        if (state.controller !== controller || document.hidden) return;
      }
      if (page.conflict) {
        clear();
        state.after = null;
        state.pageStack = [];
        state.frontier = null;
        state.next = null;
        state.selected = null;
        state.content = null;
        state.revisions = null;
        updateListPager();
        notice("分页水位已变化，未能读取当前列表。", { label: "重新加载首页 →", onClick: () => refresh() });
        return;
      }
    }
    const prevFrontier = state.frontier;
    state.frontier = page.frontier;
    state.next = page.next_cursor;
    $("atom-create-open").hidden = false;
    updateScopeControls();
    const listChanged = updateListHtml(page.html, listScroll);
    showTimeRange(page.query.time_range, page.query.order);
    $("page-count").textContent = !page.scope_available
      ? "范围不可用 · 计数未知"
      : "本页 " +
        page.count +
        " · " +
        (page.counts_complete ? "" : "已判定范围 ≥ ") +
        "筛选 " +
        page.matching_count +
        " / 共 " +
        page.total_count +
        " 条";
    updateListPager();
    if (!state.after && page.scope_available) {
      saveRouteCache(routeCacheKey("memories"), {
        frontier: page.frontier,
        next: page.next_cursor,
        html: page.html,
        pageCount: $("page-count").textContent,
      });
    }
    notice(
      !page.scope_available
        ? "所选范围当前不可用。"
        : page.degraded
          ? "部分数据处于降级状态，结果可能不完整。"
          : page.unresolved_scope_count !== "0"
            ? "另有 " + page.unresolved_scope_count + " 条记录的归属尚未判定。"
            : "",
    );
    const anchor = state.selected?.path?.[0]?.item || state.selected;
    if (
      anchor &&
      [...$("memory-items").querySelectorAll(".memory-item")].some(
        (row) => row.dataset.object === anchor.object && row.dataset.kind === anchor.kind,
      )
    ) {
      const sameImmutableSelection =
        background &&
        !listChanged &&
        !state.revisions &&
        !state.content &&
        !state.links &&
        IMMUTABLE_EXPLORER_KINDS.has(state.selected?.kind);
      const sameFrontier =
        background &&
        prevFrontier !== null &&
        String(page.frontier) === String(prevFrontier) &&
        !listChanged &&
        state.renderedSelectionKey === state.selected?.key;
      if (!sameFrontier && !sameImmutableSelection) {
        await readSelection(state.selected, controller, detailScroll);
      }
    } else {
      state.selected = null;
      state.content = null;
      state.revisions = null;
      state.links = null;
      renderEmpty($("detail-body"), "选择一条记忆", "点击列表中的记忆、方法或待定条目即可查看正文。");
    }
  } catch {
    failed = true;
    if (state.controller === controller && !controller.signal.aborted) {
      if (background && state.active) {
        backgroundFailures += 1;
        if (backgroundFailures >= 3) {
          $("connection-status").textContent = "连接波动，稍后重试";
          notice("读取暂时波动，已保留当前内容，稍后自动重试。");
        }
        return;
      }
      clear();
      if (state.route === "search") {
        if (search) search = { ...search, stale: true };
        state.selected = null;
        state.next = null;
        updateListPager();
        renderEmpty($("detail-body"), "搜索暂未返回结果", "请尝试更具体的关键词或缩小筛选范围后重试。");
        notice("本次搜索未返回结果（可能超出查询上限或条件需调整），请修改条件后重试。");
        return;
      }
      if (state.route === "sources") {
        restoreSourceControls = true;
        $("source-session").value = "";
        $("source-unassigned").checked = false;
      }
      $("connection-status").textContent = "读取不可用";
      notice("daemon 或读取暂不可用，旧内容已清除。");
    }
  } finally {
    if (!failed && !controller.signal.aborted && state.controller === controller) {
      backgroundFailures = 0;
      if (!document.hidden) $("connection-status").textContent = "本地服务运行中";
    }
    if (state.controller === controller) {
      state.controller = null;
      setLoading($("memory-items"), false);
      setLoading($("detail-body"), false);
    }
  }
}
function route(name, options = {}) {
  closeConfirmDialog(false);
  archive = null;
  episodePager = null;
  search = null;
  $("search-form").reset();
  cancel();
  clear();
  state.links = null;
  state.route = name;
  state.after = null;
  state.pageStack = [];
  state.frontier = null;
  state.selected = null;
  state.content = null;
  state.revisions = null;
  if (name === "system") {
    state.systemTab = options.systemTab || "overview";
  }
  history.replaceState(null, "", "#" + name);
  for (const button of document.querySelectorAll("[data-route]")) {
    const active = button.dataset.route === name;
    button.classList.toggle("active", active);
    if (active) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  const reading = ["overview", "memories"].includes(name);
  const connected = ["overview", "memories", "sources", "review", "system", "search"].includes(name);
  $("reader").hidden = !state.active || !connected || (name === "system" && state.systemTab !== "jobs");
  $("system-tabs").hidden = !state.active || name !== "system";
  $("system-panel").hidden = !state.active || name !== "system" || state.systemTab === "jobs";
  if (name !== "system") {
    $("system-status-bar").hidden = true;
    if (state.configDirty) {
      $("system-overview").replaceChildren();
      state.configDirty = false;
    }
  } else {
    applySystemTab(state.systemTab, { load: false });
  }
  $("job-status-control").hidden = name !== "system";
  $("job-status-filter").value = "";
  $("job-lookup").hidden = name !== "system";
  $("job-id").value = "";
  $("atom-create-open").hidden = name !== "memories";
  $("records-title").textContent =
    { overview: "范围总览", sources: "会话列表", review: "待处理条目", system: "后台任务", search: "搜索结果" }[name] || "记忆记录";
  $("search-form").hidden = name !== "search";
  $("source-filter").hidden = name !== "sources";
  $("review-view-control").hidden = name !== "review";
  $("proposal-history-lookup").hidden = name !== "review";
  $("deep-dream-trigger").hidden = name !== "review";
  if (name !== "review") showDeepDreamStatus("");
  $("frame").className = "app-main route-" + name;
  for (const d of document.querySelectorAll(".browser-list-head details[open]")) d.open = false;
  $("search-open").hidden = name === "search";
  $("time-filter").hidden = !reading;
  $("overview-limit-control").hidden = name !== "overview";
  $("first-page").parentElement.hidden = name === "overview";
  document.querySelector(".browse-filters").hidden = name !== "memories";
  $("scope-open").hidden = !reading && !["sources", "search"].includes(name);
  $("include-global").parentElement.hidden = !reading;
  updateScopeControls();
  const label = name === "search" ? "搜索" : document.querySelector('[data-route="' + name + '"]')?.textContent.trim() || name;
  $("breadcrumb").textContent = label;
  $("page-title").textContent = label;
  document.title = label + " · EverTrace";
  if (name === "search") {
    renderEmpty($("detail-body"), "搜索记忆、方法与来源", "输入关键词、报错、路径或编号，点击搜索即可查看结果与原对话。");
  }
  const cached = connected ? routeCache.get(routeCacheKey(name)) : null;
  if (cached && state.active) {
    restoreRouteCache(name, cached);
    notice("");
    refresh(null, { background: true });
    return;
  }
  const hasSystemDeck = name === "system" && state.systemTab !== "jobs" && Boolean($("system-overview").querySelector(".system-deck"));
  notice(name === "search" ? "输入关键词、报错或符号开始检索。" : hasSystemDeck ? "" : connected ? "正在读取…" : "该页面尚未接入本地服务。");
  refresh(null, { background: hasSystemDeck });
}
$("detail-body").oninput = (event) => {
  if (event.target.matches(waitingCondition)) {
    // An inbox refresh already in flight must not discard the user's choice.
    cancel();
    return;
  }
  const editor = event.target.matches("[name]") && event.target.closest("[data-atom-edit], [data-procedure-edit]");
  if (!editor) return;
  const kind = editor.hasAttribute("data-atom-edit") ? "atom" : "procedure";
  const button = editor.querySelector(`[data-${kind}-edit-preview]`);
  if (button.disabled || !editor.hasAttribute("data-proposal-draft")) cancel();
  editor.dataset.proposalDraft = "";
  // Draft polling checks the proposal, not each Usage endpoint; do not retain that separately gated page.
  editor.closest("[data-proposal-review]")?.querySelector("[data-procedure-usage]")?.remove();
  button.disabled = false;
  editor.querySelector(`[data-${kind}-edit-content]`).replaceChildren();
  editor.querySelector(`[data-${kind}-edit-status]`).textContent = "";
};
$("detail-body").onclick = (event) => {
  const button = event.target.closest(
    `[data-archive-revisions], [data-archive-revision], [data-archive-record],
    [data-archive-next], [data-archive-prev], [data-archive-first], [data-archive-up],
    [data-session-episodes-first], [data-session-episodes-prev], [data-session-episodes-next], [data-content-open],
    [data-content-nav], [data-revisions-open], [data-revisions-next], [data-detail-open],
    [data-revision-key], [data-sources-open], [data-sources-next], [data-link-key], [data-proposal-confirm], [data-proposal-accept],
    [data-proposal-disposition], [data-atom-edit-preview], [data-procedure-edit-preview], [data-procedure-usage-page],
    [data-nav-back], [data-submit-atom-correction], [data-submit-procedure-suspend], [data-negative-decision],
    [data-export-add], [data-forget-preview], [data-forget-confirm], [data-wake-memory], [data-copy-text],
    [data-session-import]`,
  );
  if (!button || button.disabled) {
    const card = event.target.closest("[data-card-link-key]");
    if (
      card
      && !event.target.closest("a, button, summary, details, input, select, textarea")
      && !window.getSelection?.().toString()
    ) {
      followRecord({
        key: card.dataset.cardLinkKey,
        revision: card.dataset.cardRevision,
        object: card.dataset.cardObject,
        kind: card.dataset.cardKind,
      });
    }
    return;
  }
  if (button.hasAttribute("data-session-import")) {
    runSessionAction(button);
    return;
  }
  if (button.hasAttribute("data-archive-revisions")) {
    openArchive({ kind: "revisions", source_instance_id: button.dataset.archiveRevisions });
    return;
  }
  if (button.hasAttribute("data-archive-revision")) {
    const parent = archive
      ? { ...archive, scroll: $("detail-body").scrollTop, parent: null }
      : null;
    openArchive(
      {
        kind: "records",
        source_instance_id: button.dataset.archiveSource,
        source_revision: button.dataset.archiveRevision,
        from_sequence: null,
        until_sequence: null,
      },
      null,
      parent,
    );
    return;
  }
  if (button.hasAttribute("data-archive-next")) {
    if (archive?.next) {
      const nextPage = (archive.page || 1) + 1;
      const cursors = [...(archive.cursors || [null])];
      cursors[nextPage - 1] = archive.next;
      openArchive(archive.query, archive.next, archive.parent, 0, archive.frontier, nextPage, cursors);
    }
    return;
  }
  if (button.hasAttribute("data-archive-prev")) {
    if (archive && (archive.page || 1) > 1) {
      const prevPage = archive.page - 1;
      const prevCursor = prevPage === 1 ? null : archive.cursors?.[prevPage - 1] || null;
      openArchive(archive.query, prevCursor, archive.parent, 0, archive.frontier, prevPage, archive.cursors || [null]);
    }
    return;
  }
  if (button.hasAttribute("data-archive-first")) {
    if (archive) openArchive(archive.query, null, archive.parent, 0, null, 1, [null]);
    return;
  }
  if (button.hasAttribute("data-archive-up")) {
    archiveUp();
    return;
  }
  if (button.hasAttribute("data-session-episodes-first")) {
    void loadSessionEpisodesPage(1);
    return;
  }
  if (button.hasAttribute("data-session-episodes-prev")) {
    if (episodePager && episodePager.page > 1) void loadSessionEpisodesPage(episodePager.page - 1);
    return;
  }
  if (button.hasAttribute("data-session-episodes-next")) {
    const nextPage = (episodePager?.page || 1) + 1;
    void loadSessionEpisodesPage(nextPage);
    return;
  }
  if (button.hasAttribute("data-archive-record")) {
    const parent = {
      archive: { ...archive, cursors: [...(archive.cursors || [null])] },
      scroll: $("detail-body").scrollTop,
    };
    select({
      key: button.dataset.linkKey,
      revision: button.dataset.revision,
      object: button.dataset.object,
      kind: button.dataset.kind,
      path: [parent],
    });
    return;
  }
  if (button.hasAttribute("data-procedure-usage-page")) {
    void showProcedureUsagePage(button);
    return;
  }
  if (button.hasAttribute("data-proposal-confirm")) confirmProposal(button);
  if (button.matches("[data-atom-edit-preview], [data-procedure-edit-preview]")) previewProposalEdit(button);
  if (button.hasAttribute("data-submit-atom-correction")) submitAtomCorrection(button);
  if (button.hasAttribute("data-submit-procedure-suspend")) submitProcedureSuspend(button);
  if (button.hasAttribute("data-copy-text")) {
    const text = button.dataset.copyText || "";
    const original = button.textContent;
    if (!navigator.clipboard?.writeText) {
      notice(`请手动复制：${text}`);
      return;
    }
    void navigator.clipboard.writeText(text).then(() => {
      button.textContent = "已复制";
      setTimeout(() => { if (button.isConnected && button.textContent === "已复制") button.textContent = original; }, 1600);
    }).catch(() => {
      notice(`请手动复制：${text}`);
    });
    return;
  }
  if (button.hasAttribute("data-export-add")) {
    const objRef = button.dataset.exportRef;
    const revRef = button.dataset.exportRev || null;
    if (objRef && state.exportSelections.length < 64 && !state.exportSelections.some((x) => x.object_ref === objRef)) {
      state.exportSelections.push({ object_ref: objRef, expected_revision_ref: revRef });
      renderExportQueue();
    }
    const label = `✓ 已加入导出（共 ${state.exportSelections.length} 项）`;
    button.textContent = label;
    notice(
      `已加入导出清单（共 ${state.exportSelections.length} 项）。`,
      { label: "去系统页导出 →", onClick: () => route("system", { systemTab: "maintenance" }) },
    );
    setTimeout(() => { if (button.isConnected && button.textContent === label) button.textContent = "加入导出"; }, 1800);
    return;
  }
  if (button.hasAttribute("data-wake-memory")) {
    const kind = button.dataset.wakeKind;
    const id = button.dataset.wakeId;
    const keyField = kind === "atom" ? "atom_id" : "procedure_id";
    button.disabled = true;
    const reqId = genUuidV7();
    void apiStatus("wake-memory", {
      request_id: reqId,
      frontier: String(state.frontier ?? 0),
      target: { kind, [keyField]: id },
    }).then(({ ok, data }) => {
      if (ok && data.status === "applied") {
        notice("已唤醒恢复为活跃记忆。");
        refresh();
      } else {
        notice(`唤醒未执行（${data.reason || data.error || data.status || "unavailable"}）。`);
        button.disabled = false;
      }
    }).catch((error) => {
      notice(`唤醒失败：${error.message || "请求异常"}`);
      button.disabled = false;
    });
    return;
  }
  if (button.hasAttribute("data-forget-preview")) {
    const kind = button.dataset.forgetKind;
    const id = button.dataset.forgetId;
    const panel = $("detail-body").querySelector("[data-forget-panel]");
    if (!panel) return;
    const keyField = {
      atom: "atom_id", procedure: "procedure_id", core_membership: "core_membership_id",
    }[kind];
    const target = { kind, [keyField]: id };
    const expectedSelectedKey = state.selected?.key;
    panel.className = "danger-confirm-box";
    panel.textContent = "正在计算遗忘影响预览…";
    void apiStatus("read", { kind: "forget_preview", target }).then(({ ok, data }) => {
      if (!panel.isConnected || state.selected?.key !== expectedSelectedKey) return;
      if (!ok) { panel.textContent = `预览不可用 (${data.error || "error"})`; return; }
      if (data.status !== "available" || !data.preview) {
        panel.textContent = `不可提交遗忘：状态 ${data.status}（${data.current_revision_ref || "无"}）`;
        return;
      }
      const p = data.preview;
      panel.replaceChildren();
      const note = document.createElement("p");
      note.textContent = `影响预览：可执行 · 代次 ${p.deletion_generation}`
        + ` · 精确修订 ${p.exact_revision_ids.length} · 共享来源 ${p.shared_source_count}`
        + ` · 下游支持重校验 ${p.downstream_support_revalidation_count}`
        + (data.core_membership_atom_retained ? " · Core 成员遗忘不会删除底层 Atom" : "");
      const row = document.createElement("div");
      row.className = "danger-confirm-row";
      const confirmBtn = document.createElement("button");
      confirmBtn.type = "button";
      confirmBtn.className = "button button-danger-solid";
      confirmBtn.dataset.forgetConfirm = "1";
      confirmBtn.dataset.frontier = data.frontier;
      confirmBtn.dataset.target = JSON.stringify(target);
      confirmBtn.dataset.revisions = JSON.stringify(p.exact_revision_ids);
      confirmBtn.dataset.generation = String(p.deletion_generation);
      confirmBtn.textContent = "确认提交遗忘";
      row.appendChild(confirmBtn);
      panel.append(note, row);
    });
    return;
  }
  if (button.hasAttribute("data-forget-confirm")) {
    const reqId = genUuidV7();
    const frontier = button.dataset.frontier;
    const target = JSON.parse(button.dataset.target);
    const revs = JSON.parse(button.dataset.revisions);
    const generation = Number(button.dataset.generation);
    const panel = $("detail-body").querySelector("[data-forget-panel]");
    void confirmAction({
      title: "确认提交遗忘",
      message: `确认提交遗忘？请求 ID=${reqId}，原证将保留供审计。`,
      confirmLabel: "确认遗忘",
      tone: "danger",
    }).then((ok) => {
      if (!ok || !state.active || document.hidden) return;
      return apiStatus("forget-object", {
        request_id: reqId, frontier, target, expected_revision_ids: revs, expected_deletion_generation: generation,
      }).then(({ data }) => {
        if (panel) panel.textContent = `遗忘结果=${data.status} · request_id=${reqId} · ref=${data.current_revision_ref || "-"}`;
      });
    });
    return;
  }
  if (button.hasAttribute("data-negative-decision")) reviewNegative(button);
  if (button.matches("[data-proposal-accept], [data-proposal-disposition]")) actOnProposal(button);
  else if (button.hasAttribute("data-sources-open")) openSources();
  else if (button.hasAttribute("data-sources-next")) {
    if (state.links?.next) openSources(state.links.next);
  } else if (button.hasAttribute("data-nav-back")) returnSource();
  else if (button.dataset.linkKey) followSource(button);
  else if (button.hasAttribute("data-revisions-open")) openRevisions();
  else if (button.hasAttribute("data-revisions-next")) {
    if (state.revisions?.next) openRevisions(state.revisions.next);
  } else if (button.hasAttribute("data-detail-open")) select(state.selected);
  else if (button.dataset.revisionKey)
    select({
      ...state.selected,
      key: button.dataset.revisionKey,
      revision: button.dataset.revision,
    });
  else if (button.dataset.contentOpen) openContent(button.dataset.contentOpen);
  else if (state.content)
    openContent(
      state.content.representation,
      button.dataset.contentNav === "first" ? null : state.content[button.dataset.contentNav],
    );
};
function formatSessionActionResult(action, data) {
  const status = data?.status;
  if (status === "queued") return "已加入导入队列，后台正在处理。";
  if (status === "revoked") return "已撤销该会话的读取授权。";
  if (status === "no_delta") return action === "revoke_access" ? "该会话已撤销授权，无需重复操作。" : "该会话已是最新状态，无需重复导入。";
  if (status === "partial") return `已处理 ${data.changed ?? 0} 个文件，${data.unavailable ?? 0} 个暂不可处理。`;
  return action === "revoke_access" ? "已完成授权撤销。" : "已提交导入请求。";
}
function runSessionAction(button) {
  const reqId = genUuidV7();
  const sessionId = button.dataset.sessionId;
  const action = button.dataset.sessionImport;
  const isRevoke = action === "revoke_access";
  void confirmAction({
    title: isRevoke ? "撤销读取授权？" : "导入此会话？",
    message: isRevoke
      ? "撤销后，EverTrace 将不再读取或导入该会话的内容。"
      : "将该会话加入后台导入队列，归档对话原文并整理工作片段。",
    confirmLabel: isRevoke ? "确认撤销" : "开始导入",
    tone: isRevoke ? "danger" : "primary",
  }).then((ok) => {
    if (!ok || !state.active || document.hidden) return;
    return apiStatus("session-import-admin", { request_id: reqId, session_id: sessionId, action }).then(({ ok: done, data }) => {
      notice(done ? formatSessionActionResult(action, data) : `操作未成功：${data.error || "请稍后重试"}`);
      refresh();
    });
  });
}
$("memory-items").onclick = (event) => {
  const citation = event.target.closest("[data-search-citation]");
  if (citation && state.route === "search" && search && !search.stale) {
    select(searchTarget(citation));
    scrollDetailIfStacked();
    return;
  }
  const source = event.target.closest("[data-catalog-source]");
  if (source) {
    changeSourceQuery({ source_instance_id: source.dataset.catalogSource }, true);
    scrollDetailIfStacked();
    return;
  }
  const row = event.target.closest(".memory-item");
  if (row) {
    select({
      key: row.dataset.key,
      revision: row.dataset.revision,
      object: row.dataset.object,
      kind: row.dataset.kind,
      surface: row.dataset.surface,
    });
    scrollDetailIfStacked();
  }
};
for (const button of document.querySelectorAll("[data-route]"))
  button.onclick = () => route(button.dataset.route);
function clearDirectory() {
  directory.controller?.abort();
  directory.controller = null;
  directory.query = { parent: null, name: "" };
  directory.after = null;
  directory.frontier = null;
  directory.next = null;
  clearRendered($("scope-items"));
  $("scope-notice").textContent = "";
  $("scope-parent").textContent = "";
  $("scope-name").value = "";
  $("scope-next").disabled = true;
}
const scopeNames = new Map();
function scopeLabel(selection) {
  const labels = {
    all: "全部项目",
    global: "仅全局记忆",
    unassigned: "未关联项目",
    task: "任务",
    repository: "项目",
    worktree: "分支",
  };
  const id = selection.task_id || selection.repository_id || selection.worktree_id;
  const friendly = id ? scopeNames.get(id) || id.split(":").at(-1).slice(0, 8) : "";
  return labels[selection.kind] + (friendly ? " " + friendly : "");
}
async function loadDirectory(silent = false) {
  if (!state.active || document.hidden || !$("scope-dialog").open || directory.controller) return;
  const controller = new AbortController();
  directory.controller = controller;
  const scroll = $("scope-items").scrollTop;
  if (!silent) {
    clearRendered($("scope-items"));
    $("scope-notice").textContent = "正在从后端复核目录…";
    $("scope-next").disabled = true;
  }
  try {
    const page = await api(
      "read",
      {
        kind: "scopes",
        query: directory.query,
        after: directory.after,
        expected_frontier: directory.after ? directory.frontier : null,
      },
      controller.signal,
    );
    if (directory.controller !== controller || document.hidden || !$("scope-dialog").open) return;
    if (page.conflict) {
      if (silent) {
        $("scope-notice").textContent = "目录有更新；点击「回到首页」可刷新列表。";
        return;
      }
      clearRendered($("scope-items"));
      directory.after = null;
      directory.frontier = null;
      directory.next = null;
      $("scope-notice").textContent = "目录有更新；保留原条件，请回到目录首页重新读取。";
      return;
    }
    directory.frontier = page.frontier;
    directory.next = page.next_cursor;
    if (patchHtml($("scope-items"), page.html)) $("scope-items").scrollTop = scroll;
    $("scope-root").disabled = !directory.query.parent && !directory.query.name;
    $("scope-first").disabled = !directory.after;
    $("scope-next").disabled = !page.next_cursor;
    $("scope-parent").textContent = directory.query.parent
      ? scopeLabel(directory.query.parent)
      : "全部已知身份";
    $("scope-notice").textContent = !page.parent_available
      ? "父级身份不可用，未回退到全部目录。"
      : !page.complete
        ? "本次目录读取未完成；可继续下一页或重新读取。"
        : !page.names_complete
          ? `部分任务名称暂时读不到；${page.matching_count === null ? "匹配数量未知" : `共 ${page.matching_count} 个匹配身份`}。`
          : `共 ${page.matching_count} 个匹配项`;
  } catch {
    if (directory.controller === controller && !controller.signal.aborted) {
      if (silent) {
        $("scope-notice").textContent = "目录刷新暂时波动，保留当前列表。";
        return;
      }
      clearRendered($("scope-items"));
      $("scope-notice").textContent = "目录读取不可用，旧名称和路径已清除。";
    }
  } finally {
    if (directory.controller === controller) directory.controller = null;
  }
}
function directoryQuery(parent, name = "") {
  directory.controller?.abort();
  directory.controller = null;
  directory.query = { parent, name };
  directory.after = null;
  directory.frontier = null;
  directory.next = null;
  loadDirectory();
}
function updateScopeControls() {
  const selection = state.query.selection;
  $("include-global").checked = state.query.include_global;
  $("include-global").disabled = !["task", "repository", "worktree"].includes(selection.kind);
  $("scope-open").textContent = "范围：" + (state.route === "search" && selection.kind === "all"
    ? "已授权范围" : scopeLabel(selection));
  const dreamBtn = $("deep-dream-trigger");
  if (dreamBtn) {
    dreamBtn.title = selection.kind === "repository" && selection.repository_id
      ? `对当前所选项目触发深度整理（${scopeLabel(selection)}）`
      : "对全部已授权项目触发深度整理：归并待审提案并巡检长期记忆与方法";
  }
  const createBtn = $("atom-create-open");
  if (createBtn) {
    const canCreate = Boolean(atomCreationScope());
    createBtn.classList.toggle("button-primary", canCreate);
    createBtn.title = canCreate
      ? `在当前范围（${scopeLabel(selection)}）新建记忆或方法种子提案`
      : "点击先选择具体项目或任务范围，再新建提案";
  }
  document.querySelector('[data-scope-fixed="unassigned"]').hidden = state.route === "search";
  for (const btn of document.querySelectorAll("[data-scope-fixed]")) {
    btn.classList.toggle("button-primary", btn.dataset.scopeFixed === selection.kind);
  }
}
function chooseScope(selection) {
  search = null;
  cancel();
  clear();
  state.after = null;
  state.frontier = null;
  state.next = null;
  state.selected = null;
  state.content = null;
  state.query = { ...state.query, selection, include_global: false };
  archive = null;
  state.links = null;
  state.revisions = null;
  sourceQuery = { ...sourceQuery, source_instance_id: null };
  updateScopeControls();
  if (state.route === "search") {
    renderEmpty($("detail-body"), "搜索记忆、方法与来源", "在左侧输入关键词、符号、路径或精确 ID，点击搜索即可查看命中与原记录。");
    notice("已切换搜索范围，提交后搜索。");
  }
  $("scope-dialog").close();
  refresh();
}
$("scope-open").onclick = () => {
  cancel();
  clearDirectory();
  $("scope-dialog").showModal();
  loadDirectory(false);
};
$("scope-close").onclick = () => $("scope-dialog").close();
$("scope-dialog").onclick = (event) => {
  if (event.target === $("scope-dialog")) $("scope-dialog").close();
};
$("scope-dialog").onclose = () => {
  clearDirectory();
  refresh();
};
$("scope-search").onsubmit = (event) => {
  event.preventDefault();
  directoryQuery(directory.query.parent, $("scope-name").value.trim());
};
$("scope-root").onclick = () => {
  $("scope-name").value = "";
  directoryQuery(null);
};
$("scope-first").onclick = () => directoryQuery(directory.query.parent, directory.query.name);
$("scope-next").onclick = () => {
  if (directory.next) {
    directory.after = directory.next;
    loadDirectory();
  }
};
$("scope-items").onclick = (event) => {
  const button = event.target.closest("[data-scope-choose], [data-scope-children]");
  if (!button) return;
  const entry = button.closest(".scope-entry");
  const selection = JSON.parse(entry.dataset.selection);
  const id = selection.task_id || selection.repository_id || selection.worktree_id;
  if (id && entry.dataset.scopeLabel) scopeNames.set(id, entry.dataset.scopeLabel);
  if (button.hasAttribute("data-scope-choose")) chooseScope(selection);
  else {
    $("scope-name").value = "";
    directoryQuery(selection);
  }
};
for (const button of document.querySelectorAll("[data-scope-fixed]"))
  button.onclick = () => chooseScope({ kind: button.dataset.scopeFixed });
$("include-global").onchange = () => changeQuery();
$("overview-limit").onchange = () => refresh();
function changeQuery() {
  cancel();
  state.after = null;
  state.pageStack = [];
  state.frontier = null;
  state.selected = null;
  state.content = null;
  state.revisions = null;
  state.next = null;
  setLoading($("memory-items"), true);
  setLoading($("detail-body"), true);
  const atomAxes = ["all", "facts_and_constraints"].includes($("reading-kind").value);
  for (const id of ["epistemic-filter", "authority-filter", "lifecycle-filter"]) {
    $(id).disabled = !atomAxes;
    if (!atomAxes) $(id).value = "";
  }
  state.query = {
    selection: state.query.selection,
    include_global: $("include-global").checked,
    kind: $("reading-kind").value,
    order: $("browse-order").value,
    epistemic_status: $("epistemic-filter").value || null,
    authority: $("authority-filter").value || null,
    atom_lifecycle: $("lifecycle-filter").value || null,
    vitality: $("vitality-filter").value || null,
    time_range: state.query.time_range,
  };
  refresh();
}
function displayTime(value) {
  if (value === null) return "不限";
  const us = BigInt(value);
  let ms = us / 1000n;
  if (us < 0n && us % 1000n !== 0n) ms -= 1n;
  if (ms < -8640000000000000n || ms > 8640000000000000n) return value + " µs";
  return (
    new Date(Number(ms)).toLocaleString(undefined, { hour12: false }) +
    (us % 1000n ? " (" + value + " µs)" : "")
  );
}
function showTimeRange(range) {
  $("time-applied").textContent = range
    ? "时间筛选（" +
      (range.basis === "recorded" ? "录入时间" : "事件时间") +
      "）：" +
      displayTime(range.from_us) +
      " ~ " +
      displayTime(range.until_us)
    : "";
}
function timeInput(id) {
  const value = $(id).value;
  if (!value) return null;
  const ms = new Date(value).getTime();
  if (!Number.isSafeInteger(ms)) throw new Error("invalid time");
  const us = BigInt(ms) * 1000n;
  if (us < -(2n ** 63n) || us >= 2n ** 63n) throw new Error("invalid time");
  return us.toString();
}
for (const id of ["time-from", "time-until"])
  $(id).oninput = () => {
    $("time-from").setCustomValidity("");
    $("time-until").setCustomValidity("");
  };
$("time-filter").onsubmit = (event) => {
  event.preventDefault();
  try {
    const from = timeInput("time-from"),
      until = timeInput("time-until");
    if (from === null && until === null) {
      $("time-from").setCustomValidity("请至少填写一个时间边界。");
      $("time-from").reportValidity();
      return;
    }
    if (from !== null && until !== null && BigInt(from) >= BigInt(until)) {
      $("time-until").setCustomValidity("终点必须晚于起点。");
      $("time-until").reportValidity();
      return;
    }
    state.query.time_range = { basis: $("time-basis").value, from_us: from, until_us: until };
    changeQuery();
  } catch {
    $("time-from").setCustomValidity("无法无损转换这个时间，请重新填写。");
    $("time-from").reportValidity();
  }
};
$("time-clear").onclick = () => {
  $("time-from").value = "";
  $("time-until").value = "";
  $("time-from").setCustomValidity("");
  $("time-until").setCustomValidity("");
  state.query.time_range = null;
  changeQuery();
};
for (const id of [
  "reading-kind",
  "browse-order",
  "vitality-filter",
  "epistemic-filter",
  "authority-filter",
  "lifecycle-filter",
])
  $(id).onchange = changeQuery;
$("refresh").onclick = () => {
  if (state.route === "search" && search) search = { ...search, stale: false };
  refresh(null, { forceOverview: state.route === "system" });
};
$("first-page").onclick = () => {
  if (state.route === "search") {
    state.pageStack = [];
    showSearchPage();
    return;
  }
  cancel();
  if (state.route === "sources") {
    archive = null;
    episodePager = null;
    sourceQuery = { ...sourceQuery, source_instance_id: null };
  }
  state.after = null;
  state.pageStack = [];
  state.frontier = null;
  state.selected = null;
  state.content = null;
  state.revisions = null;
  setLoading($("memory-items"), true);
  setLoading($("detail-body"), true);
  refresh();
};
$("prev-page").onclick = () => {
  if (state.pageStack.length === 0) return;
  const prevCursor = state.pageStack.pop();
  if (state.route === "search") {
    showSearchPage(prevCursor);
    return;
  }
  cancel();
  state.after = prevCursor;
  state.selected = null;
  state.content = null;
  state.revisions = null;
  setLoading($("memory-items"), true);
  setLoading($("detail-body"), true);
  refresh();
};
$("next-page").onclick = () => {
  if (state.route === "search") {
    if (state.next) {
      state.pageStack.push(search?.after ?? null);
      showSearchPage(state.next);
    }
    return;
  }
  if (state.next) {
    cancel();
    state.pageStack.push(state.after);
    state.after = state.next;
    state.selected = null;
    state.content = null;
    state.revisions = null;
    setLoading($("memory-items"), true);
    setLoading($("detail-body"), true);
    refresh();
  }
};
$("detail-body").onchange = (event) => {
  const orderSel = event.target.closest("[data-session-episodes-order]");
  if (orderSel) {
    void loadSessionEpisodesPage(1, null, null, orderSel.value === "desc");
    return;
  }
  const limitSel = event.target.closest("[data-session-episodes-limit]");
  if (limitSel) {
    const nextLimit = Number(limitSel.value);
    if (nextLimit >= 1 && nextLimit <= 32) void loadSessionEpisodesPage(1, nextLimit);
    return;
  }
  const toggle = event.target.closest("[data-archive-hide-meta]");
  if (!toggle) return;
  const container = toggle.closest(".source-archive");
  if (container) container.dataset.hideMeta = toggle.checked ? "1" : "0";
};
$("detail-body").onsubmit = (event) => {
  if (event.target.id !== "archive-range" || !archive) return;
  event.preventDefault();
  const from = $("archive-from").value || null,
    until = $("archive-until").value || null;
  if ((from && !/^[0-9]{1,20}$/.test(from)) || (until && !/^[0-9]{1,20}$/.test(until))) return;
  openArchive(
    { ...archive.query, from_sequence: from, until_sequence: until },
    null,
    archive.parent,
  );
};
$("system-tabs").onclick = (event) => {
  const tabBtn = event.target.closest("[data-system-tab]");
  if (!tabBtn) return;
  applySystemTab(tabBtn.dataset.systemTab);
};
$("system-tabs").onkeydown = (event) => {
  const tabs = [...document.querySelectorAll("[data-system-tab]")];
  const idx = tabs.indexOf(document.activeElement);
  if (idx === -1) return;
  let nextIdx = -1;
  if (event.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
  else if (event.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
  else if (event.key === "Home") nextIdx = 0;
  else if (event.key === "End") nextIdx = tabs.length - 1;
  if (nextIdx === -1) return;
  event.preventDefault();
  tabs[nextIdx].focus();
  applySystemTab(tabs[nextIdx].dataset.systemTab);
};
function currentSystemFrontier() {
  const sys = $("system-overview").querySelector("[data-system-frontier]")?.dataset.systemFrontier;
  const cur = state.frontier != null ? String(state.frontier) : "";
  if (sys && cur) {
    try {
      return BigInt(sys) >= BigInt(cur) ? sys : cur;
    } catch {
      return sys;
    }
  }
  return sys || cur || "0";
}
$("system-overview").oninput = (event) => {
  if (event.target.id === "config-toml-editor") state.configDirty = true;
};
$("system-overview").onclick = (event) => {
  const jumpBtn = event.target.closest("[data-jump-system-tab]");
  if (jumpBtn) {
    applySystemTab(jumpBtn.dataset.jumpSystemTab);
    return;
  }
  if (event.target.closest("[data-system-overview-retry]")) {
    void loadSystemOverview(true);
    return;
  }
  const hostBtn = event.target.closest("[data-run-host-check]");
  if (hostBtn && !hostBtn.disabled) {
    const initialStatusBox = $("host-check-status");
    const origLabel = hostBtn.textContent;
    hostBtn.disabled = true;
    hostBtn.textContent = "检测中…";
    if (initialStatusBox) {
      initialStatusBox.className = "system-inline-note";
      initialStatusBox.textContent = "正在检测本地客户端上报链路（不会调用付费模型）…";
    }
    void apiStatus("host-check", { host_id: hostBtn.dataset.runHostCheck }).then(({ ok, data }) => {
      const statusBox = $("host-check-status");
      if (!statusBox) return;
      if (!ok) {
        statusBox.textContent = `连接检测未能执行：${data.error || "服务暂不可用"}`;
        return;
      }
      const d = data.diagnostic || {};
      const label = data.status_label || d.status || "未知";
      const prefix = d.simulated_local_smoke ? "模拟冒烟结果（合成事件，非实际宿主投递）" : "检测结果";
      const suffix = d.simulated_local_smoke ? "（未触发付费模型；实际触发需在新 Antigravity 会话中验证）" : "（未触发付费模型）";
      statusBox.className = d.status === "observed" ? "system-inline-note system-inline-note-ok" : "system-inline-note";
      statusBox.textContent = `${prefix}：${label} · 本地通道${d.native_delivery_observed ? "已验证" : "未观测"}`
        + ` · MCP 响应${d.mcp_claim_consumed ? "已验证" : "未观测"}`
        + ` · 采集回执${d.capture_receipt_observed ? "已入库" : "未观测"}${suffix}`;
    }).catch(() => {
      const statusBox = $("host-check-status");
      if (statusBox) statusBox.textContent = "连接检测请求失败，请确认本地服务正在运行。";
    }).finally(() => {
      if (hostBtn.isConnected) {
        hostBtn.disabled = false;
        hostBtn.textContent = origLabel;
      }
    });
    return;
  }
  const repoBtn = event.target.closest("[data-repo-access]");
  if (repoBtn && !repoBtn.disabled) {
    const row = repoBtn.closest("[data-repo-id]");
    const frontier = currentSystemFrontier();
    const action = repoBtn.dataset.repoAccess;
    const reqId = genUuidV7();
    const payload = {
      request_id: reqId,
      frontier,
      repository_id: row.dataset.repoId,
      repository_revision: Number(row.dataset.repoRev),
      action,
    };
    if (action !== "disable") {
      payload.worktree_id = row.querySelector("[data-repo-worktree]")?.value || null;
      const inv = row.querySelector("[data-repo-inventory]")?.value || "";
      if (inv) payload.inventory_ref = inv;
    }
    const actionLabel = { enable: "启用并扫描", rescan: "重新扫描", disable: "禁用读取" }[action] || action;
    void apiStatus("repository-access", payload).then(({ ok, data }) => {
      const fb = $("repo-access-status");
      if (fb) {
        const statusText = ACTION_STATUS_LABELS[data.status] || data.status || "未知";
        fb.textContent = ok
          ? `「${actionLabel}」${statusText}（请求 ${shortRefText(reqId)}）`
          : `「${actionLabel}」未能执行：${data.error || "请刷新后重试"}`;
      }
      void loadSystemOverview(true);
    }).catch(() => {
      const fb = $("repo-access-status");
      if (fb) fb.textContent = `「${actionLabel}」请求失败，请确认本地服务正在运行。`;
    });
    return;
  }
  const purgeBtn = event.target.closest("[data-purge-preview]");
  if (purgeBtn && !purgeBtn.disabled) {
    const row = purgeBtn.closest("[data-repo-id]");
    const box = row.querySelector("[data-purge-box]");
    const repoId = purgeBtn.dataset.purgePreview;
    const rev = Number(purgeBtn.dataset.purgeRev);
    box.className = "danger-confirm-box";
    box.textContent = "正在计算项目清空影响…";
    void apiStatus("read", { kind: "purge_preview", repository_id: repoId, repository_revision: rev }).then(({ ok, data }) => {
      if (!box.isConnected) return;
      if (!ok || data.status !== "available" || !data.preview) {
        box.textContent = `无法预览清空影响：${data.error || data.status}`;
        return;
      }
      const p = data.preview;
      box.replaceChildren();
      const summary = document.createElement("p");
      summary.textContent = `将清理本项目独占归档 ${p.planned_exclusive_cas_count} 份`
        + `，保留与其他项目共享的归档 ${p.shared_cas_retained_count} 份`
        + `，影响跨项目全局依赖 ${p.repository_derived_global_dependency_count} 项`
        + `；阻塞项：${(p.blockers || []).join("、") || "无"}。`;
      const confirmRow = document.createElement("div");
      confirmRow.className = "danger-confirm-row";
      const input = document.createElement("input");
      input.type = "text";
      input.className = "danger-confirm-input";
      input.placeholder = `请输入 ${repoId} 确认清空`;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "button button-danger-solid";
      btn.disabled = !data.permits_pending;
      btn.textContent = data.permits_pending ? "确认清空项目数据" : "存在阻塞，暂不可清空";
      btn.onclick = () => {
        const reqId = genUuidV7();
        void apiStatus("purge-repository", {
          request_id: reqId,
          frontier: data.frontier,
          repository_id: repoId,
          repository_confirmation: input.value.trim(),
          repository_revision: rev,
          expected_deletion_generation: p.deletion_generation,
        }).then(({ ok: ok2, data: d2 }) => {
          const fb = $("repo-access-status");
          if (fb) {
            const statusText = ACTION_STATUS_LABELS[d2.status] || d2.status || "未知";
            fb.textContent = ok2
              ? `清空项目数据：${statusText}（请求 ${shortRefText(reqId)}）`
              : `项目清空未通过：${d2.error || "请核对项目编号后重试"}`;
          }
          void loadSystemOverview(true);
        }).catch(() => {
          const fb = $("repo-access-status");
          if (fb) fb.textContent = "项目清空请求失败，请确认本地服务正在运行。";
        });
      };
      confirmRow.append(input, btn);
      box.append(summary, confirmRow);
    }).catch(() => {
      if (box.isConnected) box.textContent = "预览清空影响失败，请确认本地服务正在运行。";
    });
    return;
  }
  const btn = event.target.closest("button");
  if (!btn || btn.disabled) return;
  if (btn.id === "config-precheck") {
    const source = $("config-toml-editor")?.value || "";
    void apiStatus("config-precheck", { source }).then(({ ok, data }) => {
      const fb = $("config-feedback");
      if (!fb) return;
      fb.textContent = ok
        ? (data.valid ? "语法预检通过（保存时将由本地服务执行最终校验）。" : `格式有误：${data.error}`)
        : `预检未能完成：${data.error || "请稍后重试"}`;
    }).catch(() => {
      const fb = $("config-feedback");
      if (fb) fb.textContent = "语法预检请求失败，请确认本地服务正在运行。";
    });
  } else if (btn.id === "config-write") {
    const editor = $("config-toml-editor");
    const reqId = genUuidV7();
    void apiStatus("config-write", {
      request_id: reqId,
      source: editor.value,
      expected_file_hash: editor.dataset.fileHash,
    }).then(({ ok, status, data }) => {
      const fb = $("config-feedback");
      if (!ok) {
        if (fb) {
          fb.textContent = status === 409
            ? "保存未执行：磁盘配置文件已被其他进程修改，请先「重新读取磁盘配置」后再编辑。"
            : `配置保存未通过：${data.error || status}`;
        }
        return;
      }
      if (data.status === "unknown" || typeof data.active_hash !== "string") {
        if (fb) fb.textContent = "配置保存结果待确认（本地连接中断），请点击「重新读取磁盘配置」核对当前磁盘状态。";
        return;
      }
      state.configDirty = false;
      if (typeof data.file_hash === "string") editor.dataset.fileHash = data.file_hash;
      const outcomeLabel = CONFIG_OUTCOME_LABELS[data.outcome] || data.outcome || "已处理";
      if (fb) {
        fb.textContent = `${outcomeLabel}（生效指纹 ${data.active_hash.slice(0, 12)}`
          + `${typeof data.pending_hash === "string" ? ` · 待生效 ${data.pending_hash.slice(0, 12)}` : ""}）。`;
      }
      void loadSystemOverview(true);
    }).catch(() => {
      const fb = $("config-feedback");
      if (fb) fb.textContent = "保存配置请求失败，请确认本地服务正在运行。";
    });
  } else if (btn.id === "config-reload") {
    const reqId = genUuidV7();
    void apiStatus("config-reload", { request_id: reqId }).then(({ ok, data }) => {
      const fb = $("config-feedback");
      if (!ok) {
        if (fb) fb.textContent = `读取磁盘配置失败：${data.error || "请稍后重试"}`;
        return;
      }
      if (data.status === "unknown" || typeof data.active_hash !== "string") {
        if (fb) fb.textContent = "读取磁盘配置结果待确认（本地连接中断），请稍后重试。";
        return;
      }
      state.configDirty = false;
      const outcomeLabel = CONFIG_OUTCOME_LABELS[data.outcome] || data.outcome || "已读取";
      if (fb) fb.textContent = `已重新读取磁盘配置：${outcomeLabel}（指纹 ${data.active_hash.slice(0, 12)}）。`;
      void loadSystemOverview(true);
    }).catch(() => {
      const fb = $("config-feedback");
      if (fb) fb.textContent = "读取磁盘配置请求失败，请确认本地服务正在运行。";
    });
  } else if (btn.id === "maintenance-backup-create" || btn.id === "maintenance-gc-collect" || btn.id === "maintenance-backup-verify") {
    const reqId = genUuidV7();
    const frontier = currentSystemFrontier();
    const jobKind = btn.id === "maintenance-backup-create" ? "create_backup"
      : btn.id === "maintenance-gc-collect" ? "collect_garbage" : "verify_backup";
    const payload = { request_id: reqId, frontier, job_kind: jobKind };
    if (jobKind === "verify_backup") {
      const backupId = $("verify-backup-job-id")?.value.trim() || "";
      if (!backupId) {
        $("maintenance-feedback").textContent = "请先粘贴要校验的备份任务 ID（可在「后台任务」详情中复制）。";
        $("verify-backup-job-id")?.focus();
        return;
      }
      payload.backup_job_id = backupId;
    }
    const kindLabel = { create_backup: "创建后台备份", collect_garbage: "清理冗余文件", verify_backup: "校验备份" }[jobKind];
    void apiStatus("maintenance-job", payload).then(({ ok, data }) => {
      const fb = $("maintenance-feedback");
      if (!fb) return;
      fb.replaceChildren();
      const appendJobsJump = (label) => {
        const jump = document.createElement("button");
        jump.type = "button";
        jump.className = "text-button inline-jump";
        jump.dataset.jumpSystemTab = "jobs";
        jump.textContent = label;
        fb.append(jump);
      };
      if (!ok) {
        fb.textContent = `「${kindLabel}」未能提交：${data.error || "请确认服务状态或任务 ID 格式后重试"}`;
      } else if (data.status === "applied" || data.status === "no_delta") {
        fb.append(document.createTextNode(`已提交「${kindLabel}」任务（任务编号 ${shortRefText(reqId)}），`));
        appendJobsJump("前往后台任务查看进度 →");
      } else if (data.status === "unknown") {
        fb.append(document.createTextNode(`「${kindLabel}」提交结果待确认（本地连接中断），请先`));
        appendJobsJump("前往后台任务核对 →");
      } else {
        const reason = data.reason || ACTION_STATUS_LABELS[data.status] || data.status || "请刷新后重试";
        fb.textContent = `「${kindLabel}」未执行：${reason}`;
      }
      void loadSystemOverview(true);
    }).catch(() => {
      const fb = $("maintenance-feedback");
      if (fb) fb.textContent = `「${kindLabel}」请求失败，请确认本地服务正在运行。`;
    });
  } else if (btn.id === "export-add-manual") {
    const refInput = $("export-manual-ref");
    const revInput = $("export-manual-rev");
    const ref = refInput?.value.trim();
    const rev = revInput?.value.trim() || null;
    if (!ref) {
      $("export-result").textContent = "请先输入要导出的对象编号。";
      refInput?.focus();
      return;
    }
    if (state.exportSelections.length >= 64) {
      $("export-result").textContent = "导出清单已达到 64 项上限。";
      return;
    }
    if (!state.exportSelections.some((x) => x.object_ref === ref)) {
      state.exportSelections.push({ object_ref: ref, expected_revision_ref: rev });
      renderExportQueue();
      $("export-result").textContent = "";
    }
    if (refInput) refInput.value = "";
    if (revInput) revInput.value = "";
  } else if (btn.id === "export-clear-list") {
    state.exportSelections = [];
    renderExportQueue();
  } else if (btn.id === "export-submit") {
    void apiStatus("export", { selections: state.exportSelections }).then(({ ok, data }) => {
      const box = $("export-result");
      if (!ok) {
        if (box) box.textContent = `导出未能完成：${data.error || "请检查导出清单后重试"}`;
        return;
      }
      state.lastExport = data;
      renderExportResult();
    }).catch(() => {
      const box = $("export-result");
      if (box) box.textContent = "导出请求失败，请确认本地服务正在运行。";
    });
  } else if (btn.dataset.exportDownload) {
    const exportId = btn.dataset.exportId;
    const fileName = btn.dataset.exportDownload;
    void fetch("/api/export-download", {
      method: "POST",
      headers: {
        "X-EverTrace-Web": "1",
        "Content-Type": "application/json",
        ...(state.csrf ? { "X-EverTrace-CSRF": state.csrf } : {}),
      },
      body: JSON.stringify({ export_id: exportId, file_name: fileName }),
      credentials: "same-origin",
      cache: "no-store",
    }).then(async (resp) => {
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        notice(`受保护导出下载被拒 (${resp.status}): ${err.error || "denied"}`);
        return;
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fileName;
      a.click();
      URL.revokeObjectURL(url);
    }).catch(() => {
      notice("导出文件下载失败，请确认本地服务正在运行。");
    });
  }
};
$("logout").onclick = async () => {
  try {
    await api("logout", {});
  } finally {
    closed("网页会话已结束。", true);
  }
};
document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    clearInterval(poller);
    poller = null;
    cancel();
    directory.controller?.abort();
    directory.controller = null;
  } else if (state.active) {
    if (!poller) poller = setInterval(() => refresh(null, { background: true }), POLL_INTERVAL_MS);
    if (state.route === "sources" && episodePager?.pendingPage) {
      void loadSessionEpisodesPage(episodePager.pendingPage);
    }
    refresh(null, { background: true });
  }
});
window.addEventListener("pagehide", () => closed("网页会话已离开。"));
window.addEventListener("pageshow", (event) => {
  if (event.persisted) start();
});
async function start() {
  try {
    const login = await api("session");
    state.csrf = login.csrf;
    state.active = true;
    $("search-open").disabled = false;
    clearInterval(poller);
    poller = setInterval(() => refresh(null, { background: true }), POLL_INTERVAL_MS);
    route("memories");
  } catch {
    closed("无法连接本地 EverTrace 服务，请确认服务正在运行后刷新页面。");
  }
}
start();
