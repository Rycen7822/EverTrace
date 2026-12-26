// EverTrace Local WebUI — lean declarative JSON client (XSS-safe DOM builder)

const $ = (id) => document.getElementById(id);

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = String(v);
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
      else if (k === "dataset") Object.assign(node.dataset, v);
      else if (k in node && k !== "list" && k !== "form") node[k] = v;
      else node.setAttribute(k, v === true ? "" : String(v));
    }
  }
  for (const ch of children.flat(Infinity)) {
    if (ch === null || ch === undefined || ch === false) continue;
    node.appendChild(typeof ch === "object" ? ch : document.createTextNode(String(ch)));
  }
  return node;
}

function mount(target, ...nodes) {
  target.replaceChildren(...nodes.flat(Infinity).filter((x) => x !== null && x !== undefined && x !== false));
}

const ZH = {
  active: "活跃", fading: "变淡", dormant: "已休眠", idle_expired: "长期未用休眠", scope_closed: "范围已结束",
  active_probationary: "试用中", active_stable: "已稳定", review_hold: "待复核", suspended: "已停用",
  rolled_back: "已回滚", superseded: "已被替代", deprecated: "已弃用", immutable: "已定稿",
  not_applicable: "无需验证", unverified: "未验证", supported: "有支持", disputed: "有争议", refuted: "已反驳",
  user_explicit: "用户明确授权", project_policy: "项目策略", objective_evidence: "客观证据", agent_inferred: "模型归纳",
  pending: "待审核", accepted: "已接受", rejected: "已拒绝", deferred: "已延期",
  create: "新建", replace: "替换", merge: "合并", split: "拆分", deprecate: "弃用",
  atom: "记忆", procedure: "方法", core_membership: "核心规则", constraint: "约束", decision: "决策",
  failure: "避坑", fact: "事实", claim: "断言", workflow: "工作流", guardrail: "护栏", diagnostic: "诊断",
  atom_revision: "长期记忆", procedure_revision: "正式方法", revision_proposal_revision: "提案",
  semantic_digest: "摘要", work_episode: "工作片段", source_observation: "原始对话", source_receipt: "来源回执",
  evidence_surface: "原始对话", queued: "排队中", leased: "执行中", lease_expired: "租约已过期",
  succeeded: "已完成", failed: "失败", not_imported: "未导入", importing: "导入中", imported: "已导入",
  blocked_untrusted: "项目未信任", blocked_unapproved: "已撤销授权", blocked_scope_unresolved: "未归属项目",
  partial: "部分导入", source_replaced: "原文件已变更",
  checked: "正常", unavailable: "暂不可用", inconsistent: "存在异常", disabled: "未启用", exhausted: "配额已满",
  not_checked: "未抽检", not_run: "未运行", historical: "历史累计",
  session_import_v1: "导入会话", semantic_synthesis_v1: "AI 整理摘要", phase_refinement_v1: "AI 细化阶段",
  procedure_review_v1: "AI 方法复核", asset_extraction_v1: "AI 提炼记忆", procedure_distillation_v1: "方法提炼",
  deep_dream_v1: "深度整理", mechanical_forgetting_v1: "记忆自动休眠", core_automatic_membership_v1: "核心规则自动归属",
  repository_scope_purge_v1: "清空项目数据", object_forget_v1: "记忆遗忘清理", two_pass_gc_v1: "存储空间回收",
  quiesced_backup_create_v1: "创建备份", quiesced_backup_verify_v1: "校验备份", session_episode_segmentation_v1: "片段切分",
};
const zh = (k) => (k ? ZH[k] || k : "");

const LAYERS = {
  source_observation: ["L0", "原始证据", "l0"], source_receipt: ["L0", "原始证据", "l0"],
  evidence_surface: ["L0", "原始对话", "l0"], work_episode: ["L1", "工作片段", "l1"],
  semantic_digest: ["L1", "摘要", "l1"], atom_revision: ["L2", "长期记忆", "l2"],
  procedure_revision: ["L2", "正式方法", "l2"], core_membership: ["L3", "核心规则", "l3"],
};

function layerBadge(kind, targetKind) {
  let spec = LAYERS[kind];
  if (kind === "revision_proposal_revision") {
    spec = targetKind === "core_membership" ? ["L3", "规则提案", "l3"]
      : targetKind === "procedure" ? ["L2", "方法提案", "l2"] : ["L2", "记忆提案", "l2"];
  }
  return spec ? el("span", { class: `layer-tag layer-tag-${spec[2]}`, text: `${spec[0]} ${spec[1]}` }) : null;
}

function shortRef(s) {
  if (!s) return "";
  const idx = s.indexOf(":");
  if (idx > 0 && s.length - idx - 1 > 14) return s.slice(0, idx + 9);
  return s.length > 20 ? `${s.slice(0, 12)}…` : s;
}

function fmtBytes(n) {
  if (!n && n !== 0) return "";
  if (n < 1024) return `${n} B`;
  let f = n;
  for (const u of ["KB", "MB", "GB"]) {
    f /= 1024;
    if (f < 1024 || u === "GB") return `${f.toFixed(1)} ${u}`;
  }
  return `${f.toFixed(1)} GB`;
}

function fmtTimeUS(us, withSec = false) {
  if (!us) return "";
  const d = new Date(Number(us) / 1000);
  if (Number.isNaN(d.getTime())) return "";
  const p = (v) => String(v).padStart(2, "0");
  const base = `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
  return withSec ? `${base}:${p(d.getSeconds())}` : base;
}

function parseDateTimeUS(val) {
  if (!val) return null;
  const ms = Date.parse(val);
  return Number.isNaN(ms) ? null : String(Math.round(ms) * 1000);
}

function newUUIDv7() {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  const ms = BigInt(Date.now());
  for (let i = 0; i < 6; i++) b[i] = Number((ms >> BigInt((5 - i) * 8)) & 0xffn);
  b[6] = (b[6] & 0x0f) | 0x70;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

async function api(path, body) {
  const opts = body === undefined
    ? { method: "GET" }
    : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

const state = {
  route: "memories",
  systemTab: "overview",
  scope: { kind: "all" },
  scopeLabel: "全部项目",
  includeGlobal: false,
  frontier: "1",
  pageStack: [null],
  nextCursor: null,
  selected: null,
  detailStack: [],
  exportQueue: [],
  lastExport: null,
  sourceSelected: null,
  diagData: null,
  configDraft: null,
  dir: { parent: null, parentLabel: "", name: "", nextCursor: null },
};

function setNotice(msg, tone = "") {
  const n = $("notice");
  if (!msg) { n.hidden = true; n.textContent = ""; return; }
  n.hidden = false;
  n.className = tone ? `notice notice-${tone}` : "notice";
  n.textContent = msg;
}

let confirmResolver = null;
function askConfirm(title, message) {
  $("confirm-title").textContent = title;
  $("confirm-message").textContent = message;
  $("confirm-dialog").showModal();
  return new Promise((resolve) => { confirmResolver = resolve; });
}

async function checkStatus() {
  try {
    const st = await api("/api/status");
    $("status-dot").className = st.mode === "normal" ? "status-dot" : "status-dot warn";
    $("connection-status").textContent = st.mode === "normal" ? "本地服务正常" : `模式：${st.mode}`;
    if (st.mode !== "normal") {
      $("system-status-bar").hidden = false;
      $("system-status").textContent = `当前服务处于 ${st.mode} 模式`;
    } else {
      $("system-status-bar").hidden = true;
    }
  } catch {
    $("status-dot").className = "status-dot gray";
    $("connection-status").textContent = "服务未连接";
  }
}

function updateChrome() {
  const r = state.route;
  $("frame").className = `app-main route-${r}`;
  const titles = { memories: "记忆", sources: "来源", review: "审核", search: "搜索", system: "系统" };
  $("page-title").textContent = titles[r] || "记忆";
  $("breadcrumb").textContent = titles[r] || "记忆";
  document.title = `${titles[r] || "记忆"} · EverTrace`;
  document.querySelectorAll(".nav-item").forEach((btn) => {
    const active = btn.dataset.route === r;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-current", active ? "page" : "false");
  });
  const isSysOverview = r === "system" && state.systemTab !== "jobs";
  $("system-tabs").hidden = r !== "system";
  $("system-panel").hidden = !isSysOverview;
  $("reader").hidden = isSysOverview;
  $("search-form").hidden = r !== "search";
  $("source-filter").hidden = r !== "sources";
  $("review-view-control").hidden = r !== "review";
  $("proposal-history-lookup").hidden = r !== "review";
  $("job-status-control").hidden = !(r === "system" && state.systemTab === "jobs");
  $("job-lookup").hidden = !(r === "system" && state.systemTab === "jobs");
  document.querySelector(".browse-filters").hidden = r !== "memories";
  $("time-filter").hidden = r !== "memories";
  $("deep-dream-trigger").hidden = r !== "review";
  $("atom-create-open").hidden = !(r === "memories" && (state.scope.kind === "repository" || state.scope.kind === "task"));
  $("include-global").disabled = state.scope.kind === "all" || state.scope.kind === "global";
  $("scope-open").textContent = `范围：${state.scopeLabel}`;
  const recTitles = { memories: "记忆记录", sources: "会话来源", review: "审核列表", search: "搜索结果", system: "后台任务" };
  $("records-title").textContent = recTitles[r] || "记录";
  document.querySelectorAll(".system-tab").forEach((t) => {
    const on = t.dataset.systemTab === state.systemTab;
    t.classList.toggle("active", on);
    t.setAttribute("aria-selected", on ? "true" : "false");
  });
}

function updatePager() {
  const page = state.pageStack.length;
  $("first-page").disabled = page <= 1;
  $("prev-page").disabled = page <= 1;
  $("next-page").disabled = !state.nextCursor;
  $("page-num").textContent = `第 ${page} 页`;
}

function resetPaging() {
  state.pageStack = [null];
  state.nextCursor = null;
  updatePager();
}

function setRoute(next) {
  state.route = next;
  state.detailStack = [];
  resetPaging();
  updateChrome();
  loadCurrentRoute();
}

async function loadCurrentRoute() {
  setNotice("");
  try {
    if (state.route === "memories") await loadMemories();
    else if (state.route === "sources") await loadSources();
    else if (state.route === "review") await loadInbox();
    else if (state.route === "search") await runSearch();
    else if (state.route === "system") {
      if (state.systemTab === "jobs") await loadJobs();
      else await loadSystemDiagnostics();
    }
  } catch (e) {
    setNotice(`加载失败：${e.message}`, "danger");
  }
}

function currentCursor() { return state.pageStack[state.pageStack.length - 1]; }

// ---------------- MEMORIES ----------------

function buildMemoryQuery() {
  const q = {
    selection: state.scope,
    include_global: state.includeGlobal,
    kind: $("reading-kind").value || "all",
    order: $("browse-order").value || "recorded_newest",
  };
  const opt = (id, key) => { const v = $(id).value; if (v) q[key] = v; };
  opt("vitality-filter", "vitality");
  opt("epistemic-filter", "epistemic_status");
  opt("authority-filter", "authority");
  opt("lifecycle-filter", "atom_lifecycle");
  const fromUS = parseDateTimeUS($("time-from").value);
  const untilUS = parseDateTimeUS($("time-until").value);
  if (fromUS || untilUS) {
    q.time_range = { basis: $("time-basis").value || "recorded", from_us: fromUS, until_us: untilUS };
  }
  return q;
}

async function loadMemories() {
  const body = { kind: "list", query: buildMemoryQuery() };
  if (currentCursor()) body.after = currentCursor();
  const res = await api("/api/read", body);
  state.frontier = res.frontier || state.frontier;
  state.nextCursor = res.next_cursor || null;
  updatePager();
  $("page-count").textContent = `共 ${res.matching_count ?? res.count} 条（本页 ${res.count} 条）`;
  const items = res.items || [];
  if (!items.length) {
    mount($("memory-items"), el("div", { class: "empty" }, el("p", {
      text: res.scope_available ? "当前筛选条件下暂无匹配记录。" : "所选范围不存在或当前不可用。",
    })));
    return;
  }
  mount($("memory-items"), items.map((it) => {
    const card = el("button", {
      type: "button",
      class: `memory-item${it.muted ? " memory-item-muted" : ""}${state.selected?.key === it.stable_key ? " selected" : ""}`,
      onclick: () => openDetail({ object: it.object_ref, revision: it.revision_ref, kind: it.object_kind, surface: "explorer" }),
    },
      el("div", { class: "item-topline" },
        layerBadge(it.object_kind, it.proposal?.target_kind),
        el("span", { class: `type-pill type-pill-${it.pill_tone || "atom"}`, text: zh(it.object_kind) }),
        it.subtype_badge ? el("span", { class: "badge subtype-badge", text: zh(it.subtype_badge) }) : null,
        it.explicit_add ? el("span", { class: "badge", text: "手动记录" }) : null,
        it.vitality_state && it.vitality_state !== "active" ? el("span", { class: "badge", text: zh(it.vitality_state) }) : null,
        it.publication_state ? el("span", { class: "badge", text: zh(it.publication_state) }) : null,
      ),
      el("h3", { text: it.title || `${zh(it.object_kind)} · ${shortRef(it.object_ref)}` }),
      it.excerpt ? el("p", { class: "item-excerpt", text: it.excerpt }) : null,
      el("div", { class: "item-meta", text: [it.authority && it.authority !== "none" ? zh(it.authority) : "", it.created_label, it.scope_ref, it.updated_seq ? `#${it.updated_seq}` : ""].filter(Boolean).join(" · ") }),
    );
    return card;
  }));
}

// ---------------- SOURCES ----------------

async function loadSources() {
  const q = {
    selection: state.scope,
    imported_only: $("source-imported").checked,
    unassigned_only: $("source-unassigned").checked,
    include_subagents: $("source-subagents").checked,
  };
  const sid = $("source-session").value.trim();
  if (sid) q.session_id = sid;
  if (state.sourceSelected) q.source_instance_id = state.sourceSelected;
  $("source-clear").hidden = !(sid || q.imported_only || q.unassigned_only || q.include_subagents);
  const body = { kind: "source_catalog", query: q };
  if (currentCursor()) body.after = currentCursor();
  const res = await api("/api/read", body);
  state.frontier = res.frontier || state.frontier;
  state.nextCursor = res.next_cursor || null;
  updatePager();
  $("page-count").textContent = res.state === "ready" ? `共 ${res.matching_count ?? res.count} 个来源` : `状态：${res.state}`;

  const groups = res.groups || [];
  if (res.state !== "ready" || !groups.length) {
    mount($("memory-items"), el("div", { class: "empty" }, el("p", {
      text: res.state === "access_denied" ? "当前范围读取受限。" : "暂无匹配的会话来源。",
    })));
  } else {
    mount($("memory-items"), groups.flatMap((g) => g.entries.map((entry) =>
      el("button", {
        type: "button",
        class: `memory-item${state.sourceSelected === entry.source_instance_id ? " selected" : ""}`,
        onclick: () => { state.sourceSelected = entry.source_instance_id; loadSources(); },
      },
        el("div", { class: "item-topline" },
          el("span", { class: "type-pill type-pill-episode", text: entry.host_label }),
          el("span", { class: "badge", text: zh(entry.body_state) }),
          entry.is_subagent ? el("span", { class: "badge", text: "子会话" }) : null,
        ),
        el("h3", { text: entry.row_title }),
        el("div", { class: "item-meta", text: [entry.project_name, fmtBytes(entry.file_size), fmtTimeUS(entry.updated_at_us)].filter(Boolean).join(" · ") }),
      )
    )));
  }
  if (res.selected) renderSourceCatalogDetail(res.selected, res.timeline);
}

function renderSourceCatalogDetail(entry, timeline) {
  $("detail-back").hidden = true;
  $("detail-ref").textContent = entry.source_instance_id;
  const acts = [];
  if (entry.can_queue_import) {
    acts.push(el("button", { class: "button button-sm button-primary", type: "button", text: "加入导入队列", onclick: () => sessionAdmin(entry.session_id, "queue_import") }));
  }
  if (entry.can_revoke_access) {
    acts.push(el("button", { class: "button button-sm", type: "button", text: "撤销访问授权", onclick: () => sessionAdmin(entry.session_id, "revoke_access") }));
  }
  if (entry.has_archive) {
    acts.push(el("button", { class: "button button-sm", type: "button", text: "查看原始归档", onclick: () => openArchive(entry, "records", null) }));
    acts.push(el("button", { class: "button button-sm", type: "button", text: "归档版本", onclick: () => openArchive(entry, "revisions", null) }));
  }
  mount($("detail-actions"), acts);

  const epList = el("div", { class: "episode-list" });
  const renderTimeline = (tl) => {
    if (!tl || tl.state === "access_denied") {
      mount(epList, el("p", { class: "muted", text: "当前会话时间线不可读。" }));
      return;
    }
    const nodes = [];
    if (tl.pending_uncut_count > 0) nodes.push(el("p", { class: "muted", text: `尚有 ${tl.pending_uncut_count} 条未切分记录。` }));
    for (const ep of tl.episodes || []) {
      nodes.push(el("div", { class: "semantic-delta" },
        el("div", { class: "item-topline" },
          el("span", { class: "type-pill type-pill-episode", text: `#${ep.ep_num} ${ep.phase_label || zh(ep.phase_kind)}` }),
          el("span", { class: "badge", text: `${ep.observation_count} 条记录` }),
          el("button", { class: "button button-sm", type: "button", text: "查看片段", onclick: () => openDetail({ object: ep.episode_id, revision: ep.episode_revision_id, kind: "work_episode", surface: "explorer" }) }),
        ),
        ep.local_goal ? el("p", { text: ep.local_goal }) : null,
        ...(ep.digests || []).map((d) => el("div", { class: "item-meta" },
          el("button", { class: "text-action", type: "button", text: `摘要 ${shortRef(d.semantic_digest_id)}`, onclick: () => openDetail({ object: d.semantic_digest_id, revision: d.semantic_digest_id, kind: "semantic_digest", surface: "explorer" }) }),
          d.preview_text ? ` — ${d.preview_text}` : "",
        )),
      ));
    }
    for (const ld of tl.legacy_digests || []) {
      nodes.push(el("div", { class: "semantic-delta" },
        el("button", { class: "text-action", type: "button", text: `历史摘要 ${shortRef(ld.semantic_digest_id)}`, onclick: () => openDetail({ object: ld.semantic_digest_id, revision: ld.semantic_digest_id, kind: "semantic_digest", surface: "explorer" }) }),
        ld.preview_text ? el("p", { text: ld.preview_text }) : null,
      ));
    }
    if (tl.next_cursor) {
      nodes.push(el("button", {
        class: "button button-sm", type: "button", text: "加载更多片段",
        onclick: async () => {
          const more = await api("/api/read", {
            kind: "session_episodes", session_id: entry.session_id, source_instance_id: entry.source_instance_id,
            after: tl.next_cursor, descending: tl.descending,
          });
          renderTimeline(more);
        },
      }));
    }
    if (!nodes.length) nodes.push(el("p", { class: "muted", text: "暂无工作片段或摘要。" }));
    mount(epList, nodes);
  };
  renderTimeline(timeline);

  mount($("detail-body"),
    el("div", { class: "detail-title" },
      el("h2", { text: entry.row_title }),
      el("p", { text: `会话 ${entry.session_id} · ${entry.host_label} · ${zh(entry.body_state)} · ${fmtBytes(entry.file_size)}` }),
      entry.workspace_hint ? el("p", { class: "muted", text: `目录：${entry.workspace_hint}` }) : null,
    ),
    el("h3", { text: "会话工作片段" }),
    epList,
  );
}

async function sessionAdmin(sessionID, action) {
  if (action === "revoke_access" && !(await askConfirm("撤销访问授权", `确认撤销会话 ${sessionID} 的读取授权？`))) return;
  try {
    const res = await api("/api/session-import-admin", { request_id: newUUIDv7(), session_id: sessionID, action });
    setNotice(`会话操作结果：${res.status}`);
    await loadSources();
  } catch (e) { setNotice(`操作失败：${e.message}`, "danger"); }
}

async function openArchive(entry, qKind, after) {
  const query = qKind === "revisions"
    ? { kind: "revisions", source_instance_id: entry.source_instance_id }
    : { kind: "records", source_instance_id: entry.source_instance_id, source_revision: entry.source_revision };
  const body = { kind: "source_archive", query };
  if (after) body.after = after;
  const res = await api("/api/read", body);
  const nodes = [
    el("div", { class: "detail-title" },
      el("h2", { text: qKind === "revisions" ? "归档修订列表" : "原始归档记录" }),
      el("p", { text: `匹配 ${res.matching_count ?? 0} 条 · 状态 ${res.state}` }),
    ),
  ];
  if (qKind === "revisions") {
    for (const rv of res.revisions || []) {
      nodes.push(el("div", { class: "semantic-delta" },
        el("code", { text: rv }), " ",
        el("button", { class: "button button-sm", type: "button", text: "查看记录", onclick: () => openArchive({ ...entry, source_revision: rv }, "records", null) }),
      ));
    }
  } else {
    for (const row of res.rows || []) {
      nodes.push(el("div", { class: "semantic-delta" },
        el("div", { class: "item-topline" },
          el("span", { class: "badge", text: `#${row.sequence}` }),
          el("span", { class: "badge", text: row.parsed?.label || row.source_role }),
          row.default_retrieval_suppressed ? el("span", { class: "badge", text: "默认检索已屏蔽" }) : null,
          el("button", { class: "button button-sm", type: "button", text: "详情", onclick: () => openDetail({ object: row.observation_id, revision: row.observation_id, kind: "source_observation", surface: "explorer" }) }),
        ),
        row.parsed?.text ? el("pre", { text: row.parsed.text }) : null,
      ));
    }
  }
  if (res.next_cursor) {
    nodes.push(el("button", { class: "button button-sm", type: "button", text: "下一页归档", onclick: () => openArchive(entry, qKind, res.next_cursor) }));
  }
  mount($("detail-body"), nodes);
}

// ---------------- REVIEW INBOX ----------------

async function loadInbox() {
  const view = $("review-view").value || "pending";
  const body = { kind: "inbox", view };
  if (currentCursor()) body.after = currentCursor();
  const res = await api("/api/read", body);
  state.frontier = res.frontier || state.frontier;
  state.nextCursor = res.next_cursor || null;
  updatePager();
  $("page-count").textContent = `${view === "automatic" ? "已自动采纳" : "待审核"}：本页 ${res.count} 条`;
  const items = res.items || [];
  if (!items.length) {
    mount($("memory-items"), el("div", { class: "empty" }, el("p", { text: "暂无待处理提案。" })));
    return;
  }
  mount($("memory-items"), items.map((it) =>
    el("button", {
      type: "button",
      class: `memory-item${state.selected?.revision === it.current_revision_id ? " selected" : ""}`,
      onclick: () => openDetail({ object: it.object_id, revision: it.current_revision_id, kind: it.object_kind, surface: res.surface }),
    },
      el("div", { class: "item-topline" },
        layerBadge(it.object_kind, it.proposal?.target_kind),
        el("span", { class: `type-pill type-pill-${it.pill_tone || "atom"}`, text: zh(it.proposal?.operation) }),
        it.subtype_badge ? el("span", { class: "badge subtype-badge", text: zh(it.subtype_badge) }) : null,
        it.explicit_add ? el("span", { class: "badge", text: "Agent 主动提交" }) : null,
      ),
      el("h3", { text: it.title }),
      it.excerpt ? el("p", { class: "item-excerpt", text: it.excerpt }) : null,
      el("div", { class: "item-meta", text: [zh(it.lifecycle), it.created_label, shortRef(it.object_id)].filter(Boolean).join(" · ") }),
    )
  ));
}

// ---------------- SEARCH ----------------

async function runSearch() {
  const form = $("search-form");
  const fd = new FormData(form);
  const text = String(fd.get("text") || "").trim();
  const filters = {};
  for (const [k, v] of fd.entries()) {
    if (k === "text") continue;
    let sv = String(v || "").trim();
    if (!sv) continue;
    if (k === "from_us" || k === "until_us" || k === "as_of_us") {
      const us = parseDateTimeUS(sv);
      if (us) sv = us;
    }
    filters[k] = sv;
  }
  if (!text && !filters.targets && !filters.literals && !filters.exact_identifiers) {
    $("page-count").textContent = "输入关键词后点击搜索";
    mount($("memory-items"), el("div", { class: "empty" }, el("p", { text: "支持全文、精确编号、时间与场景条件筛选。" })));
    return;
  }
  const body = { text, selection: state.scope, filters, after: currentCursor() };
  const res = await api("/api/search", body);
  state.frontier = res.frontier || state.frontier;
  state.nextCursor = res.next_cursor || null;
  updatePager();
  $("page-count").textContent = `${res.status_label || res.status} · 命中 ${res.count} 条`;

  const nodes = [];
  for (const m of res.messages || []) {
    nodes.push(el("div", { class: "notice", text: m.label }));
  }
  for (const h of res.hits || []) {
    nodes.push(el("div", { class: "memory-item" },
      el("div", { class: "item-topline" },
        layerBadge(h.object_kind),
        el("span", { class: "badge", text: zh(h.object_kind) }),
        h.cleaned_badge ? el("span", { class: "badge", text: h.cleaned_badge }) : null,
      ),
      h.snippet_text ? el("p", { class: "item-excerpt", text: h.snippet_text }) : null,
      el("div", { class: "item-meta" },
        shortRef(h.source_ref), " ",
        h.citation ? el("button", {
          class: "text-action", type: "button", text: h.citation.kind === "source_observation" ? "查看原对话" : "查看详情",
          onclick: () => openDetail({ object: h.citation.object, revision: h.citation.revision, kind: h.citation.kind, surface: "explorer" }),
        }) : null,
      ),
    ));
  }
  if (!nodes.length) nodes.push(el("div", { class: "empty" }, el("p", { text: "没有匹配结果。" })));
  mount($("memory-items"), nodes);
}

// ---------------- DETAIL + REVISIONS + CONTENT + 16-LEVEL SOURCES ----------------

async function openDetail(target, pushStack = false) {
  if (pushStack && state.selected && state.detailStack.length < 16) {
    state.detailStack.push(state.selected);
  } else if (!pushStack) {
    state.detailStack = [];
  }
  const res = await api("/api/read", {
    kind: "detail", surface: target.surface || "explorer",
    object_kind: target.kind, reference: target.object, revision: target.revision || target.object,
  });
  state.frontier = res.frontier || state.frontier;
  state.selected = res.selection || target;
  $("detail-back").hidden = state.detailStack.length === 0;
  $("detail-ref").textContent = state.selected?.revision || state.selected?.object || "";

  if (!res.found) {
    mount($("detail-actions"));
    mount($("detail-body"), el("div", { class: "empty" }, el("p", { text: res.proposal_state === "access_denied" ? "无权限读取该记录。" : "未找到该记录。" })));
    return;
  }

  if (res.detail_kind === "proposal_review") {
    renderProposalReview(res);
    return;
  }
  renderObjectDetail(res);
}

function renderObjectDetail(res) {
  const item = res.item || {};
  const acts = [];
  if (item.export_ref) {
    acts.push(el("button", { class: "button button-sm", type: "button", text: "加入导出", onclick: () => addToExportQueue(item.export_ref, item.revision_ref) }));
  }
  acts.push(el("button", { class: "button button-sm", type: "button", text: "关联来源", onclick: () => openSourcesTree(item.object_ref, item.revision_ref, null) }));
  if (res.show_revisions) {
    acts.push(el("button", { class: "button button-sm", type: "button", text: "历史版本", onclick: () => openRevisions(item.object_ref, item.revision_ref, null) }));
  }
  if (res.show_content) {
    acts.push(el("button", { class: "button button-sm", type: "button", text: "分页全文", onclick: () => openContentPager(item.object_ref, item.revision_ref, "text", 0, false) }));
    acts.push(el("button", { class: "button button-sm", type: "button", text: "原始 JSON", onclick: () => openContentPager(item.object_ref, item.revision_ref, "semantic_json", 0, false) }));
  }
  if (item.is_source_record) {
    acts.push(el("button", { class: "button button-sm", type: "button", text: "分页原文 (8KiB)", onclick: () => openContentPager(item.object_ref, item.revision_ref, "source_text", 0, false) }));
  }
  if (res.can_wake) {
    acts.push(el("button", { class: "button button-sm button-primary", type: "button", text: "唤醒恢复", onclick: () => wakeMemory(res.detail_kind, item.object_ref) }));
  }
  if (res.can_suspend) {
    acts.push(el("button", { class: "button button-sm", type: "button", text: "停用方法", onclick: () => suspendProcedure(item.revision_ref) }));
  }
  if (res.can_forget) {
    acts.push(el("button", { class: "button button-sm", type: "button", text: "遗忘删除", onclick: () => forgetWorkflow(res.detail_kind, item.object_ref) }));
  }
  mount($("detail-actions"), acts);

  const body = [];
  body.push(el("div", { class: "detail-title" },
    el("div", { class: "badges" },
      layerBadge(item.object_kind, item.target_kind),
      item.vitality_state ? el("span", { class: "badge", text: `${zh(item.vitality_state)}${item.vitality_reason ? ` (${zh(item.vitality_reason)})` : ""}` }) : null,
      item.publication_state ? el("span", { class: "badge", text: zh(item.publication_state) }) : null,
      item.support_state ? el("span", { class: "badge", text: zh(item.support_state) }) : null,
    ),
    el("p", { text: `${item.object_ref} · rev ${shortRef(item.revision_ref)}` }),
  ));

  if (item.is_source_record) {
    const ev = res.evidence || {};
    const sc = res.source_context || {};
    body.push(el("p", { class: "muted", text: `来源格式：${ev.source_kind} · 角色：${zh(ev.source_role)} · 大小：${fmtBytes(ev.protected_length)}${sc.directory_path ? ` · 目录：${sc.directory_path}` : ""}` }));
    if (ev.parsed?.text) body.push(el("div", { class: "semantic-delta" }, el("h4", { text: ev.parsed.label }), el("pre", { text: ev.parsed.text })));
    if (res.source_preview) body.push(el("details", { class: "compact-meta" }, el("summary", { text: "原始预览文本" }), el("pre", { text: res.source_preview })));
  } else if (res.detail_kind === "atom" && res.atom) {
    const a = res.atom;
    body.push(el("h2", { text: a.value?.subject || "记忆" }));
    body.push(el("p", { class: "muted", text: `${zh(a.kind)} · ${zh(a.lifecycle_status)} · ${res.scope_display || ""}` }));
    body.push(el("p", { class: "memory-prose", text: a.value?.text || "" }));
    if (res.can_correct) body.push(buildAtomCorrectionForm(a));
  } else if (res.detail_kind === "procedure" && res.procedure) {
    const d = res.procedure.draft || {};
    body.push(el("h2", { text: d.title || "方法" }));
    body.push(el("p", { class: "muted", text: `${zh(d.kind)} · ${res.scope_display || ""}` }));
    body.push(el("p", { class: "memory-prose", text: d.summary || "" }));
    if (d.actions?.stages?.length) body.push(el("h3", { text: "步骤" }), el("ol", { class: "prose-list" }, d.actions.stages.map((s) => el("li", { text: s }))));
    if (d.pitfalls?.length) body.push(el("h3", { text: "注意事项" }), el("ul", { class: "prose-list" }, d.pitfalls.map((s) => el("li", { text: s }))));
  } else if (res.detail_kind === "core_membership" && res.core_membership) {
    const cm = res.core_membership;
    body.push(el("h2", { text: "核心规则成员" }));
    body.push(el("p", { text: `状态：${cm.active ? "生效中" : "已停用"} · 绑定 Atom：${cm.atom_revision_id}` }));
    body.push(el("button", { class: "button button-sm", type: "button", text: "打开绑定 Atom", onclick: () => openDetail({ object: cm.atom_revision_id, revision: cm.atom_revision_id, kind: "atom_revision", surface: "explorer" }, true) }));
  } else if (res.detail_kind === "work_episode" && res.work_episode) {
    const ep = res.work_episode;
    body.push(el("h2", { text: ep.phase_contract?.phase_label || "工作片段" }));
    body.push(el("p", { class: "memory-prose", text: ep.phase_contract?.local_goal || "" }));
    for (const t of res.turns || []) {
      body.push(el("div", { class: "semantic-delta" },
        el("strong", { text: t.parsed.label }), " ",
        el("button", { class: "text-action", type: "button", text: shortRef(t.obs_ref), onclick: () => openDetail({ object: t.obs_ref, revision: t.obs_ref, kind: "source_observation", surface: "explorer" }, true) }),
        el("pre", { text: t.parsed.text }),
      ));
    }
  } else if (res.detail_kind === "digest" && res.digest) {
    const app = res.digest.application || {};
    body.push(el("h2", { text: res.episode_label || "摘要" }));
    if (app.key_insight) body.push(el("p", { class: "memory-prose", text: app.key_insight }));
    if (app.approach) body.push(el("pre", { text: app.approach }));
  } else if (res.detail_kind === "proposal_history" && res.proposal) {
    body.push(el("h2", { text: `历史提案 · ${zh(res.proposal.status)}` }));
    body.push(el("pre", { text: JSON.stringify(res.proposal, null, 2) }));
  }

  if (res.source_digests?.length) {
    body.push(el("h3", { text: "关联摘要" }), el("div", { class: "detail-actions" }, res.source_digests.map((sd) =>
      el("button", { class: "button button-sm", type: "button", text: `${sd.phase_name || shortRef(sd.digest_id)}`, onclick: () => openDetail({ object: sd.digest_id, revision: sd.digest_id, kind: "semantic_digest", surface: "explorer" }, true) })
    )));
  }

  body.push(el("details", { class: "compact-meta" }, el("summary", { text: "结构化详情 JSON" }), el("pre", { text: JSON.stringify(res, null, 2) })));
  mount($("detail-body"), body);
}

function buildAtomCorrectionForm(a) {
  const txt = el("textarea", { rows: 4, value: a.value?.text || "" });
  const subj = el("input", { value: a.value?.subject || "" });
  const pred = el("input", { value: a.value?.predicate || "" });
  const obj = el("input", { value: a.value?.object || "" });
  return el("details", { class: "compact-meta" },
    el("summary", { text: "直接修订此记忆" }),
    el("form", {
      class: "compact-filter-body",
      onsubmit: async (ev) => {
        ev.preventDefault();
        try {
          const res = await api("/api/proposal-correction", {
            request_id: newUUIDv7(), frontier: state.frontier, atom_id: a.atom_id, base_revision_id: a.revision_id,
            content: { text: txt.value, subject: subj.value, predicate: pred.value, object: obj.value || null },
          });
          setNotice(`修订结果：${res.status}`);
          await loadMemories();
        } catch (e) { setNotice(`修订失败：${e.message}`, "danger"); }
      },
    },
      el("label", { text: "主体" }, subj),
      el("label", { text: "关系" }, pred),
      el("label", { text: "对象（可选）" }, obj),
      el("label", { text: "正文" }, txt),
      el("button", { class: "button button-primary", type: "submit", text: "保存修订" }),
    ),
  );
}

// ---------------- 1-STEP PROPOSAL REVIEW & L3 CORE CONFLICT ----------------

function renderProposalReview(res) {
  const p = res.proposal;
  const acts = [];
  acts.push(el("button", { class: "button button-sm", type: "button", text: "关联来源", onclick: () => openSourcesTree(p.proposal_id, p.proposal_revision_id, null) }));
  acts.push(el("button", { class: "button button-sm", type: "button", text: "历史版本", onclick: () => openRevisions(p.proposal_id, p.proposal_revision_id, null) }));
  mount($("detail-actions"), acts);

  const body = [];
  body.push(el("div", { class: "detail-title" },
    el("div", { class: "badges" },
      layerBadge("revision_proposal_revision", p.target_kind),
      el("span", { class: "badge", text: zh(p.operation) }),
      el("span", { class: "badge", text: zh(p.status) }),
      res.support_repair ? el("span", { class: "badge", text: "支持换证" }) : null,
      res.reauthorization ? el("span", { class: "badge", text: "再授权发布" }) : null,
    ),
    el("h2", { text: `待审核提案 · ${zh(p.target_kind)}` }),
    el("p", { text: `${p.proposal_id} · rev ${shortRef(p.proposal_revision_id)} · ${res.scope_display || ""}` }),
  ));

  if (p.payload?.atom?.draft) {
    const d = p.payload.atom.draft;
    body.push(el("div", { class: "semantic-delta" },
      el("h4", { text: d.value?.subject || "记忆草稿" }),
      el("p", { class: "memory-prose", text: d.value?.text || "" }),
    ));
  } else if (p.payload?.procedure?.draft) {
    const d = p.payload.procedure.draft;
    body.push(el("div", { class: "semantic-delta" },
      el("h4", { text: d.title || "方法草稿" }),
      el("p", { class: "memory-prose", text: d.summary || "" }),
    ));
  }

  // L3 Core conflict side-by-side resolution UI
  const cm = p.payload?.core_membership;
  if (cm && res.core_conflict_pair) {
    const pair = res.core_conflict_pair;
    const renderSide = (label, atom) => el("div", { class: "semantic-delta" },
      el("h4", { text: `${label} (${shortRef(atom.revision_id)})` }),
      el("p", { text: `${atom.value?.subject || ""}：${atom.value?.text || ""}` }),
      cm.action === "resolve_conflict" && res.accept_available
        ? el("button", { class: "button button-sm button-primary", type: "button", text: `保留${label}`, onclick: () => acceptProposal(p, { keep_core_atom: atom.revision_id }) })
        : null,
    );
    body.push(el("h3", { text: "L3 核心规则冲突对照" }), renderSide("左侧规则", pair.left), renderSide("右侧规则", pair.right));
  }

  // 1-step Approve / Reject / Defer buttons
  const controls = [];
  if (res.accept_available && !(cm && cm.action === "resolve_conflict")) {
    controls.push(el("button", {
      class: "button button-primary", type: "button",
      text: res.reauthorization ? "确认再授权并接受" : "接受提案",
      onclick: () => acceptProposal(p, res.reauthorization ? { reauthorize: true } : {}),
    }));
  }
  if (res.dispose_available) {
    controls.push(el("button", { class: "button", type: "button", text: "拒绝", onclick: () => disposeProposal(p, { kind: "reject" }) }));
    const deferSel = el("select", {},
      el("option", { value: "manual_review", text: "延后：人工复核" }),
      el("option", { value: "new_evidence", text: "延后：等待新证据" }),
      el("option", { value: "conflict_resolution", text: "延后：冲突裁决" }),
      el("option", { value: "objective_verifier", text: "延后：客观验证" }),
      el("option", { value: "target_revision_change", text: "延后：目标修订变化" }),
    );
    controls.push(deferSel, el("button", { class: "button", type: "button", text: "延后", onclick: () => disposeProposal(p, { kind: "defer", waiting_on: deferSel.value }) }));
  }
  if (controls.length) body.push(el("div", { class: "detail-actions" }, controls));

  // 1-step Quick-Edit & Accept (no 2-step preview roundtrip)
  if (res.edit_available && p.payload?.atom?.draft) {
    const d = p.payload.atom.draft.value;
    const subj = el("input", { value: d.subject || "" });
    const pred = el("input", { value: d.predicate || "" });
    const obj = el("input", { value: d.object || "" });
    const txt = el("textarea", { rows: 4, value: d.text || "" });
    body.push(el("details", { class: "compact-meta" },
      el("summary", { text: "快速编辑并接受" }),
      el("form", {
        class: "compact-filter-body",
        onsubmit: (ev) => {
          ev.preventDefault();
          acceptProposal(p, { atom_edit: { subject: subj.value, predicate: pred.value, object: obj.value || null, text: txt.value } });
        },
      },
        el("label", { text: "主体" }, subj), el("label", { text: "关系" }, pred),
        el("label", { text: "对象" }, obj), el("label", { text: "正文" }, txt),
        el("button", { class: "button button-primary", type: "submit", text: "编辑并直接接受" }),
      ),
    ));
  } else if (res.edit_available && p.payload?.procedure?.draft) {
    const d = p.payload.procedure.draft;
    const title = el("input", { value: d.title || "" });
    const summary = el("textarea", { rows: 3, value: d.summary || "" });
    const stages = el("textarea", { rows: 4, value: (d.actions?.stages || []).join("\n") });
    const toLines = (v) => v.split("\n").map((s) => s.trim()).filter(Boolean);
    body.push(el("details", { class: "compact-meta" },
      el("summary", { text: "快速编辑方法并接受" }),
      el("form", {
        class: "compact-filter-body",
        onsubmit: (ev) => {
          ev.preventDefault();
          acceptProposal(p, {
            procedure_edit: {
              title: title.value, summary: summary.value, stages: toLines(stages.value),
              done: { success: d.done?.success || [], abort: d.done?.abort || [], verify: d.done?.verify || [] },
            },
          });
        },
      },
        el("label", { text: "标题" }, title), el("label", { text: "摘要" }, summary), el("label", { text: "步骤（每行一步）" }, stages),
        el("button", { class: "button button-primary", type: "submit", text: "编辑并直接接受" }),
      ),
    ));
  }

  body.push(el("details", { class: "compact-meta" }, el("summary", { text: "完整提案 JSON" }), el("pre", { text: JSON.stringify(p, null, 2) })));
  mount($("detail-body"), body);
}

async function acceptProposal(p, extra) {
  try {
    const res = await api("/api/proposal-accept", {
      request_id: newUUIDv7(), proposal_id: p.proposal_id, revision: p.proposal_revision_id, ...extra,
    });
    setNotice(`提案处理完成：${res.status}`);
    await loadInbox();
  } catch (e) { setNotice(`接受失败：${e.message}`, "danger"); }
}

async function disposeProposal(p, decision) {
  try {
    const res = await api("/api/proposal-disposition", {
      request_id: newUUIDv7(), proposal_id: p.proposal_id, revision: p.proposal_revision_id, decision,
    });
    setNotice(`提案处置结果：${res.status}`);
    await loadInbox();
  } catch (e) { setNotice(`处置失败：${e.message}`, "danger"); }
}

// ---------------- 8KiB CONTENT PAGER / REVISIONS / 16-LEVEL SOURCES ----------------

async function openContentPager(ref, rev, repr, offset, backwards) {
  const res = await api("/api/read", { kind: "content", reference: ref, revision: rev, representation: repr, offset, backwards });
  const nav = [];
  if (res.prev_offset !== null && res.prev_offset !== undefined) {
    nav.push(el("button", { class: "button button-sm", type: "button", text: "← 上一页 (8KiB)", onclick: () => openContentPager(ref, rev, repr, res.prev_offset, true) }));
  }
  if (res.next_offset !== null && res.next_offset !== undefined) {
    nav.push(el("button", { class: "button button-sm", type: "button", text: "下一页 (8KiB) →", onclick: () => openContentPager(ref, rev, repr, res.next_offset, false) }));
  }
  mount($("detail-body"),
    el("div", { class: "detail-title" },
      el("h2", { text: `分页内容 (${repr})` }),
      el("p", { text: res.state === "ready" ? `字节 ${res.range_start}–${res.range_end} / ${res.total_bytes}` : `状态：${res.state}` }),
    ),
    el("div", { class: "detail-actions" }, nav),
    res.text !== null && res.text !== undefined ? el("pre", { text: res.text }) : el("p", { class: "muted", text: "无内容可读。" }),
  );
}

async function openRevisions(ref, rev, after) {
  const body = { kind: "revisions", reference: ref, revision: rev };
  if (after) body.after = after;
  const res = await api("/api/read", body);
  const nodes = [el("div", { class: "detail-title" }, el("h2", { text: `历史修订 (${res.matching_count ?? 0})` }))];
  for (const it of res.items || []) {
    nodes.push(el("div", { class: "semantic-delta" },
      el("button", { class: "text-action", type: "button", text: it.revision_ref, onclick: () => openDetail({ object: it.stable_key, revision: it.revision_ref, kind: it.object_kind, surface: "explorer" }, true) }),
      " · ", [zh(it.lifecycle), zh(it.publication_state), zh(it.authority), `#${it.source_event_seq}`].filter(Boolean).join(" · "),
    ));
  }
  if (res.next_cursor) {
    nodes.push(el("button", { class: "button button-sm", type: "button", text: "下一页修订", onclick: () => openRevisions(ref, rev, res.next_cursor) }));
  }
  mount($("detail-body"), nodes);
}

async function openSourcesTree(ref, rev, after) {
  const body = { kind: "sources", reference: ref, revision: rev };
  if (after) body.after = after;
  const res = await api("/api/read", body);
  const nodes = [el("div", { class: "detail-title" }, el("h2", { text: `直接关联来源 (${res.matching_count ?? 0})` }))];
  for (const it of res.items || []) {
    nodes.push(el("div", { class: "semantic-delta" },
      layerBadge(it.object_kind), " ",
      it.openable
        ? el("button", { class: "text-action", type: "button", text: it.object_ref, onclick: () => openDetail({ object: it.object_ref, revision: it.revision_ref, kind: it.object_kind, surface: "explorer" }, true) })
        : el("code", { text: it.object_ref }),
    ));
  }
  if (res.next_cursor) {
    nodes.push(el("button", { class: "button button-sm", type: "button", text: "更多关联", onclick: () => openSourcesTree(ref, rev, res.next_cursor) }));
  }
  mount($("detail-body"), nodes);
}

// ---------------- WAKE / SUSPEND / FORGET ----------------

async function wakeMemory(kind, id) {
  const target = kind === "procedure" ? { kind: "procedure", procedure_id: id } : { kind: "atom", atom_id: id };
  try {
    const res = await api("/api/wake-memory", { request_id: newUUIDv7(), frontier: state.frontier, target });
    setNotice(`唤醒结果：${res.status}`);
    await loadCurrentRoute();
    if (state.selected) await openDetail(state.selected);
  } catch (e) { setNotice(`唤醒失败：${e.message}`, "danger"); }
}

async function suspendProcedure(revID) {
  if (!(await askConfirm("停用方法", "确认停用此方法？停用后检索将不再召回。"))) return;
  try {
    const res = await api("/api/procedure-suspend", { request_id: newUUIDv7(), revision: revID, frontier: state.frontier });
    setNotice(`停用结果：${res.status}`);
    await loadCurrentRoute();
  } catch (e) { setNotice(`停用失败：${e.message}`, "danger"); }
}

async function forgetWorkflow(kind, id) {
  const target = kind === "procedure" ? { kind: "procedure", procedure_id: id }
    : kind === "core_membership" ? { kind: "core_membership", core_membership_id: id }
    : { kind: "atom", atom_id: id };
  try {
    const prev = await api("/api/read", { kind: "forget_preview", target });
    if (prev.status !== "available" || !prev.preview) {
      setNotice(`无法预览遗忘影响：${prev.status}`, "danger");
      return;
    }
    const revs = prev.preview.exact_revision_ids || [];
    const gen = prev.preview.deletion_generation;
    if (!(await askConfirm("确认遗忘删除", `将永久删除 ${id}（影响 ${revs.length} 个修订），并记录防复活墓碑。确认继续？`))) return;
    const res = await api("/api/forget-object", {
      request_id: newUUIDv7(), frontier: prev.frontier, target,
      expected_revision_ids: revs, expected_deletion_generation: gen,
    });
    setNotice(`遗忘操作结果：${res.status}`);
    await loadCurrentRoute();
  } catch (e) { setNotice(`遗忘失败：${e.message}`, "danger"); }
}

// ---------------- SYSTEM (DIAGNOSTICS / PROJECTS / JOBS / MAINTENANCE / CONFIG / EXPORT) ----------------

async function loadSystemDiagnostics() {
  const res = await api("/api/read", { kind: "system_diagnostics" });
  state.frontier = res.frontier || state.frontier;
  state.diagData = res;
  renderSystemPanel();
}

function renderSystemPanel() {
  const res = state.diagData;
  if (!res) return;
  const tab = state.systemTab;
  const root = $("system-overview");

  if (tab === "overview") {
    mount(root,
      el("div", { class: "semantic-delta" },
        el("h3", { text: "服务状态与客户端连接" }),
        el("p", { text: `对象总数：${res.objects_count} · 调度器：${res.scheduler_paused ? "已暂停" : "运行中"} · 配置哈希：${shortRef(res.config_hash)}` }),
        el("div", { class: "detail-actions" }, (res.registered_hosts || []).map((h) =>
          el("span", { class: "badge", text: `${h.label} (${h.wiring_verified ? "已连接" : "未连接"})` })
        )),
      ),
      el("div", { class: "semantic-delta" },
        el("h3", { text: `诊断检查 (${(res.checks || []).length} 项)` }),
        ...(res.checks || []).map((c) => el("div", { class: "item-meta", text: `${c.name}: ${zh(c.state)}${c.count !== undefined ? ` (${c.count}${c.unlimited ? " / 无限制" : c.limit !== undefined ? ` / ${c.limit}` : ""})` : ""}` })),
      ),
    );
  } else if (tab === "projects") {
    mount(root, el("div", { class: "semantic-delta" },
      el("h3", { text: "项目读取权限与清空" }),
      ...(res.repositories || []).map((r) => el("div", { class: "semantic-delta" },
        el("strong", { text: r.display_name || r.repository_id }), " ",
        el("span", { class: "badge", text: r.purged ? "已清空" : r.read_allowed ? "可读" : "已禁用" }),
        el("div", { class: "detail-actions" },
          !r.purged && r.read_allowed ? el("button", { class: "button button-sm", type: "button", text: "禁用读取", onclick: () => setRepoAccess(r, "disable") }) : null,
          !r.purged && !r.read_allowed ? el("button", { class: "button button-sm button-primary", type: "button", text: "重新启用", onclick: () => setRepoAccess(r, "enable") }) : null,
          !r.purged ? el("button", { class: "button button-sm", type: "button", text: "清空项目数据", onclick: () => purgeRepoWorkflow(r) }) : null,
        ),
      )),
    ));
  } else if (tab === "maintenance") {
    const doc = res.config_doc;
    const cfgArea = el("textarea", { rows: 12, value: state.configDraft ?? doc?.source ?? "" });
    cfgArea.addEventListener("input", () => { state.configDraft = cfgArea.value; });
    const cfgFeedback = el("p", { class: "muted" });
    const backupIDInput = el("input", { placeholder: "输入要校验的备份任务 ID (UUIDv7)" });

    mount(root,
      el("div", { class: "semantic-delta" },
        el("h3", { text: "维护任务" }),
        el("div", { class: "detail-actions" },
          el("button", { class: "button button-sm", type: "button", text: "创建备份", onclick: () => runMaintenance("create_backup") }),
          el("button", { class: "button button-sm", type: "button", text: "存储回收 (GC)", onclick: () => runMaintenance("collect_garbage") }),
          el("button", { class: "button button-sm", type: "button", text: "触发深度整理", onclick: triggerDeepDream }),
        ),
        el("div", { class: "detail-actions" }, backupIDInput,
          el("button", { class: "button button-sm", type: "button", text: "校验指定备份", onclick: () => runMaintenance("verify_backup", backupIDInput.value.trim()) }),
        ),
      ),
      el("div", { class: "semantic-delta" },
        el("h3", { text: `选择性导出队列 (${state.exportQueue.length})` }),
        el("div", { class: "detail-actions" },
          el("button", { class: "button button-sm button-primary", type: "button", text: "执行导出", disabled: state.exportQueue.length === 0, onclick: executeExport }),
          el("button", { class: "button button-sm", type: "button", text: "清空队列", disabled: state.exportQueue.length === 0, onclick: () => { state.exportQueue = []; renderSystemPanel(); } }),
        ),
        ...state.exportQueue.map((q) => el("div", { class: "item-meta", text: q.object_ref })),
        state.lastExport ? el("div", { class: "detail-actions" },
          el("span", { class: "muted", text: `导出 ${state.lastExport.status} (${state.lastExport.object_count} 项): ` }),
          ...(state.lastExport.files || []).map((f) => el("button", { class: "button button-sm", type: "button", text: `下载 ${f.file_name}`, onclick: () => downloadExportFile(state.lastExport.export_id, f.file_name) })),
        ) : null,
      ),
      el("div", { class: "semantic-delta" },
        el("h3", { text: "配置文件 (config.toml)" }),
        doc ? el("p", { class: "muted", text: `生效哈希：${shortRef(doc.active_hash)} · 文件哈希：${shortRef(doc.file_hash)}` }) : el("p", { class: "muted", text: "配置文档暂不可用。" }),
        doc ? cfgArea : null,
        doc ? el("div", { class: "detail-actions" },
          el("button", { class: "button button-sm", type: "button", text: "预检语法", onclick: async () => {
            const r = await api("/api/config-precheck", { source: cfgArea.value });
            cfgFeedback.textContent = r.valid ? "预检通过（非权威）" : `预检失败：${r.error}`;
          } }),
          el("button", { class: "button button-sm button-primary", type: "button", text: "保存并热重载", onclick: async () => {
            const r = await api("/api/config-write", { request_id: newUUIDv7(), source: cfgArea.value, expected_file_hash: doc.file_hash });
            state.configDraft = null;
            cfgFeedback.textContent = `写入结果：${r.outcome}`;
            await loadSystemDiagnostics();
          } }),
          el("button", { class: "button button-sm", type: "button", text: "重新加载磁盘配置", onclick: async () => {
            const r = await api("/api/config-reload", { request_id: newUUIDv7() });
            state.configDraft = null;
            cfgFeedback.textContent = `重载结果：${r.outcome}`;
            await loadSystemDiagnostics();
          } }),
        ) : null,
        cfgFeedback,
      ),
    );
  }
}

async function setRepoAccess(repo, action) {
  try {
    const res = await api("/api/repository-access", {
      request_id: newUUIDv7(), frontier: state.frontier,
      repository_id: repo.repository_id, repository_revision: repo.repository_revision, action,
    });
    setNotice(`项目权限更新：${res.status}`);
    await loadSystemDiagnostics();
  } catch (e) { setNotice(`权限操作失败：${e.message}`, "danger"); }
}

async function purgeRepoWorkflow(repo) {
  try {
    const prev = await api("/api/read", { kind: "purge_preview", repository_id: repo.repository_id, repository_revision: repo.repository_revision });
    if (prev.status !== "available" || !prev.preview) { setNotice(`清空预览失败：${prev.status}`, "danger"); return; }
    if (!(await askConfirm("确认清空项目数据", `将永久清空项目 ${repo.display_name || repo.repository_id} 的全部记忆与来源，不可恢复。确认？`))) return;
    const res = await api("/api/purge-repository", {
      request_id: newUUIDv7(), frontier: prev.frontier, repository_id: repo.repository_id,
      repository_confirmation: repo.repository_id, repository_revision: repo.repository_revision,
      expected_deletion_generation: prev.preview.deletion_generation,
    });
    setNotice(`项目清空结果：${res.status}`);
    await loadSystemDiagnostics();
  } catch (e) { setNotice(`清空失败：${e.message}`, "danger"); }
}

async function runMaintenance(jobKind, backupJobID) {
  const body = { request_id: newUUIDv7(), frontier: state.frontier, job_kind: jobKind };
  if (jobKind === "verify_backup") body.backup_job_id = backupJobID;
  try {
    const res = await api("/api/maintenance-job", body);
    setNotice(`维护任务提交结果：${res.status}`);
  } catch (e) { setNotice(`维护任务失败：${e.message}`, "danger"); }
}

function addToExportQueue(objectRef, revRef) {
  if (!state.exportQueue.some((x) => x.object_ref === objectRef)) {
    state.exportQueue.push({ object_ref: objectRef, expected_revision_ref: revRef || null });
    setNotice(`已加入导出队列（共 ${state.exportQueue.length} 项），可在「系统 → 维护与配置」执行导出。`);
  }
}

async function executeExport() {
  try {
    state.lastExport = await api("/api/export", { selections: state.exportQueue });
    setNotice(`导出完成：${state.lastExport.status}`);
    renderSystemPanel();
  } catch (e) { setNotice(`导出失败：${e.message}`, "danger"); }
}

async function downloadExportFile(exportID, fileName) {
  const res = await fetch("/api/export-download", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ export_id: exportID, file_name: fileName }),
  });
  if (!res.ok) { setNotice(`下载失败：HTTP ${res.status}`, "danger"); return; }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: fileName });
  a.click();
  URL.revokeObjectURL(url);
}

async function triggerDeepDream() {
  const body = state.scope.kind === "repository" ? { repository_id: state.scope.repository_id } : {};
  try {
    const res = await api("/api/trigger-deep-dream", body);
    $("deep-dream-status").hidden = false;
    $("deep-dream-status").textContent = `深度整理：${res.status}（入队 ${(res.queued_job_ids || []).length} 个任务）`;
    setNotice(`深度整理：${res.status}`);
  } catch (e) { setNotice(`深度整理失败：${e.message}`, "danger"); }
}

async function loadJobs() {
  const body = { kind: "jobs" };
  if (currentCursor()) body.after = currentCursor();
  const res = await api("/api/read", body);
  state.frontier = res.frontier || state.frontier;
  state.nextCursor = res.next_cursor || null;
  updatePager();
  const filterState = $("job-status-filter").value;
  const all = [...(res.main_jobs || []), ...(res.norm_jobs || [])].filter((j) => !filterState || j.state === filterState);
  $("page-count").textContent = `后台任务：${all.length} 条`;
  mount($("memory-items"), all.length ? all.map((j) =>
    el("button", { type: "button", class: "memory-item", onclick: () => openJobDetail(j.job_id) },
      el("div", { class: "item-topline" },
        el("span", { class: "badge", text: zh(j.display_state) }),
        el("span", { class: "badge", text: zh(j.kind) }),
      ),
      el("h3", { text: shortRef(j.job_id) }),
      el("div", { class: "item-meta", text: [j.created_label, j.terminal_reason, `尝试 ${j.attempt}`].filter(Boolean).join(" · ") }),
    )
  ) : el("div", { class: "empty" }, el("p", { text: "暂无后台任务。" })));
}

async function openJobDetail(jobID) {
  const res = await api("/api/read", { kind: "job", job_id: jobID });
  $("detail-back").hidden = true;
  $("detail-ref").textContent = jobID;
  mount($("detail-actions"));
  if (!res.found) { mount($("detail-body"), el("div", { class: "empty" }, el("p", { text: "未找到该任务。" }))); return; }
  mount($("detail-body"),
    el("div", { class: "detail-title" },
      el("h2", { text: `${zh(res.job.kind)} · ${zh(res.display_state)}` }),
      el("p", { text: `${res.job.job_id} · 创建于 ${res.created_label}` }),
    ),
    el("pre", { text: JSON.stringify(res.job, null, 2) }),
  );
}

// ---------------- SCOPE PICKER & DIRECT CREATE MEMORY ----------------

async function loadScopeDir(after = null) {
  const body = { kind: "scopes", query: { parent: state.dir.parent, name: state.dir.name || null } };
  if (after) body.after = after;
  const res = await api("/api/read", body);
  state.dir.nextCursor = res.next_cursor || null;
  $("scope-next").disabled = !state.dir.nextCursor;
  $("scope-parent").textContent = state.dir.parentLabel || "顶层";
  $("scope-notice").textContent = res.matching_count ? `共 ${res.matching_count} 项` : "";
  mount($("scope-items"), (res.items || []).map((it) =>
    el("div", { class: "semantic-delta" },
      el("strong", { text: `${it.kind_label}：${it.label}` }),
      it.path_hint ? el("div", { class: "item-meta", text: it.path_hint }) : null,
      el("div", { class: "detail-actions" },
        el("button", { class: "button button-sm button-primary", type: "button", text: "选择此范围", onclick: () => pickScope(it.selection, it.label) }),
        it.has_children ? el("button", { class: "button button-sm", type: "button", text: "展开下级", onclick: () => { state.dir.parent = it.selection; state.dir.parentLabel = it.label; loadScopeDir(); } }) : null,
      ),
    )
  ));
}

function pickScope(sel, label) {
  state.scope = sel;
  state.scopeLabel = label;
  if (sel.kind === "all" || sel.kind === "global") {
    state.includeGlobal = false;
    $("include-global").checked = false;
  }
  $("scope-dialog").close();
  resetPaging();
  updateChrome();
  loadCurrentRoute();
}

function openCreateMemoryDialog() {
  const kindSel = el("select", {}, el("option", { value: "constraint", text: "约束 (constraint)" }), el("option", { value: "claim", text: "断言 (claim)" }));
  const subj = el("input", { required: true, placeholder: "主体（如：部署流程）" });
  const pred = el("input", { required: true, placeholder: "关系（如：要求）" });
  const obj = el("input", { placeholder: "对象（可选）" });
  const text = el("textarea", { rows: 4, required: true, placeholder: "清晰、具体的记忆正文" });
  const scopePayload = state.scope.kind === "task"
    ? { kind: "task", task_id: state.scope.task_id }
    : { kind: "repository", repository_instance_id: state.scope.repository_id };
  mount($("atom-create-body"), el("form", {
    class: "compact-filter-body",
    onsubmit: async (ev) => {
      ev.preventDefault();
      try {
        const res = await api("/api/proposal-creation", {
          request_id: newUUIDv7(), frontier: state.frontier, kind: kindSel.value, scope: scopePayload,
          content: { subject: subj.value, predicate: pred.value, object: obj.value || null, text: text.value },
        });
        $("atom-create-dialog").close();
        setNotice(`创建结果：${res.status}`);
        await loadMemories();
      } catch (e) { setNotice(`创建失败：${e.message}`, "danger"); }
    },
  },
    el("p", { class: "muted", text: `目标范围：${state.scopeLabel}` }),
    el("label", { text: "类型" }, kindSel),
    el("label", { text: "主体" }, subj),
    el("label", { text: "关系" }, pred),
    el("label", { text: "对象（可选）" }, obj),
    el("label", { text: "正文" }, text),
    el("button", { class: "button button-primary", type: "submit", text: "直接创建" }),
  ));
  $("atom-create-dialog").showModal();
}

// ---------------- WIRE EVENTS ----------------

function bindEvents() {
  document.querySelectorAll(".nav-item").forEach((b) => b.addEventListener("click", () => setRoute(b.dataset.route)));
  document.querySelectorAll(".system-tab").forEach((b) => b.addEventListener("click", () => {
    state.systemTab = b.dataset.systemTab;
    resetPaging();
    updateChrome();
    loadCurrentRoute();
  }));
  $("search-open").addEventListener("click", () => setRoute("search"));
  $("refresh").addEventListener("click", () => { checkStatus(); loadCurrentRoute(); });
  $("include-global").addEventListener("change", (e) => { state.includeGlobal = e.target.checked; resetPaging(); loadCurrentRoute(); });
  $("first-page").addEventListener("click", () => { resetPaging(); loadCurrentRoute(); });
  $("prev-page").addEventListener("click", () => { if (state.pageStack.length > 1) { state.pageStack.pop(); loadCurrentRoute(); } });
  $("next-page").addEventListener("click", () => { if (state.nextCursor) { state.pageStack.push(state.nextCursor); loadCurrentRoute(); } });
  $("detail-back").addEventListener("click", () => {
    const prev = state.detailStack.pop();
    if (prev) openDetail(prev, false);
  });

  ["reading-kind", "browse-order", "vitality-filter", "epistemic-filter", "authority-filter", "lifecycle-filter"].forEach((id) =>
    $(id).addEventListener("change", () => { resetPaging(); loadMemories(); })
  );
  $("time-filter").addEventListener("submit", (e) => { e.preventDefault(); resetPaging(); loadMemories(); });
  $("time-clear").addEventListener("click", () => { $("time-from").value = ""; $("time-until").value = ""; resetPaging(); loadMemories(); });

  $("source-filter").addEventListener("submit", (e) => { e.preventDefault(); resetPaging(); loadSources(); });
  ["source-imported", "source-unassigned", "source-subagents"].forEach((id) => $(id).addEventListener("change", () => { resetPaging(); loadSources(); }));
  $("source-clear").addEventListener("click", () => {
    $("source-session").value = "";
    $("source-imported").checked = false;
    $("source-unassigned").checked = false;
    $("source-subagents").checked = false;
    resetPaging();
    loadSources();
  });

  $("review-view").addEventListener("change", () => { resetPaging(); loadInbox(); });
  $("deep-dream-trigger").addEventListener("click", triggerDeepDream);
  $("proposal-history-lookup").addEventListener("submit", (e) => {
    e.preventDefault();
    const ref = $("proposal-history-revision").value.trim();
    if (ref) openDetail({ object: ref, revision: ref, kind: "revision_proposal_revision", surface: "explorer" });
  });

  $("search-form").addEventListener("submit", (e) => { e.preventDefault(); resetPaging(); runSearch(); });
  $("search-clear").addEventListener("click", () => { $("search-form").reset(); resetPaging(); runSearch(); });

  $("job-status-filter").addEventListener("change", loadJobs);
  $("job-lookup").addEventListener("submit", (e) => { e.preventDefault(); const id = $("job-id").value.trim(); if (id) openJobDetail(id); });

  $("scope-open").addEventListener("click", () => { state.dir = { parent: null, parentLabel: "", name: "", nextCursor: null }; $("scope-name").value = ""; $("scope-dialog").showModal(); loadScopeDir(); });
  $("scope-close").addEventListener("click", () => $("scope-dialog").close());
  $("scope-root").addEventListener("click", () => { state.dir.parent = null; state.dir.parentLabel = ""; loadScopeDir(); });
  $("scope-search").addEventListener("submit", (e) => { e.preventDefault(); state.dir.name = $("scope-name").value.trim(); loadScopeDir(); });
  $("scope-first").addEventListener("click", () => loadScopeDir());
  $("scope-next").addEventListener("click", () => { if (state.dir.nextCursor) loadScopeDir(state.dir.nextCursor); });
  document.querySelectorAll("[data-scope-fixed]").forEach((b) => b.addEventListener("click", () => {
    const k = b.dataset.scopeFixed;
    const labels = { all: "全部项目", global: "仅全局记忆", unassigned: "未关联项目的记录" };
    pickScope({ kind: k }, labels[k]);
  }));

  $("atom-create-open").addEventListener("click", openCreateMemoryDialog);
  $("atom-create-close").addEventListener("click", () => $("atom-create-dialog").close());

  const finishConfirm = (val) => { $("confirm-dialog").close(); if (confirmResolver) { const r = confirmResolver; confirmResolver = null; r(val); } };
  $("confirm-ok").addEventListener("click", () => finishConfirm(true));
  $("confirm-cancel").addEventListener("click", () => finishConfirm(false));
  $("confirm-close").addEventListener("click", () => finishConfirm(false));
}

bindEvents();
updateChrome();
checkStatus();
loadCurrentRoute();
