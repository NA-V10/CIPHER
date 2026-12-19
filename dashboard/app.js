// CIPHER Console. Plain JS, no dependencies, no inline handlers (the page runs under a strict CSP).
// The API key lives in sessionStorage only (cleared with the tab). Originals are never requested from
// the server: highlighting uses the text the user typed, plus server offsets.
"use strict";

const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
let KEY = sessionStorage.getItem("cipher_key") || "";
let ENV = "unknown";

async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: { "Content-Type": "application/json", ...(KEY ? { "X-API-Key": KEY } : {}), ...(opts.headers || {}) },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("json") ? await res.json() : await res.text();
  if (!res.ok) {
    const hint = res.status === 401 ? " Set a valid API key in the sidebar." : res.status === 403 ? " Your key's role does not allow this." : "";
    throw new Error(`${data.message || data.error || res.statusText} (${res.status}).${hint}`);
  }
  return data;
}

// Run an async action with the button in a busy state (prevents double submits, shows progress).
async function busy(btn, fn) {
  if (btn.getAttribute("aria-busy") === "true") return;
  btn.setAttribute("aria-busy", "true"); btn.disabled = true;
  try { await fn(); } finally { btn.removeAttribute("aria-busy"); btn.disabled = false; }
}

const icon = (id, cls = "sm") => `<svg class="icon ${cls}" aria-hidden="true"><use href="#i-${id}"/></svg>`;
function fail(el, e) { $(el).innerHTML = `<p class="err" role="alert">${icon("alert")}<span>${esc(e.message)}</span></p>`; }
const empty = (msg) => `<p class="empty">${esc(msg)}</p>`;

// ---- small renderers ----
const chip = (t) => (t ? `<span class="chip">${esc(t)}</span>` : "");
const risk = (r) => (r ? `<span class="risk risk-${esc(r)}">${esc(r)}</span>` : "");
const act = (a) => (a ? `<span class="act ${esc(a)}">${esc(a.replace("_", " "))}</span>` : "");
// Protected text: style tokens (TYPE:id) and redaction markers ([TYPE], [REMOVED]). Escape first; the
// patterns only match characters that escaping leaves unchanged.
const TOKEN_RE = /\b([A-Z][A-Z_]+):([a-z]{1,3}_[0-9a-f]{6,})\b/g;
const MARKER_RE = /\[(?:REMOVED|[A-Z][A-Z_]+)\]/g;
const prot = (s) => esc(s).replace(TOKEN_RE, '<span class="tok">$1:$2</span>').replace(MARKER_RE, '<span class="marker">$&</span>');

function table(rows, cols, { click = false } = {}) {
  if (!rows || !rows.length) return empty("No data yet.");
  const head = cols.map((c) => `<th class="${c.num ? "num" : ""}" scope="col">${esc(c.label)}</th>`).join("");
  const body = rows.map((r, i) => `<tr data-i="${i}"${click ? ' class="clickable" tabindex="0"' : ""}>` +
    cols.map((c) => `<td class="${[c.num && "num", c.cls].filter(Boolean).join(" ")}">${c.html ? c.html(r) : esc(c.get ? c.get(r) : r[c.key])}</td>`).join("") + "</tr>").join("");
  return `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}
function onRowActivate(host, fn) {
  host.querySelectorAll("tr.clickable").forEach((tr) => {
    const go = () => { host.querySelectorAll("tr.selected").forEach((x) => x.classList.remove("selected")); tr.classList.add("selected"); fn(+tr.dataset.i); };
    tr.addEventListener("click", go);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } });
  });
}

// ---- horizontal bar chart (single series; per-bar hover tooltip; values labelled directly) ----
const tip = $("#tooltip");
function barChart(el, items, { max = null, fmt = (v) => v } = {}) {
  const host = $(el);
  host.classList.add("chart");
  if (!items.length) { host.innerHTML = empty("No data yet."); return; }
  const longest = Math.max(...items.map((d) => String(d.label).length));
  const W = 560, rowH = 28, barH = 16, labelW = Math.min(240, Math.max(90, longest * 6.6 + 12)), padR = 56, H = items.length * rowH + 26;
  const top = max ?? Math.max(...items.map((d) => d.value), 1e-9);
  const x = (v) => labelW + (W - labelW - padR) * (v / top);
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((t) => t * top);
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(items.map((d) => `${d.label} ${fmt(d.value)}`).join("; "))}">`;
  ticks.forEach((t) => { svg += `<line class="gridline" x1="${x(t)}" x2="${x(t)}" y1="0" y2="${H - 22}"/>` +
    `<text class="axis-label" x="${x(t)}" y="${H - 6}" text-anchor="middle">${esc(fmt(+t.toFixed(3)))}</text>`; });
  items.forEach((d, i) => {
    const y = i * rowH + (rowH - barH) / 2, w = Math.max(0, x(d.value) - labelW), r = Math.min(4, w / 2);
    // square at the baseline, 4px rounded at the data end
    const path = w > 0 ? `M${labelW},${y} h${w - r} a${r},${r} 0 0 1 ${r},${r} v${barH - 2 * r} a${r},${r} 0 0 1 ${-r},${r} h${-(w - r)} z` : "";
    svg += `<g class="row" data-i="${i}"><rect x="0" y="${i * rowH}" width="${W}" height="${rowH}" fill="transparent"/>` +
      `<text x="${labelW - 10}" y="${y + barH / 2}" text-anchor="end" dominant-baseline="middle">${esc(d.label)}</text>` +
      (path ? `<path class="bar" d="${path}"/>` : "") +
      `<text class="value" x="${x(d.value) + 6}" y="${y + barH / 2}" dominant-baseline="middle">${esc(fmt(d.value))}</text></g>`;
  });
  svg += `<line class="baseline" x1="${labelW}" x2="${labelW}" y1="0" y2="${H - 22}"/></svg>`;
  host.innerHTML = svg;
  host.querySelectorAll(".row").forEach((g) => {
    g.addEventListener("mousemove", (ev) => {
      const d = items[+g.dataset.i];
      tip.hidden = false;
      tip.innerHTML = `<strong>${esc(d.label)}</strong><br>${esc(fmt(d.value))}${d.note ? "<br>" + esc(d.note) : ""}`;
      const pad = 14, w = tip.offsetWidth, h = tip.offsetHeight;
      tip.style.left = Math.min(ev.clientX + pad, innerWidth - w - 8) + "px";
      tip.style.top = Math.min(ev.clientY + pad, innerHeight - h - 8) + "px";
    });
    g.addEventListener("mouseleave", () => { tip.hidden = true; });
  });
}

// ---- highlighting from offsets ----
function highlight(text, dets) {
  if (!dets.length) return esc(text) + `<p class="empty">No sensitive spans detected.</p>`;
  const spans = [...dets].sort((a, b) => a.start - b.start);
  let out = "", cur = 0;
  for (const d of spans) {
    if (d.start < cur) continue;
    out += esc(text.slice(cur, d.start));
    out += `<mark class="risk-${esc(d.risk_level)}" title="${esc(d.entity_type)} · ${d.confidence} · ${esc(d.methods.join(" + "))}">` +
      `${esc(text.slice(d.start, d.end))}<sup>${esc(d.entity_type)}</sup></mark>`;
    cur = d.end;
  }
  return out + esc(text.slice(cur));
}
const DET_COLS = [
  { label: "type", html: (d) => chip(d.entity_type) }, { label: "span", get: (d) => `${d.start}–${d.end}`, cls: "id" },
  { label: "confidence", get: (d) => d.confidence.toFixed(3), num: true }, { label: "method", html: (d) => `<span class="methods">${d.methods.map((m) => `<span class="chip">${esc(m)}</span>`).join("")}</span>` },
  { label: "risk", html: (d) => risk(d.risk_level) }, { label: "action", html: (d) => act(d.action) },
  { label: "entity id", key: "entity_id", cls: "id" }, { label: "policy rule", key: "policy_rule", cls: "id" },
  { label: "signals", get: (d) => d.context_signals.join(", "), cls: "wide" },
  { label: "location", get: (d) => d.location.field_path || d.location.speaker || "" },
];

// ---- navigation (hash-based, so sections can be linked and the back button works) ----
const loaders = {};
const TABS = $$(".nav a").map((a) => a.dataset.tab);
const loaded = new Set();
function show(tab) {
  if (!TABS.includes(tab)) tab = "overview";
  $$(".tab").forEach((s) => s.classList.toggle("active", s.id === tab));
  $$(".nav a").forEach((a) => (a.dataset.tab === tab ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")));
  const title = $(`.nav a[data-tab="${tab}"] span`).textContent;
  document.title = `${title} · CIPHER Console`;
  if (!loaded.has(tab) || tab === "overview") { loaded.add(tab); loaders[tab]?.(); }
}
addEventListener("hashchange", () => { show(location.hash.slice(1)); $("#main").focus({ preventScroll: true }); scrollTo(0, 0); });

// ---- theme ----
function syncTheme() {
  const t = document.documentElement.dataset.theme;
  $("#theme-label").textContent = t === "dark" ? "Light theme" : "Dark theme";
  $("#theme-icon").setAttribute("href", t === "dark" ? "#i-sun" : "#i-moon");
}
$("#theme").addEventListener("click", () => {
  const t = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("cipher_theme", t); } catch { /* storage unavailable */ }
  syncTheme();
});

// ---- API key ----
$("#keyform").addEventListener("submit", (e) => {
  e.preventDefault();
  KEY = $("#apikey").value.trim();
  sessionStorage.setItem("cipher_key", KEY);
  $("#apikey").value = "";
  loaded.clear();
  init();
});

// ---- overview ----
async function loadHealth() {
  const h = await api("/api/v1/health");
  ENV = h.environment;
  const badge = $("#envbadge");
  badge.hidden = false; badge.textContent = ENV; badge.classList.toggle("prod", ENV === "prod");
  $("#envbanner").hidden = ENV === "prod";
  $("#envbanner").innerHTML = `${icon("alert")}<span>Environment <strong>${esc(ENV)}</strong>: use synthetic fixtures only. Original-vs-protected comparison is disabled in production.</span>`;
  return h;
}
loaders.overview = async () => {
  try {
    const h = await loadHealth();
    $("#ov-health").innerHTML = table(Object.entries(h.checks), [
      { label: "subsystem", get: (r) => r[0].replace("_", " ") },
      { label: "status", html: (r) => r[1].status === "ok" ? `<span class="status ok">${icon("check")}ok</span>` : `<span class="status bad">${icon("x")}${esc(r[1].status)}</span>` },
      { label: "details", html: (r) => Object.entries(r[1]).filter(([k]) => k !== "status")
        .map(([k, v]) => `<span class="chip">${esc(k)}: ${esc(Array.isArray(v) ? v.join(", ") : v)}</span>`).join(" ") }]);
  } catch (e) { fail("#ov-health", e); }
  if (!KEY) {
    $("#tiles").innerHTML = `<div class="card">${empty("Enter an API key in the sidebar to load tenant figures.")}</div>`;
    ["#ov-types", "#ov-actions", "#ov-alerts"].forEach((s) => { $(s).innerHTML = empty("Needs an API key."); });
    return;
  }
  try {
    const s = await api("/api/v1/stats");
    const tiles = [
      ["Documents processed", s.documents_processed, "ingested in this tenant"],
      ["PII detected", s.pii_detected, "spans across all documents"],
      ["Registered entities", s.entities_registered, "stable protected identities"],
      ["Masking rate", s.masking_rate == null ? "–" : (s.masking_rate * 100).toFixed(1) + "%", "detections protected", s.masking_rate === 1],
      ["Retrieval preservation", s.retrieval_preservation_index ?? "–", "RPI@10, latest benchmark"],
      ["Privacy alerts", s.privacy_alerts.length, "security events"],
    ];
    $("#tiles").innerHTML = tiles.map(([l, v, sub, good]) =>
      `<div class="tile${good ? " good" : ""}"><div class="label">${esc(l)}</div><div class="value">${esc(v)}</div><div class="sub">${esc(sub)}</div></div>`).join("");
    barChart("#ov-types", Object.entries(s.entities_by_type).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ label: k, value: v })));
    barChart("#ov-actions", Object.entries(s.actions).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ label: k.replace("_", " "), value: v })));
    $("#ov-alerts").innerHTML = s.privacy_alerts.length ? table(s.privacy_alerts, [
      { label: "event", key: "event_type" }, { label: "severity", html: (r) => risk(r.severity) },
      { label: "time", get: (r) => new Date(r.created_at).toLocaleString(), cls: "id" }]) : empty("No privacy alerts. Denied re-identification, rate limits and injection flags appear here.");
  } catch (e) { fail("#tiles", e); }
};

// ---- detection playground ----
async function runPlayground(transform) {
  const text = $("#pg-text").value;
  const t0 = performance.now();
  try {
    const r = await api(transform ? "/api/v1/transform" : "/api/v1/detect", { method: "POST", body: { text } });
    $("#pg-time").textContent = `${r.detections.length} detections · ${(performance.now() - t0).toFixed(0)} ms round-trip`;
    $("#pg-hl").innerHTML = highlight(text, r.detections);
    $("#pg-table").innerHTML = table(r.detections, DET_COLS);
    $("#pg-out").innerHTML = transform
      ? `<section class="view"><header>Protected text</header><div class="mono">${prot(r.protected_text)}</div></section>` +
        `<section class="view"><header>View A · semantic</header><div>${prot(r.chunks.map((c) => c.semantic_view).join("\n"))}</div></section>` +
        `<section class="view"><header>View B · entity</header><div class="mono">${prot(r.chunks.map((c) => c.entity_view).join("\n"))}</div></section>`
      : empty("Detect only. Use “Detect + transform” to see the protected text and both views.");
  } catch (e) { fail("#pg-table", e); }
}
$("#pg-detect").addEventListener("click", (e) => busy(e.currentTarget, () => runPlayground(false)));
$("#pg-transform").addEventListener("click", (e) => busy(e.currentTarget, () => runPlayground(true)));

// ---- document inspector ----
let insBinary = null;
$("#ins-file").addEventListener("change", async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  const ext = f.name.split(".").pop().toLowerCase();
  const map = { txt: "text", md: "markdown", json: "json", csv: "csv", html: "html", htm: "html", docx: "docx" };
  $("#ins-type").value = map[ext] || "text";
  e.target.closest(".file").querySelector("span").textContent = f.name;
  if (ext === "docx") {
    const buf = new Uint8Array(await f.arrayBuffer());
    let s = ""; buf.forEach((b) => { s += String.fromCharCode(b); });
    insBinary = btoa(s); $("#ins-text").value = "(binary DOCX loaded)";
  } else { insBinary = null; $("#ins-text").value = await f.text(); }
});
$("#ins-run").addEventListener("click", (ev) => busy(ev.currentTarget, async () => {
  const type = $("#ins-type").value, raw = $("#ins-text").value, sensitivity = $("#ins-sens").value;
  if (!raw.trim()) return fail("#ins-table", new Error("Paste text or choose a file first."));
  let body;
  if (type === "docx" && insBinary) body = { source_type: "docx", payload: insBinary, encoding: "base64", sensitivity };
  else if (type === "json" || type === "chat") { try { body = { source_type: type, payload: JSON.parse(raw), sensitivity }; } catch { return fail("#ins-table", new Error("The input is not valid JSON.")); } }
  else if (type === "text") body = { text: raw, sensitivity };
  else body = { source_type: type, payload: raw, sensitivity };
  try {
    const r = await api("/api/v1/transform", { method: "POST", body });
    // For non-text inputs offsets refer to the canonical text, which we do not have locally; show protected only.
    $("#ins-orig").innerHTML = ENV === "prod" ? empty("Disabled in production.")
      : type === "text" ? highlight(raw, r.detections) : empty("Highlighting is available for plain text; structured inputs are shown via field paths below.");
    $("#ins-prot").innerHTML = prot(r.protected_text);
    $("#ins-sem").innerHTML = prot(r.chunks.map((c) => c.semantic_view).join("\n"));
    $("#ins-ent").innerHTML = prot(r.chunks.map((c) => c.entity_view).join("\n"));
    $("#ins-table").innerHTML = table(r.detections, DET_COLS) +
      `<p class="meta">Policy v${r.policy_version} · ${Object.entries(r.summary.entities_by_type || {}).map(([k, v]) => `${esc(k)} ${v}`).join(" · ")}</p>`;
    if ($("#ins-store").checked) {
      const ing = await api("/api/v1/ingest", { method: "POST", body });
      $("#ins-table").innerHTML += `<p class="meta">${icon("check")} Ingested as <code>${esc(ing.document_id)}</code> · ${ing.chunks} chunk(s) · injection risk: ${esc(ing.injection_risk)}</p>`;
      loaded.delete("entities");
    }
  } catch (e) { fail("#ins-table", e); }
}));

// ---- entity registry ----
loaders.entities = async () => {
  try {
    const t = $("#ent-type").value;
    const rows = await api("/api/v1/entities" + (t ? `?entity_type=${encodeURIComponent(t)}` : ""));
    if ($("#ent-type").options.length === 1) {
      [...new Set(rows.map((r) => r.entity_type))].sort().forEach((x) => $("#ent-type").add(new Option(x, x)));
    }
    $("#ent-table").innerHTML = rows.length ? table(rows, [
      { label: "entity id", key: "entity_id", cls: "id" }, { label: "type", html: (r) => chip(r.entity_type) },
      { label: "identity", key: "identity_id", cls: "id" },
      { label: "mentions", key: "mention_count", num: true }, { label: "docs", key: "document_count", num: true },
      { label: "descriptor", key: "semantic_descriptor" },
      { label: "mapping", html: (r) => `<span class="status ok">${icon("check")}${esc(r.mapping_status)}</span>` },
    ], { click: true }) : empty("No entities yet. Ingest a document to populate the registry.");
    onRowActivate($("#ent-table"), async (i) => {
      const e = rows[i];
      try {
        const d = await api(`/api/v1/entities/${encodeURIComponent(e.entity_id)}`);
        $("#ent-detail").innerHTML =
          `<dl class="kv"><dt>Token</dt><dd><span class="tok">${esc(d.entity_type)}:${esc(d.entity_id)}</span></dd>` +
          `<dt>Original</dt><dd>${icon("check")} vaulted, not shown</dd>` +
          (d.semantic_descriptor ? `<dt>Descriptor</dt><dd>${esc(d.semantic_descriptor)}</dd>` : "") +
          `<dt>Tenant</dt><dd><code>${esc(d.tenant_scope)}</code></dd></dl>` +
          "<h4>Relationships</h4>" + table(d.relationships, [{ label: "relation", html: (r) => chip(r.relation) }, { label: "target", html: (r) => prot(r.target), cls: "id" }]) +
          "<h4>Identity links</h4>" + table(d.identity_links, [{ label: "other", key: "other", cls: "id" }, { label: "type", key: "type" }, { label: "status", key: "status" }, { label: "conf.", key: "confidence", num: true }]);
      } catch (err) { fail("#ent-detail", err); }
    });
  } catch (e) { fail("#ent-table", e); }
};
$("#ent-load").addEventListener("click", (e) => busy(e.currentTarget, loaders.entities));
$("#ent-type").addEventListener("change", () => loaders.entities());

// ---- policies ----
function toYaml(o, ind = "") {
  return Object.entries(o).map(([k, v]) => {
    if (v && typeof v === "object" && !Array.isArray(v)) return Object.keys(v).length ? `${ind}${k}:\n${toYaml(v, ind + "  ")}` : `${ind}${k}: {}`;
    if (Array.isArray(v)) return v.length ? `${ind}${k}:\n${v.map((x) => `${ind}  - ${JSON.stringify(x)}`).join("\n")}` : `${ind}${k}: []`;
    return `${ind}${k}: ${JSON.stringify(v)}`;
  }).join("\n");
}
loaders.policies = async () => {
  try {
    const list = await api("/api/v1/policies");
    $("#pol-list").innerHTML = table(list, [{ label: "ver.", key: "version", num: true }, { label: "name", key: "name" },
      { label: "status", html: (r) => r.is_active ? `<span class="status ok">${icon("check")}active</span>` : "" },
      { label: "checksum", get: (r) => r.checksum.slice(0, 12), cls: "id" },
      { label: "created by", key: "created_by" }, { label: "created", get: (r) => new Date(r.created_at).toLocaleString(), cls: "id" }]);
    const active = list.find((p) => p.is_active);
    if (active) {
      const doc = active.document;
      $("#pol-active").innerHTML = table(Object.entries(doc.entities), [{ label: "entity", html: (r) => chip(r[0]) }, { label: "action", html: (r) => act(r[1].action) },
        { label: "semantics", get: (r) => r[1].preserve_semantics ? "preserved" : "" }, { label: "generalize to", get: (r) => r[1].generalize_to || "" }]) +
        `<p class="meta">Sensitivity overrides: ${esc(Object.keys(doc.sensitivity_overrides).join(", ") || "none")} · Re-identification: ${doc.reidentification.enabled ? "enabled for " + esc(doc.reidentification.allowed_roles.join(", ")) : "disabled"} · Retention ${doc.retention_days} days</p>`;
      if (!$("#pol-yaml").value) $("#pol-yaml").value = toYaml(doc);
    }
  } catch (e) { fail("#pol-list", e); }
};
$("#pol-save").addEventListener("click", (ev) => busy(ev.currentTarget, async () => {
  try {
    const r = await api("/api/v1/policies", { method: "POST", body: { policy_yaml: $("#pol-yaml").value, activate: true } });
    $("#pol-msg").innerHTML = `<span class="status ok">${icon("check")}Created version ${r.version} (${esc(r.checksum.slice(0, 12))})</span>`;
    await loaders.policies();
  } catch (e) { $("#pol-msg").innerHTML = `<span class="err">${esc(e.message)}</span>`; }
}));

// ---- retrieval playground ----
$("#rq-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  busy($("#rq-run"), async () => {
    try {
      const r = await api("/api/v1/query", { method: "POST", body: { query: $("#rq-text").value, k: 8, fusion: $("#rq-fusion").value } });
      const q = r.resolved_query, a = r.authorization;
      $("#rq-resolved").innerHTML = `<dl class="kv">` +
        `<dt>Protected</dt><dd class="mono">${prot(q.protected_query)}</dd>` +
        `<dt>Semantic</dt><dd>${prot(q.semantic_query)}</dd>` +
        `<dt>Entities</dt><dd>${q.entities.map((e) => `<span class="tok">${esc(e.entity_type)}:${esc(e.entity_id)}</span>`).join(" ") || "none"}` +
        (q.unresolved_types.length ? ` <span class="chip">unresolved: ${esc(q.unresolved_types.join(", "))}</span>` : "") + `</dd>` +
        `<dt>Expanded</dt><dd>${Object.keys(q.expanded_entities).length} entities</dd>` +
        `<dt>Relations</dt><dd>${q.relations.map(chip).join(" ") || "none"}</dd>` +
        `<dt>Access</dt><dd>clearance ${a.clearance} · ${a.authorized_candidates} authorised candidates · ${a.filtered_unauthorized} filtered before scoring</dd></dl>`;
      $("#rq-answer").innerHTML = r.answer
        ? `<p class="answer">${r.answer.text ? prot(r.answer.text) : '<span class="empty">No extractive answer.</span>'}</p>` +
          `<p class="meta">Generator: ${esc(r.answer.generator)} · Guard: ${r.answer.modified_by_guard ? "modified output" : "no changes needed"}${r.answer.guard_findings.length ? " · " + esc(JSON.stringify(r.answer.guard_findings)) : ""}</p>`
        : empty("Answer generation was not requested.");
      $("#rq-results").innerHTML = r.results.length ? table(r.results, [
        { label: "#", get: (x) => r.results.indexOf(x) + 1, num: true }, { label: "score", get: (x) => x.score.toFixed(3), num: true },
        ...["dense", "bm25", "entity", "graph", "metadata", "rerank"].map((s) => ({ label: s, get: (x) => x.signals[s] == null ? "" : (+x.signals[s]).toFixed(2), num: true })),
        { label: "protected text", html: (x) => prot(x.protected_text), cls: "wide" },
        { label: "provenance", get: (x) => `${x.document_id.slice(0, 8)}#${x.chunk_id.split(":").pop()} · ${Object.entries(x.rank_provenance).map(([k, v]) => `${k} ${v}`).join(", ")}`, cls: "prov" }])
        : empty("No authorised results for this query.");
      $("#rq-graph").innerHTML = table(Object.entries(r.graph_entities), [{ label: "entity", get: (e) => e[0], cls: "id" }, { label: "weight", get: (e) => e[1].toFixed(3), num: true }]);
    } catch (e) { fail("#rq-results", e); }
  });
});

// ---- benchmarks ----
loaders.bench = async () => {
  try {
    const b = await api("/api/v1/benchmarks/latest");
    if (!b.available) { $("#bench-meta").textContent = "No benchmark results yet. Run: python -m bench.run"; return; }
    $("#bench-meta").innerHTML = `Synthetic data · seed ${b.seed} · ${esc(new Date(b.generated_at).toLocaleString())} · embedder ${esc(b.environment.embedder)} · Presidio ${b.environment.presidio ? "installed" : "not installed (systems B and C not run)"}`;
    const sys = Object.entries(b.retrieval.systems).filter(([, v]) => v["recall@5"] !== undefined);
    const short = (k) => k.replace(/_/g, " ");
    barChart("#ch-recall", sys.map(([k, v]) => ({ label: short(k), value: v["recall@5"], note: `RPI@5 ${v["rpi@5"]}` })), { max: 1, fmt: (v) => (+v).toFixed(2) });
    barChart("#ch-mrr", sys.map(([k, v]) => ({ label: short(k), value: v.mrr })), { max: 1, fmt: (v) => (+v).toFixed(2) });
    barChart("#ch-leak", Object.entries(b.privacy.direct_pii_leakage_rate_retrieval_corpus).map(([k, v]) => ({ label: short(k), value: v })), { max: 1, fmt: (v) => (v * 100).toFixed(1) + "%" });
    barChart("#ch-f1", Object.entries(b.detection.synthetic_pii).map(([k, v]) => ({ label: short(k), value: v.f1, note: `P ${v.precision} · R ${v.recall}` })), { max: 1, fmt: (v) => (+v).toFixed(2) });
    $("#bench-table").innerHTML = table(Object.entries(b.retrieval.systems), [{ label: "system", get: (r) => short(r[0]) },
      ...["recall@1", "recall@5", "recall@10", "mrr", "ndcg@10", "rpi@10", "answerability@3"].map((m) => ({ label: m, num: true, get: (r) => r[1][m] ?? r[1].status }))]);
    const val = (v) => typeof v === "object" ? Object.entries(v).map(([k, x]) => `<span class="chip">${esc(short(k))}: ${esc(x)}</span>`).join(" ") : esc(v);
    $("#bench-privacy").innerHTML = table(Object.entries(b.privacy).filter(([k]) => k !== "direct_pii_leakage_rate_retrieval_corpus"),
      [{ label: "metric", get: (r) => short(r[0]), cls: "label" }, { label: "value", html: (r) => val(r[1]) }]);
    $("#bench-perf").innerHTML = table(Object.entries(b.retrieval.performance), [{ label: "metric", get: (r) => short(r[0]), cls: "label" }, { label: "value", get: (r) => r[1], num: true }]);
  } catch (e) { fail("#bench-table", e); }
};

function init() {
  $("#whoami").textContent = KEY ? "Key set for this browser tab only." : "No key set.";
  syncTheme();
  const tab = location.hash.slice(1) || "overview";
  if (tab !== "overview") loadHealth().catch(() => {});
  show(tab);
}
init();
