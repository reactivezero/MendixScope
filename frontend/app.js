/* MendixScope frontend — a ReactiveZero security tool.
 * Copyright (c) 2026 ReactiveZero (https://reactivezero.com). MIT License. */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const api = async (url, opt) => { const r = await fetch(url, opt); if (!r.ok) throw new Error((await r.text()) || r.status); return r.json(); };
const fmtTime = (t) => t ? new Date(t * 1000).toLocaleString() : "";
const host = (u) => { try { return new URL(u).host; } catch { return u; } };
// Decode a masked Mendix XAS error body into a human hint (prod hides the real message).
function xasHint(body) {
  if (!body || typeof body !== "object" || body.type !== "exception") return "";
  if (body.description) return `Mendix runtime error: ${body.description}`;
  if (body.result === 560)
    return "Mendix runtime exception (details hidden in production). Likely one of: " +
      "this action isn't permitted for the current session's role; the microflow requires a " +
      "parameter — invoke with applyto=selection and a guid; or a stale/invalid action hash.";
  return `Mendix exception (result ${body.result}).`;
}

const state = { base: "", user: "", pass: "", cookie: "", headers: null, proxy: "", delayMs: 0,
                result: {}, es: null, activeScan: null,
                cmpEs: null, activeCompare: null, cmpRows: [], cmpIdentities: [], cmpDeep: false, cmpProbe: false };

// seconds of per-request delay for the API (UI is in ms); null when 0
const delaySec = () => state.delayMs > 0 ? state.delayMs / 1000 : null;
// parse a "Name: value" per-line textarea into a headers object, or null
function parseHeaders(text) {
  const h = {};
  for (const line of String(text || "").split(/\r?\n/)) {
    const i = line.indexOf(":");
    if (i < 1) continue;
    const k = line.slice(0, i).trim(), v = line.slice(i + 1).trim();
    if (k && v) h[k] = v;
  }
  return Object.keys(h).length ? h : null;
}
// auth/transport fields shared by every live call, from the current scan context
const liveCtx = () => ({ username: state.user || null, password: state.pass || null,
                         cookie: state.cookie || null, headers: state.headers || null,
                         proxy: state.proxy || null, delay: delaySec() });

/* ───────────────────────── views ───────────────────────── */
// Exactly one of these four top-level panels is visible at a time.
function showView(view) {
  $("#formPanel").hidden = view !== "scanForm";
  $("#resultPanel").hidden = view !== "scanResult";
  $("#cmpFormPanel").hidden = view !== "cmpForm";
  $("#cmpResultPanel").hidden = view !== "cmpResult";
}

/* ───────────────────────── boot ───────────────────────── */
window.addEventListener("DOMContentLoaded", () => {
  $("#scanBtn").onclick = startScan;
  $("#newScanBtn").onclick = () => showView("scanForm");
  $("#newCompareBtn").onclick = () => { showView("cmpForm"); ensureIdentityRows(); };
  $("#addIdentityBtn").onclick = () => addIdentityRow();
  $("#cmpRunBtn").onclick = runCompare;
  $$("#tabs .tab").forEach(t => t.onclick = () => switchTab(t.dataset.tab));
  $$("#cmpViewTabs .tab").forEach(t => t.onclick = () => switchCmpView(t.dataset.cview));
  $("#execClose").onclick = () => $("#execModal").hidden = true;
  $("#ex_armed").onchange = (e) => $("#ex_run").disabled = !e.target.checked;
  $("#ex_run").onclick = runExec;
  $("#reauthClose").onclick = () => $("#reauthModal").hidden = true;
  $("#ra_run").onclick = runReauth;

  state.proxy = localStorage.getItem("mx_proxy") || "";
  state.delayMs = Math.max(0, +(localStorage.getItem("mx_delay") || 0) || 0);
  $("#g_proxy").value = state.proxy;
  $("#g_delay").value = state.delayMs || "";
  $("#saveProxyBtn").onclick = () => saveTransport(true);
  $("#g_proxy").addEventListener("change", () => saveTransport(false));
  $("#g_delay").addEventListener("change", () => saveTransport(false));

  $("#ex_loadcands").onclick = loadExecCandidates;
  $("#ex_applyto").onchange = () => { $("#ex_candbox").hidden = $("#ex_applyto").value !== "selection"; };

  health(); loadTargets(); loadScans(); loadCompares();
  setInterval(health, 8000);
});

async function health() {
  try { await api("/api/health"); $("#healthDot").className = "dot up"; $("#healthText").textContent = "online"; }
  catch { $("#healthDot").className = "dot down"; $("#healthText").textContent = "offline"; }
}

// persist the sidebar transport settings (proxy + request delay) to localStorage.
// change-on-blur keeps them in sync; the explicit Save button confirms + normalizes.
function saveTransport(announce) {
  state.proxy = $("#g_proxy").value.trim();
  state.delayMs = Math.max(0, +$("#g_delay").value || 0);
  localStorage.setItem("mx_proxy", state.proxy);
  localStorage.setItem("mx_delay", state.delayMs);
  $("#g_proxy").value = state.proxy;
  $("#g_delay").value = state.delayMs || "";
  if (announce) {
    const el = $("#proxySaved");
    el.textContent = (state.proxy || state.delayMs) ? "saved ✓" : "cleared ✓";
    el.classList.add("saved-flash");
    clearTimeout(state._savedT);
    state._savedT = setTimeout(() => { el.textContent = ""; el.classList.remove("saved-flash"); }, 2200);
  }
}

/* ───────────────────────── sidebar ───────────────────────── */
async function loadTargets() {
  const tg = await api("/api/targets").catch(() => []);
  $("#targetList").innerHTML = tg.length ? tg.map(t => `
    <div class="list-item" data-base="${esc(t.base_url)}">
      <div class="li-top"><span class="li-host">${esc(host(t.base_url))}</span>
        ${t.total_crit ? `<span class="badge crit">${t.total_crit}</span>` : ""}</div>
      <div class="li-meta"><span>${t.scan_count} scan(s)</span><span>${t.last_scan ? fmtTime(t.last_scan).split(",")[0] : ""}</span></div>
    </div>`).join("") : `<div class="muted" style="padding:4px">No targets yet.</div>`;
  $$("#targetList .list-item").forEach(el => el.onclick = () => { $("#f_base").value = el.dataset.base; showView("scanForm"); });
}

async function loadScans() {
  const sc = await api("/api/scans").catch(() => []);
  $("#scanList").innerHTML = sc.length ? sc.map(s => {
    const b = s.status === "running" ? `<span class="badge run">run</span>`
      : s.crit_n ? `<span class="badge crit">${s.crit_n}</span>`
      : s.status === "error" ? `<span class="badge gray">err</span>` : `<span class="badge ok">✓</span>`;
    return `<div class="list-item" data-id="${s.id}">
      <div class="li-top"><span class="li-host">${esc(host(s.base_url))}</span>${b}</div>
      <div class="li-meta"><span>#${s.id} · ${esc(s.auth)}</span><span>${fmtTime(s.started).split(",")[1] || ""}</span></div>
    </div>`;
  }).join("") : `<div class="muted" style="padding:4px">No scans yet.</div>`;
  $$("#scanList .list-item").forEach(el => el.onclick = () => openScan(+el.dataset.id, el));
}

/* ───────────────────────── run scan ───────────────────────── */
async function startScan() {
  const base = $("#f_base").value.trim();
  if (!/^https?:\/\//.test(base)) { alert("Target must start with http:// or https://"); return; }
  state.base = base; state.user = $("#f_user").value.trim(); state.pass = $("#f_pass").value;
  state.cookie = $("#f_cookie").value.trim(); state.headers = parseHeaders($("#f_headers").value);
  state.result = {};
  const body = {
    base_url: base, username: state.user || null, password: state.pass || null,
    cookie: state.cookie || null, headers: state.headers || null,
    rows: +$("#f_rows").value || 5,
    extract: $("#f_extract").checked, services: $("#f_services").checked, debugger: $("#f_debugger").checked,
    extra_services: $("#f_xsvc").value.trim() || null, extra_entities: $("#f_xent").value.trim() || null,
    proxy: state.proxy || null, delay: delaySec(),
  };
  $("#scanBtn").disabled = true; $("#scanState").innerHTML = `<span class="spin"></span> starting…`;
  let res;
  try { res = await api("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }); }
  catch (e) { $("#scanState").textContent = "error: " + e.message; $("#scanBtn").disabled = false; return; }
  openResult(base, state.user || "anonymous");
  $("#console").innerHTML = "";
  streamScan(res.scan_id, true);
}

function streamScan(id, live) {
  if (state.es) state.es.close();
  state.activeScan = id;
  const es = new EventSource(`/api/scans/${id}/stream`); state.es = es;
  es.onmessage = (m) => {
    let ev; try { ev = JSON.parse(m.data); } catch { return; }
    handleEvent(ev);
    if (ev.type === "done") {
      es.close(); state.es = null;
      $("#scanBtn").disabled = false; $("#scanState").textContent = "";
      if (live) loadScans();
      if (ev.result) { state.result = ev.result; renderAll(); }
    }
  };
  es.onerror = () => { es.close(); state.es = null; $("#scanBtn").disabled = false; $("#scanState").textContent = ""; };
}

function handleEvent(ev) {
  if (ev.type === "log" || ev.type === "finding") appendLog(ev);
  if (ev.type === "finding") { (state.result.findings ||= []).push(ev); renderFindings(); renderChips(); }
  if (ev.type === "result") { state.result[ev.key] = ev.value; renderTab(ev.key); }
}

function appendLog(ev) {
  const c = $("#console");
  const div = document.createElement("div");
  if (ev.level === "section") { div.className = "cl section"; div.textContent = ev.msg; }
  else {
    const tag = ev.type === "finding" ? "finding" : (ev.level || "info");
    const text = ev.type === "finding" ? `[${ev.severity}] ${ev.title}${ev.detail ? " — " + ev.detail : ""}` : ev.msg;
    div.className = "cl " + (tag === "dim" ? "dim" : "");
    div.innerHTML = `<span class="tag tag-${tag}">${tag === "finding" ? "FLAG" : tag.toUpperCase()}</span><span>${esc(text)}</span>`;
  }
  c.appendChild(div); c.scrollTop = c.scrollHeight;
}

/* ───────────────────────── open / render ───────────────────────── */
function openResult(base, auth) {
  showView("scanResult");
  $("#r_title").textContent = host(base);
  $("#r_sub").textContent = base + "  ·  auth=" + auth;
  switchTab("console");
  ["findings","services","entities","microflows","deeplinks","handlers"].forEach(t => $("#" + t).innerHTML = "");
  $("#raw").textContent = ""; renderChips();
}

async function openScan(id, el) {
  $$("#scanList .list-item").forEach(e => e.classList.remove("active")); el?.classList.add("active");
  const scan = await api(`/api/scans/${id}`);
  state.base = scan.base_url;
  state.user = (scan.auth === "none" || scan.auth === "cookie/header") ? "" : scan.auth;
  state.pass = ""; state.cookie = ""; state.headers = null;
  state.result = scan.result || {}; state.activeScan = id;
  openResult(scan.base_url, scan.auth);
  $("#console").innerHTML = "";
  (scan.log || []).forEach(appendLog);
  if (scan.status === "running") { streamScan(id, false); }
  renderAll();
}

function switchTab(name) {
  $$(".tab").forEach(t => t.classList.toggle("active", t.dataset.tab === name));
  $$(".tabpane").forEach(p => p.classList.toggle("active", p.dataset.pane === name));
  if (name === "diff") renderDiffPane();
}

function renderAll() {
  renderChips(); renderFindings(); renderServices(); renderEntities();
  renderMicroflows(); renderDeeplinks(); renderDebugger(); renderHandlers();
  $("#raw").textContent = JSON.stringify(state.result, null, 2);
  setCnt(); updateScanActions();
}

function updateScanActions() {
  const el = $("#r_actions"); if (!el) return;
  if (!state.activeScan) { el.innerHTML = ""; return; }
  el.innerHTML =
    `<button class="btn tiny" id="reauthBtn" type="button" title="refresh the live session after a cooldown / reopened scan">⟳ Re-authenticate</button>` +
    `<a class="btn tiny" href="/api/scans/${state.activeScan}/export/report.xlsx" title="full assessment as Excel">⬇ Full report .xlsx</a>`;
  $("#reauthBtn").onclick = openReauth;
}
function renderTab(key) {
  if (["services","odata_meta"].includes(key)) renderServices();
  else if (["entities","extracted"].includes(key)) renderEntities();
  else if (key === "microflows") renderMicroflows();
  else if (key === "deeplinks") renderDeeplinks();
  else if (key === "debugger") renderDebugger();
  else if (["handlers","files","headers","fingerprint","guest"].includes(key)) renderHandlers();
  $("#raw").textContent = JSON.stringify(state.result, null, 2); setCnt();
}
function setCnt() {
  const r = state.result;
  $("#c_findings").textContent = (r.findings || []).length || "";
  const sv = r.services || {}; $("#c_services").textContent = ((sv.hits || []).length + (sv.wsdl || []).length) || "";
  $("#c_entities").textContent = (r.entities || []).filter(e => String(e.access).startsWith("READ") || String(e.access).startsWith("OVER")).length || "";
  const mf = r.microflows || {}; const mt = (mf.guest?.total || 0) + (mf.auth?.total || 0); $("#c_microflows").textContent = mt || "";
  $("#c_deeplinks").textContent = (r.deeplinks || []).length || "";
}

function renderChips() {
  const f = state.result.findings || [];
  const order = ["critical","high","medium","low","info"];
  const counts = {}; f.forEach(x => counts[x.severity] = (counts[x.severity] || 0) + 1);
  $("#r_sevchips").innerHTML = order.filter(s => counts[s]).map(s => `<span class="sev-chip ${s}">${counts[s]} ${s}</span>`).join("")
    || `<span class="sev-chip info">no findings yet</span>`;
}

function renderFindings() {
  const f = (state.result.findings || []).slice().sort((a, b) =>
    ["critical","high","medium","low","info"].indexOf(a.severity) - ["critical","high","medium","low","info"].indexOf(b.severity));
  $("#findings").innerHTML = f.length ? f.map(x => `
    <div class="finding ${x.severity}"><div class="sv">${x.severity}</div>
      <div><div class="ft">${esc(x.title)}</div>${x.detail ? `<div class="fd">${esc(x.detail)}</div>` : ""}</div></div>`).join("")
    : `<div class="empty-state">No findings.</div>`;
}

function renderServices() {
  const s = state.result.services || {}; const el = $("#services"); let h = "";
  if (s.transports?.length) h += card("Transports", tbl(["transport","base","code","state"],
    s.transports.map(t => [t.transport, t.base, codeCell(t.code), t.state])));
  if (s.wsdl?.length) h += s.wsdl.map(w => card(`SOAP /ws/${esc(w.name)} <span class="sub">${w.operations.length} ops · ${w.types.length} types</span>`,
    `<div><b class="muted">Operations:</b> ${w.operations.map(o => `<span class="hash">${esc(o)}</span>`).join("") || "—"}</div>
     <div style="margin-top:8px"><b class="muted">Types:</b> ${w.types.slice(0,40).map(o => `<span class="hash">${esc(o)}</span>`).join("") || "—"}</div>`)).join("");
  if (s.hits?.length) h += card("Service hits", tbl(["transport","url","code","$metadata"],
    s.hits.map(t => [t.transport, t.url, codeCell(t.code), t.metadata ? `<span class="pill read">readable</span>` : "—"])));
  if (s.odata_meta?.length) h += card("OData $metadata", s.odata_meta.map(m => `<div class="hash">${esc(m)}</div>`).join(""));
  el.innerHTML = h || `<div class="empty-state">No published services found (or services scan disabled).</div>`;
}

function renderEntities() {
  const ents = state.result.entities || []; const ext = state.result.extracted || []; const el = $("#entities");
  let h = liveRetrieveBox();
  if (ents.length) h += card("Read-access map <span class=\"sub\">click an entity to retrieve it</span>", tbl(["entity","count","access"], ents.map(e => {
    const a = String(e.access); const cls = a.startsWith("OVER") ? "over" : a.startsWith("READ") ? "read" : a === "empty" ? "empty" : "deny";
    return [`<span class="ent-link" data-ent="${esc(e.entity)}" title="retrieve //${esc(e.entity)}">${esc(e.entity)}</span>`,
            e.count, `<span class="pill ${cls}">${esc(a)}</span>`];
  })), state.activeScan ? `<a class="btn tiny" href="/api/scans/${state.activeScan}/export/entities.xlsx">⬇ Export .xlsx</a>` : "");
  ext.forEach(x => {
    if (!x.rows?.length) return;
    const cols = [...new Set(x.rows.flatMap(r => Object.keys(r)))].slice(0, 9);
    h += card(`${esc(x.entity)} <span class="sub">${x.rows.length} row(s)</span>`,
      tbl(cols, x.rows.map(r => cols.map(c => esc(String(r[c] ?? "")).slice(0, 60)))));
  });
  el.innerHTML = h || `<div class="empty-state">No entity read-access (anonymous disabled / no creds).</div>`;
  $("#lr_run") && ($("#lr_run").onclick = liveRetrieve);
  // click an entity in the access map -> fill the xpath box and retrieve it
  $$("#entities .ent-link").forEach(s => s.onclick = () => {
    const box = $("#lr_xpath");
    if (box) { box.value = "//" + s.dataset.ent; box.scrollIntoView({ block: "nearest" }); }
    liveRetrieve();
  });
}

function renderMicroflows() {
  const mf = state.result.microflows || {}; const el = $("#microflows"); let h = "";
  for (const [label, d] of Object.entries(mf)) {
    if (!d) continue;
    let inner = "";
    if (d.parameterless?.length) inner += `<div style="margin-bottom:12px">
      <b class="muted">⚡ Parameterless — directly invocable (click to execute):</b><br>
      ${d.parameterless.map(hsh => hashChip(hsh, "none")).join("")}</div>`;
    inner += `<div class="param-row" style="font-weight:700;color:var(--muted)"><span class="pe">PARAM ENTITIES</span><span># hashes</span></div>`;
    inner += (d.groups || []).slice().sort((a, b) => a.params.length - b.params.length).map(g => `
      <div class="param-row"><span class="pe ${g.params.length ? "" : "none"}">${g.params.length ? esc(g.params.join(", ")) : "(parameterless)"}</span>
        <span>${g.hashes.map(hsh => hashChip(hsh, g.params.length ? "selection" : "none", paramEntity(g.params))).join("")}</span></div>`).join("");
    if (d.associations?.length) inner += `<div style="margin-top:12px"><b class="muted">Associations:</b><br>${d.associations.map(a => `<span class="hash">${esc(a)}</span>`).join("")}</div>`;
    h += card(`${label} perspective <span class="sub">${d.total} group(s) · ${d.parameterless?.length || 0} parameterless</span>`, inner);
  }
  el.innerHTML = h || `<div class="empty-state">No client-invocable microflows captured.</div>`;
  $$("#microflows .hash[data-hash]").forEach(c => c.onclick = () => openExec(c.dataset.hash, c.dataset.applyto, c.dataset.entity));
}

function renderDeeplinks() {
  const d = state.result.deeplinks || []; $("#deeplinks").innerHTML = d.length
    ? card("DeepLinks", tbl(["name","allow_guests","microflow","index_page","/link/ code"],
        d.map(x => [esc(x.name || "—"),
          x.allow_guests ? `<span class="pill over">guests</span>` : "—",
          esc(x.microflow || "—"), esc(x.index_page || "—"), x.code != null ? codeCell(x.code) : "—"])))
    : `<div class="empty-state">No deeplinks (entity not readable / none defined).</div>`;
}

/* ───────────────────────── debugger brute force ───────────────────────── */
function renderDebugger() {
  if (state.bfRunning) return;            // don't wipe the panel mid-run
  const dbg = state.result.debugger || {};
  const el = $("#debuggerPane"); if (!el) return;
  const known = dbg.password ? `<span class="pill over">recovered: ${esc(dbg.password)}</span>`
    : dbg.enabled ? `<span class="pill read">mounted</span>`
    : dbg.enabled === false ? `<span class="pill deny">not mounted</span>`
    : `<span class="muted">unknown — run a scan first</span>`;
  el.innerHTML = card("Debugger status", `<div>/debugger/ : ${known}</div>`) + `
    <div class="card"><h3>Brute-force debugger password <span class="sub">authorized testing only</span></h3>
      <p class="warn-text">⚠ This actively sends password guesses to <b>/debugger/</b> on
        <b>${esc(host(state.base || "the target"))}</b>. Only run against systems you are authorized to test.</p>
      <div class="form-grid" style="grid-template-columns:1fr 1fr">
        <label class="fld wide"><span>Wordlist <i>(one password per line)</i></span>
          <textarea id="bf_words" rows="6" spellcheck="false" placeholder="debug&#10;Mendix1&#10;P@ssw0rd&#10;…"></textarea></label>
        <label class="fld"><span>Load wordlist file <i>(.txt)</i></span><input id="bf_file" type="file" accept=".txt,.lst,text/plain"></label>
        <label class="fld sm"><span>Concurrency <i>(1–16)</i></span><input id="bf_conc" type="number" value="8" min="1" max="16"></label>
        <label class="fld chk"><input id="bf_builtin" type="checkbox" checked><span>Include built-in list</span></label>
      </div>
      <label class="fld chk armed" style="margin-top:10px"><input id="bf_armed" type="checkbox"><span>I am authorized — arm brute force</span></label>
      <div class="form-actions">
        <button class="btn btn-danger" id="bf_run" disabled>▶ Start brute force</button>
        <button class="btn" id="bf_stop" hidden>■ Stop</button>
        <span id="bf_state" class="muted"></span>
      </div>
      <div id="bf_progwrap" hidden style="margin-top:12px">
        <div class="prog"><div class="prog-bar" id="bf_bar"></div></div>
        <div class="muted" id="bf_progtext" style="margin-top:5px"></div>
      </div>
      <div id="bf_result" style="margin-top:10px"></div>
      <pre id="bf_log" class="raw" hidden style="max-height:200px;margin-top:10px"></pre>
    </div>`;

  $("#bf_file").onchange = async () => {
    const f = $("#bf_file").files[0]; if (!f) return;
    const txt = await f.text(); const ta = $("#bf_words");
    ta.value = (ta.value ? ta.value.replace(/\s*$/, "") + "\n" : "") + txt;
    $("#bf_state").textContent = `loaded ${f.name} · ${txt.split(/\r?\n/).filter(Boolean).length} line(s)`;
  };
  $("#bf_armed").onchange = e => $("#bf_run").disabled = !e.target.checked;
  $("#bf_run").onclick = runDebuggerBrute;
}

async function runDebuggerBrute() {
  if (!/^https?:\/\//.test(state.base || "")) { $("#bf_state").textContent = "no target — open or run a scan first"; return; }
  const words = $("#bf_words").value.split(/\r?\n/).map(s => s.replace(/\r$/, "")).filter(s => s.length);
  const include_builtin = $("#bf_builtin").checked;
  const concurrency = Math.max(1, Math.min(+$("#bf_conc").value || 8, 16));
  if (!words.length && !include_builtin) { $("#bf_state").textContent = "empty wordlist (and built-in disabled)"; return; }

  state.bfRunning = true;
  const ctrl = new AbortController(); state.bfAbort = ctrl;
  $("#bf_run").disabled = true; $("#bf_armed").disabled = true;
  $("#bf_stop").hidden = false; $("#bf_stop").onclick = () => ctrl.abort();
  $("#bf_state").innerHTML = `<span class="spin"></span> running…`;
  $("#bf_progwrap").hidden = false; $("#bf_bar").style.width = "0%"; $("#bf_progtext").textContent = "";
  $("#bf_result").innerHTML = ""; const log = $("#bf_log"); log.hidden = false; log.textContent = "";
  let hit = false;
  try {
    const resp = await fetch("/api/live/debugger-brute", {
      method: "POST", headers: { "Content-Type": "application/json" }, signal: ctrl.signal,
      body: JSON.stringify({ base_url: state.base, words, include_builtin, concurrency, proxy: state.proxy || null }),
    });
    if (!resp.ok) throw new Error(await resp.text() || resp.status);
    const reader = resp.body.getReader(); const dec = new TextDecoder(); let buf = "";
    for (;;) {
      const { done, value } = await reader.read(); if (done) break;
      buf += dec.decode(value, { stream: true });
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim(); buf = buf.slice(nl + 1);
        if (!line) continue;
        const ev = JSON.parse(line); if (ev.type === "hit") hit = true;
        handleBruteEvent(ev);
      }
    }
  } catch (e) {
    if (e.name === "AbortError") $("#bf_state").textContent = "stopped";
    else $("#bf_state").textContent = "error: " + e.message;
  } finally {
    state.bfRunning = false; state.bfAbort = null;
    $("#bf_stop").hidden = true; $("#bf_armed").disabled = false;
    $("#bf_armed").checked = false; $("#bf_run").disabled = true;
    if (/running/.test($("#bf_state").textContent)) $("#bf_state").textContent = hit ? "done" : "";
  }
}

function handleBruteEvent(ev) {
  const log = $("#bf_log");
  if (log) { log.textContent += JSON.stringify(ev) + "\n"; log.scrollTop = log.scrollHeight; }
  if (ev.type === "progress") {
    const pct = ev.total ? Math.round(ev.tried / ev.total * 100) : 100;
    $("#bf_bar").style.width = pct + "%";
    $("#bf_progtext").textContent = `${ev.tried}/${ev.total} tried (${pct}%)`;
  } else if (ev.type === "hit") {
    $("#bf_result").innerHTML = `<div class="finding critical"><div class="sv">critical</div>
      <div><div class="ft">Debugger password recovered: ${esc(ev.password)}</div>
      <div class="fd">accepted on attempt ${ev.attempt} (HTTP ${ev.code})</div></div></div>`;
  } else if (ev.type === "done") {
    if (ev.mounted === false) $("#bf_result").innerHTML = `<div class="empty-state">${esc(ev.msg || "/debugger/ not mounted")}</div>`;
    else if (ev.reliable === false) $("#bf_result").innerHTML = `<div class="warn-text">⚠ ${esc(ev.msg)}</div>`;
    else if (!ev.found && !$("#bf_result").innerHTML)
      $("#bf_result").innerHTML = `<div class="muted">No password found in ${ev.attempts} attempt(s)${ev.anomalies ? ` · ${ev.anomalies} anomalous response(s)` : ""}.</div>`;
  } else if (ev.type === "warn") {
    $("#bf_state").innerHTML = `<span style="color:var(--warn)">⚠ ${esc(ev.msg)}</span>`;
  }
}

function renderHandlers() {
  const r = state.result; let h = "";
  if (r.fingerprint) h += card("Fingerprint", tbl(["property","value"], Object.entries(r.fingerprint).map(([k, v]) => [k, String(v)])));
  if (r.guest && Object.keys(r.guest).length) h += card("Guest / bootstrap", tbl(["property","value"],
    Object.entries(r.guest).filter(([k]) => k !== "csrftoken").map(([k, v]) => [k, esc(JSON.stringify(v))])));
  if (r.handlers?.length) h += card("Handler map", tbl(["code","path","state"], r.handlers.map(x => [codeCell(x.code), x.path, x.state])));
  if (r.files?.length) { const leaks = r.files.filter(f => f.code === 200); if (leaks.length) h += card("Exposed paths (200)", tbl(["code","path"], leaks.map(f => [codeCell(f.code), f.path]))); }
  if (r.headers) for (const [p, hd] of Object.entries(r.headers)) h += card(`Headers ${esc(p)}`,
    `<div class="muted">present: ${Object.keys(hd.present || {}).map(esc).join(", ") || "—"}</div>
     <div class="muted" style="margin-top:6px">missing: ${(hd.missing || []).map(esc).join(", ") || "—"}</div>`);
  $("#handlers").innerHTML = h || `<div class="empty-state">No surface data.</div>`;
}

/* ───────────────────────── retest / scan diff ───────────────────────── */
async function renderDiffPane() {
  const el = $("#diffPane"); if (!el) return;
  if (!state.activeScan) { el.innerHTML = `<div class="empty-state">Open a finished scan to diff it against a baseline.</div>`; return; }
  const all = await api("/api/scans").catch(() => []);
  const others = all.filter(s => s.base_url === state.base && s.id !== state.activeScan && s.status === "done");
  if (!others.length) {
    el.innerHTML = `<div class="card"><h3>Retest diff</h3>
      <div class="empty-state">No other finished scans of ${esc(host(state.base))} yet. Re-scan this target (e.g. after a fix) and come back to see what changed.</div></div>`;
    return;
  }
  el.innerHTML = `<div class="card"><div class="card-h"><h3>Retest diff <span class="sub">what changed vs a baseline scan</span></h3></div>
    <div style="display:flex;gap:9px;align-items:flex-end;flex-wrap:wrap">
      <label class="fld" style="min-width:300px"><span>Baseline scan</span>
        <select id="diff_base">${others.map(s => `<option value="${s.id}">#${s.id} · ${esc(s.auth)} · ${fmtTime(s.started)}</option>`).join("")}</select></label>
      <button class="btn btn-primary" id="diff_run">⇄ Diff</button>
    </div><div id="diffOut" style="margin-top:12px"></div></div>`;
  $("#diff_run").onclick = runDiff;
}

async function runDiff() {
  const baseId = +$("#diff_base").value;
  $("#diffOut").innerHTML = `<span class="spin"></span> diffing…`;
  try { renderDiff(await api(`/api/scans/${state.activeScan}/diff/${baseId}`)); }
  catch (e) { $("#diffOut").innerHTML = `<div class="muted">error: ${esc(e.message)}</div>`; }
}

function renderDiff(d) {
  const fRow = (f) => `<div class="finding ${f.severity}"><div class="sv">${f.severity}</div>
    <div><div class="ft">${esc(f.title)}</div>${f.detail ? `<div class="fd">${esc(f.detail)}</div>` : ""}</div></div>`;
  const op = d.findings.opened, rs = d.findings.resolved;
  let h = `<div class="muted" style="margin-bottom:10px">baseline #${d.old.id} (${fmtTime(d.old.started)}) → current #${d.new.id} (${fmtTime(d.new.started)})</div>`;
  h += card(`✓ Resolved findings <span class="sub">${rs.length}</span>`, rs.length ? rs.map(fRow).join("") : `<div class="muted">none</div>`);
  h += card(`⚠ Newly opened findings <span class="sub">${op.length}</span>`, op.length ? op.map(fRow).join("") : `<div class="muted">none</div>`);
  if (d.entities.length) h += card(`Entity access changes <span class="sub">${d.entities.length}</span>`,
    tbl(["entity", "before", "after"], d.entities.map(e => [esc(e.entity), esc(e.old ?? "—"), esc(e.new ?? "—")])));
  const so = d.services.opened, sc = d.services.closed;
  if (so.length || sc.length) h += card("Service exposure changes",
    tbl(["change", "url", "code"], [...sc.map(s => ["closed", s.url, s.code]), ...so.map(s => ["opened", s.url, s.code])]
      .map(([c, u, code]) => [c, esc(u), codeCell(code)])));
  if (d.debugger) h += card("Debugger status change",
    `<div class="muted">enabled: ${d.debugger.old.enabled} → ${d.debugger.new.enabled}${d.debugger.new.password ? ` · password recovered: ${esc(d.debugger.new.password)}` : ""}</div>`);
  if (!rs.length && !op.length && !d.entities.length && !so.length && !sc.length && !d.debugger)
    h += `<div class="empty-state">No differences detected between these two scans.</div>`;
  $("#diffOut").innerHTML = h;
}

/* ───────────────────────── widgets ───────────────────────── */
function card(title, inner, actions) {
  return `<div class="card"><div class="card-h"><h3>${title}</h3>${actions ? `<div class="card-actions">${actions}</div>` : ""}</div>${inner}</div>`;
}
function tbl(cols, rows) {
  return `<table class="tbl"><thead><tr>${cols.map(c => `<th>${esc(c)}</th>`).join("")}</tr></thead>
    <tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
}
function codeCell(c) { const cl = c === 404 || c === 0 ? "dim" : c >= 500 ? "warn" : c === 200 ? "ok" : "info"; return `<span class="tag-${cl}">${c}</span>`; }
function hashChip(h, applyto, entity) { return `<span class="hash" data-hash="${esc(h)}" data-applyto="${applyto}" data-entity="${esc(entity || "")}"><span class="ic">⚡</span>${esc(h)}</span>`; }
const paramEntity = (params) => (params || []).find(p => /^[A-Za-z0-9_]+\.[A-Za-z0-9_]+$/.test(p)) || "";

function liveRetrieveBox() {
  return `<div class="card"><h3>Live retrieve <span class="sub">retrieve_by_xpath in a ${state.user ? "user" : "guest"} session</span></h3>
    <div style="display:flex;gap:9px;flex-wrap:wrap;align-items:end">
      <label class="fld" style="flex:1;min-width:260px"><span>xpath</span><input id="lr_xpath" type="text" placeholder="//Module.Entity" value="//System.User"></label>
      <label class="fld sm"><span>amount</span><input id="lr_amount" type="number" value="20" min="1" max="500"></label>
      <button class="btn btn-primary" id="lr_run">Retrieve</button>
    </div><div id="lr_out" style="margin-top:10px"></div></div>`;
}
async function liveRetrieve() {
  const xpath = $("#lr_xpath").value.trim(); const amount = +$("#lr_amount").value || 20;
  $("#lr_out").innerHTML = `<span class="spin"></span> retrieving…`;
  try {
    const r = await api("/api/live/retrieve", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ base_url: state.base, xpath, amount, ...liveCtx() }) });
    const objs = (r.body && r.body.objects) || [];
    if (!objs.length) {
      const hint = xasHint(r.body);
      $("#lr_out").innerHTML = `<div class="muted">status ${r.status} — ${objs.length} object(s).</div>` +
        (hint ? `<div class="warn-text" style="margin:6px 0">⚠ ${esc(hint)}</div>` : "") +
        `<pre class="raw">${esc(JSON.stringify(r.body, null, 2)).slice(0, 4000)}</pre>`;
      return;
    }
    const rows = objs.map(o => { const row = { guid: o.guid }; for (const [k, v] of Object.entries(o.attributes || {})) row[k] = v.value; return row; });
    const cols = [...new Set(rows.flatMap(r => Object.keys(r)))].slice(0, 10);
    $("#lr_out").innerHTML = `<div class="muted">status ${r.status} · ${rows.length} object(s)</div>` +
      tbl(cols, rows.map(rw => cols.map(c => esc(String(rw[c] ?? "")).slice(0, 60))));
  } catch (e) { $("#lr_out").innerHTML = `<div class="muted">error: ${esc(e.message)}</div>`; }
}

/* ───────────────────────── microflow execute ───────────────────────── */
function openExec(hash, applyto, entity) {
  $("#ex_hash").value = hash; $("#ex_applyto").value = applyto || "none"; $("#ex_guids").value = "";
  $("#ex_armed").checked = false; $("#ex_run").disabled = true; $("#ex_out").hidden = true; $("#ex_out").textContent = "";
  $("#ex_state").textContent = "";
  $("#ex_entity").value = entity || "";
  $("#ex_candbox").hidden = (applyto || "none") !== "selection";
  $("#ex_cands").hidden = true; $("#ex_cands").innerHTML = ""; $("#ex_candstate").textContent = "";
  $("#execModal").hidden = false;
}
function addExecGuid(guid) {
  const box = $("#ex_guids");
  const cur = box.value.split(",").map(s => s.trim()).filter(Boolean);
  if (!cur.includes(guid)) cur.push(guid);
  box.value = cur.join(", ");
}
async function loadExecCandidates() {
  const entity = $("#ex_entity").value.trim();
  if (!/^[A-Za-z0-9_]+\.[A-Za-z0-9_]+$/.test(entity)) { $("#ex_candstate").textContent = "enter a Module.Entity to list guids"; return; }
  $("#ex_candstate").innerHTML = `<span class="spin"></span> loading candidates…`;
  $("#ex_cands").hidden = true;
  try {
    const r = await api("/api/live/candidates", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ base_url: state.base, entity, amount: 50, ...liveCtx() }) });
    const objs = r.objects || [];
    if (!objs.length) {
      const hint = xasHint(r.body);
      $("#ex_candstate").innerHTML = `no objects readable (status ${r.status})` + (hint ? ` — <span class="warn-text">${esc(hint)}</span>` : "");
      return;
    }
    $("#ex_candstate").textContent = `${objs.length} object(s)` + (r.labeled ? "" : " · no readable label attributes — showing guids only") + " · click to add";
    $("#ex_cands").hidden = false;
    $("#ex_cands").innerHTML = objs.map(o =>
      `<div class="cand" data-guid="${esc(o.guid)}"><span class="cand-guid">${esc(o.guid)}</span><span class="cand-label">${esc(o.label || "—")}</span></div>`).join("");
    $$("#ex_cands .cand").forEach(el => el.onclick = () => { addExecGuid(el.dataset.guid); el.classList.add("picked"); });
  } catch (e) { $("#ex_candstate").textContent = "error: " + e.message; }
}
async function runExec() {
  const hash = $("#ex_hash").value.trim(); const applyto = $("#ex_applyto").value;
  const guids = $("#ex_guids").value.split(",").map(s => s.trim()).filter(Boolean);
  $("#ex_run").disabled = true; $("#ex_state").innerHTML = `<span class="spin"></span> executing…`;
  try {
    const r = await api("/api/live/execute", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ base_url: state.base, action_hash: hash, applyto, guids: guids.length ? guids : null, ...liveCtx() }) });
    const hint = xasHint(r.body);
    $("#ex_out").hidden = false;
    $("#ex_out").textContent = `HTTP ${r.status}` + (r.retried ? "  (session was refreshed and the call retried)" : "") + `\n`
      + (hint ? `\n⚠ ${hint}\n` : "") + `\n` + JSON.stringify(r.body, null, 2);
    $("#ex_state").textContent = r.retried ? "done · re-authenticated" : "done";
  } catch (e) { $("#ex_out").hidden = false; $("#ex_out").textContent = "error: " + e.message; $("#ex_state").textContent = ""; }
  $("#ex_run").disabled = false;
}

/* ───────────────────────── re-authenticate ───────────────────────── */
// Refresh the live-session credentials for this scan's tools. Reopening a saved
// scan drops the password, and a long throttle/cooldown lapses the server session;
// this re-supplies auth and confirms a fresh session against the target.
function openReauth() {
  if (!/^https?:\/\//.test(state.base || "")) return;
  $("#ra_user").value = state.user || "";
  $("#ra_pass").value = state.pass || "";
  $("#ra_cookie").value = state.cookie || "";
  $("#ra_headers").value = state.headers
    ? Object.entries(state.headers).map(([k, v]) => `${k}: ${v}`).join("\n") : "";
  $("#ra_state").textContent = "";
  $("#reauthModal").hidden = false;
}

async function runReauth() {
  if (!/^https?:\/\//.test(state.base || "")) { $("#ra_state").textContent = "no target — open or run a scan first"; return; }
  const user = $("#ra_user").value.trim();
  const pass = $("#ra_pass").value;
  const cookie = $("#ra_cookie").value.trim();
  const headers = parseHeaders($("#ra_headers").value);
  $("#ra_run").disabled = true; $("#ra_state").innerHTML = `<span class="spin"></span> re-authenticating…`;
  try {
    const r = await api("/api/live/reauth", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ base_url: state.base, username: user || null, password: pass || null,
                             cookie: cookie || null, headers: headers || null,
                             proxy: state.proxy || null, delay: delaySec() }) });
    if (r.ok) {
      // adopt the refreshed auth for every subsequent live call (retrieve / execute / candidates)
      state.user = user; state.pass = pass; state.cookie = cookie; state.headers = headers;
      $("#ra_state").innerHTML = `<span style="color:var(--ok)">✓ ${esc(r.msg)}</span>`;
      setTimeout(() => { $("#reauthModal").hidden = true; }, 1300);
    } else {
      $("#ra_state").innerHTML = `<span style="color:var(--flag)">✗ ${esc(r.msg || "session not established")}</span>`;
    }
  } catch (e) {
    $("#ra_state").innerHTML = `<span style="color:var(--flag)">error: ${esc(e.message)}</span>`;
  } finally {
    $("#ra_run").disabled = false;
  }
}

/* ───────────────────────── access compare ───────────────────────── */
function addIdentityRow(label = "", user = "", pass = "") {
  const div = document.createElement("div");
  div.className = "identity-row";
  div.innerHTML = `
    <input class="ir-label" placeholder="Label (e.g. Standard user)" autocomplete="off">
    <input class="ir-user" placeholder="username (blank = guest)" autocomplete="off">
    <input class="ir-pass" type="password" placeholder="password" autocomplete="off">
    <input class="ir-cookie" placeholder="or session cookie (SSO)" autocomplete="off">
    <button class="btn tiny ir-remove" type="button" title="remove identity">✕</button>`;
  $("#identityRows").appendChild(div);
  div.querySelector(".ir-label").value = label;
  div.querySelector(".ir-user").value = user;
  div.querySelector(".ir-pass").value = pass;
  div.querySelector(".ir-remove").onclick = () => { div.remove(); syncRemoveButtons(); };
  syncRemoveButtons();
}
function syncRemoveButtons() {
  const rows = $$("#identityRows .identity-row");
  rows.forEach(r => r.querySelector(".ir-remove").disabled = rows.length <= 1);
}
function ensureIdentityRows() {
  if (!$("#identityRows").children.length) {
    addIdentityRow("Guest / anonymous", "", "");
    addIdentityRow("", "", "");
  }
}
function collectIdentities() {
  const raw = $$("#identityRows .identity-row").map((r, i) => {
    const username = r.querySelector(".ir-user").value.trim();
    const cookie = r.querySelector(".ir-cookie").value.trim();
    const label = r.querySelector(".ir-label").value.trim() || username || (cookie ? "cookie/header" : `Identity ${i + 1}`);
    return { label, username: username || null, password: r.querySelector(".ir-pass").value || null, cookie: cookie || null };
  });
  const seen = {};
  return raw.map(it => {
    seen[it.label] = (seen[it.label] || 0) + 1;
    return { ...it, label: seen[it.label] > 1 ? `${it.label} (${seen[it.label]})` : it.label };
  });
}

async function runCompare() {
  const base = $("#c_base").value.trim();
  if (!/^https?:\/\//.test(base)) { alert("Target must start with http:// or https://"); return; }
  const entitiesRaw = $("#cmp_entities").value.trim();
  const entities = entitiesRaw ? entitiesRaw.split(/[\s,]+/).filter(Boolean) : null;
  const identities = collectIdentities();
  if (!identities.length) { alert("Add at least one identity to compare"); return; }
  state.cmpDeep = $("#c_deep").checked; state.cmpProbe = $("#c_probe").checked;
  const body = { base_url: base, proxy: state.proxy || null, delay: delaySec(),
                 deep: state.cmpDeep, probe_create: state.cmpProbe, entities, identities };
  $("#cmpRunBtn").disabled = true; $("#cmpState").innerHTML = `<span class="spin"></span> starting…`;
  let res;
  try { res = await api("/api/compares", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }); }
  catch (e) { $("#cmpState").textContent = "error: " + e.message; $("#cmpRunBtn").disabled = false; return; }
  openCompareResult(base, identities.map(i => i.label));
  streamCompare(res.compare_id, true);
}

function streamCompare(id, live) {
  if (state.cmpEs) state.cmpEs.close();
  state.activeCompare = id;
  const es = new EventSource(`/api/compares/${id}/stream`); state.cmpEs = es;
  es.onmessage = (m) => {
    let ev; try { ev = JSON.parse(m.data); } catch { return; }
    if (ev.type === "start") {
      state.cmpIdentities = ev.identities || state.cmpIdentities;
      $("#cmp_sub").textContent = `${state.cmpBase}  ·  ${(ev.entities || []).length} entities × ${state.cmpIdentities.length} identities`;
      renderCompareTable();
    } else if (ev.type === "log") {
      appendCompareLog(ev);
    } else if (ev.type === "row") {
      state.cmpRows.push(ev.row); renderCompareTable();
    } else if (ev.type === "done") {
      es.close(); state.cmpEs = null;
      $("#cmpRunBtn").disabled = false; $("#cmpState").textContent = "";
      if (ev.rows) state.cmpRows = ev.rows;
      renderCompareTable();
      loadCompareReport(id);
      if (live) loadCompares();
    }
  };
  es.onerror = () => { es.close(); state.cmpEs = null; $("#cmpRunBtn").disabled = false; $("#cmpState").textContent = ""; };
}

function appendCompareLog(ev) {
  const c = $("#cmpConsole"); if (!c || ev.type !== "log") return;
  const div = document.createElement("div");
  const tag = ev.level || "info";
  div.className = "cl" + (tag === "dim" ? " dim" : "");
  div.innerHTML = `<span class="tag tag-${tag}">${tag.toUpperCase()}</span><span>${esc(ev.msg || "")}</span>`;
  c.appendChild(div); c.scrollTop = c.scrollHeight;
}

function openCompareResult(base, labels) {
  showView("cmpResult");
  $("#cmp_title").textContent = host(base);
  $("#cmp_sub").textContent = base + "  ·  " + labels.length + " identit" + (labels.length === 1 ? "y" : "ies");
  $("#cmp_actions").innerHTML = "";
  $("#cmpConsole").innerHTML = "";
  $("#cmpReport").innerHTML = ""; $("#cmpReport").style.display = "none";
  $("#cmpMatrix").style.display = "";
  $("#cmpViewTabs").hidden = true;
  state.cmpRows = []; state.cmpIdentities = labels; state.cmpBase = base;
  renderCompareTable();
}

// divergence signature: read access + create access (mirrors backend _cell_sig)
const cellSig = (cell) => `${(cell || {}).access}|${(cell || {}).create || ""}`;
function accessPill(cell) {
  cell = cell || {};
  const { access, count, create, attrs } = cell;
  const cr = create === "allowed" ? ` <span class="wtag yes" title="create access: allowed (non-committing probe)">+C</span>`
           : create === "denied" ? ` <span class="wtag no" title="create access: denied">−C</span>`
           : create === "err" ? ` <span class="wtag err" title="create probe errored">?C</span>` : "";
  const at = attrs ? ` <span class="atag" title="readable attributes: ${esc(attrs.join(", ") || "none")}">${attrs.length}a</span>` : "";
  if (access === "no-session") return `<td><span class="pill deny" title="session failed for this identity">no session</span></td>`;
  if (access === "denied") return `<td><span class="pill deny">denied</span>${cr}</td>`;
  if (access === "empty") return `<td><span class="pill empty">empty</span>${at}${cr}</td>`;
  if (access === "read") return `<td><span class="pill read">READ(${count})</span>${at}${cr}</td>`;
  return `<td><span class="muted">—</span></td>`;
}

function renderCompareTable() {
  const el = $("#cmpMatrix"); if (!el) return;
  const labels = state.cmpIdentities || [];
  const rows = state.cmpRows || [];
  $("#cmp_actions").innerHTML = state.activeCompare
    ? `<a class="btn tiny" href="/api/compares/${state.activeCompare}/export.xlsx" title="matrix + role report + findings">⬇ Export .xlsx</a>` : "";
  if (!labels.length) { el.innerHTML = `<div class="empty-state">Configure identities and run a compare.</div>`; return; }
  if (!rows.length) { el.innerHTML = `<div class="empty-state">Running…</div>`; return; }
  const deep = rows.some(r => labels.some(l => (r.results[l] || {}).attrs));
  const probe = rows.some(r => labels.some(l => (r.results[l] || {}).create));
  const thead = `<tr><th>Entity</th>${labels.map(l => `<th>${esc(l)}</th>`).join("")}</tr>`;
  const body = rows.map(r => {
    const sigs = labels.map(l => r.results[l]).filter(c => c && c.access !== "no-session").map(cellSig);
    const flagged = new Set(sigs).size > 1;
    const cells = labels.map(l => accessPill(r.results[l])).join("");
    return `<tr class="${flagged ? "flagged" : ""}"><td>${esc(r.entity)}${flagged ? ` <span class="pill over" title="access differs across identities">&Delta;</span>` : ""}</td>${cells}</tr>`;
  }).join("");
  const legend = [`&Delta; = access differs across identities`,
                  deep ? `<b>Na</b> = # readable attributes (hover)` : "",
                  probe ? `<b>+C/−C</b> = create access allowed/denied` : ""].filter(Boolean).join(" &nbsp;·&nbsp; ");
  el.innerHTML = `<div class="card"><h3 style="margin-bottom:10px">Access matrix <span class="sub">${legend}</span></h3>
    <div style="overflow-x:auto"><table class="tbl"><thead>${thead}</thead><tbody>${body}</tbody></table></div></div>`;
}

/* ───────────── access-compare role-difference report ───────────── */
function switchCmpView(view) {
  $$("#cmpViewTabs .tab").forEach(t => t.classList.toggle("active", t.dataset.cview === view));
  $("#cmpReport").style.display = view === "report" ? "" : "none";
  $("#cmpMatrix").style.display = view === "matrix" ? "" : "none";
}

// Fetch + render the server-computed role-difference report. Retries briefly because
// a just-finished live compare is persisted a beat after the stream's "done" event.
async function loadCompareReport(id, tries = 6) {
  for (let i = 0; i < tries; i++) {
    try {
      const rep = await api(`/api/compares/${id}/report`);
      // entities_compared>0 means the result rows are persisted (a live compare persists a
      // beat after the stream 'done'); role_profiles alone is non-empty even before that.
      if (rep.meta && rep.meta.entities_compared) { renderCompareReport(rep); switchCmpView("report"); return true; }
    } catch { /* not persisted yet — retry */ }
    await new Promise(r => setTimeout(r, 400));
  }
  renderCompareReport(null);
  return false;
}

function renderCompareReport(rep) {
  const el = $("#cmpReport"); if (!el) return;
  if (!rep || !(rep.role_profiles || []).length) {
    el.innerHTML = ""; $("#cmpViewTabs").hidden = true; $("#cmpMatrix").style.display = ""; return;
  }
  $("#cmpViewTabs").hidden = false;
  const p = rep.posture || {}, prof = rep.role_profiles || [];
  const active = prof.filter(r => !r.no_session);
  const highs = (rep.findings || []).filter(f => f.severity === "critical" || f.severity === "high").length;

  // posture banner + at-a-glance stats
  let h = `<div class="posture"><b>${esc(p.headline || "")}</b>
    <div class="rp-stats">
      <span class="rp-stat">roles <b>${active.length}</b></span>
      <span class="rp-stat">entities <b>${rep.meta.entities_compared}</b></span>
      <span class="rp-stat ${(p.guest_sensitive_data || []).length ? "warn" : (p.guest_permits_n ? "" : "ok")}">anon granted <b>${p.guest_permits_n || 0}</b></span>
      <span class="rp-stat ${p.monotonic ? "ok" : "warn"}">hierarchy <b>${p.monotonic ? "clean" : "broken"}</b></span>
      <span class="rp-stat ${highs ? "warn" : "ok"}">high findings <b>${highs}</b></span>
    </div></div>`;

  // findings (reuse the finding styling)
  const findings = rep.findings || [];
  h += card(`Authorization findings <span class="sub">${findings.length}</span>`,
    findings.length ? findings.map(f => `
      <div class="finding ${f.severity}"><div class="sv">${f.severity}</div>
      <div><div class="ft">${esc(f.title)}</div>${f.detail ? `<div class="fd">${esc(f.detail)}</div>` : ""}</div></div>`).join("")
      : `<div class="muted">No authorization findings across these identities.</div>`);

  // per-role reach profile — "Granted" = passes the read rule (read|empty); "With data" = returns rows
  h += card(`Per-role reach <span class="sub">Granted = passes the read rule; With data = returns rows</span>`,
    tbl(["#", "Role", "Granted", "With data", "Objects", "Sensitive", "Create", "Exclusive"],
    prof.map(r => [
      `<span class="rank-badge">${r.rank + 1}</span>`,
      esc(r.label) + (r.username ? "" : ` <span class="pill empty">guest</span>`) + (r.no_session ? ` <span class="pill deny">no session</span>` : ""),
      r.permitted_n, r.with_data_n, (r.total_objects || 0).toLocaleString(),
      r.sensitive_permitted.length ? `<span class="pill over" title="${esc(r.sensitive_permitted.join(', '))}">${r.sensitive_permitted.length}</span>` : "0",
      r.create.length ? `<span class="pill over">${r.create.length}</span>` : "0",
      r.exclusive.length ? `<span class="pill read" title="${esc(r.exclusive.join(', '))}">${r.exclusive.length}</span>` : "0",
    ])));

  // pairwise role differences — permission grants (authoritative), with a data-only note
  const pairs = rep.pairwise_diffs || [];
  const chips = (list, sens) => list.length
    ? list.slice(0, 60).map(e => `<span class="echip ${(sens || []).includes(e) ? "sens" : ""}">${esc(e)}</span>`).join("")
      + (list.length > 60 ? ` <span class="muted">+${list.length - 60} more</span>` : "")
    : `<span class="none">— none —</span>`;
  if (pairs.length) {
    h += card(`Pairwise role differences <span class="sub">read-rule grants · sensitive in red</span>`, pairs.map(d => {
      const dataOnly = (d.data_only_a || []).length + (d.data_only_b || []).length;
      let inner = "";
      if (d.permission_identical) {
        inner += `<div class="ph"><b>${esc(d.a)}</b> and <b>${esc(d.b)}</b> have <b>identical read permissions</b> <span class="muted">(${d.shared_permitted} entities)</span></div>`;
      } else {
        inner += `<div class="ph"><b>${esc(d.a)}</b> <span class="arrow">▸</span> granted read that <b>${esc(d.b)}</b> is denied <span class="muted">(${d.a_only.length})</span></div><div>${chips(d.a_only, d.a_only_sensitive)}</div>`;
        if (d.b_only.length) inner += `<div class="ph" style="margin-top:8px"><b>${esc(d.b)}</b> <span class="arrow">▸</span> granted read that <b>${esc(d.a)}</b> is denied <span class="muted">(${d.b_only.length})</span></div><div>${chips(d.b_only, d.b_only_sensitive)}</div>`;
      }
      if (dataOnly) inner += `<div class="muted" style="margin-top:6px;font-size:11.5px">+ ${dataOnly} entit${dataOnly === 1 ? "y" : "ies"} same permission, different data populated (see matrix)</div>`;
      return `<div class="pair">${inner}</div>`;
    }).join(""));
  }

  el.innerHTML = h;
}

async function loadCompares() {
  const cs = await api("/api/compares").catch(() => []);
  $("#compareList").innerHTML = cs.length ? cs.map(c => {
    const b = c.status === "running" ? `<span class="badge run">run</span>`
      : c.status === "error" ? `<span class="badge gray">err</span>` : `<span class="badge ok">✓</span>`;
    return `<div class="list-item" data-id="${c.id}">
      <div class="li-top"><span class="li-host">${esc(host(c.base_url))}</span>${b}</div>
      <div class="li-meta"><span>#${c.id} · ${c.identities_n} identit${c.identities_n === 1 ? "y" : "ies"}</span><span>${fmtTime(c.started).split(",")[1] || ""}</span></div>
    </div>`;
  }).join("") : `<div class="muted" style="padding:4px">No compares yet.</div>`;
  $$("#compareList .list-item").forEach(el => el.onclick = () => openCompare(+el.dataset.id, el));
}

async function openCompare(id, el) {
  $$("#compareList .list-item").forEach(e => e.classList.remove("active")); el?.classList.add("active");
  const c = await api(`/api/compares/${id}`);
  state.activeCompare = id;
  const labels = ((c.result && c.result.identities) || c.identities || []).map(i => i.label);
  openCompareResult(c.base_url, labels);
  (c.log || []).forEach(appendCompareLog);
  state.cmpRows = (c.result && c.result.rows) || [];
  if (c.status === "running") streamCompare(id, false);
  renderCompareTable();
  if (c.status !== "running") loadCompareReport(id);
}
