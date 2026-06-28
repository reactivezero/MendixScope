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

const state = { base: "", user: "", pass: "", result: {}, es: null, activeScan: null };

/* ───────────────────────── boot ───────────────────────── */
window.addEventListener("DOMContentLoaded", () => {
  $("#scanBtn").onclick = startScan;
  $("#newScanBtn").onclick = () => { $("#formPanel").hidden = false; $("#resultPanel").hidden = true; };
  $$(".tab").forEach(t => t.onclick = () => switchTab(t.dataset.tab));
  $("#execClose").onclick = () => $("#execModal").hidden = true;
  $("#ex_armed").onchange = (e) => $("#ex_run").disabled = !e.target.checked;
  $("#ex_run").onclick = runExec;
  health(); loadTargets(); loadScans();
  setInterval(health, 8000);
});

async function health() {
  try { await api("/api/health"); $("#healthDot").className = "dot up"; $("#healthText").textContent = "online"; }
  catch { $("#healthDot").className = "dot down"; $("#healthText").textContent = "offline"; }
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
  $$("#targetList .list-item").forEach(el => el.onclick = () => { $("#f_base").value = el.dataset.base; $("#formPanel").hidden = false; $("#resultPanel").hidden = true; });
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
  state.result = {};
  const body = {
    base_url: base, username: state.user || null, password: state.pass || null,
    rows: +$("#f_rows").value || 5,
    extract: $("#f_extract").checked, services: $("#f_services").checked, debugger: $("#f_debugger").checked,
    extra_services: $("#f_xsvc").value.trim() || null, extra_entities: $("#f_xent").value.trim() || null,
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
  $("#formPanel").hidden = true; $("#resultPanel").hidden = false;
  $("#r_title").textContent = host(base);
  $("#r_sub").textContent = base + "  ·  auth=" + auth;
  switchTab("console");
  ["findings","services","entities","microflows","deeplinks","handlers"].forEach(t => $("#" + t).innerHTML = "");
  $("#raw").textContent = ""; renderChips();
}

async function openScan(id, el) {
  $$("#scanList .list-item").forEach(e => e.classList.remove("active")); el?.classList.add("active");
  const scan = await api(`/api/scans/${id}`);
  state.base = scan.base_url; state.user = scan.auth === "none" ? "" : scan.auth; state.pass = "";
  state.result = scan.result || {};
  openResult(scan.base_url, scan.auth);
  $("#console").innerHTML = "";
  (scan.log || []).forEach(appendLog);
  if (scan.status === "running") { streamScan(id, false); }
  renderAll();
}

function switchTab(name) {
  $$(".tab").forEach(t => t.classList.toggle("active", t.dataset.tab === name));
  $$(".tabpane").forEach(p => p.classList.toggle("active", p.dataset.pane === name));
}

function renderAll() {
  renderChips(); renderFindings(); renderServices(); renderEntities();
  renderMicroflows(); renderDeeplinks(); renderDebugger(); renderHandlers();
  $("#raw").textContent = JSON.stringify(state.result, null, 2);
  setCnt();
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
  })));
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
        <span>${g.hashes.map(hsh => hashChip(hsh, g.params.length ? "selection" : "none")).join("")}</span></div>`).join("");
    if (d.associations?.length) inner += `<div style="margin-top:12px"><b class="muted">Associations:</b><br>${d.associations.map(a => `<span class="hash">${esc(a)}</span>`).join("")}</div>`;
    h += card(`${label} perspective <span class="sub">${d.total} group(s) · ${d.parameterless?.length || 0} parameterless</span>`, inner);
  }
  el.innerHTML = h || `<div class="empty-state">No client-invocable microflows captured.</div>`;
  $$("#microflows .hash[data-hash]").forEach(c => c.onclick = () => openExec(c.dataset.hash, c.dataset.applyto));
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
      body: JSON.stringify({ base_url: state.base, words, include_builtin, concurrency }),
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

/* ───────────────────────── widgets ───────────────────────── */
function card(title, inner) { return `<div class="card"><h3>${title}</h3>${inner}</div>`; }
function tbl(cols, rows) {
  return `<table class="tbl"><thead><tr>${cols.map(c => `<th>${esc(c)}</th>`).join("")}</tr></thead>
    <tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
}
function codeCell(c) { const cl = c === 404 || c === 0 ? "dim" : c >= 500 ? "warn" : c === 200 ? "ok" : "info"; return `<span class="tag-${cl}">${c}</span>`; }
function hashChip(h, applyto) { return `<span class="hash" data-hash="${esc(h)}" data-applyto="${applyto}"><span class="ic">⚡</span>${esc(h)}</span>`; }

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
      body: JSON.stringify({ base_url: state.base, xpath, amount, username: state.user || null, password: state.pass || null }) });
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
function openExec(hash, applyto) {
  $("#ex_hash").value = hash; $("#ex_applyto").value = applyto || "none"; $("#ex_guids").value = "";
  $("#ex_armed").checked = false; $("#ex_run").disabled = true; $("#ex_out").hidden = true; $("#ex_out").textContent = "";
  $("#ex_state").textContent = ""; $("#execModal").hidden = false;
}
async function runExec() {
  const hash = $("#ex_hash").value.trim(); const applyto = $("#ex_applyto").value;
  const guids = $("#ex_guids").value.split(",").map(s => s.trim()).filter(Boolean);
  $("#ex_run").disabled = true; $("#ex_state").innerHTML = `<span class="spin"></span> executing…`;
  try {
    const r = await api("/api/live/execute", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ base_url: state.base, action_hash: hash, applyto, guids: guids.length ? guids : null,
        username: state.user || null, password: state.pass || null }) });
    const hint = xasHint(r.body);
    $("#ex_out").hidden = false;
    $("#ex_out").textContent = `HTTP ${r.status}\n` + (hint ? `\n⚠ ${hint}\n` : "") + `\n` + JSON.stringify(r.body, null, 2);
    $("#ex_state").textContent = "done";
  } catch (e) { $("#ex_out").hidden = false; $("#ex_out").textContent = "error: " + e.message; $("#ex_state").textContent = ""; }
  $("#ex_run").disabled = false;
}
