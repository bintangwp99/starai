const $ = (s, el = document) => el.querySelector(s);
const SEV = ["critical", "high", "medium", "low", "info"];
const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
const FIX = { critical: "7 hari", high: "30 hari", medium: "90 hari", low: "Siklus rilis berikut", info: "Opsional" };
const MOD_LABEL = { SAST: "SAST", DAST: "DAST", VA: "VA server", Pentest: "Pentest" };
const MODE_LABEL = { blackbox: "Blackbox", greybox: "Greybox", whitebox: "Whitebox", hybrid: "Hibrida (Blackbox, Greybox, Whitebox)" };
const BULAN = ["Januari","Februari","Maret","April","Mei","Juni","Juli","Agustus","September","Oktober","November","Desember"];

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const sevVar = (s) => `--c: var(--${s})`;
const api = async (path, opts) => {
  const r = await fetch(path, opts);
  if (r.status === 401) { location.href = "/login"; throw new Error("Sesi berakhir"); }
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
  return r.json();
};
const tanggal = (iso) => { const d = iso ? new Date(iso) : new Date(); return `${d.getDate()} ${BULAN[d.getMonth()]} ${d.getFullYear()}`; };
const jam = (iso) => iso ? new Date(iso).toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" }) : "";

let state = { scans: [], current: null, findings: [] };

// ---------- navigasi ----------
function show(view) {
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${view}`));
  document.querySelectorAll(".side nav button").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  if (view === "history") renderHistory();
  if (view === "report") renderReport();
  if (location.hash !== `#${view}`) history.replaceState(null, "", `#${view}`);
}
document.querySelectorAll(".side nav button").forEach((b) => b.onclick = () => show(b.dataset.view));
document.addEventListener("click", (e) => { const g = e.target.closest("[data-goto]"); if (g) { e.preventDefault(); show(g.dataset.goto); } });

// ---------- status tool ----------
async function loadTools() {
  const t = await api("/api/tools");
  $("#toolStatus").innerHTML = `<div>Mesin pindai</div>` +
    Object.entries(t.external).map(([k, v]) => `<div title="${v ? "Terpasang" : "Tidak terpasang, memakai pemeriksaan bawaan"}">${k}<span class="${v ? "on" : "off"}">${v ? "online" : "bawaan"}</span></div>`).join("") +
    `<div title="${esc(t.ai.active ? t.ai.model : t.ai.reason || "")}">Triase AI<span class="${t.ai.active ? "on" : "off"}">${t.ai.active ? esc(t.ai.provider) : "off"}</span></div>` +
    `<div>Database<span class="on">${esc(t.database)}</span></div>`;
}

// ---------- dashboard ----------
async function loadScans(selectId) {
  state.scans = await api("/api/scans");
  const done = state.scans.filter((s) => s.status === "done");
  const projects = [...new Set(done.map((s) => s.project))];
  const sel = $("#projectSelect");
  const prev = sel.value;
  sel.innerHTML = projects.map((p) => `<option>${esc(p)}</option>`).join("");
  if (selectId) sel.value = state.scans.find((s) => s.id === selectId)?.project ?? prev;
  else if (projects.includes(prev)) sel.value = prev;
  const scan = selectId ? done.find((s) => s.id === selectId) : done.find((s) => s.project === sel.value);
  await selectScan(scan);
}
$("#projectSelect").onchange = () => selectScan(state.scans.find((s) => s.status === "done" && s.project === $("#projectSelect").value));

async function selectScan(scan) {
  state.current = scan || null;
  state.findings = scan ? await api(`/api/scans/${scan.id}/findings`) : [];
  renderDashboard();
}

function renderDashboard() {
  const s = state.current;
  $("#dashEmpty").hidden = !!s; $("#dashBody").hidden = !s;
  if (!s) { $("#dashMeta").textContent = "Belum ada scan."; return; }
  const sum = s.summary, score = s.score ?? 0;
  const isToday = new Date(s.finished_at).toDateString() === new Date().toDateString();
  $("#dashMeta").textContent = `Proyek: ${s.project} · pindai terakhir ${isToday ? "hari ini" : tanggal(s.finished_at)} ${jam(s.finished_at)}`;
  const ring = $("#scoreRing");
  ring.style.setProperty("--p", score);
  ring.style.setProperty("--c", score >= 60 ? "var(--critical)" : score >= 30 ? "var(--medium)" : "var(--low)");
  $("#scoreNum").textContent = score;
  $("#riskLabel").textContent = `Risiko ${sum.risk_label.toLowerCase()}`;
  const prev = sum.previous_score;
  $("#scoreDelta").textContent = prev == null ? "Pindai pertama untuk proyek ini"
    : score === prev ? "Sama dengan pindai sebelumnya"
    : `${score > prev ? "Naik" : "Turun"} ${Math.abs(score - prev)} poin dari pindai sebelumnya`;
  const max = Math.max(1, ...Object.values(sum.by_module));
  $("#moduleBars").innerHTML = Object.entries(sum.by_module).map(([m, n]) =>
    `<div class="bar"><span>${MOD_LABEL[m]}</span><div class="track"><div class="fill" style="width:${(n / max) * 100}%"></div></div><b>${n}</b></div>`).join("");
  $("#aiFilter").innerHTML = `${sum.ai_triage ? "AI" : "Heuristik"} menyaring <b>${sum.false_positive}</b> temuan mentah sebagai false positive. Tersisa <b>${sum.verified_total}</b> temuan terverifikasi.`;
  $("#sevTiles").innerHTML = SEV.map((k) => `<div class="sev" style="${sevVar(k)}"><b>${sum.counts[k] || 0}</b><span>${SEV_LABEL[k]}</span></div>`).join("");
  $("#priorities").innerHTML = (sum.priorities || []).slice(0, 3).map((p) => `<li>${esc(p)}</li>`).join("") || "<li>Tidak ada temuan prioritas.</li>";
  renderFindings();
}

function renderFindings() {
  const mod = $("#fModule").value, sev = $("#fSev").value, fp = $("#fFp").checked;
  const rows = state.findings
    .filter((f) => (fp || f.status === "verified") && (!mod || f.module === mod) && (!sev || f.severity === sev))
    .sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity));
  $("#findingRows").innerHTML = rows.map((f) => `
    <tr class="click ${f.status === "false_positive" ? "fp" : ""}" data-id="${f.id}">
      <td><span class="badge" style="${sevVar(f.severity)}">${SEV_LABEL[f.severity]}</span></td>
      <td>${esc(f.title)}</td><td>${MOD_LABEL[f.module]}</td><td class="loc">${esc(f.location)}</td>
      <td>${f.status === "verified" ? "Terverifikasi" : "False positive"}</td></tr>`).join("") ||
    `<tr><td colspan="5" class="muted">Tidak ada temuan untuk filter ini.</td></tr>`;
}
["#fModule", "#fSev", "#fFp"].forEach((s) => $(s).onchange = renderFindings);
$("#findingRows").onclick = (e) => {
  const tr = e.target.closest("tr[data-id]"); if (!tr) return;
  const f = state.findings.find((x) => x.id == tr.dataset.id);
  $("#findingDetail").innerHTML = `
    <span class="badge" style="${sevVar(f.severity)}">${SEV_LABEL[f.severity]}</span>
    <h2>${esc(f.title)}</h2>
    <p class="muted">${MOD_LABEL[f.module]} · ${esc(f.tool)} · ${esc(f.rule_id)} ${f.cwe ? "· " + esc(f.cwe) : ""}</p>
    <p><b>Lokasi:</b> <code>${esc(f.location)}</code></p>
    ${f.evidence ? `<p><b>Bukti:</b></p><pre>${esc(f.evidence)}</pre>` : ""}
    ${f.description ? `<p>${esc(f.description)}</p>` : ""}
    ${f.ai_note ? `<p><b>Analisis triase:</b> ${esc(f.ai_note)}</p>` : ""}
    ${f.remediation ? `<p><b>Perbaikan:</b> ${esc(f.remediation)}</p>` : ""}`;
  $("#findingDlg").showModal();
};

// ---------- scan baru ----------
const form = $("#scanForm");
const syncBtn = () => $("#runBtn").disabled = !($("#consent").checked && form.consent_by.value.trim());
form.addEventListener("input", syncBtn);
form.onsubmit = async (e) => {
  e.preventDefault();
  $("#scanError").textContent = "";
  const fd = new FormData(form);
  const body = {
    project: fd.get("project"), target_url: fd.get("target_url"), repo_path: fd.get("repo_path"),
    server_host: fd.get("server_host"), modules: fd.getAll("modules"), mode: fd.get("mode"),
    consent: $("#consent").checked, consent_by: fd.get("consent_by"),
  };
  try {
    const { id } = await api("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    $("#runBtn").disabled = true;
    $("#scanHint").textContent = `Scan #${id} berjalan…`;
    pollScan(id);
  } catch (err) { $("#scanError").textContent = err.message; }
};

function pollScan(id) {
  $("#logCard").hidden = false; $("#toDash").hidden = true;
  const tick = async () => {
    const s = await api(`/api/scans/${id}`);
    $("#logBox").textContent = s.log; $("#logBox").scrollTop = 1e9;
    $("#logStatus").textContent = s.status === "running" ? "berjalan" : s.status === "done" ? "selesai" : "gagal";
    if (s.status === "running") return setTimeout(tick, 1500);
    $("#scanHint").textContent = s.status === "done" ? `Scan #${id} selesai. Skor ${s.score}/100.` : `Scan #${id} gagal, lihat log.`;
    syncBtn();
    if (s.status === "done") { $("#toDash").hidden = false; $("#toDash").onclick = () => show("dashboard"); await loadScans(id); }
  };
  tick();
}

// ---------- laporan ----------
function renderReport() {
  const s = state.current, el = $("#reportPaper");
  if (!s) { el.innerHTML = `<p class="muted">Belum ada scan selesai.</p>`; $("#pdfBtn").removeAttribute("href"); return; }
  $("#pdfBtn").href = `/api/scans/${s.id}/report.pdf`;
  const sum = s.summary;
  const verified = state.findings.filter((f) => f.status === "verified").sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity));
  const scope = [s.target_url && `aplikasi web ${s.target_url}`, s.repo_path && `repositori ${s.repo_path}`, s.server_host && `server ${s.server_host}`].filter(Boolean);
  el.innerHTML = `
    <h1>Laporan Uji Keamanan</h1>
    <p class="muted">${esc(s.project)} · ${tanggal(s.finished_at)} · Versi 1.0 · Rahasia</p>
    <h2>1. Ringkasan eksekutif</h2>
    <p>${esc(sum.executive_summary)}</p>
    <p>Skor risiko <b>${s.score}/100 (${esc(sum.risk_label)})</b>. ${sum.false_positive} dari ${sum.raw_total} temuan mentah disaring sebagai false positive.</p>
    <table><tr><th>Severity</th><th>Jumlah</th><th>Target perbaikan</th></tr>
      ${SEV.map((k) => `<tr><td>${SEV_LABEL[k]}</td><td>${sum.counts[k] || 0}</td><td>${FIX[k]}</td></tr>`).join("")}</table>
    <h2>2. Ruang lingkup & metodologi</h2>
    <p>Pendekatan: <b>${MODE_LABEL[s.mode]}</b>. Ruang lingkup: ${esc(scope.join(", "))}. Modul: ${s.modules.map((m) => MOD_LABEL[m]).join(", ")}.
       Standar: OWASP Top 10, ASVS, PTES, NIST 800-115. Triase oleh ${sum.ai_triage ? `LLM (${esc(sum.ai_engine || "AI")})` : "heuristik"}.
       Izin dikonfirmasi oleh ${esc(s.consent_by)}.</p>
    <h2>3. Rincian temuan</h2>
    ${verified.map((f, i) => `<div class="f" style="${sevVar(f.severity)}">
      <b>${i + 1}. ${esc(f.title)}</b> <span class="badge" style="${sevVar(f.severity)}">${SEV_LABEL[f.severity]}</span><br>
      <span class="muted">${MOD_LABEL[f.module]} · <code>${esc(f.location)}</code></span>
      ${f.remediation ? `<div>Perbaikan: ${esc(f.remediation)}</div>` : ""}</div>`).join("") || "<p>Tidak ada temuan terverifikasi.</p>"}
    <h2>Roadmap remediasi</h2>
    <p><b>Quick wins (1 minggu):</b> ${esc(sum.roadmap_quick)}</p>
    <p><b>Menengah (1 bulan):</b> ${esc(sum.roadmap_medium)}</p>
    <p><b>Panjang (kuartal):</b> ${esc(sum.roadmap_long)}</p>`;
}

// ---------- riwayat ----------
async function renderHistory() {
  state.scans = await api("/api/scans");
  $("#historyRows").innerHTML = state.scans.map((s) => `<tr>
    <td>${s.id}</td><td>${esc(s.project)}</td><td>${s.modules.map((m) => MOD_LABEL[m]).join(", ")}</td>
    <td>${tanggal(s.started_at)} ${jam(s.started_at)}</td><td>${s.status}</td><td>${s.score ?? "-"}</td>
    <td>${s.status === "done" ? `<button data-open="${s.id}">Buka</button> <a href="/api/scans/${s.id}/report.pdf">PDF</a>` : ""}</td></tr>`).join("")
    || `<tr><td colspan="7" class="muted">Belum ada scan.</td></tr>`;
}
$("#historyRows").onclick = async (e) => {
  const b = e.target.closest("[data-open]"); if (!b) return;
  await loadScans(Number(b.dataset.open)); show("dashboard");
};

$("#logoutBtn").onclick = async () => { await fetch("/api/logout", { method: "POST" }); location.href = "/login"; };
api("/api/me").then((m) => $("#whoami").textContent = m.username);
loadTools();
loadScans().then(() => {
  const v = location.hash.slice(1);
  if (["dashboard", "scan", "report", "history"].includes(v)) show(v);
});
