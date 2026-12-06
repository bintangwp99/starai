const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const SEV = ["critical", "high", "medium", "low", "info"];
const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
const FIX = { critical: "7 hari", high: "30 hari", medium: "90 hari", low: "Siklus rilis berikut", info: "Opsional" };
const MODS = ["SAST", "DAST", "VA", "Pentest"];
const MOD_LABEL = { SAST: "SAST", DAST: "DAST", VA: "VA", Pentest: "Pentest" };
const MODE_LABEL = { blackbox: "Blackbox", greybox: "Greybox", whitebox: "Whitebox", hybrid: "Hibrida" };
const BULAN = ["Januari","Februari","Maret","April","Mei","Juni","Juli","Agustus","September","Oktober","November","Desember"];

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const sevVar = (s) => `--c: var(--${s})`;
const api = async (path, opts) => {
  const r = await fetch(path, opts);
  if (r.status === 401) { location.href = "/login"; throw new Error("Sesi berakhir"); }
  if (!r.ok) {
    const d = await r.json().catch(() => ({}));
    throw new Error(typeof d.detail === "string" ? d.detail : Array.isArray(d.detail) ? d.detail.map((x) => x.msg).join("; ") : r.statusText);
  }
  return r.json();
};
const post = (path, body, method = "POST") => api(path, { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
const tanggal = (iso) => { const d = iso ? new Date(iso) : new Date(); return `${d.getDate()} ${BULAN[d.getMonth()]} ${d.getFullYear()}`; };
const jam = (iso) => iso ? new Date(iso).toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" }) : "";
const kapan = (iso) => !iso ? "-" : new Date(iso).toDateString() === new Date().toDateString() ? `hari ini ${jam(iso)}` : `${tanggal(iso)} ${jam(iso)}`;
const enc = encodeURIComponent;

let state = { projects: [], project: localStorage.getItem("starai.project") || "", overview: null, scan: null, scanFindings: [], tools: null, me: null };

// =============== navigasi ===============
const VIEWS = ["dashboard", "projects", "sast", "dast", "va", "pentest", "report", "history", "system", "account", "users", "scan"];
function show(view, arg) {
  if (!VIEWS.includes(view)) view = "dashboard";
  $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${view}`));
  $$(".side nav button").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  const hash = arg ? `#${view}/${arg}` : `#${view}`;
  if (location.hash !== hash) history.replaceState(null, "", hash);
  if (view === "dashboard") loadOverview();
  if (view === "history") renderHistory();
  if (view === "report") renderReport();
  if (view === "system") renderSystem();
  if (view === "projects") renderProjects();
  if (view === "account") renderAccount();
  if (view === "users") renderUsers();
  if (view === "scan") openScan(Number(arg));
  const mod = MODS.find((m) => m.toLowerCase() === view);
  if (mod) renderModuleHistory(mod);
  window.scrollTo(0, 0);
}
$$(".side nav button").forEach((b) => b.onclick = () => show(b.dataset.view));
document.addEventListener("click", (e) => {
  const g = e.target.closest("[data-goto]");
  if (g) { e.preventDefault(); const [v, a] = g.dataset.goto.split("/"); show(v, a); }
});
window.addEventListener("hashchange", () => { const [v, a] = location.hash.slice(1).split("/"); show(v, a); });

// =============== status tool ===============
async function loadTools() {
  state.tools = await api("/api/tools");
}

// =============== proyek ===============
async function loadProjects() {
  state.projects = await api("/api/projects");
  $("#projectList").innerHTML = state.projects.map((p) => `<option value="${esc(p.project)}">`).join("");
  for (const sel of [$("#projectSelect"), $("#reportProject")]) {
    sel.innerHTML = state.projects.map((p) => `<option>${esc(p.project)}</option>`).join("");
    if (state.projects.some((p) => p.project === state.project)) sel.value = state.project;
  }
  if (!state.projects.some((p) => p.project === state.project)) state.project = state.projects[0]?.project || "";
  fillProjectSelects();
}
function setProject(p) {
  state.project = p; localStorage.setItem("starai.project", p);
  $("#projectSelect").value = p; $("#reportProject").value = p;
  $$("[data-projsel]").forEach((sel) => { if (sel.value !== p) { sel.value = p; prefill(sel.form, true); } });
}
// isi target form modul dari data proyek (tidak menimpa isian yang sudah diketik, kecuali saat proyek diganti)
function prefill(form, force = false) {
  const pr = state.projects.find((x) => x.project === form.project.value);
  if (!pr) return;
  for (const k of ["target_url", "repo_path", "server_host", "branch"]) {
    const el = form.elements[k];
    if (el && (force || !el.value.trim() || el.dataset.auto === "1")) { el.value = pr[k] || ""; el.dataset.auto = "1"; }
  }
}
function fillProjectSelects() {
  const opts = state.projects.length
    ? state.projects.map((p) => `<option value="${esc(p.project)}">${esc(p.project)}</option>`).join("")
    : `<option value="">(belum ada proyek, tambah dulu)</option>`;
  $$("[data-projsel]").forEach((sel) => { sel.innerHTML = opts; sel.value = state.project; prefill(sel.form, true); });
}
$("#projectSelect").onchange = (e) => { setProject(e.target.value); loadOverview(); };
$("#reportProject").onchange = (e) => { setProject(e.target.value); renderReport(); };

// =============== dashboard (gabungan per proyek) ===============
async function loadOverview() {
  if (!state.project) { $("#dashEmpty").hidden = false; $("#dashBody").hidden = true; return; }
  try { state.overview = await api(`/api/overview?project=${enc(state.project)}`); }
  catch { state.overview = null; }
  renderDashboard();
}

function ringInto(id, score, prev) {
  const ring = $(`#${id}`);
  ring.style.setProperty("--p", score);
  ring.style.setProperty("--c", score >= 60 ? "var(--critical)" : score >= 30 ? "var(--medium)" : "var(--low)");
  ring.querySelector("span").textContent = score;
  return prev == null ? "Pindai pertama untuk proyek ini" : score === prev ? "Sama dengan pindai sebelumnya"
    : `${score > prev ? "▲ Naik" : "▼ Turun"} ${Math.abs(score - prev)} poin dari pindai sebelumnya (${prev})`;
}

function aiBox(info) {
  const errs = (info.ai_errors || []).filter(Boolean);
  let html = `<p class="ai-line">${info.ai_triage ? `AI <b class="eng">${esc(info.ai_engine)}</b>` : "<span class=\"warn\">Heuristik</span> (AI tidak dipakai)"} menyaring <b>${info.false_positive}</b> temuan mentah sebagai false positive. Tersisa <b>${info.verified_total}</b> temuan terverifikasi.</p>`;
  if (errs.length) html += `<div class="ai-err"><b>Kenapa AI tidak dipakai:</b><br>${errs.map(esc).join("<br>")}<br><a href="#system" data-goto="system">Diagnosis di Sistem &amp; AI →</a></div>`;
  return html;
}

function renderDashboard() {
  const o = state.overview;
  $("#dashEmpty").hidden = !!o; $("#dashBody").hidden = !o;
  if (!o) { $("#dashMeta").textContent = state.project ? `Proyek ${state.project}: belum ada scan selesai.` : "Belum ada scan."; return; }
  $("#dashMeta").textContent = `Proyek: ${o.project} · pindai terakhir ${kapan(o.last_at)} · gabungan ${Object.keys(o.modules).length} modul`;
  $("#scoreDelta").textContent = ringInto("scoreRing", o.score, o.previous_score);
  $("#riskLabel").textContent = `Risiko ${o.risk_label.toLowerCase()}`;
  const max = Math.max(1, ...Object.values(o.by_module));
  $("#moduleBars").innerHTML = MODS.map((m) =>
    `<div class="bar clickable" data-goto="${m.toLowerCase()}"><span>${MOD_LABEL[m]}</span><div class="track"><div class="fill" style="width:${(o.by_module[m] / max) * 100}%"></div></div><b>${o.modules[m] ? o.by_module[m] : "–"}</b></div>`).join("");
  $("#aiFilter").innerHTML = aiBox(o);
  $("#sevTiles").innerHTML = SEV.map((k) => `<div class="sev" style="${sevVar(k)}"><b>${o.counts[k] || 0}</b><span>${SEV_LABEL[k]}</span></div>`).join("");
  $("#priorities").innerHTML = (o.priorities || []).slice(0, 3).map((p) => `<li>${esc(p)}</li>`).join("") || "<li>Tidak ada temuan prioritas.</li>";
  $("#moduleStatus").innerHTML = MODS.map((m) => {
    const s = o.modules[m];
    return `<div class="ms ${s ? "" : "none"}"><b>${MOD_LABEL[m]}</b><span>${s ? `scan #${s.scan_id} · ${kapan(s.finished_at)}` : "belum pernah dijalankan"}</span>
      <span class="ms-act">${s ? `<a href="#scan/${s.scan_id}" data-goto="scan/${s.scan_id}">detail</a>` : ""}<a href="#${m.toLowerCase()}" data-goto="${m.toLowerCase()}">${s ? "scan ulang" : "jalankan"}</a></span></div>`;
  }).join("");
  renderFindings("dash", o.findings);
}

// =============== tabel temuan + dialog ===============
const tables = {};
function filtersHtml() {
  return `<select data-f="module"><option value="">Semua modul</option>${MODS.map((m) => `<option value="${m}">${MOD_LABEL[m]}</option>`).join("")}</select>
    <select data-f="sev"><option value="">Semua severity</option>${SEV.map((s) => `<option value="${s}">${SEV_LABEL[s]}</option>`).join("")}</select>
    <input data-f="q" placeholder="cari judul / lokasi" size="16">
    <label class="chk"><input type="checkbox" data-f="fp"> false positive</label>`;
}
$$("[data-filter]").forEach((el) => { el.innerHTML = filtersHtml(); el.oninput = () => renderFindings(el.dataset.filter); });

function renderFindings(key, list) {
  if (list) tables[key] = list;
  const all = tables[key] || [];
  const box = $(`[data-filter="${key}"]`);
  const mod = $("[data-f=module]", box).value, sev = $("[data-f=sev]", box).value, fp = $("[data-f=fp]", box).checked, q = $("[data-f=q]", box).value.toLowerCase();
  const rows = all
    .filter((f) => (fp || f.status === "verified") && (!mod || f.module === mod) && (!sev || f.severity === sev)
      && (!q || (f.title + " " + f.location).toLowerCase().includes(q)))
    .sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || (parseFloat(b.cvss) || 0) - (parseFloat(a.cvss) || 0));
  $(`[data-rows="${key}"]`).innerHTML = rows.map((f) => `
    <tr class="click ${f.status === "false_positive" ? "fp" : ""}" data-id="${f.id}">
      <td><span class="badge" style="${sevVar(f.severity)}">${SEV_LABEL[f.severity]}</span>${f.cvss && f.cvss !== "0.0" ? `<div class="cvss">CVSS ${esc(f.cvss)}</div>` : ""}</td>
      <td>${esc(f.title)}${f.owasp ? `<div class="sub">${esc(f.owasp)}</div>` : ""}</td><td>${MOD_LABEL[f.module]}</td>
      <td class="loc">${esc(f.location)}${f.param ? `<div class="sub">param: ${esc(f.param)}</div>` : ""}</td>
      <td>${f.status === "verified" ? "Terverifikasi" : "False positive"}</td></tr>`).join("") ||
    `<tr><td colspan="5" class="muted">Tidak ada temuan untuk filter ini.</td></tr>`;
}
document.addEventListener("click", (e) => {
  const tr = e.target.closest("tr[data-id]"); if (!tr) return;
  const key = tr.closest("tbody").dataset.rows;
  openFinding((tables[key] || []).find((x) => x.id == tr.dataset.id), key);
});

const block = (label, body, cls = "") => body ? `<div class="fblock ${cls}"><h4>${label}</h4>${body}</div>` : "";
function openFinding(f, key) {
  if (!f) return;
  const refs = (f.references || "").split("\n").filter(Boolean);
  $("#findingDetail").innerHTML = `
    <span class="badge" style="${sevVar(f.severity)}">${SEV_LABEL[f.severity]}</span> ${f.status === "false_positive" ? '<span class="pill gray">false positive</span>' : ""}
    <h2>${esc(f.title)}</h2>
    <table class="kv">
      <tr><th>Lokasi</th><td><code>${esc(f.location)}</code></td></tr>
      ${f.param ? `<tr><th>Parameter</th><td><code>${esc(f.param)}</code></td></tr>` : ""}
      <tr><th>CVSS v3.1</th><td>${esc(f.cvss || "-")}</td></tr>
      <tr><th>OWASP</th><td>${esc(f.owasp || "-")}</td></tr>
      <tr><th>CWE</th><td>${esc(f.cwe || "-")}</td></tr>
      <tr><th>Modul / alat</th><td>${MOD_LABEL[f.module]} · ${esc(f.tool)} · <span class="muted">${esc(f.rule_id)}</span></td></tr>
      <tr><th>Target perbaikan</th><td>${FIX[f.severity]}</td></tr>
    </table>
    ${block("Deskripsi", f.description && f.description !== f.title ? `<p>${esc(f.description)}</p>` : "")}
    ${block("Dampak", f.impact ? `<p>${esc(f.impact)}</p>` : "")}
    ${block("Bukti", f.evidence ? `<pre>${esc(f.evidence)}</pre>` : "")}
    ${block("Langkah reproduksi", f.steps ? `<pre>${esc(f.steps)}</pre>` : "")}
    ${block("Rekomendasi perbaikan", f.remediation ? `<p>${esc(f.remediation)}</p>` : "", "fix")}
    ${block("Analisis triase", f.ai_note ? `<p>${esc(f.ai_note)}</p>` : "")}
    ${block("Referensi", refs.length ? `<ul class="refs">${refs.map((r) => `<li><a href="${esc(r)}" target="_blank" rel="noopener noreferrer">${esc(r)}</a></li>`).join("")}</ul>` : "")}`;
  $("#fpActions").innerHTML = f.status === "verified"
    ? `<button type="button" data-mark="false_positive">Tandai false positive</button>`
    : `<button type="button" data-mark="verified">Tandai valid (true positive)</button>`;
  $("#fpActions button").onclick = async (e) => {
    const status = e.target.dataset.mark;
    const note = status === "false_positive" ? prompt("Alasan false positive (opsional):") ?? "" : "";
    await post(`/api/findings/${f.id}`, { status, note }, "PATCH");
    $("#findingDlg").close();
    if (key === "dash") loadOverview(); else openScan(state.scan.id);
  };
  $("#findingDlg").showModal();
}

// =============== halaman modul ===============
const AUTH_HELP = "Kredensial hanya dipakai selama scan berjalan dan tidak disimpan di database maupun log.";
const MODULE_UI = {
  SAST: {
    title: "SAST", sub: "Analisis kode sumber + secret + dependensi",
    desc: "Membaca kode tanpa menjalankan aplikasi: injeksi, kripto lemah, secret yang bocor (Gitleaks), dependensi dengan CVE dan miskonfigurasi (Trivy), aturan OWASP (Semgrep).",
    fields: `<label>Repositori: URL git (https) atau folder di server<input name="repo_path" required placeholder="https://github.com/user/repo"></label>
      <div class="cols2"><label>Cabang (opsional)<input name="branch" placeholder="main"></label>
      <label>Token Git untuk repo privat (opsional)<input name="git_token" type="password" autocomplete="off" placeholder="ghp_… / glpat-…"></label></div>
      <p class="hint">GitHub: buat fine-grained token dengan izin <i>Contents: Read-only</i> untuk repo ini. ${AUTH_HELP}</p>`,
  },
  DAST: {
    title: "DAST", sub: "Pengujian aplikasi berjalan",
    desc: "Menjelajahi aplikasi (crawler + endpoint dari JavaScript) lalu memeriksa header keamanan, cookie, CORS, HTTPS/HSTS, berkas sensitif (.env, .git, backup), listing direktori, kebocoran error, source map, CSRF, dan template Nuclei.",
    fields: `<label>URL aplikasi<input name="target_url" required placeholder="https://app.contoh.id"></label>
      ${depthField("Kedalaman crawl", ["cepat|Cepat (±20 halaman)", "standar|Standar (±60 halaman)", "menyeluruh|Menyeluruh (±150 halaman)"])}
      ${authBlock()}`,
  },
  VA: {
    title: "VA", sub: "Vulnerability assessment aplikasi & server",
    desc: "Server: pemetaan port & versi layanan (Nmap), pencocokan CVE (NSE vulners), TLS, algoritma SSH, layanan tanpa autentikasi, plus audit terautentikasi via SSH (OS EOL, patch tertunda, sshd, firewall). Aplikasi: sertifikat & protokol TLS, versi web server/bahasa, library JavaScript usang, template Nuclei CVE/EOL/KEV.",
    fields: `<div class="cols2"><label>Host / IP server<input name="server_host" placeholder="139.190.110.62 (kosong = diambil dari URL)"></label>
      <label>URL aplikasi (VA aplikasi, opsional)<input name="target_url" placeholder="https://app.contoh.id"></label></div>
      ${depthField("Cakupan port", ["cepat|Cepat (100 port teratas)", "standar|Standar (1000 port)", "menyeluruh|Menyeluruh (65535 port, lama)"])}
      <details class="authbox"><summary>Audit server terautentikasi (SSH, opsional)</summary>
        <p class="hint">Hanya menjalankan perintah baca (os-release, daftar update, sshd_config, ss, status firewall). Pakai akun non-root. ${AUTH_HELP}</p>
        <div class="cols3"><label>Username SSH<input name="ssh_username" autocomplete="off" placeholder="auditor"></label>
        <label>Port<input name="ssh_port" type="number" value="22" min="1" max="65535"></label>
        <label>Password<input name="ssh_password" type="password" autocomplete="off"></label></div>
        <label>Private key (opsional, menggantikan password)<textarea name="ssh_key" rows="3" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea></label>
        <label>Passphrase key (opsional)<input name="ssh_passphrase" type="password" autocomplete="off"></label>
      </details>`,
  },
  Pentest: {
    title: "Pentest", sub: "Penetration testing terpandu (PTES / OWASP WSTG)",
    desc: "Uji aktif pada setiap parameter, form, dan endpoint API: SQL injection (error/boolean/time), XSS, SSTI, path traversal, command injection, open redirect, CRLF, kontrol akses tanpa login, API tanpa autentikasi, GraphQL, JWT, dan perlindungan brute force. Payload non-destruktif.",
    fields: `<label>URL aplikasi<input name="target_url" required placeholder="https://app.contoh.id"></label>
      <div class="cols2">${depthField("Kedalaman crawl", ["cepat|Cepat", "standar|Standar", "menyeluruh|Menyeluruh"])}
      <div><span class="flabel">Level pengujian</span><div class="checks">
        <label class="chk"><input type="radio" name="pentest_level" value="aman" checked> Aman (parameter URL)</label>
        <label class="chk"><input type="radio" name="pentest_level" value="standar"> Standar (+form POST, time-based, cmd injection, brute force, IDOR enumerasi)</label></div></div></div>
      <p class="hint warnline">Level standar mengirim form (bisa membuat data uji, mis. pesan kontak) dan 8 percobaan login gagal dengan username acak. Jalankan di staging bila memungkinkan.</p>
      <div><span class="flabel">Mode</span><div class="checks">${Object.entries(MODE_LABEL).map(([k, v]) => `<label class="chk"><input type="radio" name="mode" value="${k}" ${k === "greybox" ? "checked" : ""}> ${v}</label>`).join("")}</div></div>
      ${authBlock()}
      ${authBlock("2")}`,
  },
};
function depthField(label, opts) {
  return `<label>${label}<select name="depth">${opts.map((o) => { const [v, t] = o.split("|"); return `<option value="${v}" ${v === "standar" ? "selected" : ""}>${t}</option>`; }).join("")}</select></label>`;
}
function authBlock(n = "") {
  const idor = n === "2";
  return `<details class="authbox"${idor ? "" : ""}><summary>${idor ? "Akun kedua (opsional, untuk uji IDOR antar-akun)" : "Kredensial aplikasi (opsional, untuk menguji halaman di balik login)"}</summary>
    <p class="hint">${idor ? "Isi akun uji KEDUA yang berbeda. StarAI mencoba membaca objek milik akun utama memakai sesi akun ini; bila berhasil = IDOR/BOLA. " + AUTH_HELP : AUTH_HELP + " Gunakan akun uji khusus, bukan akun admin produksi."}</p>
    <label>Jenis autentikasi<select name="auth${n}_kind">
      <option value="none">Tanpa login</option><option value="auto">Otomatis — coba semua cara (rekomendasi)</option>
      <option value="form">Form login (HTML)</option><option value="json">Login API (JSON, SPA)</option>
      <option value="cookie">Cookie sesi</option><option value="bearer">Bearer token / JWT</option><option value="header">Header kustom</option>
      <option value="basic">HTTP Basic</option></select></label>
    <p class="hint" data-auth${n}="auto">Cukup isi URL login + username + password. StarAI mencoba login API JSON lalu form HTML otomatis. <b>MFA/OTP tidak bisa dilewati otomatis</b> — untuk aplikasi ber-MFA, login manual di browser lalu pakai "Cookie sesi" / "Bearer token" di bawah.</p>
    <div data-auth${n}="form json auto"><label>URL login<input name="login${n}_url" placeholder="https://app.contoh.id/login atau /api/auth/login"></label></div>
    <div class="cols2" data-auth${n}="form json basic auto"><label>Username / email<input name="auth${n}_user" autocomplete="off"></label>
      <label>Password<input name="auth${n}_pass" type="password" autocomplete="off"></label></div>
    <div class="cols2" data-auth${n}="form json auto"><label>Nama field username (opsional)<input name="user${n}_field" placeholder="otomatis / email"></label>
      <label>Nama field password (opsional)<input name="pass${n}_field" placeholder="otomatis / password"></label></div>
    <div data-auth${n}="header"><label>Nama header<input name="header${n}_name" placeholder="X-API-Key"></label></div>
    <div data-auth${n}="cookie bearer header"><label data-auth-label${n}>Nilai<textarea name="auth${n}_value" rows="2" placeholder=""></textarea></label></div>
    <p class="hint" data-auth${n}="cookie bearer">Cara termudah untuk aplikasi ber-MFA: login manual, buka DevTools → Application/Network, salin cookie sesi atau token ke sini.</p>
    <p class="hint" data-auth${n}="json">Token dari respons login (field token/access_token/jwt) otomatis dipakai sebagai Bearer.</p>
  </details>`;
}

function buildModuleViews() {
  for (const sec of $$(".module-view")) {
    const m = sec.dataset.module, ui = MODULE_UI[m];
    sec.innerHTML = `
      <header class="top"><div><h1>${ui.title}</h1><p class="muted">${ui.sub}</p></div><span class="modtag">${m === "VA" ? "aplikasi + server" : m === "SAST" ? "whitebox" : "blackbox / greybox"}</span></header>
      <p class="lead">${ui.desc}</p>
      <form class="card form scanform" data-module="${m}" autocomplete="off">
        <h3>1. Target</h3>
        <div class="projpick"><label>Proyek<select name="project" required data-projsel></select></label>
          <a href="#projects" data-goto="projects" class="small">+ tambah / kelola proyek</a></div>
        ${ui.fields}
        <h3>2. Izin pengujian</h3>
        <label>Nama penanggung jawab<input name="consent_by" placeholder="Nama lengkap"></label>
        <label class="chk consent"><input type="checkbox" name="consent"> Saya pemilik aset ini atau memegang izin tertulis untuk mengujinya.</label>
        <div class="row-between"><p class="muted" data-hint>Centang izin lalu jalankan.</p><button type="submit" class="primary" disabled>Jalankan ${ui.title}</button></div>
        <p class="error" data-err></p>
      </form>
      <div class="card" data-logcard hidden><div class="row-between"><h3>Log scan <span class="pill" data-status></span></h3><button data-open hidden>Lihat hasil</button></div><pre class="term" data-log></pre></div>
      <div class="card"><h3>Riwayat ${ui.title}</h3><table class="tbl"><thead><tr><th>#</th><th>Proyek</th><th>Target</th><th>Mulai</th><th>Status</th><th>Temuan</th><th></th></tr></thead><tbody data-hist></tbody></table></div>`;
    const form = $("form", sec);
    const syncAuth = (n) => {
      const kind = form[`auth${n}_kind`]?.value;
      if (!kind) return;
      $$(`[data-auth${n}]`, form).forEach((el) => el.hidden = !el.dataset[n ? "auth2" : "auth"].split(" ").includes(kind));
      const lbl = $(`[data-auth-label${n}]`, form);
      if (lbl) lbl.firstChild.textContent = { cookie: "Cookie (nama=nilai; nama2=nilai2)", bearer: "Token", header: "Nilai header" }[kind] || "Nilai";
    };
    const sync = () => {
      $("button[type=submit]", form).disabled = !(form.consent.checked && form.consent_by.value.trim());
      syncAuth(""); syncAuth("2");
    };
    form.addEventListener("input", sync); form.addEventListener("change", sync); sync();
    form.project.onchange = () => { setProject(form.project.value); prefill(form); };
    form.consent_by.value = localStorage.getItem("starai.consent_by") || "";
    form.onsubmit = (e) => { e.preventDefault(); submitScan(m, form, sec); };
    sync();
  }
}

async function submitScan(m, form, sec) {
  const fd = new FormData(form), g = (k) => (fd.get(k) || "").toString().trim();
  $("[data-err]", sec).textContent = "";
  const body = {
    project: g("project"), modules: [m], consent: form.consent.checked, consent_by: g("consent_by"),
    target_url: g("target_url"), repo_path: g("repo_path"), server_host: g("server_host"),
    mode: g("mode") || (m === "SAST" ? "whitebox" : "blackbox"), depth: g("depth") || "standar",
    pentest_level: g("pentest_level") || "aman", branch: g("branch"), git_token: g("git_token"),
  };
  const readAuth = (n) => {
    const kind = g(`auth${n}_kind`);
    if (!kind || kind === "none") return null;
    const a = { kind, value: g(`auth${n}_value`), header_name: g(`header${n}_name`), username: g(`auth${n}_user`),
      password: fd.get(`auth${n}_pass`) || "", login_url: g(`login${n}_url`), user_field: g(`user${n}_field`), pass_field: g(`pass${n}_field`) };
    if (a.login_url.startsWith("/") && body.target_url) a.login_url = new URL(a.login_url, body.target_url).href;
    return a;
  };
  const a1 = readAuth("");
  if (a1) body.web_auth = a1;
  const a2 = readAuth("2");
  if (a2) body.web_auth2 = a2;
  if (g("ssh_username")) body.ssh = { username: g("ssh_username"), port: Number(g("ssh_port") || 22), password: fd.get("ssh_password") || "", private_key: g("ssh_key"), passphrase: fd.get("ssh_passphrase") || "" };
  try {
    const { id } = await post("/api/scans", body);
    localStorage.setItem("starai.consent_by", body.consent_by);
    setProject(body.project);
    ["git_token", "auth_pass", "auth_value", "ssh_password", "ssh_key", "ssh_passphrase"].forEach((k) => { if (form[k]) form[k].value = ""; });
    form.consent.checked = false; form.dispatchEvent(new Event("input"));
    $("[data-hint]", sec).textContent = `Scan #${id} berjalan…`;
    pollScan(id, sec, m);
  } catch (err) { $("[data-err]", sec).textContent = err.message; }
}

function pollScan(id, sec, m) {
  const card = $("[data-logcard]", sec); card.hidden = false; $("[data-open]", sec).hidden = true;
  const tick = async () => {
    const s = await api(`/api/scans/${id}`);
    const box = $("[data-log]", sec); box.textContent = s.log; box.scrollTop = 1e9;
    $("[data-status]", sec).textContent = s.status === "running" ? "berjalan" : s.status === "done" ? "selesai" : "gagal";
    if (s.status === "running") return setTimeout(tick, 2000);
    $("[data-hint]", sec).textContent = s.status === "done" ? `Scan #${id} selesai: ${s.summary.verified_total} temuan terverifikasi.` : `Scan #${id} gagal, lihat log.`;
    const b = $("[data-open]", sec); b.hidden = s.status !== "done"; b.onclick = () => show("scan", id);
    await loadProjects(); renderModuleHistory(m);
  };
  tick();
}

async function renderModuleHistory(m) {
  const sec = $(`.module-view[data-module="${m}"]`);
  const form = $("form", sec);
  if (state.project && !form.project.value) form.project.value = state.project;
  const scans = await api(`/api/scans?module=${enc(m)}`);
  $("[data-hist]", sec).innerHTML = scans.slice(0, 30).map((s) => `<tr>
    <td>${s.id}</td><td>${esc(s.project)}</td><td class="loc">${esc(m === "SAST" ? s.repo_path : m === "VA" ? [s.server_host, s.target_url].filter(Boolean).join(" · ") : s.target_url)}</td>
    <td>${kapan(s.started_at)}</td><td>${statusPill(s.status)}</td><td>${s.status === "done" ? s.summary.verified_total ?? "-" : "-"}</td>
    <td class="acts">${s.status !== "failed" ? `<a href="#scan/${s.id}" data-goto="scan/${s.id}">buka</a>` : ""} ${s.status === "done" ? `<a href="/api/scans/${s.id}/report.pdf">pdf</a>` : ""}</td></tr>`).join("")
    || `<tr><td colspan="7" class="muted">Belum ada scan ${MOD_LABEL[m]}.</td></tr>`;
  const running = scans.find((s) => s.status === "running");
  if (running && $("[data-logcard]", sec).hidden) pollScan(running.id, sec, m);
}
const statusPill = (st) => `<span class="pill ${st === "done" ? "" : st === "running" ? "blink" : "red"}">${st === "done" ? "selesai" : st === "running" ? "berjalan" : "gagal"}</span>`;

// =============== detail scan ===============
let scanTimer = null;
async function openScan(id) {
  clearTimeout(scanTimer);
  if (!id) return show("history");
  const s = state.scan = await api(`/api/scans/${id}`);
  $("#scanTitle").textContent = `Scan #${s.id} · ${s.modules.map((m) => MOD_LABEL[m]).join(", ")}`;
  const target = [s.target_url, s.repo_path, s.server_host].filter(Boolean).join(" · ");
  $("#scanMeta").textContent = `Proyek ${s.project} · ${target} · mulai ${kapan(s.started_at)} oleh ${s.created_by || "-"}${s.options?.auth_info ? " · " + s.options.auth_info : ""}`;
  $("#scanPdf").hidden = s.status !== "done"; $("#scanPdf").href = `/api/scans/${s.id}/report.pdf`;
  $("#scanRunning").hidden = s.status !== "running"; $("#scanDone").hidden = s.status === "running";
  $("#scanLog").textContent = s.log; $("#scanLiveLog").textContent = s.log; $("#scanLiveLog").scrollTop = 1e9;
  if (s.status === "running") { scanTimer = setTimeout(() => location.hash.startsWith(`#scan/${id}`) && openScan(id), 2000); return; }
  const sum = s.summary || {};
  if (s.status !== "done") { $("#sSummary").textContent = "Scan gagal. Lihat log di bawah."; renderFindings("scan", []); return; }
  $("#sDelta").textContent = ringInto("sScoreRing", s.score ?? 0, sum.previous_score);
  $("#sRiskLabel").textContent = `Risiko ${(sum.risk_label || "").toLowerCase()}`;
  $("#sSummary").textContent = sum.executive_summary || "";
  $("#sAi").innerHTML = aiBox(sum) + (sum.duration_total != null ? `<p class="muted">Durasi ${Math.round(sum.duration_total / 60)} menit ${sum.duration_total % 60} detik</p>` : "");
  $("#sSevTiles").innerHTML = SEV.map((k) => `<div class="sev" style="${sevVar(k)}"><b>${sum.counts?.[k] || 0}</b><span>${SEV_LABEL[k]}</span></div>`).join("");
  state.scanFindings = await api(`/api/scans/${s.id}/findings`);
  renderFindings("scan", state.scanFindings);
}
$("#scanDelete").onclick = async () => {
  if (!state.scan || !confirm(`Hapus scan #${state.scan.id} beserta temuannya?`)) return;
  try { await api(`/api/scans/${state.scan.id}`, { method: "DELETE" }); await loadProjects(); show("history"); }
  catch (e) { alert(e.message); }
};

// =============== laporan ===============
async function renderReport() {
  const el = $("#reportPaper");
  if (!state.project) { el.innerHTML = `<p class="muted">Belum ada scan selesai.</p>`; $("#pdfBtn").removeAttribute("href"); return; }
  let o;
  try { o = await api(`/api/overview?project=${enc(state.project)}`); }
  catch { el.innerHTML = `<p class="muted">Belum ada scan selesai untuk proyek ini.</p>`; $("#pdfBtn").removeAttribute("href"); return; }
  $("#pdfBtn").href = `/api/report.pdf?project=${enc(state.project)}`;
  const v = o.findings.filter((f) => f.status === "verified").sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity));
  const cnt = {}; const id = (f) => { cnt[f.module] = (cnt[f.module] || 0) + 1; return `${{ SAST: "SAS", DAST: "DAS", VA: "VA", Pentest: "PEN" }[f.module]}-${String(cnt[f.module]).padStart(3, "0")}`; };
  el.innerHTML = `
    <h1>Laporan Uji Keamanan</h1>
    <p class="muted">${esc(o.project)} · ${tanggal(o.last_at)} · ${o.scans.length} sesi pengujian · Rahasia</p>
    <h2>1. Ringkasan eksekutif</h2>
    <p>Skor risiko gabungan <b>${o.score}/100 (${esc(o.risk_label)})</b>. ${o.verified_total} temuan terverifikasi dari ${o.raw_total} temuan mentah (${o.false_positive} disaring sebagai false positive).</p>
    <table><tr><th>Severity</th><th>Jumlah</th><th>Target perbaikan</th></tr>${SEV.map((k) => `<tr><td>${SEV_LABEL[k]}</td><td>${o.counts[k] || 0}</td><td>${FIX[k]}</td></tr>`).join("")}</table>
    <h3>Prioritas</h3><ol>${(o.priorities || []).map((p) => `<li>${esc(p)}</li>`).join("") || "<li>-</li>"}</ol>
    <h2>2. Ruang lingkup</h2>
    <table><tr><th>Modul</th><th>Sesi</th><th>Selesai</th></tr>${MODS.filter((m) => o.modules[m]).map((m) => `<tr><td>${MOD_LABEL[m]}</td><td>#${o.modules[m].scan_id}</td><td>${kapan(o.modules[m].finished_at)}</td></tr>`).join("")}</table>
    <h2>3. Rincian temuan</h2>
    ${v.map((f) => `<div class="f" style="${sevVar(f.severity)}">
      <b>${id(f)} · ${esc(f.title)}</b> <span class="badge" style="${sevVar(f.severity)}">${SEV_LABEL[f.severity]}</span> ${f.cvss ? `<span class="muted">CVSS ${esc(f.cvss)}</span>` : ""}<br>
      <span class="muted">${MOD_LABEL[f.module]} · ${esc(f.owasp || f.cwe || "")} · <code>${esc(f.location)}</code></span>
      ${f.impact ? `<div><b>Dampak:</b> ${esc(f.impact)}</div>` : ""}
      ${f.remediation ? `<div><b>Perbaikan:</b> ${esc(f.remediation)}</div>` : ""}</div>`).join("") || "<p>Tidak ada temuan terverifikasi.</p>"}
    <p class="muted">PDF berisi juga: sampul, daftar isi, metodologi per modul, definisi severity, bukti &amp; langkah reproduksi, referensi, roadmap, dan lampiran false positive.</p>`;
}

// =============== riwayat ===============
async function renderHistory() {
  const scans = await api("/api/scans");
  $("#historyRows").innerHTML = scans.map((s) => `<tr>
    <td>${s.id}</td><td>${esc(s.project)}</td><td>${s.modules.map((m) => MOD_LABEL[m]).join(", ")}</td>
    <td>${kapan(s.started_at)}</td><td>${esc(s.created_by || "-")}</td><td>${statusPill(s.status)}</td><td>${s.score ?? "-"}</td>
    <td class="acts">${s.status !== "failed" ? `<a href="#scan/${s.id}" data-goto="scan/${s.id}">buka</a>` : `<a href="#scan/${s.id}" data-goto="scan/${s.id}">log</a>`} ${s.status === "done" ? `<a href="/api/scans/${s.id}/report.pdf">pdf</a>` : ""}</td></tr>`).join("")
    || `<tr><td colspan="8" class="muted">Belum ada scan.</td></tr>`;
}

// =============== sistem ===============
const TOOL_INFO = {
  semgrep: "SAST: aturan keamanan kode (OWASP)", gitleaks: "SAST: deteksi secret/kredensial", trivy: "SAST: CVE dependensi & miskonfigurasi IaC",
  nuclei: "DAST/VA/Pentest: ribuan template kerentanan", nmap: "VA: port, versi layanan, NSE vulners/TLS/SSH",
  "osv-scanner": "SAST: CVE dependensi dari OSV.dev", bandit: "SAST: keamanan kode Python", nikto: "DAST: pengecekan web server",
  wapiti: "DAST/Pentest: pemindai aplikasi web (pasif & aktif)", testssl: "VA: audit TLS lengkap", "ssh-audit": "VA: algoritma & CVE SSH",
  sqlmap: "Pentest: konfirmasi SQL injection", dalfox: "Pentest: pemindai XSS",
};
async function renderSystem() {
  await loadTools();
  const t = state.tools;
  $("#sysTools").innerHTML = `<thead><tr><th>Alat</th><th>Fungsi</th><th>Status</th></tr></thead><tbody>` +
    Object.entries(t.external).map(([k, v]) => `<tr><td><b>${k}</b></td><td class="muted">${TOOL_INFO[k]}</td><td><span class="pill ${v ? "" : "amber"}">${v ? "online" : "bawaan"}</span></td></tr>`).join("") +
    `<tr><td><b>audit SSH</b></td><td class="muted">VA: audit server terautentikasi</td><td><span class="pill ${t.ssh_audit ? "" : "amber"}">${t.ssh_audit ? "online" : "off"}</span></td></tr></tbody>`;
  $("#sysAi").innerHTML = t.ai.active
    ? `<p><span class="pill">aktif</span> provider <b>${esc(t.ai.provider)}</b></p><p class="muted small">Rantai model: ${esc(t.ai.model)}</p>${t.ai.warning ? `<div class="ai-err">⚠ ${esc(t.ai.warning)}</div>` : ""}`
    : `<p><span class="pill red">tidak aktif</span></p><div class="ai-err">${esc(t.ai.reason || "")}</div>`;
}
$("#aiTestBtn").onclick = async () => {
  const b = $("#aiTestBtn"), out = $("#aiTestOut");
  b.disabled = true; b.textContent = "Menguji…"; out.innerHTML = `<p class="muted">Menghubungi model (bisa sampai 1-2 menit untuk model gratis)…</p>`;
  try {
    const r = await api("/api/ai/test", { method: "POST" });
    let html = "";
    if (r.key) html += r.key.ok
      ? `<p>✔ API key OpenRouter valid${r.key.free_tier ? " (free tier: ±50 request/hari tanpa kredit, 20/menit)" : ""}${r.key.limit_remaining != null ? `, sisa limit ${r.key.limit_remaining}` : ""}.</p>`
      : `<div class="ai-err">✘ ${esc(r.key.error)}</div>`;
    if (!r.status.active) html += `<div class="ai-err">✘ ${esc(r.status.reason)}</div>`;
    if (r.warning) html += `<div class="ai-err">⚠ ${esc(r.warning)}</div>`;
    html += r.models.length ? `<table class="tbl"><thead><tr><th>Model</th><th>Hasil</th><th>Waktu</th></tr></thead><tbody>${r.models.map((m) =>
      `<tr><td class="loc">${esc(m.model)}</td><td>${m.ok ? `<span class="pill">OK</span>` : `<span class="pill red">gagal</span> <span class="small">${esc(m.error)}</span>`}</td><td>${m.seconds}s</td></tr>`).join("")}</tbody></table>` : "";
    const cd = Object.entries(r.cooldown || {});
    if (cd.length) html += `<p class="muted small">Sedang diistirahatkan (cooldown): ${cd.map(([k, v]) => `${esc(k)} ${Math.ceil(v / 60)} mnt`).join(", ")}</p>`;
    if (r.models.some((m) => m.ok)) html += `<p class="okline">AI siap dipakai. Scan berikutnya akan ditriase AI.</p>`;
    out.innerHTML = html;
  } catch (e) { out.innerHTML = `<div class="ai-err">${esc(e.message)}</div>`; }
  b.disabled = false; b.textContent = "Tes koneksi AI";
};

// =============== mulai ===============
$("#logoutBtn").onclick = async () => { await fetch("/api/logout", { method: "POST" }); location.href = "/login"; };
api("/api/me").then((m) => {
  state.me = m;
  $("#whoami").textContent = m.username + (m.is_admin ? " · admin" : "");
  $$("[data-adminonly]").forEach((el) => el.hidden = !m.is_admin);
});
buildModuleViews();
loadTools();
loadProjects().then(() => { const [v, a] = location.hash.slice(1).split("/"); show(v || "dashboard", a); });


// =============== proyek ===============
async function renderProjects() {
  await loadProjects();
  const isAdmin = state.me?.is_admin;
  $("#projRows").innerHTML = state.projects.map((p) => `<tr>
    <td><b>${esc(p.project)}</b>${p.description ? `<div class="muted small">${esc(p.description)}</div>` : ""}${p.owner ? `<div class="muted small">PIC: ${esc(p.owner)}</div>` : ""}</td>
    <td class="loc small">${[p.target_url, p.server_host, p.repo_path].filter(Boolean).map(esc).join("<br>") || `<span class="muted">-</span>`}</td>
    <td>${p.modules.map((m) => `<span class="pill">${MOD_LABEL[m]}</span>`).join(" ") || `<span class="muted">belum</span>`}</td>
    <td>${p.scans}${p.running ? ` <span class="pill amber">${p.running} jalan</span>` : ""}</td>
    <td>${p.score ?? "-"}</td><td>${kapan(p.last_at)}</td>
    <td class="acts"><a href="#" data-pact="open" data-name="${esc(p.project)}">dashboard</a>
      <a href="#" data-pact="edit" data-name="${esc(p.project)}">edit</a>
      ${isAdmin && p.id ? `<a href="#" data-pact="del" data-name="${esc(p.project)}" class="danger">hapus</a>` : ""}</td></tr>`).join("")
    || `<tr><td colspan="7" class="muted">Belum ada proyek. Klik "+ Tambah proyek".</td></tr>`;
}
function openProjectForm(p) {
  const f = $("#projForm");
  f.hidden = false; f.reset(); $("#projErr").textContent = "";
  $("#projFormTitle").textContent = p ? `Edit proyek ${p.project}` : "Proyek baru";
  f.elements.id.value = p?.id || "";
  if (p) for (const k of ["description", "owner", "target_url", "repo_path", "branch", "server_host"]) f.elements[k].value = p[k] || "";
  f.elements.name.value = p?.project || "";
  f.scrollIntoView({ behavior: "smooth" }); f.elements.name.focus();
}
$("#projNewBtn").onclick = () => openProjectForm(null);
$("#projCancel").onclick = () => { $("#projForm").hidden = true; };
$("#projForm").onsubmit = async (e) => {
  e.preventDefault();
  const f = e.target, body = Object.fromEntries(["name", "description", "owner", "target_url", "repo_path", "branch", "server_host"].map((k) => [k, f.elements[k].value.trim()]));
  try {
    if (f.elements.id.value) await post(`/api/projects/${f.elements.id.value}`, body, "PUT");
    else await post("/api/projects", body);
    f.hidden = true;
    setProject(body.name);
    await renderProjects();
  } catch (err) { $("#projErr").textContent = err.message; }
};
$("#projRows").addEventListener("click", async (e) => {
  const a = e.target.closest("[data-pact]");
  if (!a) return;
  e.preventDefault();
  const p = state.projects.find((x) => x.project === a.dataset.name);
  if (a.dataset.pact === "open") { setProject(p.project); show("dashboard"); }
  if (a.dataset.pact === "edit") {
    if (!p.id) { openProjectForm(p); $("#projFormTitle").textContent = `Daftarkan proyek ${p.project}`; return; }
    openProjectForm(p);
  }
  if (a.dataset.pact === "del") {
    if (!confirm(`Hapus proyek "${p.project}" beserta ${p.scans} riwayat scan dan temuannya? Tindakan ini tidak bisa dibatalkan.`)) return;
    try { await api(`/api/projects/${p.id}`, { method: "DELETE" }); await renderProjects(); } catch (err) { alert(err.message); }
  }
});

// =============== akun saya ===============
async function renderAccount() {
  const m = state.me = await api("/api/me");
  $("#accMeta").textContent = `Masuk sebagai ${m.username}${m.is_admin ? " (admin)" : ""}`;
  $("[data-totp-row]").hidden = !m.totp;
  $("#acc2fa").innerHTML = m.totp
    ? `<p><span class="pill">aktif</span> Akun ini dilindungi Google Authenticator.</p>`
    : `<p><span class="pill amber">belum aktif</span> ${m.require_2fa ? "Akan diminta saat login berikutnya." : "2FA dimatikan di server (STARAI_2FA=0)."}</p>`;
}
$("#pwForm").onsubmit = async (e) => {
  e.preventDefault();
  const f = e.target;
  $("#pwErr").textContent = ""; $("#pwOk").hidden = true;
  if (f.new_password.value !== f.new_password2.value) { $("#pwErr").textContent = "Password baru tidak sama."; return; }
  try {
    await post("/api/me/password", { old_password: f.old_password.value, new_password: f.new_password.value, code: f.code.value.replace(/\s/g, "") });
    f.reset(); $("#pwOk").hidden = false;
  } catch (err) { $("#pwErr").textContent = err.message; }
};

// =============== pengguna (admin) ===============
async function renderUsers() {
  if (!state.me) state.me = await api("/api/me");
  if (!state.me.is_admin) { show("dashboard"); return; }
  const users = await api("/api/admin/users");
  $("#userRows").innerHTML = users.map((u) => `<tr>
    <td><b>${esc(u.username)}</b>${u.username === state.me.username ? ` <span class="muted small">(Anda)</span>` : ""}</td>
    <td>${u.is_admin ? `<span class="pill">admin</span>` : `<span class="pill amber">penguji</span>`}</td>
    <td>${u.totp ? `<span class="pill">aktif</span>` : `<span class="pill red">belum</span>`}</td>
    <td>${u.sessions}</td><td>${kapan(u.created_at)}</td>
    <td class="acts">
      <a href="#" data-uact="pw" data-id="${u.id}" data-name="${esc(u.username)}">reset password</a>
      ${u.totp ? `<a href="#" data-uact="2fa" data-id="${u.id}" data-name="${esc(u.username)}">reset 2FA</a>` : ""}
      ${u.username !== state.me.username ? `<a href="#" data-uact="role" data-id="${u.id}" data-admin="${u.is_admin ? 1 : 0}" data-name="${esc(u.username)}">${u.is_admin ? "cabut admin" : "jadikan admin"}</a>
      <a href="#" data-uact="del" data-id="${u.id}" data-name="${esc(u.username)}" class="danger">hapus</a>` : ""}</td></tr>`).join("");
}
$("#userForm").onsubmit = async (e) => {
  e.preventDefault();
  const f = e.target;
  $("#userErr").textContent = "";
  try {
    await post("/api/admin/users", { username: f.username.value.trim(), password: f.password.value, is_admin: f.is_admin.checked });
    f.reset(); renderUsers();
  } catch (err) { $("#userErr").textContent = err.message; }
};
let pwTarget = null;
$("#userRows").addEventListener("click", async (e) => {
  const a = e.target.closest("[data-uact]");
  if (!a) return;
  e.preventDefault();
  const id = a.dataset.id, name = a.dataset.name;
  try {
    if (a.dataset.uact === "pw") {
      pwTarget = id; $("#pwDlgTitle").textContent = `Reset password ${name}`; $("#pwDlgErr").textContent = "";
      $("#pwDlgForm").reset(); $("#pwDlg").showModal(); return;
    }
    if (a.dataset.uact === "2fa" && confirm(`Reset Google Authenticator milik ${name}? Ia harus memindai QR baru saat login berikutnya.`))
      await post(`/api/admin/users/${id}`, { reset_2fa: true }, "PATCH");
    if (a.dataset.uact === "role" && confirm(`${a.dataset.admin === "1" ? "Cabut hak admin dari" : "Jadikan admin:"} ${name}?`))
      await post(`/api/admin/users/${id}`, { is_admin: a.dataset.admin !== "1" }, "PATCH");
    if (a.dataset.uact === "del" && confirm(`Hapus pengguna ${name}? Sesi loginnya langsung berakhir.`))
      await api(`/api/admin/users/${id}`, { method: "DELETE" });
    renderUsers();
  } catch (err) { alert(err.message); }
});
$("#pwDlgCancel").onclick = () => $("#pwDlg").close();
$("#pwDlgForm").onsubmit = async (e) => {
  e.preventDefault();
  try {
    await post(`/api/admin/users/${pwTarget}`, { password: e.target.password.value }, "PATCH");
    $("#pwDlg").close(); renderUsers();
  } catch (err) { $("#pwDlgErr").textContent = err.message; }
};
