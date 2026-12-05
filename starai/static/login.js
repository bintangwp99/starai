const form = document.getElementById("loginForm");
const err = document.getElementById("authError");
let setupMode = false;

async function post(path, body) {
  const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
  return r.json();
}

(async () => {
  const s = await fetch("/api/setup").then((r) => r.json());
  if (!s.needs_setup) return;
  if (!s.allowed) {
    document.getElementById("authHint").textContent =
      "Belum ada akun admin. Buat dari server: python -m starai.admin buat-user <nama>";
    return;
  }
  setupMode = true;
  document.getElementById("authTitle").textContent = "Buat akun admin";
  document.getElementById("authHint").textContent = "Belum ada pengguna. Akun pertama ini akan menjadi admin.";
  document.getElementById("pw2Row").hidden = false;
  document.getElementById("authBtn").textContent = "Buat akun";
  form.password.autocomplete = "new-password";
})();

form.onsubmit = async (e) => {
  e.preventDefault();
  err.textContent = "";
  const username = form.username.value.trim(), password = form.password.value;
  try {
    if (setupMode) {
      if (password !== form.password2.value) throw new Error("Password tidak sama.");
      await post("/api/setup", { username, password });
    }
    const r = await post("/api/login", { username, password });
    if (r.ok) { location.href = "/"; return; }
    showTotp(r);
  } catch (ex) { err.textContent = ex.message; }
};

// ---------- langkah 2: Google Authenticator ----------
const totp = document.getElementById("totpForm");
let pending = "";
function showTotp(r) {
  pending = r.pending;
  form.hidden = true;
  totp.hidden = false;
  const setup = r.mfa === "setup";
  document.getElementById("totpSetup").hidden = !setup;
  document.getElementById("totpTitle").textContent = setup ? "Aktifkan Google Authenticator" : "Verifikasi 2 langkah";
  document.getElementById("totpHint").textContent = setup
    ? "Setelah QR dipindai, masukkan kode 6 digit untuk mengaktifkan dan masuk."
    : "Buka Google Authenticator dan masukkan 6 digit kode untuk StarAI.";
  document.getElementById("totpBtn").textContent = setup ? "Aktifkan & masuk" : "Verifikasi";
  if (setup) {
    // SVG QR dibuat server (pustaka qrcode) dari otpauth URI; tidak memuat apa pun dari pihak ketiga
    document.getElementById("totpQr").innerHTML = r.qr || "";
    document.getElementById("totpQr").hidden = !r.qr;
    document.getElementById("totpSecret").textContent = r.secret.replace(/(.{4})/g, "$1 ").trim();
  }
  totp.code.focus();
}
totp.onsubmit = async (e) => {
  e.preventDefault();
  const terr = document.getElementById("totpError");
  terr.textContent = "";
  try {
    await post("/api/login/2fa", { pending, code: totp.code.value.replace(/\s/g, "") });
    location.href = "/";
  } catch (ex) {
    terr.textContent = ex.message;
    totp.code.value = "";
    if (/kedaluwarsa|Terlalu banyak/.test(ex.message)) setTimeout(() => location.reload(), 2500);
  }
};
