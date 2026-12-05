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
    await post("/api/login", { username, password });
    location.href = "/";
  } catch (ex) { err.textContent = ex.message; }
};
