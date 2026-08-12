let token = localStorage.getItem("sim_token") || "";
const $ = id => document.getElementById(id);

async function api(path, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  headers["Accept"] = "application/json";
  if (token) headers["X-Session"] = token;
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, Object.assign({}, options, {headers, cache:"no-store"}));
  let data = {};
  try { data = await response.json(); } catch (_) {}
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

function showLogin() {
  $("login").classList.remove("hidden");
  $("app").classList.add("hidden");
}

async function boot() {
  if (!token) return showLogin();
  try {
    const m = await api("/api/me");
    if (!m.user) throw new Error("Oturum yok");
    $("login").classList.add("hidden");
    $("app").classList.remove("hidden");
    $("who").textContent = `${m.user.username} // ${m.user.role.toUpperCase()}`;
    if (m.user.role === "admin") {
      $("admin").classList.remove("hidden");
      $("normal").classList.add("hidden");
      $("adminname").value = m.user.username;
    } else {
      $("admin").classList.add("hidden");
      $("normal").classList.remove("hidden");
    }
    await load();
  } catch (e) {
    token = "";
    localStorage.removeItem("sim_token");
    showLogin();
  }
}

async function login() {
  const msg = $("msg");
  msg.textContent = "BAĞLANIYOR...";
  try {
    const j = await api("/api/login", {
      method:"POST",
      body:JSON.stringify({username:$("user").value.trim(), password:$("pass").value})
    });
    token = j.token;
    localStorage.setItem("sim_token", token);
    msg.textContent = "ERİŞİM ONAYLANDI";
    await boot();
  } catch (e) {
    msg.textContent = "HATA: " + e.message;
  }
}

async function logout() {
  try { await api("/api/logout", {method:"POST"}); } catch (_) {}
  token = "";
  localStorage.removeItem("sim_token");
  showLogin();
}

async function load() {
  const d = await api("/api/data");
  if (d.users.some(x => x.role === "admin")) {
    const users = d.users.filter(x => x.role === "user" && x.active);
    $("users").innerHTML = users.map(u => `<div class="user">${u.username} <button onclick="delUser('${u.id}')">DEVRE DIŞI</button></div>`).join("") || "Henüz kullanıcı yok.";
    $("tu").innerHTML = users.map(u => `<option value="${u.id}">${u.username}</option>`).join("");
    $("tasks").innerHTML = d.tasks.map(t => `<div class="task">[${t.status}] ${t.title}<br><small>${t.description || ""}</small></div>`).join("") || "Henüz görev yok.";
    $("logs").innerHTML = d.logs.map(l => `<div class="log">[${l.time}] <b>${l.username}</b> → ${l.action}</div>`).join("") || "Henüz kayıt yok.";
  } else {
    $("mytasks").innerHTML = d.tasks.map(t => `<div class="task"><b>[${t.status}] ${t.title}</b><br>${t.description || ""}</div>`).join("") || "Görev yok.";
  }
}

async function createUser() {
  try {
    await api("/api/users",{method:"POST",body:JSON.stringify({username:$("newu").value.trim(),password:$("newp").value})});
    $("newu").value=""; $("newp").value=""; await load();
  } catch(e) { alert(e.message); }
}

async function delUser(id) {
  if (!confirm("Bu kullanıcıyı devre dışı bırak?")) return;
  try { await api("/api/users/delete",{method:"POST",body:JSON.stringify({id})}); await load(); }
  catch(e) { alert(e.message); }
}

async function createTask() {
  try {
    await api("/api/tasks",{method:"POST",body:JSON.stringify({title:$("tt").value.trim(),description:$("td").value.trim(),user_id:$("tu").value})});
    $("tt").value=""; $("td").value=""; await load();
  } catch(e) { alert(e.message); }
}

async function saveSettings() {
  try {
    const j = await api("/api/admin/settings",{method:"POST",body:JSON.stringify({
      username:$("adminname").value.trim(),
      current_password:$("currentpw").value,
      new_password:$("newadminpw").value
    })});
    $("currentpw").value=""; $("newadminpw").value="";
    $("adminname").value=j.username;
    alert("Yönetici hesabı güncellendi.");
    await boot();
  } catch(e) { alert(e.message); }
}

$("login").addEventListener("keydown", e => { if (e.key === "Enter") login(); });
setInterval(() => { $("clock").textContent = new Date().toLocaleTimeString("tr-TR"); }, 1000);
boot();
