(() => {
"use strict";
let token = localStorage.getItem("sim_token") || "";
const $ = (id) => document.getElementById(id);

async function api(path, options = {}) {
  const headers = {...(options.headers || {})};
  if (token) headers["X-Session"] = token;
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path,{...options,headers,cache:"no-store"});
  let data = {};
  try { data = await response.json(); } catch (_) {}
  if (!response.ok) throw new Error(data.error || ("HTTP " + response.status));
  return data;
}

function showLogin(){ $("login").classList.remove("hidden"); $("app").classList.add("hidden"); }
function showApp(){ $("login").classList.add("hidden"); $("app").classList.remove("hidden"); }

async function boot(){
  if(!token){ showLogin(); return; }
  try{
    const m = await api("/api/me");
    if(!m.user) throw new Error("Oturum yok");
    showApp();
    $("who").textContent = m.user.username + " // " + m.user.role.toUpperCase();

    if(m.user.role === "admin"){
      $("admin").classList.remove("hidden");
      $("normal").classList.add("hidden");
      $("adminname").value = m.user.username;
    } else {
      $("admin").classList.add("hidden");
      $("normal").classList.remove("hidden");
    }
    await loadData();
  }catch(e){
    console.error(e);
    token = "";
    localStorage.removeItem("sim_token");
    showLogin();
  }
}

async function login(){
  $("msg").textContent = "BAĞLANIYOR...";
  try{
    const r = await api("/api/login",{
      method:"POST",
      body:JSON.stringify({username:$("user").value.trim(),password:$("pass").value})
    });
    token = r.token;
    localStorage.setItem("sim_token",token);
    await boot();
  }catch(e){ $("msg").textContent = "HATA: " + e.message; }
}

async function logout(){
  try{ await api("/api/logout",{method:"POST"}); }catch(_){}
  token="";
  localStorage.removeItem("sim_token");
  showLogin();
}

function esc(v){
  return String(v).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#039;");
}

async function loadData(){
  const d = await api("/api/data");
  const isAdmin = d.users.some(u => u.role === "admin");

  if(isAdmin){
    const users = d.users.filter(u => u.role === "user" && u.active);

    $("users").innerHTML = users.length
      ? users.map(u => `<div class="user">${esc(u.username)} <button type="button" data-delete="${u.id}">DEVRE DIŞI</button></div>`).join("")
      : "Henüz kullanıcı yok.";

    $("tu").innerHTML = users.map(u => `<option value="${u.id}">${esc(u.username)}</option>`).join("");

    $("tasks").innerHTML = d.tasks.length
      ? d.tasks.map(t => `<div class="task">[${esc(t.status)}] ${esc(t.title)}<br><small>${esc(t.description || "")}</small></div>`).join("")
      : "Henüz görev yok.";

    $("logs").innerHTML = d.logs.length
      ? d.logs.map(l => `<div class="log">[${esc(l.time)}] <b>${esc(l.username)}</b> → ${esc(l.action)}</div>`).join("")
      : "Henüz kayıt yok.";

    document.querySelectorAll("[data-delete]").forEach(btn =>
      btn.addEventListener("click",() => deleteUser(btn.dataset.delete)));
  }else{
    $("mytasks").innerHTML = d.tasks.length
      ? d.tasks.map(t => `<div class="task"><b>[${esc(t.status)}] ${esc(t.title)}</b><br>${esc(t.description || "")}</div>`).join("")
      : "Size atanmış görev yok.";
  }
}

async function createUser(){
  try{
    await api("/api/users",{method:"POST",body:JSON.stringify({username:$("newu").value.trim(),password:$("newp").value})});
    $("newu").value=""; $("newp").value="";
    await loadData();
  }catch(e){ alert(e.message); }
}

async function deleteUser(id){
  if(!confirm("Bu kullanıcıyı devre dışı bırak?")) return;
  try{
    await api("/api/users/delete",{method:"POST",body:JSON.stringify({id})});
    await loadData();
  }catch(e){ alert(e.message); }
}

async function createTask(){
  try{
    await api("/api/tasks",{method:"POST",body:JSON.stringify({title:$("tt").value.trim(),description:$("td").value.trim(),user_id:$("tu").value})});
    $("tt").value=""; $("td").value="";
    await loadData();
  }catch(e){ alert(e.message); }
}

async function saveSettings(){
  try{
    const r=await api("/api/admin/settings",{method:"POST",body:JSON.stringify({
      username:$("adminname").value.trim(),
      current_password:$("currentpw").value,
      new_password:$("newadminpw").value
    })});
    $("currentpw").value=""; $("newadminpw").value="";
    $("adminname").value=r.username;
    alert("Yönetici hesabı güncellendi.");
    await boot();
  }catch(e){ alert(e.message); }
}

$("loginBtn").addEventListener("click",login);
$("logoutBtn").addEventListener("click",logout);
$("createUserBtn").addEventListener("click",createUser);
$("createTaskBtn").addEventListener("click",createTask);
$("saveSettingsBtn").addEventListener("click",saveSettings);
$("pass").addEventListener("keydown",e=>{if(e.key==="Enter")login();});
setInterval(()=>{$("clock").textContent=new Date().toLocaleTimeString("tr-TR");},1000);
boot();
})();