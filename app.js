(() => {
  "use strict";

  let token = localStorage.getItem("sim_token") || "";

  const $ = (id) => document.getElementById(id);

  async function api(path, options = {}) {
    const headers = { ...(options.headers || {}) };
    headers["Accept"] = "application/json";

    if (token) {
      headers["X-Session"] = token;
    }

    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    const response = await fetch(path, {
      ...options,
      headers,
      cache: "no-store"
    });

    let data = {};
    try {
      data = await response.json();
    } catch (error) {
      console.error("JSON okunamadı:", error);
    }

    if (!response.ok) {
      throw new Error(data.error || ("HTTP " + response.status));
    }

    return data;
  }

  function showLogin() {
    $("login").classList.remove("hidden");
    $("app").classList.add("hidden");
  }

  function showApp() {
    $("login").classList.add("hidden");
    $("app").classList.remove("hidden");
  }

  async function boot() {
    if (!token) {
      showLogin();
      return;
    }

    try {
      const result = await api("/api/me");

      if (!result.user) {
        throw new Error("Oturum yok");
      }

      showApp();

      $("who").textContent =
        result.user.username + " // " + result.user.role.toUpperCase();

      if (result.user.role === "admin") {
        $("admin").classList.remove("hidden");
        $("normal").classList.add("hidden");
        $("adminname").value = result.user.username;
      } else {
        $("admin").classList.add("hidden");
        $("normal").classList.remove("hidden");
      }

      await loadData();
    } catch (error) {
      console.error(error);
      token = "";
      localStorage.removeItem("sim_token");
      showLogin();
    }
  }

  async function login() {
    $("msg").textContent = "BAĞLANIYOR...";

    try {
      const result = await api("/api/login", {
        method: "POST",
        body: JSON.stringify({
          username: $("user").value.trim(),
          password: $("pass").value
        })
      });

      token = result.token;
      localStorage.setItem("sim_token", token);

      $("msg").textContent = "ERİŞİM ONAYLANDI";

      await boot();
    } catch (error) {
      console.error(error);
      $("msg").textContent = "HATA: " + error.message;
    }
  }

  async function logout() {
    try {
      await api("/api/logout", { method: "POST" });
    } catch (error) {
      console.error(error);
    }

    token = "";
    localStorage.removeItem("sim_token");
    showLogin();
  }

  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  async function loadData() {
    const data = await api("/api/data");
    const adminUser = data.users.find((user) => user.role === "admin");

    if (adminUser) {
      const users = data.users.filter(
        (user) => user.role === "user" && user.active
      );

      if (users.length) {
        $("users").innerHTML = users
          .map(
            (user) =>
              '<div class="user">' +
              escapeHtml(user.username) +
              ' <button type="button" data-delete="' +
              user.id +
              '">DEVRE DIŞI</button></div>'
          )
          .join("");

        $("tu").innerHTML = users
          .map(
            (user) =>
              '<option value="' +
              user.id +
              '">' +
              escapeHtml(user.username) +
              "</option>"
          )
          .join("");
      } else {
        $("users").textContent = "Henüz kullanıcı yok.";
        $("tu").innerHTML = "";
      }

      $("tasks").innerHTML = data.tasks.length
        ? data.tasks
            .map(
              (task) =>
                '<div class="task">[' +
                escapeHtml(task.status) +
                "] " +
                escapeHtml(task.title) +
                "<br><small>" +
                escapeHtml(task.description || "") +
                "</small></div>"
            )
            .join("")
        : "Henüz görev yok.";

      $("logs").innerHTML = data.logs.length
        ? data.logs
            .map(
              (entry) =>
                '<div class="log">[' +
                escapeHtml(entry.time) +
                "] <b>" +
                escapeHtml(entry.username) +
                "</b> → " +
                escapeHtml(entry.action) +
                "</div>"
            )
            .join("")
        : "Henüz kayıt yok.";

      document.querySelectorAll("[data-delete]").forEach((button) => {
        button.addEventListener("click", () => {
          deleteUser(button.dataset.delete);
        });
      });
    } else {
      $("mytasks").innerHTML = data.tasks.length
        ? data.tasks
            .map(
              (task) =>
                '<div class="task"><b>[' +
                escapeHtml(task.status) +
                "] " +
                escapeHtml(task.title) +
                "</b><br>" +
                escapeHtml(task.description || "") +
                "</div>"
            )
            .join("")
        : "Görev yok.";
    }
  }

  async function createUser() {
    try {
      await api("/api/users", {
        method: "POST",
        body: JSON.stringify({
          username: $("newu").value.trim(),
          password: $("newp").value
        })
      });

      $("newu").value = "";
      $("newp").value = "";

      await loadData();
    } catch (error) {
      alert(error.message);
    }
  }

  async function deleteUser(id) {
    if (!confirm("Bu kullanıcıyı devre dışı bırak?")) {
      return;
    }

    try {
      await api("/api/users/delete", {
        method: "POST",
        body: JSON.stringify({ id })
      });

      await loadData();
    } catch (error) {
      alert(error.message);
    }
  }

  async function createTask() {
    try {
      await api("/api/tasks", {
        method: "POST",
        body: JSON.stringify({
          title: $("tt").value.trim(),
          description: $("td").value.trim(),
          user_id: $("tu").value
        })
      });

      $("tt").value = "";
      $("td").value = "";

      await loadData();
    } catch (error) {
      alert(error.message);
    }
  }

  async function saveSettings() {
    try {
      const result = await api("/api/admin/settings", {
        method: "POST",
        body: JSON.stringify({
          username: $("adminname").value.trim(),
          current_password: $("currentpw").value,
          new_password: $("newadminpw").value
        })
      });

      $("currentpw").value = "";
      $("newadminpw").value = "";
      $("adminname").value = result.username;

      alert("Yönetici hesabı güncellendi.");

      await boot();
    } catch (error) {
      alert(error.message);
    }
  }

  function bindEvents() {
    $("loginBtn")?.addEventListener("click", login);
    $("logoutBtn")?.addEventListener("click", logout);
    $("createUserBtn")?.addEventListener("click", createUser);
    $("createTaskBtn")?.addEventListener("click", createTask);
    $("saveSettingsBtn")?.addEventListener("click", saveSettings);

    $("pass")?.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        login();
      }
    });
  }

  setInterval(() => {
    $("clock").textContent = new Date().toLocaleTimeString("tr-TR");
  }, 1000);

  bindEvents();
  boot();
})();
