from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
import json, os, hashlib, secrets, time

ROOT = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(ROOT, "data.json")
SESSIONS = {}

ADMIN_USERNAME = "kerem"
ADMIN_PASSWORD = "020714"

def hash_pw(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120000).hex()
    return salt, digest

def save(data):
    with open(DB, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

def load():
    if not os.path.exists(DB):
        salt, digest = hash_pw(ADMIN_PASSWORD)
        data = {
            "users": [{
                "id": "u_admin",
                "username": ADMIN_USERNAME,
                "password_salt": salt,
                "password_hash": digest,
                "role": "admin",
                "active": True
            }],
            "tasks": [],
            "logs": [],
            "messages": []
        }
        save(data)
        return data

    with open(DB, encoding="utf-8") as f:
        data = json.load(f)

    data.setdefault("users", [])
    data.setdefault("tasks", [])
    data.setdefault("logs", [])
    data.setdefault("messages", [])

    # The admin account is fixed. There can be only one admin.
    admin = next((u for u in data["users"] if u.get("id") == "u_admin"), None)
    if not admin:
        salt, digest = hash_pw(ADMIN_PASSWORD)
        data["users"].insert(0, {
            "id": "u_admin",
            "username": ADMIN_USERNAME,
            "password_salt": salt,
            "password_hash": digest,
            "role": "admin",
            "active": True
        })
        save(data)

    # Remove any accidental extra admin accounts.
    changed = False
    fixed = []
    for u in data["users"]:
        if u.get("id") == "u_admin":
            u["username"] = ADMIN_USERNAME
            u["role"] = "admin"
            u["active"] = True
            fixed.append(u)
        elif u.get("role") == "admin":
            changed = True
        else:
            fixed.append(u)
    data["users"] = fixed
    if changed:
        save(data)

    return data

def log(data, username, action):
    data["logs"].insert(0, {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "username": username,
        "action": action
    })
    data["logs"] = data["logs"][:1000]

def send_json(h, obj, status=200):
    raw = json.dumps(obj, ensure_ascii=False).encode()
    h.send_response(status)
    h.send_header("Content-Type", "application/json; charset=utf-8")
    h.send_header("Cache-Control", "no-store")
    h.send_header("Content-Length", str(len(raw)))
    h.end_headers()
    h.wfile.write(raw)

def read_body(h):
    try:
        n = int(h.headers.get("Content-Length", "0"))
        return json.loads(h.rfile.read(n) or b"{}")
    except Exception:
        return None

def current_user(h, data):
    uid = SESSIONS.get(h.headers.get("X-Session", ""))
    return next((u for u in data["users"] if u["id"] == uid and u["active"]), None)

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=ROOT, **kwargs)

    def do_GET(self):
        data = load()

        if self.path == "/api/me":
            u = current_user(self, data)
            return send_json(self, {
                "user": None if not u else {
                    "id": u["id"],
                    "username": u["username"],
                    "role": u["role"]
                }
            })

        if self.path == "/api/data":
            u = current_user(self, data)
            if not u:
                return send_json(self, {"error": "Giriş gerekli"}, 401)

            if u["role"] == "admin":
                return send_json(self, {
                    "users": [{k: x[k] for k in ("id","username","role","active")} for x in data["users"]],
                    "tasks": data["tasks"],
                    "logs": data["logs"],
                    "messages": data["messages"]
                })

            my_tasks = [t for t in data["tasks"] if t["user_id"] == u["id"]]
            ids = {t["id"] for t in my_tasks}
            return send_json(self, {
                "users": [{"id":u["id"],"username":u["username"],"role":u["role"],"active":u["active"]}],
                "tasks": my_tasks,
                "logs": [x for x in data["logs"] if x["username"] == u["username"]][:100],
                "messages": [m for m in data["messages"] if m["task_id"] in ids]
            })

        return super().do_GET()

    def do_POST(self):
        data = load()
        p = read_body(self)
        if p is None:
            return send_json(self, {"error": "Geçersiz istek"}, 400)

        try:
            if self.path == "/api/login":
                username = str(p.get("username", "")).strip()
                password = str(p.get("password", ""))

                # Admin can only ever be this fixed account.
                if username == ADMIN_USERNAME:
                    user = next(u for u in data["users"] if u["id"] == "u_admin")
                else:
                    user = next(
                        (u for u in data["users"] if u["username"] == username and u["active"] and u["role"] == "user"),
                        None
                    )

                if not user:
                    return send_json(self, {"error": "Kullanıcı adı veya şifre hatalı"}, 401)

                if user["id"] == "u_admin":
                    if not secrets.compare_digest(password, ADMIN_PASSWORD):
                        return send_json(self, {"error": "Kullanıcı adı veya şifre hatalı"}, 401)
                else:
                    _, digest = hash_pw(password, user["password_salt"])
                    if not secrets.compare_digest(digest, user["password_hash"]):
                        return send_json(self, {"error": "Kullanıcı adı veya şifre hatalı"}, 401)

                token = secrets.token_urlsafe(32)
                SESSIONS[token] = user["id"]
                log(data, user["username"], "Sisteme giriş yaptı")
                save(data)

                return send_json(self, {
                    "ok": True,
                    "token": token,
                    "user": {
                        "id": user["id"],
                        "username": user["username"],
                        "role": user["role"]
                    }
                })

            u = current_user(self, data)
            if not u:
                return send_json(self, {"error": "Oturum bulunamadı. Tekrar giriş yapın."}, 401)

            if self.path == "/api/logout":
                SESSIONS.pop(self.headers.get("X-Session", ""), None)
                log(data, u["username"], "Sistemden çıktı")
                save(data)
                return send_json(self, {"ok": True})

            if self.path == "/api/users":
                if u["role"] != "admin":
                    return send_json(self, {"error": "Bu işlem yalnızca yönetici tarafından yapılabilir"}, 403)

                name = str(p.get("username", "")).strip()
                pw = str(p.get("password", ""))
                if not name or len(pw) < 6:
                    return send_json(self, {"error": "Kullanıcı adı ve en az 6 karakterli şifre gerekli"}, 400)
                if name.lower() == ADMIN_USERNAME.lower():
                    return send_json(self, {"error": "Bu kullanıcı adı kullanılamaz"}, 400)
                if any(x["username"].lower() == name.lower() for x in data["users"]):
                    return send_json(self, {"error": "Bu kullanıcı zaten var"}, 409)

                salt, digest = hash_pw(pw)
                uid = "u_" + secrets.token_hex(5)
                data["users"].append({
                    "id": uid,
                    "username": name,
                    "password_salt": salt,
                    "password_hash": digest,
                    "role": "user",
                    "active": True
                })
                log(data, u["username"], f"{name} kullanıcısını oluşturdu")
                save(data)
                return send_json(self, {"ok": True})

            if self.path == "/api/users/delete":
                if u["role"] != "admin":
                    return send_json(self, {"error": "Bu işlem yalnızca yönetici tarafından yapılabilir"}, 403)

                target = next((x for x in data["users"] if x["id"] == p.get("id")), None)
                if not target or target["id"] == "u_admin":
                    return send_json(self, {"error": "Yönetici hesabı devre dışı bırakılamaz"}, 400)

                target["active"] = False
                log(data, u["username"], f"{target['username']} kullanıcısını devre dışı bıraktı")
                save(data)
                return send_json(self, {"ok": True})

            if self.path == "/api/tasks":
                if u["role"] != "admin":
                    return send_json(self, {"error": "Görev oluşturma yalnızca yöneticiye açıktır"}, 403)

                title = str(p.get("title", "")).strip()
                desc = str(p.get("description", "")).strip()
                uid = p.get("user_id")

                target = next((x for x in data["users"] if x["id"] == uid and x["active"] and x["role"] == "user"), None)
                if not title or not target:
                    return send_json(self, {"error": "Görev ve geçerli kullanıcı gerekli"}, 400)

                tid = "t_" + secrets.token_hex(5)
                data["tasks"].append({
                    "id": tid,
                    "title": title,
                    "description": desc,
                    "user_id": uid,
                    "status": "Bekliyor",
                    "created": time.strftime("%Y-%m-%d %H:%M:%S")
                })
                log(data, u["username"], f"{target['username']} kullanıcısına görev atadı: {title}")
                save(data)
                return send_json(self, {"ok": True})

            if self.path == "/api/task-status":
                task = next((t for t in data["tasks"] if t["id"] == p.get("task_id")), None)
                status = str(p.get("status", ""))
                if not task or status not in ("Yapacağım", "Yaptım"):
                    return send_json(self, {"error": "Geçersiz görev"}, 400)
                if u["role"] != "admin" and task["user_id"] != u["id"]:
                    return send_json(self, {"error": "Bu göreve erişim yok"}, 403)

                task["status"] = status
                log(data, u["username"], f"{task['title']} durumunu '{status}' yaptı")
                save(data)
                return send_json(self, {"ok": True})

            if self.path == "/api/messages":
                task = next((t for t in data["tasks"] if t["id"] == p.get("task_id")), None)
                text = str(p.get("text", "")).strip()

                if not task or not text:
                    return send_json(self, {"error": "Görev ve mesaj gerekli"}, 400)
                if len(text) > 500:
                    return send_json(self, {"error": "Mesaj en fazla 500 karakter"}, 400)
                if u["role"] != "admin" and task["user_id"] != u["id"]:
                    return send_json(self, {"error": "Bu görevin sohbetine erişim yok"}, 403)

                data["messages"].append({
                    "id": "m_" + secrets.token_hex(5),
                    "task_id": task["id"],
                    "username": u["username"],
                    "role": u["role"],
                    "text": text,
                    "time": time.strftime("%Y-%m-%d %H:%M:%S")
                })
                log(data, u["username"], f"{task['title']} görevine mesaj gönderdi")
                save(data)
                return send_json(self, {"ok": True})

            return send_json(self, {"error": "Bulunamadı"}, 404)

        except Exception:
            return send_json(self, {"error": "Sunucu hatası"}, 500)

if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "10000"))), Handler).serve_forever()
