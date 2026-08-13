from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
import json, os, hashlib, secrets, time

ROOT = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(ROOT, "data.json")
SESSIONS = {}

def hash_pw(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120000).hex()
    return salt, digest

def save(data):
    tmp = DB + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, DB)

def load():
    if not os.path.exists(DB):
        return {
            "setup_complete": False,
            "users": [],
            "tasks": [],
            "logs": []
        }
    with open(DB, encoding="utf-8") as f:
        return json.load(f)

def log(data, username, action):
    data["logs"].insert(0, {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "username": username,
        "action": action
    })
    data["logs"] = data["logs"][:1000]

def send_json(h, obj, status=200):
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    h.send_response(status)
    h.send_header("Content-Type", "application/json; charset=utf-8")
    h.send_header("Cache-Control", "no-store")
    h.send_header("Content-Length", str(len(raw)))
    h.end_headers()
    h.wfile.write(raw)

def body(h):
    try:
        n = int(h.headers.get("Content-Length", "0"))
        return json.loads(h.rfile.read(n) or b"{}")
    except Exception:
        return None

def current(h, data):
    sid = h.headers.get("X-Session", "")
    uid = SESSIONS.get(sid)
    return next((u for u in data["users"] if u["id"] == uid and u["active"]), None)

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=ROOT, **kwargs)

    def do_GET(self):
        data = load()

        if self.path == "/api/setup-status":
            return send_json(self, {"setup_complete": data.get("setup_complete", False)})

        if self.path == "/api/me":
            u = current(self, data)
            return send_json(self, {
                "user": None if not u else {
                    "id": u["id"],
                    "username": u["username"],
                    "role": u["role"]
                }
            })

        if self.path == "/api/data":
            u = current(self, data)
            if not u:
                return send_json(self, {"error": "Giriş gerekli"}, 401)

            if u["role"] == "admin":
                return send_json(self, {
                    "users": [{k:x[k] for k in ("id","username","role","active")} for x in data["users"]],
                    "tasks": data["tasks"],
                    "logs": data["logs"]
                })

            return send_json(self, {
                "users": [{"id":u["id"],"username":u["username"],"role":u["role"],"active":u["active"]}],
                "tasks": [t for t in data["tasks"] if t["user_id"] == u["id"]],
                "logs": [x for x in data["logs"] if x["username"] == u["username"]][:100]
            })

        return super().do_GET()

    def do_POST(self):
        data = load()
        p = body(self)

        if p is None:
            return send_json(self, {"error": "Geçersiz istek"}, 400)

        try:
            if self.path == "/api/setup":
                if data.get("setup_complete"):
                    return send_json(self, {"error": "Kurulum zaten tamamlandı"}, 409)

                username = str(p.get("username", "")).strip()
                password = str(p.get("password", ""))

                if len(username) < 3:
                    return send_json(self, {"error": "Yönetici kullanıcı adı en az 3 karakter olmalı"}, 400)
                if len(password) < 6:
                    return send_json(self, {"error": "Yönetici şifresi en az 6 karakter olmalı"}, 400)

                salt, digest = hash_pw(password)
                admin = {
                    "id": "u_admin",
                    "username": username,
                    "password_salt": salt,
                    "password_hash": digest,
                    "role": "admin",
                    "active": True
                }

                data["users"] = [admin]
                data["tasks"] = []
                data["logs"] = []
                data["setup_complete"] = True
                log(data, username, "İlk yönetici kurulumu tamamlandı")
                save(data)

                return send_json(self, {"ok": True})

            if self.path == "/api/login":
                if not data.get("setup_complete"):
                    return send_json(self, {"error": "Önce yönetici kurulumu tamamlanmalı"}, 403)

                username = str(p.get("username", "")).strip()
                password = str(p.get("password", ""))

                u = next((x for x in data["users"] if x["username"] == username and x["active"]), None)
                if not u:
                    return send_json(self, {"error": "Kullanıcı adı veya şifre hatalı"}, 401)

                _, digest = hash_pw(password, u["password_salt"])
                if not secrets.compare_digest(digest, u["password_hash"]):
                    return send_json(self, {"error": "Kullanıcı adı veya şifre hatalı"}, 401)

                token = secrets.token_urlsafe(32)
                SESSIONS[token] = u["id"]
                log(data, u["username"], "Sisteme giriş yaptı")
                save(data)

                return send_json(self, {
                    "ok": True,
                    "token": token,
                    "user": {"id":u["id"],"username":u["username"],"role":u["role"]}
                })

            u = current(self, data)
            if not u:
                return send_json(self, {"error": "Oturum bulunamadı. Tekrar giriş yapın."}, 401)

            if self.path == "/api/logout":
                log(data, u["username"], "Sistemden çıktı")
                save(data)
                SESSIONS.pop(self.headers.get("X-Session", ""), None)
                return send_json(self, {"ok": True})

            if self.path == "/api/admin/settings":
                if u["role"] != "admin":
                    return send_json(self, {"error": "Yönetici yetkisi gerekli"}, 403)

                newname = str(p.get("username", "")).strip()
                currentpw = str(p.get("current_password", ""))
                newpw = str(p.get("new_password", ""))

                _, digest = hash_pw(currentpw, u["password_salt"])
                if not secrets.compare_digest(digest, u["password_hash"]):
                    return send_json(self, {"error": "Mevcut yönetici şifresi hatalı"}, 400)

                if len(newname) < 3:
                    return send_json(self, {"error": "Kullanıcı adı en az 3 karakter olmalı"}, 400)

                if any(x["username"] == newname and x["id"] != u["id"] for x in data["users"]):
                    return send_json(self, {"error": "Bu kullanıcı adı zaten kullanılıyor"}, 409)

                old = u["username"]
                u["username"] = newname

                if newpw:
                    if len(newpw) < 6:
                        return send_json(self, {"error": "Yeni şifre en az 6 karakter olmalı"}, 400)
                    salt, digest = hash_pw(newpw)
                    u["password_salt"] = salt
                    u["password_hash"] = digest

                log(data, newname, f"Yönetici hesabı güncellendi (önceki ad: {old})")
                save(data)

                return send_json(self, {"ok": True, "username": newname})

            if u["role"] != "admin":
                return send_json(self, {"error": "Bu işlem yalnızca yönetici tarafından yapılabilir"}, 403)

            if self.path == "/api/users":
                name = str(p.get("username", "")).strip()
                pw = str(p.get("password", ""))

                if not name or len(pw) < 6:
                    return send_json(self, {"error": "Kullanıcı adı ve en az 6 karakterli şifre gerekli"}, 400)

                if any(x["username"] == name for x in data["users"]):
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
                target = next((x for x in data["users"] if x["id"] == p.get("id")), None)
                if not target or target["role"] == "admin":
                    return send_json(self, {"error": "Bu kullanıcı devre dışı bırakılamaz"}, 400)

                target["active"] = False
                log(data, u["username"], f"{target['username']} kullanıcısını devre dışı bıraktı")
                save(data)
                return send_json(self, {"ok": True})

            if self.path == "/api/tasks":
                title = str(p.get("title", "")).strip()
                desc = str(p.get("description", "")).strip()
                uid = p.get("user_id")

                if not title:
                    return send_json(self, {"error": "Görev başlığı gerekli"}, 400)

                target = next((x for x in data["users"] if x["id"] == uid and x["active"] and x["role"] == "user"), None)
                if not target:
                    return send_json(self, {"error": "Geçerli bir kullanıcı seçin"}, 400)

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

            return send_json(self, {"error": "Bulunamadı"}, 404)

        except Exception:
            return send_json(self, {"error": "Sunucu hatası"}, 500)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "10000"))
    print(f"Listening on 0.0.0.0:{port}")
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
