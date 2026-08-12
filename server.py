from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
import json, os, hashlib, secrets, time, threading

ROOT = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(ROOT, "data.json")
LOCK = threading.Lock()
SESSIONS = {}

def hash_pw(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return salt, digest

def load():
    with LOCK:
        if not os.path.exists(DB):
            salt, digest = hash_pw("admin123")
            data = {"users":[{"id":"u_admin","username":"admin","password_salt":salt,"password_hash":digest,"role":"admin","active":True}],
                    "tasks":[],"logs":[]}
            save(data)
        with open(DB, "r", encoding="utf-8") as f:
            return json.load(f)

def save(data):
    tmp = DB + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, DB)

def log(data, username, action):
    data["logs"].insert(0, {"time":time.strftime("%Y-%m-%d %H:%M:%S"), "username":username, "action":action})
    data["logs"] = data["logs"][:1000]

def send_json(h, obj, status=200):
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    h.send_response(status)
    h.send_header("Content-Type", "application/json; charset=utf-8")
    h.send_header("Cache-Control", "no-store")
    h.send_header("Content-Length", str(len(raw)))
    h.end_headers()
    h.wfile.write(raw)

def read_json(h):
    try:
        n = int(h.headers.get("Content-Length", "0"))
        raw = h.rfile.read(n)
        return json.loads(raw.decode("utf-8") or "{}")
    except Exception:
        return None

def current_user(h, data):
    sid = h.headers.get("X-Session", "")
    uid = SESSIONS.get(sid)
    return next((u for u in data["users"] if u["id"] == uid and u["active"]), None)

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=ROOT, **kwargs)

    def do_GET(self):
        data = load()
        if self.path == "/api/health":
            return send_json(self, {"ok": True})
        if self.path == "/api/me":
            u = current_user(self, data)
            return send_json(self, {"user": None if not u else {"id":u["id"],"username":u["username"],"role":u["role"]}})
        if self.path == "/api/data":
            u = current_user(self, data)
            if not u:
                return send_json(self, {"error":"Giriş gerekli"}, 401)
            if u["role"] == "admin":
                users = [{k:x[k] for k in ("id","username","role","active")} for x in data["users"]]
                return send_json(self, {"users":users,"tasks":data["tasks"],"logs":data["logs"]})
            return send_json(self, {
                "users":[{"id":u["id"],"username":u["username"],"role":u["role"],"active":u["active"]}],
                "tasks":[t for t in data["tasks"] if t["user_id"] == u["id"]],
                "logs":[l for l in data["logs"] if l["username"] == u["username"]][:100]
            })
        return super().do_GET()

    def do_POST(self):
        data = load()
        payload = read_json(self)
        if payload is None:
            return send_json(self, {"error":"Geçersiz JSON"}, 400)

        try:
            if self.path == "/api/login":
                username = str(payload.get("username","")).strip()
                password = str(payload.get("password",""))
                u = next((x for x in data["users"] if x["username"] == username and x["active"]), None)
                if not u:
                    return send_json(self, {"error":"Kullanıcı adı veya şifre hatalı"}, 401)
                _, digest = hash_pw(password, u["password_salt"])
                if not secrets.compare_digest(digest, u["password_hash"]):
                    return send_json(self, {"error":"Kullanıcı adı veya şifre hatalı"}, 401)
                token = secrets.token_urlsafe(32)
                SESSIONS[token] = u["id"]
                log(data, u["username"], "Sisteme giriş yaptı")
                save(data)
                return send_json(self, {"ok":True,"token":token,
                                        "user":{"id":u["id"],"username":u["username"],"role":u["role"]}})

            u = current_user(self, data)
            if not u:
                return send_json(self, {"error":"Oturum bulunamadı. Tekrar giriş yapın."}, 401)

            if self.path == "/api/logout":
                log(data, u["username"], "Sistemden çıktı")
                save(data)
                SESSIONS.pop(self.headers.get("X-Session",""), None)
                return send_json(self, {"ok":True})

            if u["role"] != "admin":
                return send_json(self, {"error":"Yönetici yetkisi gerekli"}, 403)

            if self.path == "/api/admin/settings":
                newname = str(payload.get("username","")).strip()
                current = str(payload.get("current_password",""))
                newpw = str(payload.get("new_password",""))
                _, digest = hash_pw(current, u["password_salt"])
                if not secrets.compare_digest(digest, u["password_hash"]):
                    return send_json(self, {"error":"Mevcut yönetici şifresi hatalı"}, 400)
                if not newname:
                    return send_json(self, {"error":"Kullanıcı adı boş olamaz"}, 400)
                if any(x["username"] == newname and x["id"] != u["id"] for x in data["users"]):
                    return send_json(self, {"error":"Bu kullanıcı adı zaten kullanılıyor"}, 409)
                oldname = u["username"]
                u["username"] = newname
                if newpw:
                    if len(newpw) < 6:
                        return send_json(self, {"error":"Yeni şifre en az 6 karakter olmalı"}, 400)
                    s, hsh = hash_pw(newpw)
                    u["password_salt"], u["password_hash"] = s, hsh
                log(data, newname, f"Yönetici hesabı güncellendi (önceki ad: {oldname})")
                save(data)
                return send_json(self, {"ok":True,"username":newname})

            if self.path == "/api/users":
                name = str(payload.get("username","")).strip()
                pw = str(payload.get("password",""))
                if not name or len(pw) < 6:
                    return send_json(self, {"error":"Kullanıcı adı ve en az 6 karakterli şifre gerekli"}, 400)
                if any(x["username"] == name for x in data["users"]):
                    return send_json(self, {"error":"Bu kullanıcı zaten var"}, 409)
                s, hsh = hash_pw(pw)
                uid = "u_" + secrets.token_hex(5)
                data["users"].append({"id":uid,"username":name,"password_salt":s,"password_hash":hsh,"role":"user","active":True})
                log(data, u["username"], f"{name} kullanıcısını oluşturdu")
                save(data)
                return send_json(self, {"ok":True})

            if self.path == "/api/users/delete":
                x = next((x for x in data["users"] if x["id"] == payload.get("id")), None)
                if not x or x["role"] == "admin":
                    return send_json(self, {"error":"Bu kullanıcı devre dışı bırakılamaz"}, 400)
                x["active"] = False
                log(data, u["username"], f"{x['username']} kullanıcısını devre dışı bıraktı")
                save(data)
                return send_json(self, {"ok":True})

            if self.path == "/api/tasks":
                title = str(payload.get("title","")).strip()
                desc = str(payload.get("description","")).strip()
                uid = payload.get("user_id")
                if not title or not any(x["id"] == uid and x["active"] and x["role"] == "user" for x in data["users"]):
                    return send_json(self, {"error":"Görev ve geçerli kullanıcı gerekli"}, 400)
                tid = "t_" + secrets.token_hex(5)
                data["tasks"].append({"id":tid,"title":title,"description":desc,"user_id":uid,
                                      "status":"Bekliyor","created":time.strftime("%Y-%m-%d %H:%M:%S")})
                target = next(x for x in data["users"] if x["id"] == uid)
                log(data, u["username"], f"{target['username']} kullanıcısına görev atadı: {title}")
                save(data)
                return send_json(self, {"ok":True})

            return send_json(self, {"error":"Bulunamadı"}, 404)
        except Exception:
            return send_json(self, {"error":"Sunucu hatası"}, 500)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"Listening on 0.0.0.0:{port}")
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
