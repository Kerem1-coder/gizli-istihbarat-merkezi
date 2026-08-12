from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
import json, os, hashlib, secrets, time

ROOT = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(ROOT, "data.json")
SESSIONS = {}

def hash_pw(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120_000).hex()
    return salt, digest

def load():
    if not os.path.exists(DB):
        salt, digest = hash_pw("admin123")
        data = {"users":[{"id":"u_admin","username":"admin","password_salt":salt,"password_hash":digest,"role":"admin","active":True}],"tasks":[],"logs":[]}
        save(data)
    with open(DB, "r", encoding="utf-8") as f: return json.load(f)

def save(data):
    with open(DB, "w", encoding="utf-8") as f: json.dump(data, f, ensure_ascii=False, indent=2)

def add_log(data, username, action):
    data["logs"].insert(0, {"time":time.strftime("%Y-%m-%d %H:%M:%S"),"username":username,"action":action})
    data["logs"]=data["logs"][:1000]

def send_json(h, obj, status=200):
    raw=json.dumps(obj,ensure_ascii=False).encode()
    h.send_response(status); h.send_header("Content-Type","application/json; charset=utf-8")
    h.send_header("Content-Length",str(len(raw))); h.end_headers(); h.wfile.write(raw)

def body(h):
    n=int(h.headers.get("Content-Length","0")); return json.loads(h.rfile.read(n) or b"{}")

def current(h,data):
    uid=SESSIONS.get(h.headers.get("X-Session"))
    return next((u for u in data["users"] if u["id"]==uid and u["active"]),None)

class Handler(SimpleHTTPRequestHandler):
    def __init__(self,*a,**kw): super().__init__(*a,directory=ROOT,**kw)
    def do_GET(self):
        data=load()
        if self.path=="/api/me":
            u=current(self,data)
            return send_json(self,{"user":None if not u else {"id":u["id"],"username":u["username"],"role":u["role"]}})
        if self.path=="/api/data":
            u=current(self,data)
            if not u: return send_json(self,{"error":"Giriş gerekli"},401)
            if u["role"]=="admin":
                users=[{k:x[k] for k in ("id","username","role","active")} for x in data["users"]]
                return send_json(self,{"users":users,"tasks":data["tasks"],"logs":data["logs"]})
            tasks=[t for t in data["tasks"] if t["user_id"]==u["id"]]
            logs=[l for l in data["logs"] if l["username"]==u["username"]][:100]
            return send_json(self,{"users":[{"id":u["id"],"username":u["username"],"role":u["role"],"active":u["active"]}],"tasks":tasks,"logs":logs})
        return super().do_GET()
    def do_POST(self):
        data=load()
        try:
            b=body(self)
            if self.path=="/api/login":
                u=next((x for x in data["users"] if x["username"]==b.get("username") and x["active"]),None)
                if not u: return send_json(self,{"error":"Kullanıcı adı veya şifre hatalı"},401)
                _,digest=hash_pw(b.get("password",""),u["password_salt"])
                if digest!=u["password_hash"]: return send_json(self,{"error":"Kullanıcı adı veya şifre hatalı"},401)
                token=secrets.token_urlsafe(32); SESSIONS[token]=u["id"]
                add_log(data,u["username"],"Sisteme giriş yaptı"); save(data)
                return send_json(self,{"token":token,"user":{"id":u["id"],"username":u["username"],"role":u["role"]}})
            u=current(self,data)
            if not u: return send_json(self,{"error":"Giriş gerekli"},401)
            if self.path=="/api/logout":
                add_log(data,u["username"],"Sistemden çıktı"); save(data); SESSIONS.pop(self.headers.get("X-Session"),None)
                return send_json(self,{"ok":True})
            if u["role"]!="admin": return send_json(self,{"error":"Yönetici yetkisi gerekli"},403)
            if self.path=="/api/users":
                username=b.get("username","").strip(); password=b.get("password","")
                if not username or len(password)<6: return send_json(self,{"error":"Kullanıcı adı ve en az 6 karakterli şifre gerekli"},400)
                if any(x["username"]==username for x in data["users"]): return send_json(self,{"error":"Bu kullanıcı zaten var"},409)
                salt,digest=hash_pw(password); uid="u_"+secrets.token_hex(5)
                data["users"].append({"id":uid,"username":username,"password_salt":salt,"password_hash":digest,"role":"user","active":True})
                add_log(data,u["username"],f"{username} kullanıcısını oluşturdu"); save(data); return send_json(self,{"ok":True})
            if self.path=="/api/users/delete":
                x=next((x for x in data["users"] if x["id"]==b.get("id")),None)
                if not x or x["role"]=="admin": return send_json(self,{"error":"Bu kullanıcı devre dışı bırakılamaz"},400)
                x["active"]=False; add_log(data,u["username"],f"{x['username']} kullanıcısını devre dışı bıraktı"); save(data)
                return send_json(self,{"ok":True})
            if self.path=="/api/tasks":
                title=b.get("title","").strip(); desc=b.get("description","").strip(); uid=b.get("user_id")
                if not title or not any(x["id"]==uid and x["active"] for x in data["users"]): return send_json(self,{"error":"Görev ve geçerli kullanıcı gerekli"},400)
                tid="t_"+secrets.token_hex(5); data["tasks"].append({"id":tid,"title":title,"description":desc,"user_id":uid,"status":"Bekliyor","created":time.strftime("%Y-%m-%d %H:%M:%S")})
                target=next(x for x in data["users"] if x["id"]==uid); add_log(data,u["username"],f"{target['username']} kullanıcısına görev atadı: {title}"); save(data)
                return send_json(self,{"ok":True})
            return send_json(self,{"error":"Bulunamadı"},404)
        except Exception: return send_json(self,{"error":"Sunucu hatası"},500)

if __name__=="__main__":
    port=int(os.environ.get("PORT","8000"))
    ThreadingHTTPServer(("0.0.0.0",port),Handler).serve_forever()
