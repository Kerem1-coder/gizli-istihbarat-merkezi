from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
import json, os, hashlib, secrets, time

ROOT=os.path.dirname(os.path.abspath(__file__))
DB=os.path.join(ROOT,"data.json")
SESSIONS={}

def hash_pw(password,salt=None):
    salt=salt or secrets.token_hex(16)
    return salt,hashlib.pbkdf2_hmac("sha256",password.encode(),salt.encode(),120_000).hex()

def load():
    if not os.path.exists(DB):
        s,h=hash_pw("admin123")
        d={"users":[{"id":"u_admin","username":"admin","password_salt":s,"password_hash":h,"role":"admin","active":True}],"tasks":[],"logs":[]}
        save(d)
    with open(DB,encoding="utf-8") as f:return json.load(f)

def save(d):
    with open(DB,"w",encoding="utf-8") as f:json.dump(d,f,ensure_ascii=False,indent=2)

def log(d,u,a):
    d["logs"].insert(0,{"time":time.strftime("%Y-%m-%d %H:%M:%S"),"username":u,"action":a})
    d["logs"]=d["logs"][:1000]

def send(h,o,s=200):
    raw=json.dumps(o,ensure_ascii=False).encode()
    h.send_response(s);h.send_header("Content-Type","application/json; charset=utf-8")
    h.send_header("Content-Length",str(len(raw)));h.end_headers();h.wfile.write(raw)

def body(h):
    n=int(h.headers.get("Content-Length","0"))
    return json.loads(h.rfile.read(n) or b"{}")

def cur(h,d):
    uid=SESSIONS.get(h.headers.get("X-Session"))
    return next((u for u in d["users"] if u["id"]==uid and u["active"]),None)

class Handler(SimpleHTTPRequestHandler):
    def __init__(self,*a,**kw):super().__init__(*a,directory=ROOT,**kw)

    def do_GET(self):
        d=load()
        if self.path=="/api/me":
            u=cur(self,d)
            return send(self,{"user":None if not u else {"id":u["id"],"username":u["username"],"role":u["role"]}})
        if self.path=="/api/data":
            u=cur(self,d)
            if not u:return send(self,{"error":"Giriş gerekli"},401)
            if u["role"]=="admin":
                return send(self,{"users":[{k:x[k] for k in ("id","username","role","active")} for x in d["users"]],"tasks":d["tasks"],"logs":d["logs"]})
            return send(self,{"users":[{"id":u["id"],"username":u["username"],"role":u["role"],"active":u["active"]}],
                               "tasks":[t for t in d["tasks"] if t["user_id"]==u["id"]],
                               "logs":[l for l in d["logs"] if l["username"]==u["username"]][:100]})
        return super().do_GET()

    def do_POST(self):
        d=load();b=body(self)
        try:
            if self.path=="/api/login":
                u=next((x for x in d["users"] if x["username"]==b.get("username") and x["active"]),None)
                if not u:return send(self,{"error":"Kullanıcı adı veya şifre hatalı"},401)
                _,h=hash_pw(b.get("password",""),u["password_salt"])
                if h!=u["password_hash"]:return send(self,{"error":"Kullanıcı adı veya şifre hatalı"},401)
                token=secrets.token_urlsafe(32);SESSIONS[token]=u["id"]
                log(d,u["username"],"Sisteme giriş yaptı");save(d)
                return send(self,{"token":token,"user":{"id":u["id"],"username":u["username"],"role":u["role"]}})

            u=cur(self,d)
            if not u:return send(self,{"error":"Giriş gerekli"},401)

            if self.path=="/api/logout":
                log(d,u["username"],"Sistemden çıktı");save(d)
                SESSIONS.pop(self.headers.get("X-Session"),None)
                return send(self,{"ok":True})

            if u["role"]!="admin":return send(self,{"error":"Yönetici yetkisi gerekli"},403)

            # Yönetici kullanıcı adı / şifre değiştirme
            if self.path=="/api/admin/settings":
                newname=b.get("username","").strip()
                current=b.get("current_password","")
                newpw=b.get("new_password","")
                _,h=hash_pw(current,u["password_salt"])
                if h!=u["password_hash"]:
                    return send(self,{"error":"Mevcut yönetici şifresi hatalı"},400)
                if not newname:
                    return send(self,{"error":"Kullanıcı adı boş olamaz"},400)
                if any(x["username"]==newname and x["id"]!=u["id"] for x in d["users"]):
                    return send(self,{"error":"Bu kullanıcı adı zaten kullanılıyor"},409)
                oldname=u["username"]
                u["username"]=newname
                if newpw:
                    if len(newpw)<6:
                        return send(self,{"error":"Yeni şifre en az 6 karakter olmalı"},400)
                    s,h=hash_pw(newpw)
                    u["password_salt"]=s
                    u["password_hash"]=h
                log(d,newname,f"Yönetici hesabı güncellendi (önceki ad: {oldname})")
                save(d)
                return send(self,{"ok":True,"username":newname})

            if self.path=="/api/users":
                name=b.get("username","").strip();pw=b.get("password","")
                if not name or len(pw)<6:return send(self,{"error":"Kullanıcı adı ve en az 6 karakterli şifre gerekli"},400)
                if any(x["username"]==name for x in d["users"]):return send(self,{"error":"Bu kullanıcı zaten var"},409)
                s,h=hash_pw(pw);uid="u_"+secrets.token_hex(5)
                d["users"].append({"id":uid,"username":name,"password_salt":s,"password_hash":h,"role":"user","active":True})
                log(d,u["username"],f"{name} kullanıcısını oluşturdu");save(d);return send(self,{"ok":True})

            if self.path=="/api/users/delete":
                x=next((x for x in d["users"] if x["id"]==b.get("id")),None)
                if not x or x["role"]=="admin":return send(self,{"error":"Bu kullanıcı devre dışı bırakılamaz"},400)
                x["active"]=False;log(d,u["username"],f"{x['username']} kullanıcısını devre dışı bıraktı");save(d)
                return send(self,{"ok":True})

            if self.path=="/api/tasks":
                title=b.get("title","").strip();desc=b.get("description","").strip();uid=b.get("user_id")
                if not title or not any(x["id"]==uid and x["active"] for x in d["users"]):
                    return send(self,{"error":"Görev ve geçerli kullanıcı gerekli"},400)
                tid="t_"+secrets.token_hex(5)
                d["tasks"].append({"id":tid,"title":title,"description":desc,"user_id":uid,"status":"Bekliyor","created":time.strftime("%Y-%m-%d %H:%M:%S")})
                target=next(x for x in d["users"] if x["id"]==uid)
                log(d,u["username"],f"{target['username']} kullanıcısına görev atadı: {title}");save(d)
                return send(self,{"ok":True})

            return send(self,{"error":"Bulunamadı"},404)
        except Exception:
            return send(self,{"error":"Sunucu hatası"},500)

if __name__=="__main__":
    port=int(os.environ.get("PORT","8000"))
    ThreadingHTTPServer(("0.0.0.0",port),Handler).serve_forever()
