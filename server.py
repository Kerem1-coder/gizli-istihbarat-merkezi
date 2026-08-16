from http.server import ThreadingHTTPServer,SimpleHTTPRequestHandler
import os,json,hashlib,secrets,time
ROOT=os.path.dirname(os.path.abspath(__file__)); DB=os.path.join(ROOT,"data.json"); SESSIONS={}
def hp(p,s=None):
 s=s or secrets.token_hex(16); return s,hashlib.pbkdf2_hmac("sha256",p.encode(),s.encode(),120000).hex()
def save(d):
 with open(DB+".tmp","w",encoding="utf-8") as f: json.dump(d,f,ensure_ascii=False,indent=2)
 os.replace(DB+".tmp",DB)
def load():
 if not os.path.exists(DB): return {"setup_complete":False,"users":[],"tasks":[],"logs":[],"messages":[]}
 with open(DB,encoding="utf-8") as f:d=json.load(f)
 d.setdefault("messages",[]);d.setdefault("logs",[]);d.setdefault("tasks",[]);d.setdefault("users",[]);return d
def log(d,u,a): d["logs"].insert(0,{"time":time.strftime("%Y-%m-%d %H:%M:%S"),"username":u,"action":a});d["logs"]=d["logs"][:1000]
def send(h,o,s=200):
 b=json.dumps(o,ensure_ascii=False).encode();h.send_response(s);h.send_header("Content-Type","application/json; charset=utf-8");h.send_header("Cache-Control","no-store");h.send_header("Content-Length",str(len(b)));h.end_headers();h.wfile.write(b)
def body(h):
 try:return json.loads(h.rfile.read(int(h.headers.get("Content-Length","0"))) or b"{}")
 except:return None
def cur(h,d):
 uid=SESSIONS.get(h.headers.get("X-Session",""));return next((u for u in d["users"] if u["id"]==uid and u["active"]),None)
class H(SimpleHTTPRequestHandler):
 def __init__(self,*a,**k):super().__init__(*a,directory=ROOT,**k)
 def do_GET(self):
  d=load()
  if self.path=="/api/setup-status":return send(self,{"setup_complete":d["setup_complete"]})
  if self.path=="/api/me":
   u=cur(self,d);return send(self,{"user":None if not u else {"id":u["id"],"username":u["username"],"role":u["role"]}})
  if self.path=="/api/data":
   u=cur(self,d)
   if not u:return send(self,{"error":"Giriş gerekli"},401)
   if u["role"]=="admin":return send(self,{"users":[{k:x[k] for k in ("id","username","role","active")} for x in d["users"]],"tasks":d["tasks"],"logs":d["logs"],"messages":d["messages"]})
   ts=[t for t in d["tasks"] if t["user_id"]==u["id"]];ids={t["id"] for t in ts}
   return send(self,{"users":[{"id":u["id"],"username":u["username"],"role":u["role"],"active":u["active"]}],"tasks":ts,"logs":[x for x in d["logs"] if x["username"]==u["username"]][:100],"messages":[m for m in d["messages"] if m["task_id"] in ids]})
  return super().do_GET()
 def do_POST(self):
  d=load();p=body(self)
  if p is None:return send(self,{"error":"Geçersiz istek"},400)
  try:
   if self.path=="/api/setup":
    if d["setup_complete"]:return send(self,{"error":"Kurulum tamamlandı"},409)
    n=str(p.get("username","")).strip();pw=str(p.get("password",""))
    if len(n)<3 or len(pw)<6:return send(self,{"error":"Kullanıcı adı en az 3, şifre en az 6 karakter olmalı"},400)
    s,h=hp(pw);d["users"]=[{"id":"u_admin","username":n,"password_salt":s,"password_hash":h,"role":"admin","active":True}];d["setup_complete"]=True;log(d,n,"İlk yönetici kurulumu tamamlandı");save(d);return send(self,{"ok":True})
   if self.path=="/api/login":
    if not d["setup_complete"]:return send(self,{"error":"Önce yönetici kurulumu tamamlanmalı"},403)
    n=str(p.get("username","")).strip();pw=str(p.get("password",""));u=next((x for x in d["users"] if x["username"]==n and x["active"]),None)
    if not u:return send(self,{"error":"Kullanıcı adı veya şifre hatalı"},401)
    _,h=hp(pw,u["password_salt"])
    if not secrets.compare_digest(h,u["password_hash"]):return send(self,{"error":"Kullanıcı adı veya şifre hatalı"},401)
    t=secrets.token_urlsafe(32);SESSIONS[t]=u["id"];log(d,n,"Sisteme giriş yaptı");save(d);return send(self,{"token":t,"user":{"id":u["id"],"username":u["username"],"role":u["role"]}})
   u=cur(self,d)
   if not u:return send(self,{"error":"Oturum bulunamadı"},401)
   if self.path=="/api/logout":SESSIONS.pop(self.headers.get("X-Session",""),None);log(d,u["username"],"Sistemden çıktı");save(d);return send(self,{"ok":True})
   if self.path=="/api/users":
    if u["role"]!="admin":return send(self,{"error":"Yalnızca yönetici yapabilir"},403)
    n=str(p.get("username","")).strip();pw=str(p.get("password",""));s,h=hp(pw)
    if not n or len(pw)<6:return send(self,{"error":"Kullanıcı adı ve en az 6 karakterli şifre gerekli"},400)
    if any(x["username"]==n for x in d["users"]):return send(self,{"error":"Bu kullanıcı zaten var"},409)
    d["users"].append({"id":"u_"+secrets.token_hex(5),"username":n,"password_salt":s,"password_hash":h,"role":"user","active":True});log(d,u["username"],f"{n} kullanıcısını oluşturdu");save(d);return send(self,{"ok":True})
   if self.path=="/api/tasks":
    if u["role"]!="admin":return send(self,{"error":"Görev oluşturma yalnızca yöneticiye açıktır"},403)
    title=str(p.get("title","")).strip();desc=str(p.get("description","")).strip();uid=p.get("user_id");tar=next((x for x in d["users"] if x["id"]==uid and x["active"] and x["role"]=="user"),None)
    if not title or not tar:return send(self,{"error":"Görev ve geçerli kullanıcı gerekli"},400)
    tid="t_"+secrets.token_hex(5);d["tasks"].append({"id":tid,"title":title,"description":desc,"user_id":uid,"status":"Bekliyor","created":time.strftime("%Y-%m-%d %H:%M:%S")});log(d,u["username"],f"{tar['username']} kullanıcısına görev atadı: {title}");save(d);return send(self,{"ok":True})
   if self.path=="/api/task-status":
    tid=p.get("task_id");st=p.get("status");task=next((x for x in d["tasks"] if x["id"]==tid),None)
    if not task or st not in ("Yapacağım","Yaptım"):return send(self,{"error":"Geçersiz görev"},400)
    if u["role"]!="admin" and task["user_id"]!=u["id"]:return send(self,{"error":"Bu göreve erişim yok"},403)
    task["status"]=st;log(d,u["username"],f"{task['title']} durumunu '{st}' yaptı");save(d);return send(self,{"ok":True})
   if self.path=="/api/messages":
    tid=p.get("task_id");txt=str(p.get("text","")).strip();task=next((x for x in d["tasks"] if x["id"]==tid),None)
    if not task or not txt:return send(self,{"error":"Görev ve mesaj gerekli"},400)
    if len(txt)>500:return send(self,{"error":"Mesaj en fazla 500 karakter"},400)
    if u["role"]!="admin" and task["user_id"]!=u["id"]:return send(self,{"error":"Bu görevin sohbetine erişim yok"},403)
    d["messages"].append({"id":"m_"+secrets.token_hex(5),"task_id":tid,"username":u["username"],"role":u["role"],"text":txt,"time":time.strftime("%Y-%m-%d %H:%M:%S")});log(d,u["username"],f"{task['title']} görevine mesaj gönderdi");save(d);return send(self,{"ok":True})
   return send(self,{"error":"Bulunamadı"},404)
  except Exception:return send(self,{"error":"Sunucu hatası"},500)
if __name__=="__main__":ThreadingHTTPServer(("0.0.0.0",int(os.environ.get("PORT","10000"))),H).serve_forever()
