"""NETVYRA v3: local inventory, redacted config snapshots, TLS-verified read-only reachability."""
import os, json, sqlite3, secrets, hashlib, hmac, time, ipaddress, re, socket, ssl
from pathlib import Path
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from urllib.parse import urlsplit
ROOT=Path(__file__).resolve().parent
PASSWORD=os.environ.get('NETVYRA_PASSWORD','')
if len(PASSWORD)<12:raise SystemExit('Set NETVYRA_PASSWORD (12+ characters)')
SALT=secrets.token_bytes(16);KEY=hashlib.pbkdf2_hmac('sha256',PASSWORD.encode(),SALT,250000)
SESSIONS={};DB=Path(os.environ.get('NETVYRA_DB',str(ROOT/'netvyra.db')))
PORT=int(os.environ.get('NETVYRA_PORT','8765'))
def db():
 c=sqlite3.connect(DB);c.row_factory=sqlite3.Row;c.execute('PRAGMA foreign_keys=ON')
 c.execute('CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY,name TEXT NOT NULL,model TEXT NOT NULL,address TEXT NOT NULL,port INTEGER NOT NULL,protocol TEXT NOT NULL,username TEXT NOT NULL DEFAULT "",created INTEGER NOT NULL)')
 c.execute('CREATE TABLE IF NOT EXISTS snapshots(id INTEGER PRIMARY KEY,device_id INTEGER NOT NULL REFERENCES devices(id),created INTEGER NOT NULL,config TEXT NOT NULL)')
 return c
SECRET=re.compile(r'password|secret|community|snmp-server user|snmp-server host|private.key|pre.shared|auth.key|token|credential|key.string|crypto isakmp key|cipher.string|passphrase|psk|username .* privilege',re.I)
def redact(text):return '\n'.join('! [REDACTED sensitive line]' if SECRET.search(line) else line[:500] for line in text.splitlines())
def analyse(text):
 return {'vlans':sorted(set(int(x) for x in re.findall(r'(?mi)^\s*encapsulation dot1Q (\d+)',text))), 'dhcpPools':re.findall(r'(?mi)^\s*ip dhcp pool (\S+)',text),'findings':[label for pattern,label in [(r'(?mi)^enable service telnet-server\s*$','Telnet enabled'),(r'(?mi)^enable service web-server http\s*$','HTTP management enabled'),(r'(?mi)^\s*country CN\s*$','Wireless regulatory domain CN; verify location')] if re.search(pattern,text)]}
def tls_probe(ip,port,timeout=3):
 """TLS handshake with CA and hostname verification; no HTTP requests, login or credentials."""
 address=ipaddress.ip_address(ip)
 if not address.is_private or address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:raise ValueError('Only private non-loopback management IPs are permitted')
 ctx=ssl.create_default_context();ctx.check_hostname=True;ctx.verify_mode=ssl.CERT_REQUIRED
 try:
  with socket.create_connection((str(address),port),timeout=timeout) as raw:
   raw.settimeout(timeout)
   with ctx.wrap_socket(raw,server_hostname=str(address)) as conn:
    return {'status':'tls_verified','tlsVersion':conn.version(),'message':'TLS certificate verified for IP. Application authentication not tested.'}
 except ssl.SSLCertVerificationError:return {'status':'certificate_untrusted','message':'Certificate validation failed. Do not disable TLS verification; install a trusted certificate matching the management IP.'}
 except (OSError,ssl.SSLError):return {'status':'unreachable_or_tls_failed','message':'Connection or TLS handshake failed. No credentials were sent.'}
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def respond(self,code,obj,cookie=None):
  raw=json.dumps(obj).encode();self.send_response(code)
  for k,v in {'Content-Type':'application/json','Content-Length':str(len(raw)),'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'"}.items():self.send_header(k,v)
  if cookie:self.send_header('Set-Cookie',cookie)
  self.end_headers();self.wfile.write(raw)
 def body(self):
  n=int(self.headers.get('Content-Length','0'))
  if n<0 or n>750000:raise ValueError('Request too large')
  return json.loads(self.rfile.read(n) or b'{}')
 def auth(self):
  m=re.search(r'(?:^|;\s*)nv_session=([a-f0-9]{64})',self.headers.get('Cookie',''))
  return bool(m and SESSIONS.get(m.group(1),0)>time.time())
 def handle_api(self,method):
  path=urlsplit(self.path).path
  if method=='POST' and path=='/api/login':
   data=self.body();digest=hashlib.pbkdf2_hmac('sha256',str(data.get('password','')).encode(),SALT,250000)
   if not hmac.compare_digest(digest,KEY):return self.respond(401,{'error':'Invalid password'})
   token=secrets.token_hex(32);SESSIONS[token]=time.time()+28800
   return self.respond(200,{'ok':True},f'nv_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800')
  if path=='/api/session':return self.respond(200,{'authenticated':self.auth()})
  if not self.auth():return self.respond(401,{'error':'Authentication required'})
  if path=='/api/logout' and method=='POST':
   m=re.search(r'nv_session=([a-f0-9]{64})',self.headers.get('Cookie',''))
   if m:SESSIONS.pop(m.group(1),None)
   return self.respond(200,{'ok':True},'nv_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0')
  with db() as c:
   if path=='/api/devices':
    if method=='GET':return self.respond(200,{'devices':[dict(x) for x in c.execute('SELECT * FROM devices ORDER BY id DESC')]})
    if method=='POST':
     b=self.body()
     if any(k in b for k in ('password','secret','token','apiKey')):return self.respond(400,{'error':'Gateway secrets are not accepted'})
     name=str(b.get('name','')).strip()[:80];model=str(b.get('model','')).strip()[:80];ip=str(b.get('address','')).strip();user=str(b.get('username','')).strip()[:80];proto=str(b.get('protocol','HTTPS'));port=b.get('port')
     if not name or not model:return self.respond(400,{'error':'Name and model required'})
     try:addr=ipaddress.ip_address(ip)
     except ValueError:return self.respond(400,{'error':'Valid IP required'})
     if not addr.is_private or addr.is_loopback or addr.is_link_local:return self.respond(400,{'error':'Private management IP required'})
     if proto not in ('HTTPS','SNMPv3 (pending verification)','Ruijie Cloud (pending verification)') or type(port)!=int or not 1<=port<=65535:return self.respond(400,{'error':'Invalid protocol or port'})
     cur=c.execute('INSERT INTO devices(name,model,address,port,protocol,username,created) VALUES(?,?,?,?,?,?,?)',(name,model,ip,port,proto,user,int(time.time())))
     return self.respond(201,{'id':cur.lastrowid})
   m=re.fullmatch(r'/api/devices/(\d+)/probe',path)
   if m and method=='POST':
    row=c.execute('SELECT * FROM devices WHERE id=?',(int(m.group(1)),)).fetchone()
    if not row:return self.respond(404,{'error':'Gateway not found'})
    if row['protocol']!='HTTPS':return self.respond(409,{'error':'Authentication protocol not verified for this firmware. Probe disabled.'})
    return self.respond(200,tls_probe(row['address'],row['port']))
   m=re.fullmatch(r'/api/devices/(\d+)/snapshots',path)
   if m:
    did=int(m.group(1))
    if not c.execute('SELECT 1 FROM devices WHERE id=?',(did,)).fetchone():return self.respond(404,{'error':'Gateway not found'})
    if method=='GET':return self.respond(200,{'snapshots':[{'id':x['id'],'created':x['created'],'analysis':analyse(x['config'])} for x in c.execute('SELECT * FROM snapshots WHERE device_id=? ORDER BY id DESC',(did,))]})
    if method=='POST':
     b=self.body();raw=str(b.get('config',''))
     if not raw.strip() or len(raw)>500000:return self.respond(400,{'error':'Configuration must be 1-500 KB'})
     cur=c.execute('INSERT INTO snapshots(device_id,created,config) VALUES(?,?,?)',(did,int(time.time()),redact(raw)))
     return self.respond(201,{'id':cur.lastrowid,'analysis':analyse(raw)})
   m=re.fullmatch(r'/api/snapshots/(\d+)',path)
   if m and method=='GET':
    row=c.execute('SELECT * FROM snapshots WHERE id=?',(int(m.group(1)),)).fetchone()
    if not row:return self.respond(404,{'error':'Not found'})
    return self.respond(200,{'config':row['config'],'analysis':analyse(row['config'])})
   m=re.fullmatch(r'/api/devices/(\d+)',path)
   if m and method=='DELETE':
    did=int(m.group(1));c.execute('DELETE FROM snapshots WHERE device_id=?',(did,));c.execute('DELETE FROM devices WHERE id=?',(did,));return self.respond(200,{'ok':True})
  return self.respond(404,{'error':'Not found'})
 def do_GET(self):
  if urlsplit(self.path).path.startswith('/api/'):
   try:return self.handle_api('GET')
   except Exception:return self.respond(500,{'error':'Server error'})
  p=urlsplit(self.path).path
  if p=='/':p='/index.html'
  if p not in ('/index.html','/app.js','/style.css'):return self.respond(404,{'error':'Not found'})
  f=ROOT/'static'/p[1:];data=f.read_bytes();self.send_response(200);self.send_header('Content-Type',{'html':'text/html','js':'text/javascript','css':'text/css'}[f.suffix[1:]]);self.send_header('Content-Length',str(len(data)));self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'");self.end_headers();self.wfile.write(data)
 def do_POST(self):return self.mutate('POST')
 def do_DELETE(self):return self.mutate('DELETE')
 def mutate(self,method):
  if self.headers.get('Origin') not in (f'http://127.0.0.1:{PORT}',f'http://localhost:{PORT}'):return self.respond(403,{'error':'Origin rejected'})
  try:return self.handle_api(method)
  except (ValueError,TypeError,json.JSONDecodeError) as e:return self.respond(400,{'error':str(e)})
  except Exception:return self.respond(500,{'error':'Server error'})
if __name__=='__main__':
 print(f'NETVYRA v3 on http://127.0.0.1:{PORT}');ThreadingHTTPServer(('127.0.0.1',PORT),Handler).serve_forever()
