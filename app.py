"""DynNetFlow Vision: small, read-only network flow dashboard (MIT)."""
import base64
import hmac
import ipaddress
import json
import logging
import os
import queue
import random
import signal
import sqlite3
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from discovery import Discovery
import topology
import zones
import security_events

ROOT = Path(__file__).resolve().parent
LOG = logging.getLogger('dynnetflow-vision')
DIRECTIONS = ('inbound', 'outbound', 'internal', 'external')
PROTOCOLS = {1:'ICMP', 2:'IGMP', 4:'IP-in-IP', 6:'TCP', 17:'UDP', 41:'IPv6', 47:'GRE', 50:'ESP', 51:'AH', 58:'ICMPv6', 89:'OSPF', 112:'VRRP', 132:'SCTP'}
SERVICES = {6:{20:'FTP data',21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',53:'DNS',80:'HTTP',110:'POP3',143:'IMAP',179:'BGP',389:'LDAP',443:'HTTPS',445:'SMB',465:'SMTPS',587:'SMTP submission',636:'LDAPS',853:'DNS over TLS',993:'IMAPS',995:'POP3S',3389:'RDP',5432:'PostgreSQL',8291:'WinBox',8443:'HTTPS alt'},17:{53:'DNS',67:'DHCP',68:'DHCP',123:'NTP',161:'SNMP',162:'SNMP traps',443:'QUIC / UDP 443',500:'IKE',514:'Syslog',1194:'OpenVPN',1812:'RADIUS',1813:'RADIUS accounting',4500:'IPsec NAT-T',5353:'mDNS',51820:'WireGuard'}}
PROTO_IDS = {v.upper():k for k,v in PROTOCOLS.items()}
PROTO_IDS.update({'IPV6-ICMP':58,'ICMP6':58,'IPV6_ICMP':58,'ICMPV6':58})
MAXINT = 2**63-1
SCHEMA = '''CREATE TABLE IF NOT EXISTS flows (
 id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, exporter TEXT NOT NULL,
 src TEXT NOT NULL, dst TEXT NOT NULL, sp INTEGER NOT NULL, dp INTEGER NOT NULL,
 proto TEXT NOT NULL, service TEXT NOT NULL, direction TEXT NOT NULL,
 bytes INTEGER NOT NULL, packets INTEGER NOT NULL, in_if INTEGER NOT NULL, out_if INTEGER NOT NULL,
 sampled INTEGER NOT NULL, tcp_flags INTEGER, icmp_type INTEGER);
 CREATE INDEX IF NOT EXISTS flows_exporter_ts ON flows(exporter,ts);
 CREATE INDEX IF NOT EXISTS flows_ts ON flows(ts);'''
INSERT = 'INSERT INTO flows(ts,exporter,src,dst,sp,dp,proto,service,direction,bytes,packets,in_if,out_if,sampled,tcp_flags,icmp_type) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'

def integer(v, default=0):
    try: return int(v)
    except (ValueError, TypeError, OverflowError): return default

def ip(v): return str(ipaddress.ip_address(str(v)))

def protocol(v):
    n = integer(v, -1)
    if n >= 0: return n, PROTOCOLS.get(n, f'IP {n}')
    p = str(v or 'Unknown').upper()[:32]
    n = PROTO_IDS.get(p, -1)
    return n, PROTOCOLS.get(n, p)

def service(n, sp, dp, name):
    if n not in (6,17): return name
    ports = SERVICES[n]
    # Only infer a service when one endpoint has a known port, or both agree.
    s,d = ports.get(sp),ports.get(dp)
    if s and d and s != d: return 'Ambiguous ports'
    return s or d or 'Other '+name

class Config:
    def __init__(self):
        self.demo = os.getenv('DEMO_MODE','false').lower() == 'true'
        self.zones = zones.load(self.demo)
        self.networks = [ipaddress.ip_network(x.strip(), strict=True) for x in os.getenv('LOCAL_NETWORKS','10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7').split(',') if x.strip()]
        if self.demo: self.networks = [ipaddress.ip_network('192.168.0.0/16'), ipaddress.ip_network('192.0.2.1/32'), ipaddress.ip_network('10.50.0.0/16'), ipaddress.ip_network('10.60.0.0/16')]
        if not self.networks: raise ValueError('LOCAL_NETWORKS must not be empty')
        self.allowed = [ipaddress.ip_network(x.strip(), strict=False) for x in os.getenv('EXPORTER_ALLOWLIST','').split(',') if x.strip()]
        self.days = max(1,min(30,int(os.getenv('RETENTION_DAYS','7'))))
        self.max_rows = max(1000,min(5000000,int(os.getenv('MAX_ROWS','500000'))))
        self.down = max(0,float(os.getenv('EDGE_DOWN_MBPS','0')))
        self.up = max(0,float(os.getenv('EDGE_UP_MBPS','0')))
        self.edge = os.getenv('EDGE_EXPORTER','').strip()
        if self.demo: self.edge = '192.168.10.1'
        if self.edge: self.edge = ip(self.edge)
        self.user = os.getenv('DASHBOARD_USER','admin')
        self.password = os.getenv('DASHBOARD_PASSWORD','')
        if len(self.password) < 12 or self.password == 'change-me-now-please': raise ValueError('Set DASHBOARD_PASSWORD to a unique password of at least 12 characters')
        self.db = Path(os.getenv('DATA_DIR','/data')) / ('demo.sqlite3' if self.demo else 'flows.sqlite3')
    def local(self,a):
        a=ipaddress.ip_address(a)
        return any(a in n for n in self.networks)
    def permits(self,a):
        a=ipaddress.ip_address(a)
        return not self.allowed or any(a in n for n in self.allowed)

def normalize(m,cfg,now=None):
    now=int(time.time() if now is None else now)
    try:
        src,dst,exporter = (ip(m[k]) for k in ('src_addr','dst_addr','sampler_address'))
        if not cfg.demo and not cfg.permits(exporter): return None
        if ipaddress.ip_address(src).is_unspecified or ipaddress.ip_address(dst).is_unspecified: return None
    except (ValueError, KeyError, TypeError): return None
    b,p=integer(m.get('bytes')),integer(m.get('packets'))
    if b<=0 or p<0: return None
    rate=max(1,integer(m.get('sampling_rate'),1))
    # Store the collector receipt time. Rates are exported-byte averages, not instantaneous wire rates.
    a,z=cfg.local(src),cfg.local(dst)
    direction='internal' if a and z else 'outbound' if a else 'inbound' if z else 'external'
    sp,dp=(max(0,min(65535,integer(m.get(k)))) for k in ('src_port','dst_port'))
    n,name=protocol(m.get('proto'))
    flags=integer(m.get('tcp_flags'),-1) if n==6 else -1
    icmp_type=integer(m.get('icmp_type'),-1) if n in (1,58) else -1
    return (now,exporter,src,dst,sp,dp,name,service(n,sp,dp,name),direction,
            min(b*rate,MAXINT),min(p*rate,MAXINT),max(0,min(2**32-1,integer(m.get('in_if')))),max(0,min(2**32-1,integer(m.get('out_if')))),int(rate>1),
            flags if 0<=flags<=65535 else None,icmp_type if 0<=icmp_type<=255 else None)

class Store:
    def __init__(self,cfg):
        self.cfg=cfg
        cfg.db.parent.mkdir(parents=True,exist_ok=True)
        with self.connect() as c:
            c.execute('PRAGMA journal_mode=WAL'); c.executescript(SCHEMA+security_events.SCHEMA)
            c.execute('BEGIN IMMEDIATE')
            columns={row['name'] for row in c.execute('PRAGMA table_info(flows)')}
            for field in ('tcp_flags','icmp_type'):
                if field not in columns: c.execute(f'ALTER TABLE flows ADD COLUMN {field} INTEGER')
    @contextmanager
    def connect(self):
        c=sqlite3.connect(self.cfg.db,timeout=10)
        try:
            c.row_factory=sqlite3.Row
            c.execute('PRAGMA busy_timeout=10000')
            with c: yield c
        finally: c.close()
    def insert(self,rows):
        with self.connect() as c: c.executemany(INSERT,rows)
    def prune(self,now=None):
        now=int(time.time() if now is None else now)
        with self.connect() as c:
            c.execute('DELETE FROM flows WHERE ts < ?', (now-self.cfg.days*86400,))
            c.execute('DELETE FROM security_events WHERE ts < ?', (now-self.cfg.days*86400,))
            c.execute('DELETE FROM security_events WHERE id IN (SELECT id FROM security_events ORDER BY id DESC LIMIT -1 OFFSET 50000)')
            c.execute('DELETE FROM flows WHERE id IN (SELECT id FROM flows ORDER BY id DESC LIMIT -1 OFFSET ?)',(self.cfg.max_rows,))
    def exporters(self):
        with self.connect() as c:
            return [dict(r) for r in c.execute('''SELECT exporter,MAX(flow_seen) last_seen,MAX(observed) observed
                FROM (SELECT exporter,MAX(ts) flow_seen,MAX(ts) observed FROM flows GROUP BY exporter
                      UNION ALL
                      SELECT exporter,NULL,MAX(ts) FROM security_events WHERE action IN ('new','invalid') GROUP BY exporter)
                GROUP BY exporter ORDER BY observed DESC,exporter''')]
    def dashboard(self,exporter,minutes,now=None):
        now=int(time.time() if now is None else now); start=now-minutes*60
        choices=self.exporters()
        if not exporter: exporter=self.cfg.edge or (choices[0]['exporter'] if choices else '')
        step=max(10,minutes*60//60)
        where=' WHERE exporter=? AND ts>=? AND ts<=? '
        args=(exporter,start,now)
        def query(c,sql,params=args): return [dict(r) for r in c.execute(sql,params)]
        # TOTAL avoids integer overflow in sums; values are estimates at very large counts.
        with self.connect() as c:
            c.execute('BEGIN')
            dirs=query(c,'SELECT direction,TOTAL(bytes) bytes,TOTAL(packets) packets,COUNT(*) records,SUM(sampled) sampled FROM flows'+where+'GROUP BY direction')
            breakdown=lambda field,limit: query(c,f'SELECT {field} name,TOTAL(bytes) bytes,COUNT(*) records FROM flows'+where+f'GROUP BY {field} ORDER BY bytes DESC LIMIT {limit}')
            protos=breakdown('proto',20); services=breakdown('service',20)
            pairs=query(c,'SELECT src,dst,sp,dp,proto,service,direction,TOTAL(bytes) bytes,TOTAL(packets) packets,COUNT(*) records FROM flows'+where+'GROUP BY src,dst,sp,dp,proto,service,direction ORDER BY bytes DESC LIMIT 40')
            hosts=query(c,'SELECT ip,TOTAL(bytes) bytes FROM (SELECT src ip,bytes FROM flows'+where+"AND direction IN ('internal','outbound') UNION ALL SELECT dst ip,bytes FROM flows"+where+"AND direction IN ('internal','inbound')) GROUP BY ip ORDER BY bytes DESC LIMIT 15",args+args)
            interfaces=query(c,'SELECT in_if,out_if,TOTAL(bytes) bytes FROM flows'+where+'GROUP BY in_if,out_if ORDER BY bytes DESC LIMIT 15')
            trends=query(c,'SELECT (ts / ?) * ? bucket,direction,TOTAL(bytes) bytes FROM flows'+where+'GROUP BY bucket,direction ORDER BY bucket',(step,step)+args)
            inbound=query(c,'SELECT dst,dp,proto,service,TOTAL(bytes) bytes,COUNT(*) records FROM flows'+where+"AND direction='inbound' GROUP BY dst,dp,proto,service ORDER BY bytes DESC LIMIT 15")
            new_events=where+"AND action='new' "
            attempts=query(c,'SELECT src,dst,proto,port dp,COUNT(*) records FROM security_events'+new_events+'GROUP BY src,dst,proto,port ORDER BY records DESC,src,dst,proto,port LIMIT 25')
            new_targets=query(c,'SELECT dst,proto,port dp,COUNT(DISTINCT src) sources,COUNT(*) records FROM security_events'+new_events+'GROUP BY dst,proto,port ORDER BY sources DESC,records DESC,dst,proto,port LIMIT 15')
        by={r['direction']:r for r in dirs}
        totals={d:by.get(d,{'direction':d,'bytes':0,'packets':0,'records':0,'sampled':0}) for d in DIRECTIONS}
        last_seen=next((r['last_seen'] for r in choices if r['exporter']==exporter),None)
        return {'exporters':choices,'exporter':exporter,'last_seen':last_seen,'now':now,'start':start,'minutes':minutes,'bucket_seconds':step,'directions':totals,'protocols':protos,'services':services,'pairs':pairs,'hosts':hosts,'interfaces':interfaces,'trends':trends,'inbound_targets':inbound,'inbound_attempts':attempts,'inbound_new_targets':new_targets,'demo':self.cfg.demo,'networks':[str(n) for n in self.cfg.networks],'capacity':{'inbound':self.cfg.down if exporter==self.cfg.edge else 0,'outbound':self.cfg.up if exporter==self.cfg.edge else 0}}

class Runtime:
    def __init__(self,cfg,store):
        self.cfg,self.store=cfg,store
        self.q=queue.Queue(maxsize=10000); self.stop=threading.Event(); self.child=None
        self.dropped=0; self.invalid=0; self.failed=0; self.running=False
        self.discovery=Discovery(cfg,self.stop)
    def submit(self,m):
        row=normalize(m,self.cfg)
        if row is None: self.invalid+=1; return
        try: self.q.put_nowait(row)
        except queue.Full: self.dropped+=1
    def writer(self):
        last=0
        while not self.stop.is_set() or not self.q.empty():
            batch=[]
            try: batch.append(self.q.get(timeout=.5))
            except queue.Empty: pass
            while len(batch)<1000:
                try: batch.append(self.q.get_nowait())
                except queue.Empty: break
            try:
                if batch: self.store.insert(batch)
                if time.monotonic()-last>60:
                    self.store.prune(); last=time.monotonic()
            except sqlite3.Error:
                self.failed+=len(batch); LOG.exception('Database write/prune failed')
    def collector(self):
        while not self.stop.is_set():
            try:
                self.child=subprocess.Popen(['/usr/local/bin/goflow2','-addr','127.0.0.1:8081','-listen','netflow://:2055','-format=json'],stdout=subprocess.PIPE,text=True,encoding='utf-8',errors='replace',bufsize=1)
                self.running=True
                for line in self.child.stdout:
                    if self.stop.is_set(): break
                    try:
                        obj=json.loads(line)
                        if isinstance(obj,dict): self.submit(obj)
                        else: self.invalid+=1
                    except (ValueError,TypeError): self.invalid+=1
                self.child.wait()
            except OSError: LOG.exception('Collector failed to start')
            finally: self.running=False
            if not self.stop.is_set():
                LOG.warning('Collector exited; restarting'); self.stop.wait(3)
    def demo(self):
        self.running=True
        rng=random.Random(42)
        while not self.stop.is_set():
            for _ in range(25):
                local=[f'192.168.10.{i}' for i in (11,12,13,20,30)]+['192.168.20.10']
                external=['203.0.113.10','203.0.113.20','192.0.2.44']
                s,d=rng.choice(local),rng.choice(external); sp,dp=rng.randint(40000,60000),rng.choice([443,443,53,80,22]); proto=17 if dp==53 else 6
                mode=rng.choice(['inbound','inbound','outbound','internal'])
                if mode=='inbound': s,d,sp,dp=d,s,dp,sp
                if mode=='internal': d='192.168.20.10' if s!='192.168.20.10' else '192.168.10.11'; dp=445; proto=6
                self.submit({'sampler_address':'192.168.10.1','src_addr':s,'dst_addr':d,'src_port':sp,'dst_port':dp,'proto':proto,'bytes':rng.randint(50000,25000000),'packets':rng.randint(100,10000),'in_if':1,'out_if':2})
            for src,dst,sp,dp,proto,amount in [('203.0.113.77','192.0.2.1',53000,500,17,900),('192.168.10.12','203.0.113.55',52000,443,6,350000),('198.51.100.20','192.0.2.1',0,0,50,400000),('10.50.10.15','192.168.20.10',52100,443,6,800000),('192.168.20.10','10.60.10.25',443,52101,6,300000),('192.168.10.11','192.168.20.10',52200,443,6,1800000),('192.168.10.20','192.168.10.30',52000,53,17,150000)]:
                self.submit({'sampler_address':'192.168.10.1','src_addr':src,'dst_addr':dst,'src_port':sp,'dst_port':dp,'proto':proto,'bytes':amount,'packets':10})
            self.stop.wait(1)
        self.running=False

class Handler(BaseHTTPRequestHandler):
    server_version='NetFlowVision/0.3'
    def send(self,status,body,ctype='application/json; charset=utf-8',extra=None):
        self.send_response(status); self.send_header('Content-Type',ctype); self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('X-Frame-Options','DENY'); self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'")
        for k,v in (extra or {}).items(): self.send_header(k,v)
        self.end_headers(); self.wfile.write(body)
    def json(self,status,obj): self.send(status,json.dumps(obj,allow_nan=False).encode())
    def authorized(self):
        cfg=self.server.runtime.cfg
        expected='Basic '+base64.b64encode(f'{cfg.user}:{cfg.password}'.encode()).decode()
        return hmac.compare_digest(self.headers.get('Authorization','').encode(),expected.encode())
    def do_GET(self):
        u=urlsplit(self.path); rt=self.server.runtime
        if u.path=='/healthz': return self.json(200 if rt.running else 503,{'ok':rt.running})
        if not self.authorized(): return self.send(401,b'Authentication required','text/plain',{'WWW-Authenticate':'Basic realm="DynNetFlow Vision"'})
        if u.path in ('/api/dashboard','/api/topology'):
            q=parse_qs(u.query); minutes=integer(q.get('minutes',['15'])[0],15)
            if minutes not in (5,15,60,360,1440): return self.json(400,{'error':'Invalid time range'})
            exporter=q.get('exporter',[''])[0]
            try:
                if exporter: exporter=ip(exporter)
                if u.path=='/api/topology':
                    device=q.get('device',[''])[0]
                    return self.json(200,topology.build(rt.store,rt.discovery,exporter,minutes,device=ip(device) if device else ''))
                data=rt.store.dashboard(exporter,minutes)
                data['collector']={'running':rt.running,'queue':rt.q.qsize(),'dropped':rt.dropped,'ignored':rt.invalid,'write_failed':rt.failed}
                return self.json(200,data)
            except ValueError: return self.json(400,{'error':'Invalid exporter or device'})
            except sqlite3.Error: LOG.exception('Query failed'); return self.json(503,{'error':'Database busy or unavailable'})
        static={'/':('index.html','text/html'),'/app.js':('app.js','text/javascript'),'/style.css':('style.css','text/css'),'/topology.js':('topology.js','text/javascript')}
        if u.path in static:
            file,ct=static[u.path]; return self.send(200,(ROOT/'web'/file).read_bytes(),ct+'; charset=utf-8')
        return self.json(404,{'error':'Not found'})
    def log_message(self,*args): pass

def main():
    logging.basicConfig(level=logging.INFO,format='%(asctime)s %(levelname)s %(message)s')
    cfg=Config(); store=Store(cfg); runtime=Runtime(cfg,store)
    threading.Thread(target=runtime.discovery.run,daemon=True).start()
    threading.Thread(target=security_events.run,args=(cfg,store,runtime.stop),daemon=True).start()
    writer=threading.Thread(target=runtime.writer,daemon=True); writer.start()
    collector=threading.Thread(target=runtime.demo if cfg.demo else runtime.collector,daemon=True); collector.start()
    server=ThreadingHTTPServer(('0.0.0.0',int(os.getenv('HTTP_PORT','8080'))),Handler); server.runtime=runtime
    def shutdown(*_): threading.Thread(target=server.shutdown,daemon=True).start()
    signal.signal(signal.SIGTERM,shutdown); signal.signal(signal.SIGINT,shutdown)
    LOG.info('Dashboard started (demo=%s)',cfg.demo)
    try: server.serve_forever()
    finally:
        runtime.stop.set()
        if runtime.child and runtime.child.poll() is None: runtime.child.terminate()
        collector.join(3); writer.join(10); server.server_close()

if __name__=='__main__': main()
