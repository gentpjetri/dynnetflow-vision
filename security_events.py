"""Optional explicit RouterOS firewall log ingestion, IPv4 only, no payload storage."""
import ipaddress,os,re,socket,time,logging,sqlite3
LOG=logging.getLogger('vision.security')
SCHEMA='''CREATE TABLE IF NOT EXISTS security_events(id INTEGER PRIMARY KEY,ts INTEGER NOT NULL,exporter TEXT NOT NULL,src TEXT NOT NULL,dst TEXT NOT NULL,proto TEXT NOT NULL,port INTEGER NOT NULL,action TEXT NOT NULL); CREATE INDEX IF NOT EXISTS security_ts ON security_events(exporter,ts);'''
PAT=re.compile(r'\bproto\s+([A-Z0-9][A-Z0-9_/-]{0,19})(?:\s*\(([^)]*)\))?[^,]*,\s*(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?\s*->\s*(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?',re.I)

def parse(text,exporter,now=None):
    m=PAT.search(text); tag=re.search(r'(?<![\w-])NFV-(DENY|ALLOW|NEW|INVALID)(?![\w-])',text)
    if not m or not tag or tag.start()>m.start(): return None
    try: source=ipaddress.IPv4Address(m[3]); d=str(ipaddress.IPv4Address(m[5])); port=int(m[6] or 0)
    except ValueError: return None
    if port>65535: return None
    proto=m[1].upper(); action=tag[1].lower()
    if action in ('new','invalid'):
        context=text[tag.end():m.start()]
        state=re.search(r'\bconnection-state:\s*([\w-]+)',context,re.I)
        if not source.is_global or source.is_multicast or (state and state[1].lower()!=action): return None
        if not re.match(r'\s*(?:input|forward)\s*:',context,re.I): return None
        if proto=='TCP':
            flags=set(re.findall(r'[A-Z]+',(m[2] or '').upper()))
            if action=='new' and ('SYN' not in flags or flags & {'ACK','RST','FIN'}): return None
            if action=='invalid' and {'SYN','ACK'} <= flags: return None
    return (int(time.time() if now is None else now),exporter,str(source),d,proto,port,action)

def run(cfg,store,stop):
    if cfg.demo:
        while not stop.is_set():
            try:
                with store.connect() as c: c.executemany('INSERT INTO security_events(ts,exporter,src,dst,proto,port,action) VALUES(?,?,?,?,?,?,?)',[(int(time.time()),'192.168.10.1',src,dst,'TCP',port,'deny') for src,dst,port in [('203.0.113.99','192.0.2.1',22)]*24+[('203.0.113.98','192.0.2.1',23)]*22+[(f'203.0.113.{i}','192.168.10.4',443) for i in range(110,115) for _ in range(21)]])
            except sqlite3.Error: LOG.warning('Demo security write failed')
            stop.wait(8)
        return
    if os.getenv('SYSLOG_ENABLED','false').lower()!='true': return
    allowed=[ipaddress.ip_network(x.strip(),strict=False) for x in os.getenv('SYSLOG_ALLOWLIST','').split(',') if x.strip()]
    if not allowed: LOG.error('Syslog disabled: explicit SYSLOG_ALLOWLIST required'); return
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.bind(('0.0.0.0',5514)); s.settimeout(1)
        window=int(time.monotonic()); count=0
        while not stop.is_set():
            try: data,peer=s.recvfrom(8192)
            except socket.timeout: continue
            if not any(ipaddress.ip_address(peer[0]) in n for n in allowed): continue
            t=int(time.monotonic())
            if t!=window: window=t; count=0
            if count>=100: continue
            row=parse(data.decode('utf-8','replace'),peer[0])
            if row:
                count+=1
                try:
                    with store.connect() as c: c.execute('INSERT INTO security_events(ts,exporter,src,dst,proto,port,action) VALUES(?,?,?,?,?,?,?)',row)
                except sqlite3.Error: LOG.warning('Security event write failed')
