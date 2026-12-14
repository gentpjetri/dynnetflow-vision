"""Bounded read-only discovery. No probing of passive flow endpoints."""
import ipaddress, json, logging, os, re, subprocess, threading, time
from concurrent.futures import ThreadPoolExecutor
from collections import deque
from pathlib import Path
import rest_discovery

LOG=logging.getLogger('vision.discovery')
def address(value):
    try:
        a=ipaddress.ip_address(str(value).split('%')[0]); return str(a) if not (a.is_unspecified or a.is_multicast or a.is_loopback or a.is_link_local) else None
    except ValueError: return None

def prefix(value):
    try: return str(ipaddress.ip_interface(value))
    except (ValueError,TypeError): return None

def clean(v): return str(v or '')[:160]
def yes(v): return str(v).lower()=='true'
def split(v): return [s.strip() for s in v.split(',') if s.strip()]
def networks(values, *, strict=True):
    return [ipaddress.ip_network(value, strict=strict) for value in values]


def text_list(values, field, limit=256):
    if not isinstance(values, list) or len(values)>limit or any(not isinstance(value,str) or not value.strip() for value in values):
        raise ValueError(f'{field} requires an array of nonempty strings')
    return values


def snmp_arguments(version, credentials):
    fields={'v3':('username','auth_passphrase','privacy_passphrase'),'v2c':('community',)}
    if version not in fields or not isinstance(credentials,dict):
        raise ValueError('Invalid SNMP credentials or version')
    if not all(isinstance(credentials.get(key),str) and credentials[key] and '\x00' not in credentials[key] for key in fields[version]):
        raise ValueError('Incomplete SNMP credentials')
    if version=='v2c':
        return ('-v2c','-c',credentials['community'])
    return ('-v3','-l','authPriv','-u',credentials['username'],'-a','SHA','-A',credentials['auth_passphrase'],
            '-x','AES','-X',credentials['privacy_passphrase'])


class Settings:
    def __init__(self,cfg,live=None,*,config_dir=Path('/config')):
        if live is None:
            self.load_environment()
        else:
            self.load_live(live,config_dir)
        self.enabled=self.enabled and not cfg.demo
        if self.enabled:
            self.seeds=list(dict.fromkeys([*self.seeds,*self.rest_profiles]))
            if not self.scope:
                raise ValueError('Discovery requires an explicit scope')
            if live is None and not self.seeds:
                raise ValueError('Discovery requires explicit seeds')
            if any(not self.permits(seed) for seed in self.seeds):
                raise ValueError('A discovery seed is outside the authorized scope')
            if live is not None and len(self.seeds)>self.limit:
                raise ValueError('Discovery seed count exceeds max_devices')

    def load_environment(self):
        self.enabled=yes(os.getenv('DISCOVERY_ENABLED','false'))
        self.interval=max(60,min(3600,int(os.getenv('DISCOVERY_INTERVAL','300'))))
        self.limit=max(1,min(64,int(os.getenv('DISCOVERY_MAX_DEVICES','24'))))
        self.scope=networks(split(os.getenv('DISCOVERY_SCOPE','')))
        self.seeds=list(dict.fromkeys(split(os.getenv('DISCOVERY_SEEDS',''))))
        v3=networks(split(os.getenv('SNMP_TARGETS','')),strict=False)
        v2=networks(split(os.getenv('SNMP_V2_TARGETS','')),strict=False)
        community=os.getenv('SNMP_COMMUNITY','')
        user,auth,priv=(os.getenv(key,'') for key in ('SNMP_V3_USER','SNMP_V3_AUTH_PASSWORD','SNMP_V3_PRIV_PASSWORD'))
        self.snmp_profiles=[]
        if v2:
            args=('-v2c','-c',community) if community else ()
            self.snmp_profiles.extend((net,args) for net in v2)
        if user and auth and priv:
            args=snmp_arguments('v3',{'username':user,'auth_passphrase':auth,'privacy_passphrase':priv})
            self.snmp_profiles.extend((net,args) for net in v3)
        elif community and not v2:
            self.snmp_profiles.extend((net,('-v2c','-c',community)) for net in v3)
        self.rest_profiles=rest_discovery.load_profiles(os.getenv('REST_CONFIG','/config/rest-devices.json')) if self.enabled and yes(os.getenv('REST_ENABLED','false')) else {}

    def load_live(self,config,config_dir):
        fields={'enabled','interval','max_devices','scope','seeds','snmp_profiles','rest_credentials','rest_devices'}
        if not isinstance(config,dict) or set(config)-fields:
            raise ValueError('Unrecognized discovery configuration fields')
        self.enabled=config.get('enabled',True)
        self.interval=config.get('interval',300)
        self.limit=config.get('max_devices',24)
        if type(self.enabled) is not bool or type(self.interval) is not int or not 60<=self.interval<=3600:
            raise ValueError('Invalid discovery enabled flag or interval')
        if type(self.limit) is not int or not 1<=self.limit<=64:
            raise ValueError('Invalid discovery device limit')
        self.scope=networks(text_list(config.get('scope',[]),'scope'))
        self.seeds=[str(ipaddress.ip_address(seed)) for seed in text_list(config.get('seeds',[]),'seeds',64)]
        profiles=config.get('snmp_profiles',[])
        if not isinstance(profiles,list) or len(profiles)>64:
            raise ValueError('Invalid SNMP profiles')
        snmp={}
        for profile in profiles:
            if not isinstance(profile,dict) or profile.get('version') not in ('v2c','v3'):
                raise ValueError('Invalid SNMP profile')
            args=snmp_arguments(profile['version'],profile)
            targets=text_list(profile.get('targets'),'SNMP targets')
            if not targets:
                raise ValueError('SNMP profiles require targets')
            for target in networks(targets,strict=False):
                if target in snmp:
                    raise ValueError('Duplicate SNMP target network')
                snmp[target]=args
        self.snmp_profiles=sorted(snmp.items(),key=lambda item:-item[0].prefixlen)
        credentials=config.get('rest_credentials',{})
        if not isinstance(credentials,dict) or len(credentials)>64:
            raise ValueError('Invalid REST credentials')
        self.rest_profiles=rest_discovery.parse_profiles(config.get('rest_devices',[]),credentials,config_dir=config_dir)

    def permits(self,a):
        a=address(a)
        return bool(a and any(ipaddress.ip_address(a) in network for network in self.scope))

    def snmp_args(self,a):
        if not self.permits(a):
            return ()
        ip=ipaddress.ip_address(a)
        return next((args for network,args in self.snmp_profiles if ip in network),())

    def can_poll(self,a):
        return self.enabled and (bool(self.snmp_args(a)) or a in self.rest_profiles)

def device(host,name,source): return {'ip':host,'name':name,'source':source,'seen':int(time.time()),'interfaces':[],'addresses':[],'neighbors':[],'endpoints':[],'peers':[],'warnings':[]}

def tunnel_interface(name, metadata):
    return metadata.get('type')=='131' or bool(re.search(r'(?:^|[^a-z0-9])(?:vti|ipsec|tunnel|xfrm|gre|ipip)\d*(?=$|[^a-z0-9])',name,re.I))

def tunnel_links(device):
    """Infer the other usable address of a discovered point-to-point tunnel."""
    interfaces={i['name']:i for i in device['interfaces']}
    local={device['ip'],*(r['cidr'].split('/')[0] for r in device['addresses'])}
    for row in device['addresses']:
        interface=row['interface']; metadata=interfaces.get(interface,{})
        if metadata.get('up') is False:
            continue
        if not tunnel_interface(interface,metadata):
            continue
        try:
            link=ipaddress.ip_interface(row['cidr'])
        except ValueError:
            continue
        network=link.network
        if network.prefixlen not in ({30,31} if network.version==4 else {127}):
            continue
        if not address(link.ip):
            continue
        hosts=list(network.hosts())
        if link.ip not in hosts:
            continue
        peer=next(ip for ip in hosts if ip!=link.ip)
        if str(peer) not in local and address(peer):
            yield {'ip':str(peer),'local_ip':str(link.ip),'network':str(network),'interface':interface}

def parse_walk(output,oid):
    result={}; base=oid.strip('.')+'.'
    for line in output.splitlines():
        parts=line.split(None,1)
        if len(parts)!=2: continue
        key,val=parts; key=key.strip('.')
        if not key.startswith(base) or 'No Such' in val or 'No more' in val: continue
        result[key[len(base):]]=val.strip().strip('"')
    return result

def ip_mib_addresses(indices,prefixes):
    """Read IP-MIB interface addresses and their optional prefix row pointers."""
    prefix_entry=['1','3','6','1','2','1','4','32','1']
    for key,index in indices.items():
        try:
            family,size,*octets=map(int,key.split('.'))
            if (family,size) not in ((1,4),(2,16)) or len(octets)!=size:
                continue
            ip=ipaddress.ip_address(bytes(octets))
            if not address(ip):
                continue
        except ValueError:
            continue
        length=ip.max_prefixlen
        pointer=prefixes.get(key,'').strip('.').split('.')
        row=pointer[len(prefix_entry):]
        if pointer[:len(prefix_entry)]==prefix_entry and len(row)==size+5 and row[1:4]==[index,str(family),str(size)]:
            try:
                network=ipaddress.ip_network((ipaddress.ip_address(bytes(map(int,row[4:-1]))),int(row[-1])))
                if network.prefixlen and ip in network:
                    if family==1 and network.num_addresses>2 and ip in (network.network_address,network.broadcast_address):
                        continue
                    length=network.prefixlen
            except ValueError:
                pass
        yield str(ip),index,length

class SNMP:
    def __init__(self,s): self.s=s
    def walk(self,host,oid):
        s=self.s
        # Net-SNMP accepts v3 authPriv or v2c; secrets are visible to privileged local process inspection.
        args=['snmpwalk','-On','-Oq','-Oe','-t','2','-r','1']
        profile=s.snmp_args(host)
        if not profile: return {}
        args.extend(profile)
        args+=['udp6:['+host+']:161' if ':' in host else 'udp:'+host+':161',oid]
        out=subprocess.run(args,capture_output=True,text=True,timeout=6,check=False)
        if out.returncode: return {}
        return parse_walk(out.stdout[:2_000_000],oid)
    def poll(self,host):
        name=self.walk(host,'.1.3.6.1.2.1.1.5').get('0')
        if not name: raise ValueError('SNMP identity unavailable')
        d=device(host,clean(name),'SNMP')
        def read(oid):
            try: return self.walk(host,oid)
            except (OSError,subprocess.TimeoutExpired): d['warnings'].append('SNMP table unavailable: '+oid); return {}
        names=read('.1.3.6.1.2.1.31.1.1.1.1') or read('.1.3.6.1.2.1.2.2.1.2')
        states=read('.1.3.6.1.2.1.2.2.1.8')
        types=read('.1.3.6.1.2.1.2.2.1.3')
        for k in dict.fromkeys([*names,*types]):
            d['interfaces'].append({'name':clean(names.get(k,k)),'ifindex':k,'type':types.get(k),'up':states.get(k)=='1' if k in states else None})
        index_oid='.1.3.6.1.2.1.4.20.1.2'
        mask_oid='.1.3.6.1.2.1.4.20.1.3'
        idx=read(index_oid) or read(index_oid)
        masks=read(mask_oid)
        if idx.keys()-masks.keys():
            masks.update(read(mask_oid))
        for a,i in idx.items():
            p=prefix(a+'/'+masks.get(a,''))
            if p: d['addresses'].append({'cidr':p,'interface':clean(names.get(i,i))})
        # Keep established IPv4 table values and fill in addresses from the current IP-MIB.
        existing={r['cidr'].split('/')[0] for r in d['addresses']}
        modern=read('.1.3.6.1.2.1.4.34.1.3')
        if modern:
            for ip,index,length in ip_mib_addresses(modern,read('.1.3.6.1.2.1.4.34.1.5')):
                if ip not in existing:
                    d['addresses'].append({'cidr':f'{ip}/{length}','interface':clean(names.get(index,index))})
        # LLDP remote management address is encoded in the index of lldpRemManAddrIfSubtype.
        rem=read('.1.0.8802.1.1.2.1.4.2.1.3'); sysnames=read('.1.0.8802.1.1.2.1.4.1.1.9'); ports=read('.1.0.8802.1.1.2.1.4.1.1.7'); localports=read('.1.0.8802.1.1.2.1.3.7.1.3')
        for k in rem:
            try:
                p=list(map(int,k.split('.'))); subtype,length=p[3:5]; raw=p[5:]
                if (subtype,length) not in ((1,4),(2,16)) or len(raw)!=length: continue
                a=address(str(ipaddress.ip_address(bytes(raw))))
                if a: d['neighbors'].append({'ip':a,'name':clean(sysnames.get('.'.join(k.split('.')[:3]))),'interface':clean(localports.get(str(p[1]),'LLDP port '+str(p[1]))),'remote_interface':clean(ports.get('.'.join(k.split('.')[:3]))),'evidence':'LLDP management address','kind':'neighbor'})
            except (ValueError,IndexError): continue
        arp=read('.1.3.6.1.2.1.4.22.1.2')
        for k,v in arp.items():
            i,_,a=k.partition('.'); a=address(a)
            if a: d['endpoints'].append({'ip':a,'mac':clean(v),'interface':clean(names.get(i,i))})
        return d


class Discovery:
    def __init__(self,cfg,stop):
        self.cfg=cfg; self.stop=stop; self.lock=threading.Lock(); self.devices={}; self.errors={}; self.last=None
        self.s=Settings(cfg,{'enabled':False})
        self.config_path=Path(os.getenv('DISCOVERY_CONFIG','/config/discovery.json'))
        self.rest_path=Path(os.getenv('REST_CONFIG','/config/rest-devices.json'))
        self.config_signature=None
        self.using_live_file=False
        self.config_error=None
        if not cfg.demo:
            self.reload_config(initial=True)

    @staticmethod
    def file_signature(path):
        try:
            stat=path.stat()
        except FileNotFoundError:
            return None
        return stat.st_ino,stat.st_size,stat.st_mtime_ns,stat.st_ctime_ns

    def reload_config(self, *, initial=False):
        """Apply a whole validated snapshot between discovery cycles."""
        key=None
        try:
            signature=self.file_signature(self.config_path)
            key=('live',signature) if signature is not None else ('legacy',self.file_signature(self.rest_path))
            if key==self.config_signature:
                # Retry transient read failures even if the file metadata did not change.
                if self.config_error!='Discovery configuration could not be read':
                    return False
            if signature is not None:
                with self.config_path.open('rb') as file:
                    raw=file.read(262145)
                if self.file_signature(self.config_path)!=signature:
                    raise OSError('Discovery configuration changed while reading')
                if len(raw)>262144:
                    raise ValueError('Discovery configuration too large')
                document=json.loads(raw)
                if not isinstance(document,dict):
                    raise ValueError('Discovery configuration requires an object')
                updated=Settings(self.cfg,document,config_dir=self.config_path.parent)
            elif self.using_live_file:
                raise FileNotFoundError('Private discovery configuration is missing')
            else:
                updated=Settings(self.cfg)
        except (OSError,ValueError,TypeError,RecursionError) as exc:
            # Parser errors can contain raw values, so only publish fixed status text.
            if initial and key and key[0]=='legacy':
                raise ValueError('Invalid legacy discovery configuration') from None
            message='Discovery configuration could not be read' if isinstance(exc,OSError) else 'Invalid discovery configuration; last valid settings retained'
            if message!=self.config_error:
                LOG.warning('%s',message)
            with self.lock:
                self.config_error=message
                if not isinstance(exc,OSError):
                    self.config_signature=key
            return False
        with self.lock:
            self.s=updated
            self.config_signature=key
            self.using_live_file=signature is not None
            self.config_error=None
            self.devices={ip:device for ip,device in self.devices.items() if updated.can_poll(ip)}
            self.errors={ip:message for ip,message in self.errors.items() if updated.can_poll(ip)}
            if not updated.enabled:
                self.last=None
        return True

    def snapshot(self):
        with self.lock:
            errors=dict(self.errors)
            if self.config_error:
                errors['Configuration']=self.config_error
            return list(self.devices.values()),errors,self.last
    def poll(self,a):
        s=self.s
        if not s.can_poll(a): raise ValueError('No authorized credential profile')
        snapshot=None; warnings=[]
        if s.snmp_args(a):
            try:
                snapshot=SNMP(s).poll(a)
            except (ValueError,OSError,subprocess.TimeoutExpired):
                warnings.append('SNMP inventory unavailable')
        if a in s.rest_profiles:
            try:
                rest=rest_discovery.poll(a,s.rest_profiles[a])
            except (ValueError,OSError) as exc:
                warnings.append(str(exc) if isinstance(exc,ValueError) and str(exc).startswith('REST ') else 'REST inventory unavailable')
            else:
                if snapshot is None:
                    snapshot=device(a,clean(rest['name']) or a,'REST')
                else:
                    snapshot['source']='SNMP + REST'
                snapshot['tunnel_transports']=rest.get('tunnel_transports',[])
                snapshot['ipsec_policies']=rest.get('ipsec_policies',[])
                snapshot['ipsec_associations']=rest.get('ipsec_associations',[])
                for key,fields in {'interfaces':('name',),'addresses':('cidr','interface'),
                                   'neighbors':('ip','interface'),'endpoints':('ip','interface'),'peers':('ip','id')}.items():
                    existing={tuple(row.get(field) for field in fields):row for row in snapshot[key]}
                    for row in rest[key]:
                        identity=tuple(row.get(field) for field in fields)
                        if identity not in existing:
                            snapshot[key].append(row); existing[identity]=row
                        elif key=='interfaces':
                            known=existing[identity]
                            for field in ('type','up'):
                                if known.get(field) is None and row.get(field) is not None:
                                    known[field]=row[field]
                warnings.extend(rest['warnings'])
        if snapshot is None:
            raise ValueError('; '.join(warnings) or 'No authorized inventory available')
        snapshot['warnings'].extend(warnings)
        return snapshot
    def cycle(self):
        todo=deque(self.s.seeds); visited=set(); found={}; errors={}; known_interfaces=set()
        with ThreadPoolExecutor(max_workers=4) as pool:
            while todo and len(visited)<self.s.limit and not self.stop.is_set():
                batch=[]
                while todo and len(batch)<4 and len(visited)<self.s.limit:
                    a=address(todo.popleft())
                    if not a or a in visited or (a in known_interfaces and a not in self.s.seeds): continue
                    if not self.s.can_poll(a):
                        errors[a]='No authorized credential profile'; continue
                    visited.add(a); batch.append(a)
                for a,f in [(a,pool.submit(self.poll,a)) for a in batch]:
                    try:
                        d=f.result(); found[a]=d
                        known_interfaces.update(r['cidr'].split('/')[0] for r in d['addresses'])
                        for n in (*d['neighbors'],*tunnel_links(d)):
                            if self.s.can_poll(n['ip']) and n['ip'] not in visited and n['ip'] not in todo: todo.append(n['ip'])
                    except ValueError as e: errors[a]=str(e)
                    except Exception as e: errors[a]=type(e).__name__+': discovery unavailable'
        with self.lock:
            now=int(time.time())
            for a,d in self.devices.items():
                if a not in found and self.s.can_poll(a) and now-d['seen']<=86400 and len(found)<self.s.limit:
                    found[a]={**d,'stale':True}
            self.devices=found; self.errors=errors; self.last=now

    def run(self):
        if self.cfg.demo:
            with self.lock: self.devices={d['ip']:d for d in demo_devices_extended()}; self.last=int(time.time())
            return
        next_poll=0
        while not self.stop.is_set():
            if self.reload_config():
                next_poll=0
            if self.s.enabled and time.monotonic()>=next_poll:
                try: self.cycle()
                except Exception: LOG.exception('Discovery cycle failed')
                next_poll=time.monotonic()+self.s.interval
            self.stop.wait(min(2,max(0,next_poll-time.monotonic())) if self.s.enabled else 2)

def demo_devices():
    a=device('192.168.10.1','Edge router','Demo discovery'); b=device('192.168.10.2','Core switch','Demo SNMP'); c=device('192.168.20.1','Site firewall','Demo discovery')
    a['addresses']=[{'cidr':'192.168.10.1/24','interface':'bridge'},{'cidr':'192.0.2.1/24','interface':'ether1'}]; b['addresses']=[{'cidr':'192.168.10.2/24','interface':'mgmt'}]; c['addresses']=[{'cidr':'192.168.20.1/24','interface':'lan'},{'cidr':'192.168.10.3/24','interface':'uplink'}]
    a['neighbors']=[{'ip':b['ip'],'name':b['name'],'interface':'ether2','remote_interface':'port1','kind':'neighbor','evidence':'Demo LLDP'}]; b['neighbors']=[{'ip':a['ip'],'interface':'port1','kind':'neighbor','evidence':'Demo LLDP'},{'ip':c['ip'],'name':c['name'],'interface':'port2','kind':'neighbor','evidence':'Demo LLDP'}]
    b['endpoints']=[{'ip':'192.168.10.11','interface':'port3','mac':'02:00:00:00:00:11'}]; c['endpoints']=[{'ip':'192.168.20.10','interface':'lan','mac':'02:00:00:00:00:20'}]; a['peers']=[{'ip':'198.51.100.20','state':'established','evidence':'Demo IPsec active peer'}]
    return [a,b,c]


def demo_devices_extended():
    a,b,c=demo_devices(); c['name']='Internal firewall'
    e=device('192.168.10.4','Edge firewall','Demo discovery'); e['addresses']=[{'cidr':'192.168.10.4/24','interface':'inside'}]; e['peers']=[{'ip':'198.51.100.30','state':'established','evidence':'Demo IPsec active peer'}]
    e['neighbors']=[{'ip':a['ip'],'kind':'neighbor','evidence':'Demo LLDP','interface':'wan'},{'ip':c['ip'],'kind':'neighbor','evidence':'Demo LLDP','interface':'inside'}]
    return [a,b,c,e]
