import ipaddress, os, tempfile, threading, unittest, time
from unittest.mock import patch, PropertyMock
from app import Config, Store, normalize
from discovery import Discovery
from topology import build
from security_events import parse

class VisionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.env=patch.dict(os.environ,{'DATA_DIR':self.tmp.name,'LOCAL_NETWORKS':'10.0.0.0/8,fd00::/8','DASHBOARD_PASSWORD':'test-password-123','EXPORTER_ALLOWLIST':'10.0.0.1,10.0.0.2','EDGE_EXPORTER':'10.0.0.1','EDGE_DOWN_MBPS':'500','EDGE_UP_MBPS':'100','DEMO_MODE':'false','RETENTION_DAYS':'7','MAX_ROWS':'1000'},clear=True); self.env.start()
        self.cfg=Config(); self.store=Store(self.cfg); self.now=int(time.time())
    def tearDown(self): self.env.stop(); self.tmp.cleanup()
    def row(self,src='10.1.1.2',dst='203.0.113.1',**extra):
        m={'src_addr':src,'dst_addr':dst,'sampler_address':'10.0.0.1','bytes':1000,'packets':10,'proto':'TCP','src_port':50000,'dst_port':443,'in_if':1,'out_if':2}; m.update(extra)
        return normalize(m,self.cfg,self.now)
    def test_directions_and_ipv6(self):
        self.assertEqual(self.row()[8],'outbound')
        self.assertEqual(self.row('203.0.113.1','10.1.1.2')[8],'inbound')
        self.assertEqual(self.row('10.1.1.2','10.1.1.3')[8],'internal')
        self.assertEqual(self.row('203.0.113.1','198.51.100.1')[8],'external')
        self.assertEqual(self.row('fd00::1','2001:db8::1')[8],'outbound')
    def test_protocol_and_service(self):
        self.assertEqual(self.row()[6:8],('TCP','HTTPS'))
        self.assertEqual(self.row(proto=17,dst_port=53)[6:8],('UDP','DNS'))
        self.assertEqual(self.row(proto='ICMP',dst_port=0)[6:8],('ICMP','ICMP'))
        self.assertEqual(self.row(proto='TCP',src_port=443,dst_port=50000)[7],'HTTPS')
        self.assertEqual(self.row(proto='TCP',src_port=443,dst_port=22)[7],'Ambiguous ports')
    def test_sampling_and_rejection(self):
        self.assertEqual(self.row(sampling_rate=100)[9:11],(100000,1000))
        self.assertIsNone(self.row(sampler_address='10.0.0.9'))
        self.assertIsNone(self.row(src='invalid'))
        self.assertIsNone(self.row(bytes=0))
    def test_new_inbound_uses_firewall_logs_and_groups_public_sources_by_target(self):
        baseline=self.row()
        exporter,inside,outside=baseline[1:4]
        other=str(ipaddress.ip_address(outside)+1)
        message=f'firewall,info NFV-NEW forward: in:wan out:lan, connection-state:new proto TCP (SYN), {outside}:51822->{inside}:443, len 60'
        self.assertIsNone(parse(message,exporter,self.now))
        with patch.object(ipaddress.IPv4Address,'is_global',new_callable=PropertyMock,return_value=True):
            tcp=parse(message,exporter,self.now)
            second=parse(message.replace(outside,other),exporter,self.now)
            udp=parse(message.replace('TCP (SYN)','UDP'),exporter,self.now)
            invalid_message=message.replace('NFV-NEW','NFV-INVALID').replace('connection-state:new','connection-state:invalid')
            invalid=parse(invalid_message.replace('(SYN)','(ACK)'),exporter,self.now)
            self.assertIsNone(parse(message.replace('(SYN)','(SYN,ACK)'),exporter,self.now))
            self.assertIsNone(parse(invalid_message.replace('(SYN)','(SYN,ACK)'),exporter,self.now))
            self.assertIsNone(parse(invalid_message.replace('connection-state:invalid','connection-state:established'),exporter,self.now))
            self.assertIsNone(parse(message.replace('connection-state:new','connection-state:established'),exporter,self.now))
            self.assertIsNone(parse(message.replace('forward:','output:'),exporter,self.now))
        self.assertIsNotNone(tcp)
        with self.store.connect() as c:
            c.executemany('INSERT INTO security_events(ts,exporter,src,dst,proto,port,action) VALUES(?,?,?,?,?,?,?)',
                          [tcp,tcp,second,udp,invalid])
        self.store.insert([
            self.row(outside,inside,tcp_flags=0x12,src_port=443,dst_port=50000),
            self.row(outside,inside,tcp_flags=2),
        ])
        dashboard=self.store.dashboard('',15,self.now)
        self.assertEqual(dashboard['inbound_new_targets'],[
            {'dst':inside,'proto':'TCP','dp':443,'sources':2,'records':3},
            {'dst':inside,'proto':'UDP','dp':443,'sources':1,'records':1},
        ])
        self.assertEqual(dashboard['directions']['inbound']['records'],2)
        discovery=Discovery(self.cfg,threading.Event())
        graph=build(self.store,discovery,exporter,15,self.now)
        attempts=[edge for edge in graph['edges'] if edge.get('inbound_attempt')]
        self.assertEqual({(edge['source'],edge['target'],edge['records']) for edge in attempts},
                         {('internet-request:'+outside,inside,3),('internet-request:'+other,inside,1)})
        invalid_edges=[edge for edge in graph['edges'] if edge.get('firewall_state')=='invalid']
        self.assertEqual([(edge['kind'],edge['internet_request'],edge['records']) for edge in invalid_edges],
                         [('invalid',True,1)])
    def test_dashboard_exporter_isolation(self):
        self.store.insert([self.row(),self.row('203.0.113.1','10.1.1.2',src_port=443,dst_port=50000,bytes=2000),self.row('10.1.1.2','10.1.1.3',bytes=3000),self.row(sampler_address='10.0.0.2',bytes=9000)])
        d=self.store.dashboard('',15,self.now)
        self.assertEqual(d['exporter'],'10.0.0.1'); self.assertEqual(d['directions']['inbound']['bytes'],2000)
        self.assertEqual(d['directions']['outbound']['bytes'],1000); self.assertEqual(d['directions']['internal']['bytes'],3000)
        self.assertEqual(d['hosts'][0]['bytes'],6000); self.assertEqual(d['capacity']['inbound'],500)
        self.assertEqual(d['protocols'][0]['bytes'],6000); self.assertEqual(d['inbound_targets'][0]['dp'],50000)
        self.assertEqual(self.store.dashboard('10.0.0.2',15,self.now)['directions']['outbound']['bytes'],9000)
    def test_retention_and_empty(self):
        old=list(self.row());old[0]-=8*86400
        self.store.insert([tuple(old)]+[self.row()]*1005); self.store.prune(self.now)
        self.assertEqual(self.store.dashboard('',15,self.now)['directions']['outbound']['records'],1000)
        self.assertEqual(self.store.dashboard('10.0.0.2',15,self.now)['directions']['inbound']['bytes'],0)
if __name__=='__main__': unittest.main()
