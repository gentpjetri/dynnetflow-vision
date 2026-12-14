import ipaddress,os,tempfile,time,unittest,threading
from unittest.mock import patch
from subprocess import CompletedProcess
from app import Config, Store, normalize
from discovery import Discovery, SNMP, demo_devices, device, parse_walk
from topology import build
from security_events import parse

class TopologyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.env=patch.dict(os.environ,{'DATA_DIR':self.tmp.name,'DASHBOARD_PASSWORD':'test-password-123','LOCAL_NETWORKS':'192.168.0.0/16,192.0.2.1/32','DEMO_MODE':'false','DISCOVERY_ENABLED':'true','DISCOVERY_SCOPE':'192.168.0.0/16','DISCOVERY_SEEDS':'192.168.10.1','SNMP_TARGETS':'192.168.0.0/16','SNMP_V3_USER':'monitor','SNMP_V3_AUTH_PASSWORD':'test-auth','SNMP_V3_PRIV_PASSWORD':'test-priv'},clear=True);self.env.start()
        self.cfg=Config();self.store=Store(self.cfg);self.d=Discovery(self.cfg,threading.Event());self.now=int(time.time())
    def tearDown(self):self.env.stop();self.tmp.cleanup()
    def test_recursive_scope(self):
        a,b,c=demo_devices(); a['neighbors'].append({'ip':'203.0.113.4','kind':'neighbor','evidence':'test'}); by={d['ip']:d for d in (a,b,c)}
        with patch.object(self.d,'poll',side_effect=lambda ip:by[ip]) as poll:
            self.d.cycle(); self.assertEqual(len(self.d.devices),3); self.assertEqual({c.args[0] for c in poll.call_args_list},set(by))
    def test_stale_on_failure(self):
        self.d.devices={d['ip']:d for d in demo_devices()}
        with patch.object(self.d,'poll',side_effect=ValueError):self.d.cycle()
        self.assertTrue(all(d['stale'] for d in self.d.devices.values()))
        self.assertFalse(any(e['kind']=='vpn' for e in build(self.store,self.d,'192.168.10.1',15)['edges']))
    def test_graph_alias_direction_and_security(self):
        self.d.devices={d['ip']:d for d in demo_devices()}
        def flow(src,dst,exporter):return normalize({'src_addr':src,'dst_addr':dst,'sampler_address':exporter,'bytes':1000,'packets':10,'proto':6,'src_port':50000,'dst_port':443},self.cfg,self.now)
        self.store.insert([flow('192.168.10.11','192.168.10.3','192.168.10.1'),flow('203.0.113.4','192.168.10.11','192.168.10.1'),flow('192.168.10.11','203.0.113.5','192.168.10.2')])
        with self.store.connect() as c:c.execute('INSERT INTO security_events(ts,exporter,src,dst,proto,port,action) VALUES(?,?,?,?,?,?,?)',(self.now,'192.168.10.1','203.0.113.99','192.0.2.1','TCP',22,'deny'))
        g=build(self.store,self.d,'192.168.10.1',15,self.now); es=g['edges']; self.assertEqual(g['total_bytes'],2000);self.assertEqual(g['shown_flow_bytes'],2000)
        self.assertTrue(any(e['kind']=='traffic' and e['target']=='192.168.20.1' and e['directions']=={'internal':1000} for e in es))
        self.assertTrue(any(e['kind']=='blocked' and e['target']=='192.168.10.1' and 'bytes' not in e for e in es));self.assertTrue(any(e['kind']=='vpn' for e in es));self.assertTrue(any(e['kind']=='subnet' for e in es))
        self.assertFalse(any(n['id']=='203.0.113.5' for n in g['nodes']))
    def test_map_directions_keep_wan_requests_and_replies_separate(self):
        router=demo_devices()[0]
        management=router['ip']
        known_wan=ipaddress.ip_interface(router['addresses'][-1]['cidr']).ip
        wan,outside=str(known_wan+2),str(known_wan+3)
        self.assertFalse(self.cfg.local(wan))
        router['addresses'].append({'cidr':wan+'/32','interface':'wan'})
        self.d.devices={management:router}
        flows=[normalize({'src_addr':src,'dst_addr':dst,'sampler_address':management,'bytes':100,'packets':1,'proto':1,'icmp_type':icmp_type},self.cfg,self.now)
               for src,dst,icmp_type in ((outside,wan,8),(wan,outside,0),(wan,management,8))]
        self.assertEqual([flow[8] for flow in flows[:2]],['external','external'])
        self.store.insert(flows)
        graph=build(self.store,self.d,management,15,self.now)
        edges={(edge['source'],edge['target']):edge for edge in graph['edges'] if edge['kind']=='traffic'}
        incoming=edges[outside,management]
        outgoing=edges[management,outside]
        self.assertEqual(incoming['directions'],{'inbound':100})
        self.assertEqual(outgoing['directions'],{'outbound':100})
        self.assertEqual((incoming['details'][0]['src'],incoming['details'][0]['dst']),(outside,wan))
        self.assertEqual((outgoing['details'][0]['src'],outgoing['details'][0]['dst']),(wan,outside))
        self.assertEqual(edges[management,management]['directions'],{'internal':100})
    def test_security_parser(self):
        msg='firewall,info NFV-DENY input: in:ether1 out:(unknown 0), connection-state:new proto TCP (SYN), 203.0.113.99:51822->192.0.2.1:22, len 60'
        self.assertEqual(parse(msg,'192.168.10.1',self.now),(self.now,'192.168.10.1','203.0.113.99','192.0.2.1','TCP',22,'deny'))
        self.assertIsNone(parse(msg.replace('NFV-DENY','other'),'192.168.10.1'));self.assertIsNone(parse(msg.replace(':22,',':99999,'),'192.168.10.1'))
    def test_snmp_discovery_fixture(self):
        host='192.168.10.1'
        fixture={
            '.1.3.6.1.2.1.1.5':{'0':'Router A'},
            '.1.3.6.1.2.1.31.1.1.1.1':{'1':'bridge'},
            '.1.3.6.1.2.1.2.2.1.8':{'1':'1'},
            '.1.3.6.1.2.1.4.20.1.2':{host:'1'},
            '.1.3.6.1.2.1.4.20.1.3':{host:'255.255.255.0'},
        }
        with patch.object(SNMP,'walk',side_effect=lambda target,oid:fixture.get(oid,{})) as walk:
            self.d.cycle()
        discovered,errors,_=self.d.snapshot()
        self.assertEqual(errors,{})
        d,=discovered
        self.assertEqual((d['name'],d['source']),('Router A','SNMP'))
        self.assertTrue(d['interfaces'][0]['up'])
        self.assertEqual(d['addresses'],[{'cidr':host+'/24','interface':'bridge'}])
        self.assertEqual({call.args[0] for call in walk.call_args_list},{host})
    def test_snmp_parser(self):
        self.assertEqual(parse_walk('.1.3.6.1.2.1.1.5.0 "edge"\n.1.3.6.1.2.1.1.6.0 ignored','.1.3.6.1.2.1.1.5'),{'0':'edge'})
    def test_new_device_and_exporter_are_linked_using_current_ip_mib(self):
        router=demo_devices()[0]
        management='192.168.30.10'
        exporter='192.168.30.2'
        ipv6='fd00:30::2'
        router['addresses'].append({'cidr':'192.168.30.1/30','interface':'downlink'})
        self.d.devices={router['ip']:router}
        self.assertNotIn(management,{n['id'] for n in build(self.store,self.d,router['ip'],15,self.now)['nodes']})
        router['neighbors'].clear()
        router['neighbors'].append({'ip':management,'name':'New firewall','interface':'downlink','kind':'neighbor','evidence':'LLDP management address'})
        ipv6_key='2.16.'+'.'.join(map(str,ipaddress.IPv6Address(ipv6).packed))
        ipv6_prefix='.'.join(map(str,ipaddress.IPv6Address('fd00:30::').packed))
        fixture={
            '.1.3.6.1.2.1.1.5':{'0':'New firewall'},
            '.1.3.6.1.2.1.31.1.1.1.1':{'1':'uplink','2':'lan'},
            '.1.3.6.1.2.1.4.34.1.3':{'1.4.192.168.30.2':'1','1.4.192.168.40.1':'2',ipv6_key:'2'},
            '.1.3.6.1.2.1.4.34.1.5':{'1.4.192.168.30.2':'.1.3.6.1.2.1.4.32.1.5.1.1.4.192.168.30.0.30',
                                     '1.4.192.168.40.1':'.1.3.6.1.2.1.4.32.1.5.2.1.4.192.168.40.0.24',
                                     ipv6_key:'.1.3.6.1.2.1.4.32.1.5.2.2.16.'+ipv6_prefix+'.64'},
            '.1.3.6.1.2.1.4.22.1.2':{'2.192.168.40.80':'02:00:00:00:00:01'},
        }
        with patch.object(SNMP,'walk',side_effect=lambda host,oid:fixture.get(oid,{})):
            firewall=SNMP(self.d.s).poll(management)
        self.assertIn({'cidr':ipv6+'/64','interface':'lan'},firewall['addresses'])
        with patch.object(self.d,'poll',side_effect={router['ip']:router,management:firewall}.__getitem__):
            self.d.cycle()
        self.store.insert([normalize({'src_addr':'192.168.40.80','dst_addr':exporter,'sampler_address':exporter,
                                     'bytes':1000,'packets':1,'proto':6,'src_port':50000,'dst_port':443},self.cfg,self.now)])
        fleet=build(self.store,self.d,router['ip'],15,self.now)
        self.assertIn({'id':management,'label':'New firewall'},fleet['map_devices'])
        transit='subnet:192.168.30.0/30'
        links={(e['source'],e['target']) for e in fleet['edges'] if e['kind']=='subnet'}
        self.assertTrue({(router['ip'],transit),(management,transit)}<=links)
        scoped=build(self.store,self.d,router['ip'],15,self.now,device=management)
        self.assertEqual((scoped['exporter'],scoped['observation_node'],scoped['total_records']),(exporter,management,1))
        self.assertTrue(any(e['kind']=='traffic' and e['target']==management and e['source']=='192.168.40.80' for e in scoped['edges']))
    def test_tunnel_discovery_polls_only_authorized_peers(self):
        seed='192.168.10.1'
        router=device(seed,'Edge','SNMP')
        router['interfaces']=[{'name':'uplink1','type':'131','up':True}]
        router['addresses']=[{'cidr':'192.168.40.1/30','interface':'uplink1'},
                             {'cidr':'192.168.50.1/30','interface':'gre-out'},
                             {'cidr':'192.168.60.1/30','interface':'ether3'}]
        authorized='192.168.40.2'
        with patch.dict(os.environ,{'DISCOVERY_SCOPE':seed+'/32,'+authorized+'/32,192.168.60.2/32'}):
            discovery=Discovery(self.cfg,threading.Event())
        remote=device(authorized,'Branch router','SNMP')
        remote['addresses']=[{'cidr':authorized+'/30','interface':'gre-in'}]
        with patch.object(SNMP,'poll',side_effect={seed:router,authorized:remote}.__getitem__) as poll:
            discovery.cycle()
        self.assertEqual({call.args[0] for call in poll.call_args_list},{seed,authorized})
        self.assertEqual(discovery.devices[authorized]['name'],'Branch router')
        management='192.168.40.3'
        remote['ip']=management
        with patch.dict(os.environ,{'DISCOVERY_SEEDS':seed+','+management,
                                    'DISCOVERY_SCOPE':seed+'/32,'+authorized+'/32,'+management+'/32'}):
            seeded=Discovery(self.cfg,threading.Event())
        with patch.object(SNMP,'poll',side_effect={seed:router,management:remote}.__getitem__) as poll:
            seeded.cycle()
        self.assertEqual({call.args[0] for call in poll.call_args_list},{seed,management})
    def test_mixed_snmp_versions_in_one_discovery_cycle(self):
        v3='192.168.10.1'
        v2='192.168.10.2'
        with patch.dict(os.environ,{'DISCOVERY_SEEDS':v3+','+v2,
                                    'SNMP_V2_TARGETS':v2+'/32,203.0.113.1/32',
                                    'SNMP_COMMUNITY':'test-community'}):
            discovery=Discovery(self.cfg,threading.Event())
        def walk(args,**kwargs):
            oid=args[-1]
            output=oid+'.0 "Test router"\n' if oid=='.1.3.6.1.2.1.1.5' else ''
            return CompletedProcess(args,0,stdout=output)
        with patch('discovery.subprocess.run',side_effect=walk) as run:
            discovery.cycle()
        self.assertEqual(set(discovery.devices),{v3,v2})
        self.assertEqual(discovery.errors,{})
        self.assertFalse(discovery.s.can_poll('203.0.113.1'))
        for call in run.call_args_list:
            args=call.args[0]
            if args[-2]==f'udp:{v3}:161':
                self.assertIn('-v3',args)
                self.assertNotIn('test-community',args)
            else:
                self.assertEqual(args[-2],f'udp:{v2}:161')
                self.assertIn('-v2c',args)
                self.assertIn('test-community',args)
                self.assertNotIn('test-auth',args)
    def test_no_outside_seed(self):
        with patch.dict(os.environ,{'DISCOVERY_SEEDS':'203.0.113.1'}):
            with self.assertRaises(ValueError):Discovery(self.cfg,threading.Event())
