import ipaddress,os,tempfile,time,threading,unittest
from unittest.mock import patch
from app import Config,Store,normalize
from discovery import Discovery,demo_devices_extended,device
from topology import build
from zones import DEFAULT

class ZoneTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.env=patch.dict(os.environ,{'DATA_DIR':self.tmp.name,'DASHBOARD_PASSWORD':'test-password-123','DEMO_MODE':'true'},clear=True); self.env.start()
        self.cfg=Config();self.store=Store(self.cfg);self.d=Discovery(self.cfg,threading.Event()); self.d.devices={d['ip']:d for d in demo_devices_extended()};self.now=int(time.time())
    def tearDown(self): self.env.stop(); self.tmp.cleanup()
    def graph(self): return build(self.store,self.d,self.cfg.edge,15,self.now)
    def flow(self,src,dst,proto=6,port=443,source_port=53000,**fields):return normalize({'src_addr':src,'dst_addr':dst,'sampler_address':self.cfg.edge,'bytes':1000,'packets':10,'proto':proto,'src_port':source_port,'dst_port':port,**fields},self.cfg,self.now)
    def test_separate_edge_devices_and_single_internal_firewall(self):
        nodes=self.graph()['nodes']; self.assertEqual({n['role'] for n in nodes if n['zone']=='S3'},{'edge-router','edge-firewall'});self.assertEqual(len([n for n in nodes if n['zone']=='S4']),1)
    def test_vpn_inventory_has_one_object_per_peer(self):
        graph=self.graph()
        peer=self.d.devices[self.cfg.edge]['peers'][0]['ip']
        node,=[n for n in graph['nodes'] if n.get('peer')==peer]
        self.assertNotIn(peer,{n['id'] for n in graph['nodes']})
        self.assertTrue(any(e['source']==node['id'] and e['target']==self.cfg.edge and e['kind']=='vpn' for e in graph['edges']))
    def test_device_map_uses_only_the_selected_devices_exporter(self):
        firewall=next(n for n in self.d.devices.values() if n['name']=='Internal firewall')
        ip=firewall['ip']
        alias=firewall['addresses'][0]['cidr'].split('/')[0]
        # Select a secondary interface as the eventual export source.
        firewall['addresses'].append({'cidr':'192.168.20.2/24','interface':'export'})
        self.store.insert([self.flow('192.168.10.11','203.0.113.9')])
        graph=build(self.store,self.d,self.cfg.edge,15,self.now,device=ip)
        self.assertEqual((graph['exporter'],graph['map_device'],graph['total_records']),('',ip,0))
        self.assertTrue(any(n['label']=='192.168.20.0/24' for n in graph['nodes']))
        self.assertFalse(any(n['label']=='203.0.113.9' for n in graph['nodes']))
        observed_hosts={'192.168.20.'+str(i) for i in range(30,190)}
        firewall['endpoints']=[{'ip':host,'interface':'lan'} for host in sorted(observed_hosts)]
        graph=build(self.store,self.d,self.cfg.edge,15,self.now,device=ip)
        self.assertTrue(observed_hosts <= {n['id'] for n in graph['nodes']})
        self.assertEqual(sum(e['kind']=='arp' and e['source']==ip for e in graph['edges']),len(observed_hosts))
        self.store.insert([self.flow(alias,'203.0.113.8',sampler_address='192.168.20.2')])
        graph=build(self.store,self.d,self.cfg.edge,15,self.now,device=ip)
        self.assertEqual((graph['exporter'],graph['observation_node'],graph['total_records']),('192.168.20.2',ip,1))
    def test_discovered_tunnel_pair_identifies_the_remote_router(self):
        self.cfg.zones=DEFAULT
        edge=device(self.cfg.edge,'edge-router','SNMP')
        remote=device('192.168.20.1','branch-router','SNMP')
        edge['addresses']=[{'cidr':'192.168.50.1/30','interface':'vti-site'}]
        remote['addresses']=[{'cidr':'192.168.50.2/30','interface':'vti-site'}]
        self.d.devices={d['ip']:d for d in (edge,remote)}
        graph=self.graph()
        nodes={n['id']:n for n in graph['nodes']}
        self.assertEqual((nodes[remote['ip']]['zone'],nodes[remote['ip']]['role']),('S2','Remote tunnel router'))
        self.assertEqual(nodes['subnet:192.168.50.0/30']['zone'],'S2')
        self.assertFalse(any(e['kind']=='tunnel-peer' for e in graph['edges']))
        self.assertIn('192.168.50.0/30',nodes[remote['ip']]['placement'])
        self.assertEqual(sum(bool(e.get('tunnel')) for e in graph['edges']),2)
        self.assertFalse(any(e.get('ipsec_request') for e in graph['edges']))
        edge['addresses'].append({'cidr':'11.0.0.1/32','interface':'wan'})
        edge['interfaces']=[{'ifindex':'2','name':'vti-site'},{'ifindex':'3','name':'wan'}]
        self.store.insert([
            self.flow('11.0.0.1','203.0.113.10',4,in_if=2,out_if=3),
            self.flow('11.0.0.1','203.0.113.10',17,4500,4500),
            self.flow('203.0.113.10','11.0.0.1',17,4500,4500),
        ])
        linked=self.graph()
        relation,=[e for e in linked['edges'] if e['kind']=='tunnel-peer']
        self.assertEqual((relation['source'],relation['target']),('ipsec:203.0.113.10','subnet:192.168.50.0/30'))
        nodes={n['id']:n for n in linked['nodes']}
        self.assertEqual((nodes[remote['ip']]['zone'],nodes[remote['ip']]['peer']),('S2','203.0.113.10'))
        self.assertEqual(nodes[edge['ip']]['zone'],'S3')
        remote['addresses'][0]['interface']='29'
        partial=self.graph()
        self.assertTrue(any(e['kind']=='tunnel-peer' for e in partial['edges']))
        remote['addresses'][0]['interface']='ether1'
        self.assertFalse(any(e['kind']=='tunnel-peer' for e in self.graph()['edges']))
    def test_pairs_generic_tunnel_interfaces_only_at_opposite_addresses(self):
        self.cfg.zones=DEFAULT
        edge=device(self.cfg.edge,'edge-router','SNMP')
        remote=device('192.168.20.1','cloud-router','SNMP')
        for dev,ip in ((edge,'192.168.50.1'),(remote,'192.168.50.2')):
            dev['addresses']=[{'cidr':ip+'/30','interface':'overlay'}]
            dev['interfaces']=[{'name':'overlay','type':'131','up':True}]
        self.d.devices={dev['ip']:dev for dev in (edge,remote)}
        net='subnet:192.168.50.0/30'
        graph=self.graph()
        self.assertEqual(sum(e.get('tunnel',False) and e['target']==net for e in graph['edges']),2)
        remote['addresses'][0]['cidr']=edge['addresses'][0]['cidr']
        graph=self.graph()
        self.assertFalse(any(e.get('tunnel') for e in graph['edges']))
        self.assertEqual(next(n['zone'] for n in graph['nodes'] if n['id']==net),'S5')
    def test_links_gre_to_established_ipsec_policy_without_flows(self):
        self.cfg.zones=DEFAULT
        router=device(self.cfg.edge,'edge-router','SNMP + REST')
        router['addresses']=[{'cidr':'192.168.70.1/30','interface':'gre-cloud'}]
        router['tunnel_transports']=[{'name':'gre-cloud','local-address':'10.0.0.1','remote-address':'10.1.0.1','protocol':'gre'}]
        router['peers']=[{'ip':'198.51.100.13','state':'established'}]
        selector={'src-address':'10.0.0.0/24','dst-address':'10.1.0.0/24','protocol':'all'}
        protect={**selector,'action':'encrypt','active':'true','ph2-state':'established','sa-dst-address':'198.51.100.13'}
        router['ipsec_policies']=[protect]
        self.d.devices={router['ip']:router}
        relation,=[e for e in self.graph()['edges'] if e['kind']=='tunnel-peer']
        self.assertEqual(relation['source'],f'vpn:{self.cfg.edge}|198.51.100.13')
        self.assertEqual(relation['target'],'subnet:192.168.70.0/30')
        router['ipsec_policies'].insert(0,{**selector,'action':'none'})
        self.assertFalse(any(e['kind']=='tunnel-peer' for e in self.graph()['edges']))

    def test_cross_exporter_correlation_needs_encapsulation_and_ipsec_from_same_exporter(self):
        self.cfg.zones=DEFAULT
        home=device(self.cfg.edge,'edge-router','SNMP')
        gateway=device('192.168.20.1','branch-router','SNMP')
        gateway['addresses']=[{'cidr':'192.168.50.1/30','interface':'gre-site'},{'cidr':'11.0.0.1/32','interface':'wan'}]
        gateway['interfaces']=[{'name':'gre-site','ifindex':'2'},{'name':'wan','ifindex':'3'}]
        remote=device('192.168.30.1','remote-router','SNMP')
        remote['addresses']=[{'cidr':'192.168.50.2/30','interface':'gre-branch'}]
        self.d.devices={d['ip']:d for d in (home,gateway,remote)}
        self.store.insert([self.flow('203.0.113.10','11.0.0.1',47,sampler_address=gateway['ip'],in_if=3,out_if=2),
                           self.flow('11.0.0.1','203.0.113.10',50)])
        self.assertFalse(any(e['kind']=='tunnel-peer' for e in self.graph()['edges']))
        self.store.insert([self.flow('11.0.0.1','203.0.113.10',50,sampler_address=gateway['ip'])])
        result=self.graph()
        relationship,=[e for e in result['edges'] if e['kind']=='tunnel-peer']
        self.assertEqual(relationship['observers'],[gateway['ip']])
        self.assertEqual(relationship['target'],'subnet:192.168.50.0/30')
        self.assertEqual(result['total_records'],1)
        scoped=build(self.store,self.d,self.cfg.edge,15,self.now,device=remote['ip'])
        self.assertTrue(any(e['kind']=='tunnel-peer' for e in scoped['edges']))
        self.assertEqual(scoped['total_records'],0)

    def test_route_based_and_unnumbered_tunnels_keep_reported_peer_evidence(self):
        self.cfg.zones=DEFAULT
        router=device(self.cfg.edge,'edge-router','SNMP + REST')
        router['addresses']=[{'cidr':'192.168.70.1/24','interface':'xfrm1'}]
        router['peers']=[{'ip':'198.51.100.13','state':'established'},
                        {'ip':'198.51.100.14','state':'established','interface':'overlay'}]
        router['ipsec_policies']=[{'src-address':'10.0.0.0/24','dst-address':'10.1.0.0/24','protocol':'all',
                                  'action':'encrypt','active':'true','ph2-state':'established',
                                  'sa-dst-address':'198.51.100.13','active-interface':'xfrm1'}]
        self.d.devices={router['ip']:router}
        graph=self.graph()
        links={e['target'] for e in graph['edges'] if e['kind']=='tunnel-peer'}
        self.assertEqual(links,{'subnet:192.168.70.0/24','tunnel-interface:'+router['ip']+'|overlay'})
        node=next(n for n in graph['nodes'] if n.get('peer')=='198.51.100.13')
        self.assertEqual(node['selectors'],[('10.0.0.0/24','10.1.0.0/24','all')])

    def test_reports_link_local_interface_and_expandable_selector_in_device_scope(self):
        self.cfg.zones=DEFAULT
        router=device(self.cfg.edge,'edge-router','SNMP + REST')
        router['addresses']=[{'cidr':'169.254.10.1/30','interface':'cloud-native'}]
        peer='198.51.100.13'
        router['peers']=[{'ip':peer,'state':'established'}]
        match={'protocol':'all','action':'encrypt','active':'true','ph2-state':'established','sa-dst-address':peer}
        router['ipsec_policies']=[
            {**match,'src-address':'169.254.10.1/32','dst-address':'169.254.10.2/32'},
            {**match,'src-address':'10.0.0.0/24','dst-address':'10.1.0.0/24'},
            {**match,'src-address':'0.0.0.0/0','dst-address':'0.0.0.0/0'},
        ]
        self.d.devices={router['ip']:router}
        graph=build(self.store,self.d,self.cfg.edge,15,self.now,device=router['ip'])
        interface='tunnel-interface:'+router['ip']+'|cloud-native'
        self.assertTrue(any(e['kind']=='tunnel-peer' and e['target']==interface for e in graph['edges']))
        self.assertEqual({n['label'] for n in graph['nodes'] if n['kind']=='vpn-selector'}, {'169.254.10.2/32','10.1.0.0/24'})
        self.assertFalse(any(n['id']=='subnet:169.254.10.0/30' for n in graph['nodes']))
        router['addresses'].append({'cidr':'169.254.10.1/30','interface':'ambiguous'})
        graph=self.graph()
        self.assertFalse(any(e['kind']=='tunnel-peer' for e in graph['edges']))

    def test_same_public_peer_is_correlated_to_each_reported_gateway(self):
        self.cfg.zones=DEFAULT
        a=device(self.cfg.edge,'edge-router','REST')
        b=device('192.168.50.1','branch-router','REST')
        peer='198.51.100.13'
        for index,router in enumerate((a,b),1):
            wan='11.0.0.'+str(index)
            router['addresses']=[{'cidr':wan+'/32','interface':'wan'}]
            router['peers']=[{'ip':peer,'state':'established'}]
            self.store.insert([self.flow(wan,peer,50)])
        self.d.devices={d['ip']:d for d in (a,b)}
        graph=self.graph()
        self.assertEqual({e['target'] for e in graph['edges'] if e['kind']=='traffic'},
                         {'vpn:'+a['ip']+'|'+peer,'vpn:'+b['ip']+'|'+peer})

    def test_matches_both_gateways_across_one_sided_nat_using_directional_associations(self):
        self.cfg.zones=DEFAULT
        gateway=device(self.cfg.edge,'Edge router','REST')
        branch=device('192.168.20.1','Branch router','REST')
        local='192.0.2.1'; nat='198.51.100.20'; behind_nat='192.168.20.3'
        gateway['peers']=[{'ip':nat,'local-address':local,'state':'established'}]
        branch['peers']=[{'ip':local,'local-address':behind_nat,'state':'established'}]
        gateway['ipsec_associations']=[(local,nat,0x101),(nat,local,0x201)]
        branch['ipsec_associations']=[(local,behind_nat,0x101),(behind_nat,local,0x201)]
        branch['ipsec_policies']=[{'src-address':'192.168.20.0/24','dst-address':'192.168.10.0/24','protocol':'all',
                                  'sa-src-address':behind_nat,'sa-dst-address':local,'action':'encrypt','active':'true','ph2-state':'established'}]
        self.d.devices={d['ip']:d for d in (gateway,branch)}
        for graph in (self.graph(),build(self.store,self.d,self.cfg.edge,15,self.now,device=gateway['ip'])):
            link,=[e for e in graph['edges'] if e['kind']=='vpn-counterpart']
            self.assertEqual({link['source'],link['target']},{'vpn:'+gateway['ip']+'|'+nat,'vpn:'+branch['ip']+'|'+local})
            self.assertIn('2 directional matches',link['evidence'][0])
            self.assertTrue(any(e['kind']=='vpn-selector' and e['source']=='vpn:'+branch['ip']+'|'+local for e in graph['edges']))
        branch['ipsec_associations'].pop()
        self.assertFalse(any(e['kind']=='vpn-counterpart' for e in self.graph()['edges']))

    def test_matches_unambiguous_reciprocal_endpoints_and_removes_stale_match(self):
        self.cfg.zones=DEFAULT
        a=device(self.cfg.edge,'Edge router','REST')
        b=device('192.168.20.1','Branch router','REST')
        a['peers']=[{'ip':'198.51.100.1','local-address':'192.0.2.1','state':'established'}]
        b['peers']=[{'ip':'192.0.2.1','local-address':'198.51.100.1','state':'established'}]
        self.d.devices={d['ip']:d for d in (a,b)}
        self.assertEqual(sum(e['kind']=='vpn-counterpart' for e in self.graph()['edges']),1)
        duplicate={**b,'ip':'192.168.30.1'}
        self.d.devices[duplicate['ip']]=duplicate
        self.assertFalse(any(e['kind']=='vpn-counterpart' for e in self.graph()['edges']))
        del self.d.devices[duplicate['ip']]
        b['stale']=True
        self.assertFalse(any(e['kind']=='vpn-counterpart' for e in self.graph()['edges']))

    def test_exporter_interface_evidence_keeps_tunnel_and_direct_flow_samples_separate(self):
        self.cfg.zones=DEFAULT
        router=device(self.cfg.edge,'edge-router','SNMP')
        router['addresses']=[{'cidr':'192.168.70.1/30','interface':'gre-branch'}]
        router['interfaces']=[{'name':'gre-branch','ifindex':'2'},{'name':'lan','ifindex':'3'}]
        peer='198.51.100.13'
        router['peers']=[{'ip':peer,'state':'established'}]
        router['ipsec_policies']=[{'src-address':'192.168.70.1/32','dst-address':'192.168.70.2/32',
                                  'protocol':'all','action':'encrypt','active':'true','ph2-state':'established','sa-dst-address':peer}]
        self.d.devices={router['ip']:router}
        for index in (2,3):
            self.store.insert([self.flow('192.168.20.5','203.0.113.10',out_if=index)])
        result=self.graph()
        flow,=[e for e in result['edges'] if e['kind']=='traffic']
        self.assertEqual(flow['records'],2)
        self.assertTrue(flow['tunnel_observed'])
        observation,=[detail for detail in flow['details'] if 'tunnel_interfaces' in detail]
        self.assertEqual(observation['tunnel_interfaces'][0]['targets'],['subnet:192.168.70.0/30'])
        self.assertEqual(observation['tunnel_interfaces'][0]['direction'],'Egress')
        self.assertEqual(flow['vpn_context'],['vpn:'+router['ip']+'|'+peer])
        self.assertEqual(observation['tunnel_interfaces'][0]['vpn_peer'],flow['vpn_context'][0])

    def test_reported_vpn_client_is_linked_without_rewriting_observed_flow(self):
        self.cfg.zones=DEFAULT
        gateway=device(self.cfg.edge,'edge-router','REST')
        assigned='192.168.20.20'
        gateway['peers']=[{'ip':'198.51.100.13','state':'established','dynamic-address':assigned}]
        self.d.devices={gateway['ip']:gateway}
        self.store.insert([self.flow(assigned,'203.0.113.10')])
        graph=self.graph()
        client=next(n for n in graph['nodes'] if n['id']==assigned)
        self.assertEqual((client['zone'],client['role']),('S2','VPN client address'))
        self.assertTrue(any(e['kind']=='vpn-client' and e['target']==assigned for e in graph['edges']))
        traffic,=[e for e in graph['edges'] if e['kind']=='traffic']
        self.assertEqual((traffic['source'],traffic['target']),(assigned,'203.0.113.10'))
        self.assertTrue(traffic['vpn_client'])
        gateway['peers'].append({'ip':'198.51.100.14','state':'established','dynamic-address':assigned})
        graph=self.graph()
        self.assertFalse(any(e['kind']=='vpn-client' for e in graph['edges']))
        self.assertTrue(any(n['kind']=='vpn-conflict' and n['status']=='conflicting' for n in graph['nodes']))
        self.assertTrue(any(e['kind']=='vpn-conflict' and e['status']=='conflicting' for e in graph['edges']))
    def test_single_sided_tunnel_is_visible_without_classifying_ipsec(self):
        self.cfg.zones=DEFAULT
        router=device(self.cfg.edge,'edge-router','SNMP')
        router['addresses']=[{'cidr':'192.168.70.1/30','interface':'vti-cloud'},
                             {'cidr':'192.168.80.1/30','interface':'ether2'}]
        self.d.devices={router['ip']:router}
        for graph in (self.graph(),build(self.store,self.d,self.cfg.edge,15,self.now,device=router['ip'])):
            nodes={n['id']:n for n in graph['nodes']}
            endpoint=nodes['192.168.70.2']
            self.assertEqual((endpoint['zone'],endpoint['role'],endpoint['state']),
                             ('S2','Remote tunnel endpoint','Identity unverified'))
            self.assertEqual(nodes['subnet:192.168.70.0/30']['zone'],'S2')
            self.assertNotIn('192.168.80.2',nodes)
            self.assertEqual(sum(bool(e.get('tunnel')) for e in graph['edges']),2)
            self.assertFalse(any(e.get('ipsec_request') or e['kind']=='tunnel-peer' for e in graph['edges']))
    def test_topology_distinguishes_router_lan_and_firewall_lan(self):
        self.cfg.zones=DEFAULT
        router=device(self.cfg.edge,'test-router','SNMP')
        firewall=device('192.168.30.2','fw-lab','SNMP')
        def interfaces(node,rows):
            node['addresses']=[{'cidr':cidr,'interface':name} for cidr,name in rows]
        interfaces(router,[('192.168.30.1/30','transit'),('192.168.40.1/24','direct-lan')])
        interfaces(firewall,[('192.168.30.2/30','upstream'),('192.168.50.1/24','protected-lan')])
        self.d.devices={n['ip']:n for n in (router,firewall)}
        self.store.insert([self.flow('192.168.40.5','192.168.50.5',out_if=7)])
        graph=self.graph()
        nodes={n['id']:n for n in graph['nodes']}
        self.assertEqual(nodes[firewall['ip']]['zone'],'S4')
        transit='subnet:192.168.30.0/30'
        self.assertTrue(nodes[transit]['transit'])
        links={(e['source'],e['target']) for e in graph['edges'] if e['kind']=='subnet'}
        self.assertTrue({(router['ip'],transit),(firewall['ip'],transit),
                         (router['ip'],'subnet:192.168.40.0/24'),(firewall['ip'],'subnet:192.168.50.0/24'),
                         ('subnet:192.168.40.0/24','192.168.40.5'),('subnet:192.168.50.0/24','192.168.50.5')} <= links)
        flow=next(e for e in graph['edges'] if e['kind']=='traffic')
        self.assertEqual(flow['details'][0]['observed_output'],'ifIndex 7')
    def test_vpn_prefix_grouping_and_bytes(self):
        self.store.insert([self.flow('10.50.10.15','192.168.20.10'),self.flow('192.168.10.11','10.60.10.25')]);g=self.graph(); nodes={n['id']:n for n in g['nodes']};self.assertEqual(nodes['10.50.10.15']['zone'],'S2');self.assertTrue(nodes[nodes['10.50.10.15']['group_id']]['label']=='10.50.10.0/24');self.assertEqual(nodes['192.168.20.10']['group'],'Servers');self.assertEqual(len([n for n in nodes.values() if n['kind']=='vpn' and n['zone']=='S2' and n.get('peer')]),2);self.assertEqual(sum(e.get('bytes',0) for e in g['edges']),2000)
    def test_overlapping_remote_prefixes_create_a_conflict_not_a_silent_winner(self):
        self.cfg.zones={**DEFAULT,'vpn_sites':[
            {'gateway':self.cfg.edge,'peer':'198.51.100.20','name':'Branch A','remote_subnets':['10.20.0.0/16']},
            {'gateway':self.cfg.edge,'peer':'198.51.100.21','name':'Branch B','remote_subnets':['10.20.128.0/17']},
        ]}
        graph=self.graph()
        conflicts=[n for n in graph['nodes'] if n['kind']=='vpn-conflict']
        self.assertEqual(len(conflicts),1)
        conflict=conflicts[0]
        self.assertEqual((conflict['zone'],conflict['status'],conflict['confidence']),('S2','conflicting','unresolved'))
        self.assertEqual(sum(e['kind']=='vpn-conflict' for e in graph['edges']),2)
    def test_tentative_ipsec_requests_and_observed_flows_are_in_s2(self):
        self.store.insert([self.flow('203.0.113.77','192.0.2.1',17,500),self.flow('192.0.2.1','203.0.113.77',17,53000,500)])
        with self.store.connect() as c:c.executemany('INSERT INTO security_events(ts,exporter,src,dst,proto,port,action) VALUES(?,?,?,?,?,?,?)',[(self.now,self.cfg.edge,'203.0.113.99','192.0.2.1','TCP',22,'deny')]*21)
        graph=self.graph()
        nodes={n['id']:n for n in graph['nodes']}
        self.assertEqual(nodes['203.0.113.99']['highlight'],'deny')
        request,=[edge for edge in graph['edges'] if edge.get('ipsec_request')]
        self.assertEqual((nodes[request['source']]['zone'],nodes[request['source']]['status'],request['target']),('S2','tentative',self.cfg.edge))
        self.assertEqual(request['details'][0]['dst'],'192.0.2.1')
        self.assertIn('Reverse IKE/NAT-T traffic also observed',request['evidence'])
    def test_esp_and_bidirectional_natt_keep_peers_out_of_tentative_requests(self):
        first,second=(site['peer'] for site in self.cfg.zones['vpn_sites'])
        gateway=self.cfg.edge
        self.store.insert([
            self.flow(first,gateway,17,500),self.flow(gateway,first,50),
            self.flow(second,gateway,17,4500,4500),self.flow(gateway,second,17,4500,4500),
        ])
        self.assertFalse(any(edge.get('ipsec_request') for edge in self.graph()['edges']))
    def test_icmp_is_grouped_apart_from_tentative_internet_requests(self):
        first,second=(site['peer'] for site in self.cfg.zones['vpn_sites'])
        router=self.d.devices[self.cfg.edge]
        gateway=next(row['cidr'].split('/')[0] for row in router['addresses'] if row['interface']=='ether1')
        self.store.insert([
            self.flow(first,gateway,6,8443,tcp_flags=2),
            self.flow(first,gateway,6,9443,tcp_flags=2),
            self.flow(first,gateway,6,53000,443,tcp_flags=18),
            self.flow(first,gateway,1,0,0,icmp_type=8,bytes=60),
            self.flow(gateway,first,1,0,0,icmp_type=0),
            self.flow(self.cfg.edge,second,17,53,54000),
            self.flow(second,gateway,17,54000,53),
            self.flow(second,gateway,17,161),
            self.flow(second,gateway,17,4500),
        ]+[self.flow(str(ipaddress.ip_address(first)+offset),gateway,bytes=10000) for offset in range(1,62)])
        graph=self.graph()
        edges=[edge for edge in graph['edges'] if edge.get('internet_request')]
        nodes={node['id']:node for node in graph['nodes']}
        self.assertTrue(all(edge['target']==self.cfg.edge and nodes[edge['source']]['zone']=='S1' for edge in edges))
        details=[detail for edge in edges for detail in edge['details']]
        self.assertEqual({(r['src'],r['proto'],r['max_dp']) for r in details},
                         {(first,'TCP',8443),(first,'TCP',9443)})
        self.assertEqual(nodes['internet-request:'+first]['request_ports'],[8443,9443])
        icmp='icmp:'+first
        self.assertEqual((nodes[icmp]['zone'],nodes[icmp]['group']),('S1','ICMP traffic'))
        self.assertEqual(nodes[icmp]['last_incoming_echo'],self.now)
        self.assertEqual({(e['source'],e['target'],e['details'][0]['icmp_type']) for e in graph['edges']
                          if icmp in (e['source'],e['target'])},
                         {(icmp,self.cfg.edge,8),(self.cfg.edge,icmp,0)})
    def test_ipsec_uses_router_nodes_when_both_addresses_are_discovered(self):
        router=device(self.cfg.edge,'edge','SNMP')
        remote=device('192.168.60.1','branch','SNMP')
        a,b='192.168.10.100','192.168.60.100'
        router['addresses']=[{'cidr':a+'/32','interface':'wan'}]
        remote['addresses']=[{'cidr':b+'/32','interface':'wan'}]
        self.d.devices={d['ip']:d for d in (router,remote)}
        self.store.insert([self.flow(a,b,17,4500,4500),self.flow(b,a,17,4500,4500)])
        graph=self.graph()
        edges=[e for e in graph['edges'] if e.get('ipsec')]
        self.assertEqual({(e['source'],e['target']) for e in edges},
                         {(router['ip'],remote['ip']),(remote['ip'],router['ip'])})
        self.assertEqual({(d['src'],d['dst']) for e in edges for d in e['details']},{(a,b),(b,a)})
        self.assertFalse(any(n['kind']=='ipsec' for n in graph['nodes']))

    def test_passive_ipsec_keeps_endpoint_addresses_and_separates_other_traffic(self):
        first,second = (site['peer'] for site in self.cfg.zones['vpn_sites'])
        self.cfg.zones = DEFAULT
        self.d.devices = {}
        self.store.insert([
            self.flow(first,second,17,4500),
            self.flow(second,first,17,source_port=4500),
            self.flow(first,second,50),
            self.flow(second,first,51),
            self.flow(first,second,6,4500),
        ])
        graph = self.graph()
        ipsec_nodes = {n['ip']:n for n in graph['nodes'] if n['kind']=='ipsec'}
        self.assertEqual(set(ipsec_nodes),{first,second})
        self.assertTrue(all(n['zone']=='S2' and n['status']=='observed' and n['bytes_in']==n['bytes_out']==2000 for n in ipsec_nodes.values()))
        traffic = [e for e in graph['edges'] if e['kind']=='traffic']
        self.assertEqual(sum(e['records'] for e in traffic if e['ipsec']),4)
        self.assertEqual(sum(e['records'] for e in traffic if not e['ipsec']),1)
        self.assertEqual({e['source'] for e in traffic if e['ipsec']},{'ipsec:'+first,'ipsec:'+second})
    def test_distributed_denial_activity(self):
        with self.store.connect() as c:c.executemany('INSERT INTO security_events(ts,exporter,src,dst,proto,port,action) VALUES(?,?,?,?,?,?,?)',[(self.now,self.cfg.edge,'203.0.113.'+str(i),'192.0.2.1','TCP',22,'deny') for i in range(10,20) for _ in range(11)])
        self.assertTrue(all(n['group']=='Multi-source denied activity' for n in self.graph()['nodes'] if n['id'].startswith('203.0.113.')))
    def test_unclassified_peer_not_assumed_site_vpn(self):
        self.cfg.zones={**DEFAULT}; g=self.graph();self.assertTrue(all(n['zone']=='S2' and n['role']=='Unclassified IPsec peer' for n in g['nodes'] if n.get('peer')))
