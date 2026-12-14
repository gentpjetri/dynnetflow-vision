"""Evidence-aware zone placement. Never infer a forwarding path from endpoints."""
import ipaddress,json,os,re
from pathlib import Path
from collections import defaultdict
from rest_discovery import established_policy_peer

DEVICE_ROLES=('edge-router','edge-firewall','internal-firewall','infrastructure')

DEFAULT={'devices':{},'host_groups':{},'vpn_sites':[],'deny_threshold':20,'inbound_record_threshold':100,'distributed_min_sources':5,'distributed_min_events':100}
DEMO={'devices':{'192.168.10.1':'edge-router','192.168.10.4':'edge-firewall','192.168.20.1':'internal-firewall'},'host_groups':{'192.168.20.10/32':'Servers','192.168.10.20/32':'Virtualization','192.168.10.30/32':'Infrastructure services','192.168.10.0/24':'Endpoints'},'vpn_sites':[{'gateway':'192.168.10.1','peer':'198.51.100.20','name':'Branch North','remote_subnets':['10.50.10.0/24','10.50.20.0/24']},{'gateway':'192.168.10.4','peer':'198.51.100.30','name':'Branch South','remote_subnets':['10.60.10.0/24']}], 'deny_threshold':20,'inbound_record_threshold':100,'distributed_min_sources':5,'distributed_min_events':100}

def load(demo=False):
    if demo: return DEMO
    path=Path(os.getenv('ZONE_CONFIG','/config/zones.json'))
    if not path.exists(): return DEFAULT
    with path.open() as f: v=json.load(f)
    if not isinstance(v,dict): raise ValueError('Zone settings must be a JSON object')
    v={**DEFAULT,**v}
    if not isinstance(v['devices'],dict) or not isinstance(v['host_groups'],dict) or not isinstance(v['vpn_sites'],list): raise ValueError('Invalid zone configuration')
    for a,r in v['devices'].items():
        ipaddress.ip_address(a)
        if r not in DEVICE_ROLES: raise ValueError('Unknown device role')
    for p,g in v['host_groups'].items():
        ipaddress.ip_network(p)
        if not isinstance(g,str) or not g.strip() or len(g)>80: raise ValueError('Invalid host group')
    if len(v['vpn_sites'])>64: raise ValueError('Maximum 64 configured VPN sites')
    seen=set()
    for site in v['vpn_sites']:
        key=(site['gateway'],site['peer']); [ipaddress.ip_address(x) for x in key]
        if key in seen: raise ValueError('Duplicate gateway / peer pair')
        seen.add(key)
        if not isinstance(site['name'],str) or not isinstance(site['remote_subnets'],list): raise ValueError('Invalid VPN site')
        if len(site['remote_subnets'])>32: raise ValueError('Maximum 32 prefixes per site')
        for p in site['remote_subnets']:
            if ipaddress.ip_network(p).prefixlen==0: raise ValueError('Default route is not a remote site prefix')
    for k in ('deny_threshold','inbound_record_threshold','distributed_min_sources','distributed_min_events'):
        if not isinstance(v[k],int) or v[k]<1: raise ValueError('Threshold must be a positive integer')
    return v

def annotate_vpn_traffic(edges,nodes,observer):
    """Index reversible browsing context without changing any observed endpoint."""
    interface_peers=defaultdict(set)
    for edge in edges:
        if edge['kind']!='tunnel-peer':
            continue
        a,b=nodes[edge['source']],nodes[edge['target']]
        vpn,target=(a,b) if a['kind']=='vpn' else (b,a)
        if vpn['kind']=='vpn' and vpn.get('gateway')==observer:
            interface_peers[target['id']].add(vpn['id'])
    for edge in edges:
        if edge['kind']!='traffic':
            continue
        contexts=set()
        for endpoint in (edge['source'],edge['target']):
            node=nodes[endpoint]
            if node['kind']=='vpn':
                contexts.add(endpoint)
            elif node.get('role')=='VPN client address':
                contexts.add(node['vpn'])
                edge['vpn_client']=True
        for detail in edge.get('details',()):
            for interface in detail.get('tunnel_interfaces',()):
                matches={peer for target in interface['targets'] for peer in interface_peers.get(target,())}
                if len(matches)==1:
                    peer,=matches
                    interface['vpn_peer']=peer
                    contexts.add(peer)
        if contexts:
            edge['vpn_context']=sorted(contexts)


def vpn_transport_address(value):
    try:
        address=ipaddress.ip_address(value)
    except ValueError:
        return None
    if not (address.is_unspecified or address.is_multicast or address.is_link_local or address.is_loopback):
        return str(address)
    return None


def match_vpn_gateways(sites,devices):
    """Pair active gateway reports only when the match is unique in both directions."""
    addresses=defaultdict(set)
    gateways=defaultdict(list)
    records=defaultdict(lambda:defaultdict(set))
    for device in devices:
        if not device.get('stale'):
            for source,target,spi in device.get('ipsec_associations',()):
                records[device['ip']][source,target].add(spi)
    associations={}
    for key,site in sites.items():
        if site['state'].lower()!='established':
            continue
        gateway,peer=key
        local_addresses=site.get('local_endpoints',())
        inbound=set(); outbound=set()
        for local in local_addresses:
            addresses[local].add(gateway)
            inbound.update(records[gateway].get((peer,local),()))
            outbound.update(records[gateway].get((local,peer),()))
        associations[key]=(inbound,outbound)
        gateways[gateway].append(key)
    matches=defaultdict(dict)
    for key,(inbound,outbound) in associations.items():
        gateway,peer=key
        owners=addresses.get(peer,())
        if len(owners)!=1 or gateway in owners:
            continue
        other_gateway,=owners
        for other in gateways[other_gateway]:
            _,other_peer=other
            if peer not in sites[other].get('local_endpoints',()):
                continue
            evidence=[]
            other_owners=addresses.get(other_peer,())
            if other_peer in sites[key].get('local_endpoints',()) and other_owners=={gateway}:
                evidence.append('Both gateways report reciprocal active IPsec endpoint addresses')
            other_in,other_out=associations[other]
            forward,reverse=len(outbound & other_in),len(inbound & other_out)
            if forward and reverse:
                evidence.append(f'Both gateways report matching mature security associations in both directions ({forward+reverse} directional matches)')
            if evidence:
                matches[key][other]=sorted(set(matches[key].get(other,[])+evidence))
                matches[other][key]=matches[key][other]
    return [(key,other,evidence) for key,others in sorted(matches.items()) if len(others)==1
            for other,evidence in others.items() if key<other and len(matches[other])==1]


def enrich(g,cfg,devices,policy_links=None,focus_device=''):
    settings=getattr(cfg,'zones',None) or load(cfg.demo)
    nodes={n['id']:n for n in g['nodes']}; edges=g['edges']; sites={}
    def new(id,label,kind,**kw):
        if id not in nodes: nodes[id]={'id':id,'label':label,'kind':kind,'ip':id,'bytes_in':0,'bytes_out':0,**kw}
        return nodes[id]
    for s in settings['vpn_sites']:
        sites[(s['gateway'],s['peer'])]={'name':s['name'],'prefixes':set(s['remote_subnets']),'source':'Configured site mapping','state':'Not observed'}
    for d in devices:
        if d.get('stale'): continue
        established=set()
        for p in d['peers']:
            k=(d['ip'],p['ip']); s=sites.setdefault(k,{'name':p['ip'],'prefixes':set(),'source':p.get('evidence','Active IPsec peer; type unverified'),'state':'Not observed'})
            state=p.get('state') or 'Observed'
            if s['state'].lower()!='established': s['state']=state
            if state.lower()=='established':
                established.add(p['ip'])
                if local:=vpn_transport_address(p.get('local-address')):
                    s.setdefault('local_endpoints',set()).add(local)
            details={key:p[key] for key in ('id','local-address','dynamic-address','uptime','ph2-total') if p.get(key)}
            if details and details not in s.setdefault('sessions',[]): s['sessions'].append(details)
            if state.lower()=='established' and details.get('dynamic-address'):
                try:
                    assignment=ipaddress.ip_interface(details['dynamic-address']).ip
                except ValueError:
                    continue
                if not (assignment.is_unspecified or assignment.is_multicast or assignment.is_link_local or assignment.is_loopback):
                    s.setdefault('assignments',set()).add(str(assignment))
        for rule in d.get('ipsec_policies',[]):
            peer=established_policy_peer(rule,established)
            if not peer:
                continue
            if local:=vpn_transport_address(rule.get('sa-src-address')):
                sites[d['ip'],peer].setdefault('local_endpoints',set()).add(local)
            try:
                source=ipaddress.ip_network(rule.get('src-address'),strict=False)
                target=ipaddress.ip_network(rule.get('dst-address'),strict=False)
            except ValueError:
                continue
            selectors=sites[d['ip'],peer].setdefault('selectors',set())
            selectors.add((str(source),str(target),str(rule.get('protocol') or 'all')))
    # Each VPN object represents one gateway and peer pair.
    prefix_claims=[]; peer_claims=defaultdict(list)
    tunnels_by_peer=defaultdict(list)
    for (gateway,target),claims in sorted((policy_links or {}).items()):
        peers={peer for peer,_ in claims}
        if len(peers)==1 and nodes.get(target,{}).get('role') in ('Tunnel network','Tunnel interface'):
            peer,=peers
            tunnels_by_peer[gateway,peer].append((target,sorted(evidence for _,evidence in claims)))
    managed_addresses={d['ip'] for d in devices}
    managed_addresses.update(a['cidr'].split('/')[0] for d in devices for a in d['addresses'])
    assigned=defaultdict(set)
    for (gw,peer),s in sites.items():
        for address in s.get('assignments',()):
            assigned[address].add((gw,peer))
    observed_peers={(n['gateway'],n['peer']) for n in nodes.values() if n['kind']=='vpn'}
    counterparts=match_vpn_gateways(sites,devices)
    important=observed_peers|set(tunnels_by_peer)|{key for keys in assigned.values() for key in keys if len(keys)==1}
    important.update(key for a,b,_ in counterparts for key in (a,b))
    for index,((gw,peer),s) in enumerate(sites.items()):
        if index>=64 and gw!=focus_device and (gw,peer) not in important:
            continue
        if gw not in nodes:
            new(gw,gw,'device',source='Configured VPN gateway; not yet discovered')
        vid='vpn:'+gw+'|'+peer; known=bool(s['prefixes']) or s['source']=='Configured site mapping'
        vpn=new(vid,s['name'],'vpn')
        relation_status='established' if s['state'].lower()=='established' else 'configured' if known else 'observed'
        if relation_status=='established':
            confidence='high'
        elif relation_status=='configured':
            confidence='medium'
        else:
            confidence='low'
        vpn.update(label=s['name'],ip=peer,source=s['source'],state=s['state'],peer=peer,gateway=gw,
                   status=relation_status,confidence=confidence,
                   remote_subnets=sorted(s['prefixes'])[:32],sessions=s.get('sessions',[]),selectors=sorted(s.get('selectors',()))[:64],
                   local_endpoints=sorted(s.get('local_endpoints',())),zone='S2',role='Site VPN' if known else 'Unclassified IPsec peer')
        peer_claims[peer].append(vid)
        edges.append({'id':vid+'|gateway','source':vid,'target':gw,'kind':'vpn','state':s['state'],'status':relation_status,
                      'confidence':confidence,'evidence':[s['source'],'Peer '+peer+'; not a measured traffic path']})
        for target,evidence in tunnels_by_peer[gw,peer]:
            edges.append({'id':vid+'|tunnel|'+target,'source':vid,'target':target,'kind':'tunnel-peer','status':relation_status,
                          'confidence':confidence,'evidence':evidence})
        for p in sorted(s['prefixes'])[:32]:
            net=ipaddress.ip_network(p,strict=False); nid='remote:'+vid+'|'+str(net)
            new(nid,str(net),'subnet',zone='S2',role='Remote subnet',source=s['source'],vpn=vid)
            prefix_claims.append((net,nid,vid)); edges.append({'id':nid+'|vpn','source':nid,'target':vid,'kind':'vpn-prefix','evidence':['Configured or discovered protected prefix; not proof that a flow traversed this tunnel']})
        selector_targets=defaultdict(list)
        for source,target,protocol in vpn['selectors']:
            if ipaddress.ip_network(target).prefixlen and target not in vpn['remote_subnets']:
                selector_targets[target].append(f'{source} to {target} ({protocol})')
        for target,evidence in selector_targets.items():
            selector='selector:'+vid+'|'+target
            new(selector,target,'vpn-selector',zone='S2',role='Active IPsec selector',vpn=vid,ip=target,
                source='Gateway reported an active IPsec traffic selector')
            edges.append({'id':selector+'|vpn','source':vid,'target':selector,'kind':'vpn-selector','evidence':evidence})
    prefix_overlap=set()
    for index,(net_a,nid_a,vid_a) in enumerate(prefix_claims):
        for net_b,nid_b,vid_b in prefix_claims[index+1:]:
            if vid_a!=vid_b and net_a.overlaps(net_b):
                prefix_overlap.add((vid_a,vid_b))
    for vid_a,vid_b in sorted(prefix_overlap):
        cid='conflict:prefix:'+vid_a+'|'+vid_b
        nets_a=sorted(str(net) for net,nid,vid in prefix_claims if vid==vid_a)
        nets_b=sorted(str(net) for net,nid,vid in prefix_claims if vid==vid_b)
        new(cid,'Overlapping remote prefixes','vpn-conflict',zone='S2',role='Ambiguous remote prefixes',
            status='conflicting',confidence='unresolved',
            source='Two VPN sessions claim overlapping protected networks',
            conflicts={'left':nets_a,'right':nets_b})
        for vid in (vid_a,vid_b):
            edges.append({'id':vid+'|prefix-conflict|'+cid,'source':vid,'target':cid,'kind':'vpn-conflict',
                          'status':'conflicting','confidence':'unresolved',
                          'evidence':['Protected prefix overlaps '+nodes[vid]['label']]})
    for (a,peer_a),(b,peer_b),evidence in counterparts:
        source='vpn:'+a+'|'+peer_a; target='vpn:'+b+'|'+peer_b
        edges.append({'id':source+'|counterpart|'+target,'source':source,'target':target,'kind':'vpn-counterpart',
                      'evidence':evidence})
    for address,claims in assigned.items():
        if len(claims)>1:
            cid='conflict:client:'+address
            vpn_ids=sorted('vpn:'+gateway+'|'+peer for gateway,peer in claims)
            new(cid,address,'vpn-conflict',zone='S2',role='Ambiguous VPN client',
                status='conflicting',confidence='unresolved',
                source='Multiple gateway/peer sessions claim the same client address')
            for vid in vpn_ids:
                edges.append({'id':vid+'|client-conflict|'+address,'source':vid,'target':cid,'kind':'vpn-conflict',
                              'status':'conflicting','confidence':'unresolved',
                              'evidence':['Client address '+address+' is claimed by multiple VPN sessions']})
        if len(claims)!=1 or address in managed_addresses or nodes.get(address,{}).get('kind') in ('device','neighbor','exporter'):
            continue
        (gateway,peer),=claims
        vpn='vpn:'+gateway+'|'+peer
        client=new(address,address,'internal')
        client.update(zone='S2',role='VPN client address',source='Active VPN session reported this assigned address',vpn=vpn)
        edges.append({'id':vpn+'|client|'+address,'source':vpn,'target':address,'kind':'vpn-client',
                      'evidence':['Active session on the gateway reported this assigned address']})
    annotate_vpn_traffic(edges,nodes,g.get('observation_node'))
    denied=defaultdict(int); denied_targets=defaultdict(lambda:defaultdict(int)); inbound=defaultdict(int)
    request_ports=defaultdict(set)
    for e in edges:
        if e['kind']=='blocked':
            denied[e['source']]+=e.get('records',0)
            if nodes.get(e['source'],{}).get('kind')=='external': denied_targets[e['target']][e['source']]+=e.get('records',0)
        if e['kind']=='attempt':
            inbound[e['source']]+=e['records']
        if e.get('internet_request'):
            for detail in e['details']:
                port=detail.get('port',detail.get('min_dp'))
                if port: request_ports[e['source']].add(port)
    distributed={a for counts in denied_targets.values() if len(counts)>=settings['distributed_min_sources'] and sum(counts.values())>=settings['distributed_min_events'] for a in counts}
    external=[n['id'] for n in nodes.values() if n['kind']=='external']
    frequent=set(sorted((a for a in external if inbound[a]>0),key=lambda a:(-inbound[a],a))[:3])
    groups=sorted(((ipaddress.ip_network(p),v) for p,v in settings['host_groups'].items()),key=lambda x:-x[0].prefixlen)
    edge_devices=set()
    firewalls=set()
    if cfg.edge:
        edge_devices.add(g.get('observation_node') if g.get('exporter')==cfg.edge else cfg.edge)
    for a,n in nodes.items():
        if n['kind']!='device' or n.get('stale'):
            continue
        words=set(re.findall(r'[a-z]+',n['label'].lower().split('.',1)[0]))
        if words & {'firewall','fw'}:
            firewalls.add(a)
        if not words & {'router','rtr','fw','firewall'}:
            continue
        for item in n.get('addresses',[]):
            name=item['interface'].lower()
            try: ip=ipaddress.ip_interface(item['cidr']).ip
            except ValueError: continue
            if ip.is_global and name.startswith(('wan','pppoe','outside','internet')):
                edge_devices.add(a)
                break
    edge_near=set(edge_devices)
    for e in edges:
        if e['kind'] in ('neighbor','arp','subnet') and not e.get('tunnel'):
            a,b=e['source'],e['target']
            if a in edge_devices: edge_near.add(b)
            if b in edge_devices: edge_near.add(a)
    downstream=edge_near & firewalls
    for e in edges:
        if e['kind']=='subnet' and not e.get('tunnel'):
            a,b=e['source'],e['target']
            if a in firewalls and b in edge_near: downstream.add(a)
            if b in firewalls and a in edge_near: downstream.add(b)
    for n in list(nodes.values()):
        a=n['id']; kind=n['kind']; n['denied_events']=denied[a]; n['inbound_records']=inbound[a]
        if kind=='internet-request': n['request_ports']=sorted(request_ports[a])
        if 'zone' in n: continue
        if a in settings['devices'] or kind in ('device','exporter','neighbor'):
            role=settings['devices'].get(a)
            if role: reason='Explicit device role'
            elif a in edge_devices:
                role='edge-firewall' if a in firewalls else 'edge-router'
                reason='Discovered WAN interface or configured edge observation point'
            elif a in downstream:
                role='internal-firewall'; reason='Firewall with a discovered link or subnet shared with an edge device'
            elif n.get('tunnel_networks'):
                role='tunnel-router'; reason='Paired tunnel interfaces on '+', '.join(sorted(set(n['tunnel_networks'])))
            else: role='infrastructure'; reason='Discovered infrastructure; role unverified'
            n.update(zone='S3' if role.startswith('edge-') or role=='tunnel-router' else 'S4' if role=='internal-firewall' else 'S5',role=role,placement=reason)
            continue
        try: addr=ipaddress.ip_address(a)
        except ValueError:
            n.update(zone='S5',role='Shared subnet'); continue
        if len(peer_claims[a])==1:
            v=nodes[peer_claims[a][0]]; n.update(zone=v['zone'],role='Peer IP',group_id=v['id']); continue
        matches=[(net,nid,vid) for net,nid,vid in prefix_claims if addr in net]
        if matches and len({vid for _,_,vid in matches})==1:
            _,nid,_=max(matches,key=lambda x:x[0].prefixlen); n.update(zone='S2',role='Remote endpoint',group_id=nid); continue
        if kind=='external' or not cfg.local(a):
            if a in distributed: group='Multi-source denied activity'; highlight='deny'
            elif denied[a]>=settings['deny_threshold']: group='Elevated denied activity'; highlight='deny'
            elif inbound[a]>=settings['inbound_record_threshold']: group='Frequent inbound attempts'; highlight='high'
            elif a in frequent: group='Top inbound attempt sources'; highlight='regular'
            elif inbound[a]: group='Other inbound attempt sources'; highlight='regular'
            else: group='Other external IPs'; highlight=''
            n.update(zone='S1',role='External endpoint',group=group,highlight=highlight)
        else:
            group=next((v for p,v in groups if addr in p),'Unclassified hosts')
            n.update(zone='S5',role='Internal endpoint',group=group)
    # Place the far end of a paired perimeter tunnel with its network in S2.
    tunnel_routers=defaultdict(set)
    for e in edges:
        if e['kind']!='subnet' or not e.get('tunnel'):
            continue
        a,b=nodes[e['source']],nodes[e['target']]
        network,router=(a,b) if a['kind']=='subnet' else (b,a)
        if network.get('transit') and router['kind']=='device':
            tunnel_routers[network['label']].add(router['id'])
    remote_tunnels=defaultdict(list)
    for network,routers in sorted(tunnel_routers.items()):
        if routers & edge_devices:
            for router in routers-edge_devices:
                remote_tunnels[router].append(network)
    for router,networks in remote_tunnels.items():
        if nodes[router]['role']=='tunnel-router':
            nodes[router].update(zone='S2',role='Remote tunnel router',placement='Paired tunnel interfaces to a perimeter device on '+', '.join(networks))
    g['nodes']=list(nodes.values()); g['zone_thresholds']={'deny_events':settings['deny_threshold'],'inbound_records':settings['inbound_record_threshold'],'distributed_min_sources':settings['distributed_min_sources'],'distributed_min_events':settings['distributed_min_events']}
    return g
