"""Build evidence-labelled graphs from discovery snapshots and one flow observation point."""
from collections import defaultdict
import ipaddress,json,re,time
from discovery import tunnel_interface, tunnel_links
from rest_discovery import established_policy_peer, tunnel_policy_peer
from zones import enrich


def flow_tunnel_evidence(connection, start, now, wan, tunnels, resolve, shared_exporter, gateways, demo):
    """Compare encapsulation and IPsec records from the same observation point."""
    correlations=defaultdict(set)
    if not wan or not tunnels:
        return correlations
    secure=set(); natt=set(); encapsulated=[]
    owners={owner for owner,_ in tunnels}
    public_ips=sorted({ip for owner,ip in wan if owner in owners})
    if not public_ips:
        return correlations
    addresses=json.dumps(public_ips)
    for exporter,src,dst,proto,in_if,out_if in connection.execute('''SELECT DISTINCT exporter,src,dst,proto,
        CASE WHEN proto IN ('IPV4','IP-in-IP','GRE') THEN in_if END,
        CASE WHEN proto IN ('IPV4','IP-in-IP','GRE') THEN out_if END FROM flows
        WHERE ts BETWEEN ? AND ? AND (proto IN ('IPV4','IP-in-IP','GRE','ESP','AH') OR (proto='UDP' AND (sp=4500 OR dp=4500)))
         AND (src IN (SELECT value FROM json_each(?)) OR dst IN (SELECT value FROM json_each(?)))''',(start,now,addresses,addresses)):
        if proto=='UDP':
            natt.add((exporter,src,dst))
        elif proto in ('ESP','AH'):
            secure.add((exporter,*sorted((src,dst))))
        else:
            encapsulated.append((exporter,src,dst,in_if,out_if))
    for exporter,src,dst,in_if,out_if in encapsulated:
        if (exporter,*sorted((src,dst))) not in secure and not {(exporter,src,dst),(exporter,dst,src)}<=natt:
            continue
        observer=resolve(exporter)
        for local,peer,tunnel_if,wan_if in ((src,dst,in_if,out_if),(dst,src,out_if,in_if)):
            gateway=resolve(local)
            if observer!=gateway and (exporter!=shared_exporter or observer in gateways):
                continue
            if gateway==resolve(peer) or not (demo or ipaddress.ip_address(peer).is_global) or wan.get((gateway,local))!=wan_if:
                continue
            for network in tunnels.get((gateway,tunnel_if),()):
                correlations[gateway,network].add((peer,exporter))
    return correlations


def link_local_policy_interface(rule, addresses):
    """Identify the local interface of an exact IPv4 link-local IPsec selector pair."""
    try:
        local=ipaddress.ip_network(rule.get('src-address'),strict=False)
        remote=ipaddress.ip_network(rule.get('dst-address'),strict=False)
    except ValueError:
        return None
    if local.version!=4 or remote.version!=4 or local.prefixlen!=32 or remote.prefixlen!=32:
        return None
    if local==remote or not (local.network_address.is_link_local and remote.network_address.is_link_local):
        return None
    matches=set()
    for row in addresses:
        try:
            address=ipaddress.ip_interface(row['cidr'])
        except ValueError:
            continue
        if address.ip==local.network_address and address.network.prefixlen in (30,31) and remote.network_address in address.network.hosts():
            matches.add(row['interface'])
    if len(matches)==1:
        name,=matches
        return name,f'RouterOS active IPsec selectors {local} to {remote} match link-local interface {name}'
    return None


def build(store,discovery,exporter,minutes,now=None,*,device=''):
    now=int(time.time() if now is None else now); start=now-minutes*60
    devices,errors,last=discovery.snapshot(); cfg=store.cfg
    nodes={}; edges={}; aliases=defaultdict(set); subnets=defaultdict(list)
    def node(id,label,kind,**kw):
        if id not in nodes: nodes[id]={'id':id,'label':label or id,'kind':kind,'ip':id,'bytes_in':0,'bytes_out':0,**kw}
        return nodes[id]
    def edge(a,b,kind,evidence,**kw):
        directed=kind in ('traffic','blocked','allowed','attempt','invalid')
        if a==b and not directed: return
        key=(a,b,kind) if directed else (*sorted((a,b)),kind)
        if kw.get('ipsec'): key+=('ipsec',)
        if kw.get('ipsec_request') or kw.get('internet_request'): key+=('request',)
        if key not in edges: edges[key]={'id':'|'.join(key),'source':a,'target':b,'kind':kind,'evidence':[],**kw}
        e=edges[key]
        if evidence not in e['evidence'] and len(e['evidence'])<12: e['evidence'].append(evidence)
        return e
    for d in devices:
        a=d['ip']; node(a,d['name'],'device',source=d['source'],seen=d['seen'],interfaces=d['interfaces'],addresses=d['addresses'],warnings=d['warnings'],stale=d.get('stale',False)); aliases[a].add(a)
        for r in d['addresses']:
            try:
                p=ipaddress.ip_interface(r['cidr']); aliases[str(p.ip)].add(a)
                if not d.get('stale') and not p.ip.is_link_local and p.network.prefixlen < p.max_prefixlen:
                    subnets[str(p.network)].append((a,r['interface'],str(p.ip)))
            except ValueError: continue
    def resolve(a):
        if a in nodes and nodes[a]['kind']=='device': return a
        candidates=aliases.get(a,set()); return next(iter(candidates)) if len(candidates)==1 else a
    def endpoint(a,kind=None,label=None,**kw):
        a=resolve(a); return node(a,label or a,kind or ('internal' if cfg.local(a) else 'external'),**kw)['id']
    if device:
        if device not in nodes or nodes[device].get('stale'):
            raise ValueError('Device is unavailable')
        choices=[row['exporter'] for row in store.exporters()
                 if row['last_seen'] is not None and resolve(row['exporter'])==device]
        exporter=exporter if exporter in choices else next(iter(choices),'')
    def managed(a):
        return a==exporter or nodes.get(resolve(a),{}).get('kind')=='device' or a in cfg.zones['devices']
    def protected(a):
        return cfg.local(a) or (managed(a) and not nodes.get(resolve(a),{}).get('stale'))
    def external_to_protected(src,dst):
        source=ipaddress.ip_address(src)
        return ((cfg.demo or (source.is_global and not source.is_multicast))
                and not cfg.local(src) and not managed(src) and protected(dst))
    for d in devices:
        a=d['ip']
        if d.get('stale'): continue
        for r in (d['neighbors'] if a==device else d['neighbors'][:128]):
            b=endpoint(r['ip'],'neighbor',r.get('name') or r['ip']); edge(a,b,r['kind'],r['evidence'],interface=r.get('interface',''),remote_interface=r.get('remote_interface',''))
        for r in (d['endpoints'] if a==device else d['endpoints'][:128]):
            if not cfg.local(r['ip']): continue
            b=endpoint(r['ip'],'internal',mac=r.get('mac','')); edge(a,b,'arp','ARP / NDP observed on '+r.get('interface',''),interface=r.get('interface',''))
    networks=sorted((ipaddress.ip_network(net) for net in subnets),key=lambda net:(-net.prefixlen,str(net)))
    tunnel_ingress=defaultdict(set)
    wan_egress={}
    interface_devices={d['ip'] for d in devices if not d.get('stale')}
    candidate_links=defaultdict(list)
    policy_links=defaultdict(set)
    tunnel_targets=defaultdict(set)
    active_peers={(p['ip'],d['ip']) for d in devices if not d.get('stale')
                  for p in d['peers'] if p.get('state','').lower()=='established'}
    for d in devices:
        if d.get('stale'):
            continue
        by_name={i['name']:int(i['ifindex']) for i in d['interfaces'] if str(i.get('ifindex','')).isdigit()}
        established={p['ip'] for p in d['peers'] if (p['ip'],d['ip']) in active_peers}
        transports={t['name']:t for t in d.get('tunnel_transports',[])}
        policies=d.get('ipsec_policies',[])
        metadata={i['name']:i for i in d['interfaces']}
        reported=defaultdict(set)
        transport_policies=[]
        for rule in policies:
            bound=rule.get('active-interface')
            peer=established_policy_peer(rule,established)
            if isinstance(bound,str) and bound and tunnel_interface(bound,metadata.get(bound,{})):
                if peer:
                    reported[bound].add((peer,'RouterOS active IPsec policy binds interface '+bound))
            else:
                transport_policies.append(rule)
                if peer and (link_local:=link_local_policy_interface(rule,d['addresses'])):
                    name,evidence=link_local
                    reported[name].add((peer,evidence))
        for peer in d['peers']:
            if peer['ip'] in established and peer.get('interface'):
                reported[peer['interface']].add((peer['ip'],peer.get('evidence','Reported IPsec peer')+' on interface '+peer['interface']))
        numbered={r['interface']:[] for r in d['addresses']}
        for item in d['addresses']:
            try: assigned=ipaddress.ip_interface(item['cidr'])
            except ValueError: continue
            if assigned.ip.is_global and item['interface'] in by_name:
                wan_egress[(d['ip'],str(assigned.ip))]=by_name[item['interface']]
            if not assigned.ip.is_link_local and assigned.network.prefixlen<assigned.max_prefixlen:
                numbered[item['interface']].append('subnet:'+str(assigned.network))
        for name,claims in reported.items():
            targets=numbered.get(name) or ['tunnel-interface:'+d['ip']+'|'+name]
            for target in targets:
                if target.startswith('tunnel-interface:'):
                    addresses=[row for row in d['addresses'] if row['interface']==name]
                    node(target,name,'tunnel-interface',zone='S2',role='Tunnel interface',source='Reported IPsec interface',addresses=addresses)
                    edge(d['ip'],target,'tunnel-interface','Router reported IPsec on '+name,tunnel=True,interface=name)
                tunnel_targets[d['ip'],name].add(target)
                policy_links[d['ip'],target].update(claims)
        for link in tunnel_links(d):
            candidate_links[link['network']].append({**link,'owner':d['ip']})
            target='subnet:'+link['network']
            tunnel_targets[d['ip'],link['interface']].add(target)
            match=None
            if transport:=transports.get(link['interface']):
                match=tunnel_policy_peer(transport,transport_policies,established)
            if not match:
                match=tunnel_policy_peer({'local-address':link['local_ip'],'remote-address':link['ip']},transport_policies,established,exact=True)
            if match:
                policy_links[d['ip'],target].add(match)
            if link['interface'] in by_name:
                tunnel_ingress[(d['ip'],by_name[link['interface']])].add(target)
    validated_tunnels=set()
    for net,interfaces in subnets.items():
        owners={a for a,_,_ in interfaces}
        address_owners=defaultdict(set)
        for owner,_,ip in interfaces:
            address_owners[ip].add(owner)
        distinct_owners={next(iter(assigned)) for assigned in address_owners.values() if len(assigned)==1}
        n='subnet:'+net
        prefix_length=net.rpartition('/')[2]
        candidates=candidate_links[net]
        tunnel_addresses={(link['owner'],link['interface'],link['local_ip']) for link in candidates}
        # An ifIndex-only SNMP row can corroborate the other side's exact tunnel address.
        reports=sum((a,n) in policy_links for a in owners)
        paired_tunnel=len(owners)==2 and distinct_owners==owners and (reports==2 or any(
            a!=link['owner'] and ip==link['ip'] and ((a,name,ip) in tunnel_addresses or name.isdecimal())
            for link in candidates for a,name,ip in interfaces
        ))
        single_sided=candidates if len(owners)==1 else []
        reported=bool(reports)
        is_tunnel=paired_tunnel or bool(single_sided) or reported
        if is_tunnel:
            validated_tunnels.add(n)
        placement={'zone':'S2','role':'Tunnel network'} if is_tunnel else {}
        source='Paired tunnel interfaces' if paired_tunnel else 'Reported IPsec interface' if reported else 'Discovered point-to-point tunnel interface' if single_sided else 'Discovered interface prefixes'
        node(n,net,'subnet',source=source,transit=len(owners)>1 and distinct_owners==owners,**placement)
        for a,interface,ip in sorted(set(interfaces)):
            reported_link=n in tunnel_targets.get((a,interface),()) and (a,n) in policy_links
            edge(a,n,'subnet',f'Interface {interface} has {ip}/{prefix_length}',interface=interface,tunnel=paired_tunnel or bool(single_sided) or reported_link)
            if paired_tunnel:
                nodes[a].setdefault('tunnel_networks',[]).append(net)
        for candidate in single_sided:
            peer=endpoint(candidate['ip'],'neighbor')
            evidence='Other usable address on point-to-point tunnel '+candidate['interface']
            if nodes[peer]['kind']!='device':
                nodes[peer].update(kind='neighbor',zone='S2',role='Remote tunnel endpoint',source=evidence,
                                   placement='Inferred from the local interface prefix',state='Identity unverified')
            edge(n,peer,'subnet',evidence,interface=candidate['interface'],tunnel=True)
    with store.connect() as c:
        if not exporter and not device:
            choices=store.exporters(); exporter=cfg.edge or (choices[0]['exporter'] if choices else '')
        observation_node=endpoint(exporter,'device' if exporter in nodes else 'exporter',source='Flow observation point') if exporter else ''
        interface_names={int(i['ifindex']):i['name'] for i in nodes.get(observation_node,{}).get('interfaces',[])
                         if str(i.get('ifindex','')).isdigit()}
        observed_ports={index for index,name in interface_names.items() if observation_node in interface_devices and (observation_node,name) in tunnel_targets}
        c.create_function('observed_tunnel_port',1,lambda index:index if index in observed_ports else None,deterministic=True)
        secure_pairs=set()
        ike_directions=set()
        natt_directions=set()
        for row in c.execute('''SELECT DISTINCT src,dst,proto,(sp=500 OR dp=500),(sp=4500 OR dp=4500) FROM flows
            WHERE exporter=? AND ts BETWEEN ? AND ?
            AND (proto IN ('ESP','AH') OR (proto='UDP' AND (sp IN (500,4500) OR dp IN (500,4500))))''',(exporter,start,now)):
            src,dst,proto,ike,natt=row
            if proto=='UDP':
                if ike: ike_directions.add((src,dst))
                if natt: natt_directions.add((src,dst))
            else:
                secure_pairs.update(((src,dst),(dst,src)))
        def tentative_request(src,dst,source_port,port):
            reverse=(dst,src)
            request_like=(source_port not in (500,4500) or reverse not in ike_directions) if port==500 else reverse not in natt_directions
            return (external_to_protected(src,dst) and (src,dst) not in secure_pairs
                    and (src,resolve(dst)) not in active_peers and request_like)
        c.create_function('tentative_request',4,tentative_request,deterministic=True)
        c.create_function('external_to_protected',2,external_to_protected,deterministic=True)
        usable_interfaces={key:valid for key,targets in tunnel_ingress.items() if (valid:=targets & validated_tunnels)}
        flow_links=flow_tunnel_evidence(c,start,now,wan_egress,usable_interfaces,resolve,cfg.edge,interface_devices,cfg.demo)
        # Keep top conversations per direction, rather than letting a single direction dominate.
        rows=[]
        for direction in ('inbound','outbound','internal','external'):
            rows.extend(dict(r) for r in c.execute('''SELECT src,dst,proto,service,direction,
                TOTAL(bytes) bytes,TOTAL(packets) packets,COUNT(*) records,
                MIN(sp) min_sp,MAX(sp) max_sp,MIN(dp) min_dp,MAX(dp) max_dp,MAX(ts) last_seen,
                CASE WHEN MIN(in_if)=MAX(in_if) THEN MIN(in_if) END observed_input,
                CASE WHEN MIN(out_if)=MAX(out_if) THEN MIN(out_if) END observed_output,
                (proto IN ('ESP','AH') OR (proto='UDP' AND (sp IN (500,4500) OR dp IN (500,4500)))) AS ipsec,
                CASE WHEN proto='UDP' AND dp IN (500,4500) AND tentative_request(src,dst,sp,dp) THEN 1 ELSE 0 END AS ipsec_request,
                CASE WHEN proto='TCP' AND (tcp_flags & 63)=2 AND external_to_protected(src,dst)
                     THEN 'TCP SYN without ACK' END AS internet_evidence
                FROM flows WHERE exporter=? AND ts BETWEEN ? AND ? AND direction=? AND proto NOT IN ('ICMP','ICMPv6')
                GROUP BY src,dst,proto,service,direction,ipsec,ipsec_request,internet_evidence,
                         CASE WHEN internet_evidence IS NOT NULL THEN dp END,observed_tunnel_port(in_if),observed_tunnel_port(out_if)
                ORDER BY (ipsec_request OR internet_evidence IS NOT NULL) DESC,ipsec DESC,bytes DESC LIMIT 60''',(exporter,start,now,direction)))
        # Keep small pings visible alongside high-volume conversations.
        rows.extend(dict(r) for r in c.execute('''WITH icmp AS (
            SELECT src,dst,proto,service,direction,icmp_type,MAX(ts) last_seen,
                   TOTAL(bytes) bytes,TOTAL(packets) packets,COUNT(*) records,
                   CASE WHEN MIN(in_if)=MAX(in_if) THEN MIN(in_if) END observed_input,
                   CASE WHEN MIN(out_if)=MAX(out_if) THEN MIN(out_if) END observed_output,
                   0 AS ipsec,0 AS ipsec_request,NULL AS internet_evidence,
                   CASE WHEN ((proto='ICMP' AND icmp_type=8) OR (proto='ICMPv6' AND icmp_type=128))
                          AND external_to_protected(src,dst) THEN 1 ELSE 0 END AS incoming_echo
            FROM flows WHERE exporter=? AND ts BETWEEN ? AND ? AND proto IN ('ICMP','ICMPv6')
            GROUP BY src,dst,proto,service,direction,icmp_type,observed_tunnel_port(in_if),observed_tunnel_port(out_if)
        ), ranked AS (
            SELECT *,ROW_NUMBER() OVER (PARTITION BY incoming_echo ORDER BY last_seen DESC,src,dst,proto,icmp_type) AS rank
            FROM icmp
        ) SELECT src,dst,proto,service,direction,icmp_type,last_seen,bytes,packets,records,ipsec,ipsec_request,internet_evidence,incoming_echo,observed_input,observed_output
          FROM ranked WHERE rank<=60 ORDER BY incoming_echo DESC,last_seen DESC''',(exporter,start,now)))
        totals=c.execute('SELECT TOTAL(bytes), COUNT(*) FROM flows WHERE exporter=? AND ts BETWEEN ? AND ?',(exporter,start,now)).fetchone()
        eventrows=[]
        for is_state_event in (0,1):
            eventrows.extend(dict(r) for r in c.execute('''SELECT exporter,src,dst,proto,port,action,COUNT(*) records,MAX(ts) last_seen
                FROM security_events WHERE exporter=? AND ts BETWEEN ? AND ? AND (action IN ('new','invalid'))=?
                GROUP BY exporter,src,dst,proto,port,action ORDER BY records DESC LIMIT 80''',(exporter,start,now,is_state_event)))
    def ipsec_endpoint(a):
        return node('ipsec:'+a,a,'ipsec',ip=a,zone='S2',role='Observed IPsec traffic',
                    status='observed',confidence='low',
                    source='IPsec protocol or IKE/NAT-T port observed in NetFlow')['id']
    def vpn_endpoint(peer,gateway):
        if (peer,gateway) in active_peers:
            return node('vpn:'+gateway+'|'+peer,peer,'vpn',ip=peer,zone='S2',gateway=gateway,peer=peer)['id']
        return ipsec_endpoint(peer)
    def request_endpoint(a):
        return node('ipsec-request:'+a,a,'ipsec-request',ip=a,zone='S2',role='Tentative IPsec request source',
                    status='tentative',confidence='low',
                    source='Inbound IKE/NAT-T activity')['id']
    def internet_endpoint(a):
        return node('internet-request:'+a,a,'internet-request',ip=a,zone='S1',role='Tentative internet request source',
                    source='Inbound flow or firewall evidence')['id']
    def icmp_endpoint(a):
        return node('icmp:'+a,a,'icmp',ip=a,zone='S1',role='ICMP endpoint',group='ICMP traffic',
                    highlight='regular',source='Observed ICMP or ICMPv6 traffic')['id']
    recent_echo_nodes={}
    for r in rows:
        src,dst=r['src'],r['dst']
        for key in ('observed_input','observed_output'):
            idx=r.get(key)
            if idx:
                r[key]=interface_names.get(idx,'ifIndex '+str(idx))
                if observation_node in interface_devices:
                    attached=tunnel_targets.get((observation_node,interface_names.get(idx)),())
                    if attached:
                        direction='Ingress' if key=='observed_input' else 'Egress'
                        targets=[t for t in sorted(attached) if t in nodes and nodes[t].get('zone')=='S2']
                        r.setdefault('tunnel_interfaces',[]).append({'direction':direction,'interface':r[key],
                            'targets':targets,'networks':[nodes[t]['label'] for t in targets]})
        source_inside,destination_inside=protected(src),protected(dst)
        if source_inside:
            r['direction']='internal' if destination_inside else 'outbound'
        else:
            r['direction']='inbound' if destination_inside else 'external'
        if r['ipsec_request']:
            a,b=request_endpoint(src),endpoint(dst)
        elif r['internet_evidence']:
            a,b=internet_endpoint(src),endpoint(dst)
        elif r['proto'] in ('ICMP','ICMPv6') and external_to_protected(src,dst):
            a,b=icmp_endpoint(src),endpoint(dst)
        elif r['proto'] in ('ICMP','ICMPv6') and external_to_protected(dst,src):
            a,b=endpoint(src),icmp_endpoint(dst)
        elif r['ipsec']:
            a=endpoint(src) if managed(src) else vpn_endpoint(src,resolve(dst))
            b=endpoint(dst) if managed(dst) else vpn_endpoint(dst,resolve(src))
        else:
            a,b=endpoint(src),endpoint(dst)
        if r.get('incoming_echo'):
            recent_echo_nodes[a]=max(recent_echo_nodes.get(a,0),r['last_seen'])
            recent_echo_nodes[b]=max(recent_echo_nodes.get(b,0),r['last_seen'])
            nodes[a]['last_incoming_echo']=recent_echo_nodes[a]
        nodes[a]['bytes_out']+=r['bytes']; nodes[b]['bytes_in']+=r['bytes']
        evidence=r['internet_evidence'] or ('Inbound IKE/NAT-T flow observed' if r['ipsec_request'] else 'Observed')
        e=edge(a,b,'traffic',evidence+' at '+exporter,bytes=0,packets=0,records=0,directions={},services={},protocols={},details=[],ipsec=bool(r['ipsec']),ipsec_request=bool(r['ipsec_request']),internet_request=bool(r['internet_evidence']))
        if e is None: continue
        if r.get('tunnel_interfaces'):
            e['tunnel_observed']=True
        if r['ipsec_request'] and ((dst,src) in ike_directions or (dst,src) in natt_directions):
            response='Reverse IKE/NAT-T traffic also observed'
            if response not in e['evidence']: e['evidence'].append(response)
        for k in ('bytes','packets','records'): e[k]+=r[k]
        for k,v in [('directions',r['direction']),('services',r['service']),('protocols',r['proto'])]: e[k][v]=e[k].get(v,0)+r['bytes']
        e['details'].append(r)
    for r in eventrows:
        kind={'deny':'blocked','allow':'allowed','new':'attempt','invalid':'invalid'}[r['action']]
        connection_event=kind in ('attempt','invalid')
        ipsec_request=connection_event and r['proto']=='UDP' and r['port'] in (500,4500)
        icmp_event=connection_event and r['proto'] in ('ICMP','ICMPV6','ICMP6','IPV6-ICMP','1','58')
        non_ipsec_request=connection_event and not ipsec_request and not icmp_event and r['proto'] not in ('ESP','AH','50','51')
        if ipsec_request: a=request_endpoint(r['src'])
        elif icmp_event: a=icmp_endpoint(r['src'])
        elif non_ipsec_request: a=internet_endpoint(r['src'])
        else: a=endpoint(r['src'])
        b=endpoint(r['dst'])
        evidence={'attempt':'Firewall logged a new WAN connection attempt at ',
                  'invalid':'Firewall logged an invalid WAN packet at '}.get(kind,'Explicit firewall log prefix at ')
        e=edge(a,b,kind,evidence+r['exporter'],records=0,details=[],inbound_attempt=kind=='attempt',firewall_state=r['action'] if connection_event else None,ipsec=ipsec_request,ipsec_request=ipsec_request,internet_request=non_ipsec_request)
        if e is not None: e['records']+=r['records']; e['details'].append(r)
    for (gateway,target),observations in sorted(flow_links.items()):
        peers={peer for peer,_ in observations}
        if len(peers)!=1:
            continue
        peer,=peers
        reported={peer for peer,_ in policy_links.get((gateway,target),())}
        if reported and reported!={peer}:
            continue
        evidence='Same exporter observed encapsulation on the discovered tunnel and WAN interfaces and IPsec for the same outer endpoints'
        if peer in reported:
            policy_links[gateway,target].add((peer,evidence))
            continue
        peer_node=vpn_endpoint(peer,gateway)
        edge(peer_node,target,'tunnel-peer',evidence,observers=sorted({observer for _,observer in observations}))
        network=nodes[target]['label']
        remote={owner for owner,_,_ in subnets[network]}-{gateway}
        if len(remote)==1 and nodes[target]['source']=='Paired tunnel interfaces':
            router,=remote
            nodes[router].update(zone='S2',role='Remote tunnel router',peer=peer,placement='Paired tunnel interfaces and outer IPsec flow evidence')
    for a,n in list(nodes.items()):
        if n['kind']!='internal':
            continue
        ip=ipaddress.ip_address(a)
        net=next((net for net in networks if ip in net),None)
        if net:
            n['network']=str(net)
            edge('subnet:'+str(net),a,'subnet','Endpoint IP belongs to the discovered subnet')
    # Keep interface networks so retained endpoints have their subnet context.
    priority={'device':0,'exporter':0,'vpn':1,'ipsec':1,'ipsec-request':1,'internet-request':1,'neighbor':2,'subnet':3,'internal':4,'external':5}
    requestnodes={a for e in edges.values() if e.get('ipsec_request') or e.get('internet_request') for a in (e['source'],e['target'])}
    eventnodes={a for e in edges.values() if e['kind'] in ('blocked','allowed') or e.get('inbound_attempt') for a in (e['source'],e['target'])}
    def importance(a):
        kind=nodes[a]['kind']
        if kind in ('device','exporter'): return 0
        if a in requestnodes: return 1
        if a in eventnodes or kind in ('vpn','ipsec') or nodes[a].get('role')=='Remote tunnel endpoint': return 2
        return 3 if a in recent_echo_nodes else 4
    if device:
        keep=list(nodes)
    else:
        structural={a for a,n in nodes.items() if n['kind'] in ('subnet','tunnel-interface','vpn')}
        keep=list(a for a in nodes if a in structural)
        keep+=sorted((a for a in nodes if a not in structural),key=lambda a:(importance(a),-recent_echo_nodes.get(a,0),-(nodes[a]['bytes_in']+nodes[a]['bytes_out']),priority.get(nodes[a]['kind'],6),a))[:140]
    allowed=set(keep); result=[e for e in edges.values() if e['source'] in allowed and e['target'] in allowed]
    graph=enrich({'nodes':[nodes[a] for a in keep],'edges':result,'exporter':exporter,'observation_node':observation_node,'minutes':minutes,'now':now,'discovery':{'enabled':discovery.s.enabled,'last':last,'errors':errors,'managed':len(devices)},'demo':cfg.demo,'omitted_nodes':len(nodes)-len(keep),'total_bytes':totals[0],'total_records':totals[1],'shown_flow_bytes':sum(e.get('bytes',0) for e in result),'flow_groups_limit':60},cfg,devices,policy_links,device)
    graph['map_devices']=[{'id':d['ip'],'label':d['name']} for d in devices if not d.get('stale')]
    if device:
        scope_device_map(graph,device)
    return graph


def scope_device_map(graph,device):
    local={'neighbor','subnet','arp','vpn','tunnel-interface'}
    local_edges=[e for e in graph['edges'] if e['kind'] in local and device in (e['source'],e['target'])]
    anchors={e['target'] if e['source']==device else e['source'] for e in local_edges}
    subnet_anchors={n['id'] for n in graph['nodes'] if n['id'] in anchors and n['kind'] in ('subnet','tunnel-interface')}
    peers={n['id'] for n in graph['nodes'] if n['kind']=='vpn'}
    def touches(edge, ids):
        return edge['source'] in ids or edge['target'] in ids
    peer_links=[e for e in graph['edges'] if e['kind']=='tunnel-peer' and touches(e,subnet_anchors)]
    vpn_anchors=anchors|{endpoint for e in peer_links for endpoint in (e['source'],e['target'])}
    counterparts=[e for e in graph['edges'] if e['kind']=='vpn-counterpart' and touches(e,vpn_anchors)]
    related_peers=peers & (vpn_anchors|{endpoint for e in counterparts for endpoint in (e['source'],e['target'])})
    related_tunnels={endpoint for e in graph['edges'] if e['kind']=='tunnel-peer' and touches(e,related_peers)
                     for endpoint in (e['source'],e['target']) if endpoint not in peers}
    tunnel_context=subnet_anchors|related_tunnels
    edges=[e for e in graph['edges'] if (e['kind'] in local and device in (e['source'],e['target']))
           or (e['kind'] in ('subnet','tunnel-interface','tunnel-peer') and touches(e,tunnel_context))
           or (e['kind'] in ('vpn','vpn-prefix','vpn-client','vpn-selector') and touches(e,related_peers))
           or (e['kind']=='vpn-counterpart' and touches(e,vpn_anchors))
           or e['kind'] in ('traffic','attempt','invalid','blocked','allowed')]
    selected={device}|{a for e in edges for a in (e['source'],e['target'])}
    graph['edges']=edges
    graph['nodes']=[{**n,'zone':'S3'} if n['id']==device else n for n in graph['nodes'] if n['id'] in selected]
    graph['map_device']=device
