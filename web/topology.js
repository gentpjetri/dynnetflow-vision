'use strict';
// Native SVG: no CDN, no browser libraries or external requests.
(()=>{
const canvas=$('live-map'), inspector=$('map-inspector');
const mapWidth=1680;
const networkColumnWidth=220;
const vpnColumnWidth=190;
const topologyRowHeight=128;
let layoutWidth=mapWidth,layoutHeight=840;
let manualView=false;
let raw=null,data=null,selected=null,expanded=new Set(),expandedVpn=null,positions=new Map(),pinned=new Map(),view={x:0,y:0,w:mapWidth,h:840},drag=null,requestKey='',pendingTopology=null;
const palette={device:'var(--cyan)',exporter:'var(--cyan)',neighbor:'var(--neighbor)',internal:'var(--green)',external:'var(--external)',vpn:'var(--vpn)',ipsec:'var(--vpn)','ipsec-request':'var(--amber)','internet-request':'var(--amber)','vpn-selector':'var(--purple)','vpn-conflict':'var(--danger)',subnet:'var(--subnet)'};
const rel={'tunnel-peer':'var(--vpn)','tunnel-interface':'var(--vpn)','vpn-prefix':'var(--vpn)','vpn-selector':'var(--purple)','vpn-client':'var(--vpn)','vpn-counterpart':'var(--purple)','vpn-conflict':'var(--danger)',neighbor:'var(--neighbor)',subnet:'var(--subnet)',arp:'var(--grey)',vpn:'var(--vpn)',blocked:'var(--danger)',allowed:'var(--external)',attempt:'var(--cyan)',invalid:'var(--danger)'};
function connectionLayer(){return ['vpn-requests','internet-requests'].includes($('map-layer').value);}
function directionFilter(){return connectionLayer()?'all':$('map-direction').value;}
function filtered(){
 if(!data)return [];
 const layer=$('map-layer').value,dir=directionFilter();
 return data.edges.filter(e=>{
   if(e.kind==='traffic'&&dir!=='all'&&!e.directions[dir])return false;
   switch(layer){
     case 'all': return true;
     case 'topology': return ['neighbor','subnet','arp','vpn','vpn-prefix','vpn-selector','vpn-client','vpn-counterpart','tunnel-peer','tunnel-interface','vpn-conflict'].includes(e.kind);
     case 'traffic': return e.kind==='traffic';
     case 'vpn': return e.tunnel||e.ipsec||e.tunnel_observed||e.vpn_context?.length||['vpn','vpn-prefix','vpn-selector','vpn-client','vpn-counterpart','tunnel-peer','vpn-conflict'].includes(e.kind);
     case 'vpn-requests': return e.ipsec_request;
     case 'internet-requests': return e.internet_request;
     default: return false;
   }
 });
}
function volume(e){const dir=directionFilter();return e.kind==='traffic'?(dir==='all'?e.bytes:e.directions[dir]||0):0;}
function ink(e){if(e.kind==='invalid')return rel.invalid;if(e.ipsec_request||e.internet_request)return palette['ipsec-request'];if(e.kind!=='traffic')return rel[e.kind]||'#94a3b8';const dir=directionFilter();return colors[dir==='all'?Object.keys(e.directions).sort((a,b)=>e.directions[b]-e.directions[a])[0]:dir]||'#94a3b8';}
function markerId(color){return 'flow-arrow-'+color.replace(/[^a-zA-Z0-9_-]/g,'-');}
function getVisible(edges){const ids=new Set(edges.flatMap(e=>[e.source,e.target]));return data.nodes.filter(n=>ids.has(n.id)||$('map-layer').value==='all');}
const sectionNames={S1:'S1 / External / Internet',S2:'S2 / Branch / VPN / IPSEC',S6:'S6 / Detection / Conflicts',S3:'S3 / CORP / Infra'};
const lanes=[['S1','Public peers · incoming / outgoing'],['S2','Established VPNs · observed IPsec · tentative']];
function groupId(n){return n.group_id||(n.group?'group:'+n.zone+':'+n.group+(n.network?'@'+n.network:''):null);}
function hasExpandedDeviceHosts(){return raw?.map_device&&raw.nodes.some(n=>n.kind==='internal'&&expanded.has(groupId(n)));}
function vpnNeighborhood(graph,peer){
 const ids=new Set();
 if(!peer)return ids;
 ids.add(peer);
 for(const e of graph.edges){
   if(e.kind!=='vpn-counterpart')continue;
   if(e.source===peer)ids.add(e.target);
   if(e.target===peer)ids.add(e.source);
 }
 return ids;
}
function collapseVpnCounterparts(graph){
 const vpn=new Map(graph.nodes.filter(n=>n.kind==='vpn').map(n=>[n.id,n]));
 const parent=new Map([...vpn.keys()].map(id=>[id,id]));
 const find=id=>{let root=id;while(parent.get(root)!==root)root=parent.get(root);while(parent.get(id)!==id){const next=parent.get(id);parent.set(id,root);id=next;}return root;};
 const preferred=(left,right)=>{
   const a=vpn.get(left),b=vpn.get(right);
   const aOwnsPeer=a.local_endpoints?.includes(b.peer)||false;
   const bOwnsPeer=b.local_endpoints?.includes(a.peer)||false;
   if(aOwnsPeer!==bOwnsPeer)return aOwnsPeer?left:right;
   return left.localeCompare(right)<=0?left:right;
 };
 for(const edge of graph.edges){
   if(edge.kind!=='vpn-counterpart'||!vpn.has(edge.source)||!vpn.has(edge.target))continue;
   const a=find(edge.source),b=find(edge.target);
   if(a!==b){const winner=preferred(a,b);parent.set(winner===a?b:a,winner);}
 }
 const aliases=new Map([...vpn.keys()].map(id=>[id,find(id)]));
 const groups=new Map();
 for(const node of graph.nodes){
   const id=aliases.get(node.id)||node.id;
   if(!groups.has(id))groups.set(id,[]);
   groups.get(id).push(node);
 }
 const nodes=[];
 for(const [id,members] of groups){
   const canonical=members.find(n=>n.id===id)||members[0];
   if(canonical.kind!=='vpn'){nodes.push({...canonical,vpn:aliases.get(canonical.vpn)||canonical.vpn});continue;}
   const unique=key=>[...new Set(members.flatMap(n=>n[key]||[]))];
   const merged={...canonical,
     matched_peers:unique('peer'),
     matched_gateways:unique('gateway'),
     local_endpoints:unique('local_endpoints'),
     remote_subnets:unique('remote_subnets'),
     sessions:[...new Map(members.flatMap(n=>n.sessions||[]).map(item=>[JSON.stringify(item),item])).values()],
     selectors:[...new Map(members.flatMap(n=>n.selectors||[]).map(item=>[JSON.stringify(item),item])).values()],
     matched_evidence:[...new Set(graph.edges.filter(e=>e.kind==='vpn-counterpart'&&members.some(n=>n.id===e.source||n.id===e.target)).flatMap(e=>e.evidence||[]))],
   };
   if(members.some(n=>n.status!=='established'))merged.status='observed';
   if(members.some(n=>n.state?.toLowerCase()!=='established'))merged.state='Observed';
   nodes.push(merged);
 }
 const edges=graph.edges.flatMap(edge=>{
   if(edge.kind==='vpn-counterpart')return [];
   const source=aliases.get(edge.source)||edge.source,target=aliases.get(edge.target)||edge.target;
   const directed=['traffic','blocked','allowed','attempt','invalid'].includes(edge.kind);
   if(source===target&&!directed)return [];
   return [{...edge,source,target,
     vpn_context:edge.vpn_context?.map(id=>aliases.get(id)||id),
     vpn:aliases.get(edge.vpn)||edge.vpn,
   }];
 });
 return {graph:{...graph,nodes,edges},aliases};
}
function project(g){
 const collapsed=collapseVpnCounterparts(g);
 g=collapsed.graph;
 if(selected)selected=collapsed.aliases.get(selected)||selected;
 if(expandedVpn)expandedVpn=collapsed.aliases.get(expandedVpn)||expandedVpn;
 const observedEndpoints=new Set(g.edges.filter(e=>['traffic','blocked','allowed','attempt','invalid'].includes(e.kind)).flatMap(e=>[e.source,e.target]));
 const linkedPeers=new Set(g.edges.filter(e=>e.kind==='tunnel-peer').flatMap(e=>[e.source,e.target]));
 const branch=vpnNeighborhood(g,expandedVpn);
 const related=branch.size?new Set(g.edges.filter(e=>e.vpn_context?.some(id=>branch.has(id))).flatMap(e=>[e.source,e.target])):new Set();
 const revealed=new Set();
 const nodesInView=g.nodes.filter(n=>{
   if(n.kind==='vpn-selector')return branch.has(n.vpn);
   if(n.kind==='exporter'&&!observedEndpoints.has(n.id))return false;
   if(g.map_device)return n.zone!=='S1'&&!['ipsec-request','internet-request'].includes(n.kind)&&(n.kind!=='ipsec'||linkedPeers.has(n.id));
   if(n.zone==='S1'||n.zone==='S2'||n.zone==='S6')return true;
   if(n.kind==='internal'&&related.has(n.id)){revealed.add(n.id);return true;}
   return n.kind==='subnet'?n.transit:n.kind!=='internal';
 });

 const originals=new Map(nodesInView.map(n=>[n.id,n])), nodes=new Map(), membership=new Map(), groups=new Map();
 const visibleGroup=n=>related.has(n.id)&&n.kind==='internal'?null:groupId(n);
 for(const n of nodesInView){const id=visibleGroup(n);if(id){if(!groups.has(id))groups.set(id,[]);groups.get(id).push(n);}}
 for(const n of nodesInView){const id=visibleGroup(n);if(!id||expanded.has(id)){nodes.set(n.id,{...n});membership.set(n.id,n.id);}else membership.set(n.id,id);}
 for(const [id,members] of groups){const base=originals.get(id),sample=members[0];if(expanded.has(id)&&!base)continue;
   const label=sample.kind==='internal'&&sample.network&&sample.group==='Unclassified hosts'?'Hosts':sample.group||sample.network||sample.label;
   const group={...(base||{id,label,network:sample.network,zone:sample.zone,kind:'group',role:'Endpoint group',source:'Grouped observed endpoints',bytes_in:0,bytes_out:0}),members:members.map(n=>({id:n.id,label:n.label,bytes_in:n.bytes_in,bytes_out:n.bytes_out,denied_events:n.denied_events||0,inbound_records:n.inbound_records||0,last_incoming_echo:n.last_incoming_echo||0})).sort((a,b)=>b.last_incoming_echo-a.last_incoming_echo||b.denied_events-a.denied_events||b.inbound_records-a.inbound_records||(b.bytes_in+b.bytes_out)-(a.bytes_in+a.bytes_out)),highlight:sample.highlight||'',expanded:expanded.has(id)};
   if(sample.kind==='icmp'){
     group.icmp=true;
     group.last_incoming_echo=group.members[0]?.last_incoming_echo;
   }
   if(!group.expanded){for(const m of members){group.bytes_in+=m.bytes_in;group.bytes_out+=m.bytes_out;group.denied_events=(group.denied_events||0)+(m.denied_events||0);group.inbound_records=(group.inbound_records||0)+(m.inbound_records||0);}}
   nodes.set(id,group);
 }
 const edges=new Map();for(const e of g.edges){const a=membership.get(e.source)||e.source,b=membership.get(e.target)||e.target;if(!nodes.has(a)||!nodes.has(b))continue;
   if(e.kind==='traffic'&&(revealed.has(e.source)||revealed.has(e.target))&&!e.vpn_context?.some(id=>branch.has(id)))continue;
   const directed=['traffic','blocked','allowed','attempt','invalid'].includes(e.kind);if(a===b&&!directed)continue;
   const key=(directed?[a,b]:[a,b].sort()).concat(e.kind,e.ipsec_request||e.internet_request?'request':e.ipsec?'ipsec':'').join('~');let out=edges.get(key);
   if(!out){out={...e,id:key,source:a,target:b,evidence:[],details:[],original_count:0};if(directed){out.records=0;if(e.kind==='traffic'){out.bytes=0;out.packets=0;out.directions={};out.services={};out.protocols={};}}edges.set(key,out);}
   out.original_count++;out.evidence=[...new Set([...out.evidence,...e.evidence])].slice(0,20);out.details.push(...(e.details||[]));
   if(e.tunnel_observed)out.tunnel_observed=true;
   if(e.vpn_context?.length)out.vpn_context=[...new Set([...(out.vpn_context||[]),...e.vpn_context])];
   if(directed){out.records+=e.records||0;if(e.kind==='traffic'){out.bytes+=e.bytes||0;out.packets+=e.packets||0;for(const k of ['directions','services','protocols'])for(const [v,x] of Object.entries(e[k]||{}))out[k][v]=(out[k][v]||0)+x;}}
 }
 const projectedEdges=[...edges.values()];
 const projectedNodes=[...nodes.values()];
 if(g.map_device)for(const n of projectedNodes)n.zone='S3';
 return {...g,nodes:projectedNodes,edges:projectedEdges,shown_flow_bytes:projectedEdges.reduce((sum,e)=>sum+(e.kind==='traffic'?e.bytes:0),0)};
}
function reproject(clearPins=true){data=project(raw);if(clearPins)pinned.clear();renderMap(true);inspect();}
// S1 spans the top; S2 and S3 share the row below.
// Size from the full projected graph so filtering cannot move the boundary.
let zoneRects=new Map(),ordinaryRects=new Map(),requestRects=new Map(),nodeRects=new Map(),vpnSections={established:[],observed:[],tentative:[]},vpnPanelRects={};
function nodeBounds(n){return nodeRects.get(n?.id)||requestRects.get(n?.kind)||ordinaryRects.get(n?.zone)||zoneRects.get(n?.zone==='S1'||n?.zone==='S2'?n.zone:'topology');}
function topologyLayout(nodes,edges,rootIds,overview,compactIsolated=false){
 const byId=new Map(nodes.map(n=>[n.id,n]));
 const preferred=new Set(rootIds);
 const byLabel=(a,b)=>byId.get(a).label.localeCompare(byId.get(b).label)||a.localeCompare(b);
 const hosts=new Map(), owners=new Map();
 const pairKey=(a,b)=>JSON.stringify([a,b].sort());
 for(const n of nodes){
   const subnet='subnet:'+n.network;
   if(n.role==='VPN client address'||!['internal','group'].includes(n.kind)||!byId.has(subnet))continue;
   if(!hosts.has(subnet))hosts.set(subnet,[]);
   hosts.get(subnet).push(n.id);
 }
 const attachedHosts=new Set([...hosts.values()].flat());
 const links=new Map(nodes.filter(n=>!attachedHosts.has(n.id)).map(n=>[n.id,new Set()]));
 for(const e of edges){
   if(!['neighbor','subnet','arp','vpn','vpn-prefix','vpn-selector','vpn-client','tunnel-peer','tunnel-interface'].includes(e.kind)||!links.has(e.source)||!links.has(e.target))continue;
   links.get(e.source).add(e.target);links.get(e.target).add(e.source);
   if(e.kind!=='subnet')continue;
   const [subnet,device]=byId.get(e.source).kind==='subnet'?[e.source,e.target]:[e.target,e.source];
   if(byId.get(subnet).kind!=='subnet'||!['device','neighbor'].includes(byId.get(device).kind))continue;
   if(!owners.has(subnet))owners.set(subnet,new Set());
   owners.get(subnet).add(device);
 }
 // Single-owner LANs sit under that device. Shared networks stay in the path between devices.
 const localNetworks=new Map();
 const sharedPairs=new Map();
 for(const [subnet,devices] of owners){
   if(devices.size>1){
     // Keep direct discovery links visible while the shared subnet determines placement.
     for(const device of devices){
       for(const peer of links.get(device))if(devices.has(peer))links.get(device).delete(peer);
     }
   }
   const network=byId.get(subnet);
   if(devices.size===2&&network.transit&&network.role!=='Tunnel network'){
     const pair=[...devices].sort(),key=pairKey(...pair);
     if(!sharedPairs.has(key))sharedPairs.set(key,{pair,networks:[]});
     sharedPairs.get(key).networks.push(subnet);
   }
   if(devices.size!==1||byId.get(subnet).transit||byId.get(subnet).role==='Tunnel network')continue;
   const [device]=devices;
   if(!localNetworks.has(device))localNetworks.set(device,[]);
   localNetworks.get(device).push(subnet);
   for(const peer of links.get(subnet))links.get(peer).delete(subnet);
   links.delete(subnet);
 }
 // A parallel set reserves one column between its devices while preserving every subnet node and edge.
 const parallel=new Map();
 const transitStep=.8;
 const transitNeighbors=new Map();
 for(const {pair} of sharedPairs.values())for(const id of pair)transitNeighbors.set(id,(transitNeighbors.get(id)||0)+1);
 for(const [key,bundle] of sharedPairs){
   const lanes=bundle.networks.reduce((sum,id)=>sum+1+(hosts.get(id)?.length||0),0);
   if(bundle.networks.length<2||lanes>8||bundle.pair.some(id=>transitNeighbors.get(id)>3))continue;
   const [a,b]=bundle.pair;
   bundle.points=[];
   for(const id of bundle.networks.sort(byLabel)){
     bundle.points.push(id,...(hosts.get(id)||[]).sort(byLabel));
     for(const peer of links.get(id))links.get(peer).delete(id);
     links.delete(id);
   }
   bundle.height=1+(bundle.points.length-1)*transitStep;
   parallel.set(key,bundle);
   links.get(a).add(b);links.get(b).add(a);
 }
 const order=(a,b)=>Number(byId.get(b).kind==='device')-Number(byId.get(a).kind==='device')||links.get(b).size-links.get(a).size||byLabel(a,b);
 const pending=new Set(links.keys()),points=[],isolated=[],components=[];
 const networksAcross=Math.max(3,Math.min(9,Math.floor(canvas.clientWidth/(overview?240:160))));
 const hostColumns=count=>Math.min(networksAcross,Math.max(1,Math.ceil(Math.sqrt(count/2))));
 const stackRows=id=>{
   const count=hosts.get(id)?.length||0;
   return Math.ceil(count/hostColumns(count));
 };
 const roots=[...new Set([...rootIds.filter(id=>links.has(id)),...[...links.keys()].sort(order)])];
 for(const root of roots){
   if(!pending.delete(root))continue;
   if((compactIsolated||!preferred.has(root))&&!links.get(root).size&&!localNetworks.has(root)&&!hosts.has(root)){
     isolated.push(root);
     continue;
   }
   const queue=[{id:root,children:[]}],placedPairs=new Set();
   for(let i=0;i<queue.length;i++){
     const {id,children}=queue[i];
     for(const peer of [...links.get(id)].sort(order)){
       if(!pending.delete(peer))continue;
       const key=pairKey(id,peer),transit=parallel.get(key);
       if(transit)placedPairs.add(key);
       const child={id:peer,children:[],transit};
       children.push(child);queue.push(child);
     }
   }
   // Allocate independent space for each branch, including its expanded hosts.
   for(let i=queue.length-1;i>=0;i--){
     const branch=queue[i],{id,children}=branch;
     const networks=(localNetworks.get(id)||[]).sort((a,b)=>{
       const aRows=stackRows(a),bRows=stackRows(b);
       return (Math.max(aRows,bRows)>1?bRows-aRows:0)||byLabel(a,b);
     });
     const members=(hosts.get(id)||[]).sort(byLabel),columns=hostColumns(members.length);
     branch.local=members.map((id,j)=>({id,col:j%columns,row:1+Math.floor(j/columns)}));
     let row=1+Math.ceil(members.length/columns),col=0,networkRows=0;
     branch.columns=columns;
     for(const net of networks){
       const endpoints=(hosts.get(net)||[]).sort(byLabel),span=hostColumns(endpoints.length);
       if(col+span>networksAcross){row+=networkRows;col=0;networkRows=0;}
       branch.local.push({id:net,col:col+(span-1)/2,row});
       endpoints.forEach((id,j)=>branch.local.push({id,col:col+j%span,row:row+1+Math.floor(j/span)}));
       col+=span;
       branch.columns=Math.max(branch.columns,col);
       networkRows=Math.max(networkRows,1+Math.ceil(endpoints.length/span));
     }
     row+=networkRows;
     const childrenHeight=children.reduce((total,child)=>total+child.blockHeight,0);
     // Sibling branches keep separate rows and use alternating columns when space allows.
     children.forEach((child,j)=>{child.shift=children.length>1?j%2:0;});
     branch.span=Math.max(branch.columns,...children.map(child=>branch.columns+child.shift+Number(Boolean(child.transit))+child.span));
     branch.height=Math.max(row,childrenHeight);
     branch.anchor=0;
     if(overview&&children.length){
       const first=children[0],last=children.at(-1);
       branch.anchor=(first.anchor+(first.blockHeight-first.height)/2+childrenHeight-last.blockHeight+last.anchor+(last.blockHeight-last.height)/2)/2;
     }
     branch.blockHeight=Math.max(branch.height,branch.transit?.height||0);
   }
   const componentIds=new Set(queue.map(branch=>branch.id));
   queue[0].extraTransit=[...parallel].filter(([key,{pair}])=>!placedPairs.has(key)&&pair.every(id=>componentIds.has(id))).map(([,bundle])=>bundle);
   components.push(queue);
 }
 // Pack independent branches into rows. Small VPN maps fan out from the perimeter;
 // larger inventories can use more columns before another row is needed.
 const area=components.reduce((total,[root])=>total+root.span*root.height,0);
 const across=compactIsolated
   ?Math.max(3,Math.ceil(Math.sqrt(area*1.4*topologyRowHeight/vpnColumnWidth)))
   :Math.max(networksAcross,Math.ceil(Math.sqrt(area*topologyRowHeight/networkColumnWidth)));
 let height=0,width=0,bandWidth=0,bandHeight=0,band=0;
 for(const queue of components){
   const component=queue[0];
   if(bandWidth&&bandWidth+component.span>across){height+=bandHeight;bandWidth=0;bandHeight=0;band++;}
   if(compactIsolated&&!bandWidth&&component.span<across)bandWidth=band%2;
   component.col=bandWidth;
   component.row=height;
   bandWidth+=component.span;
   bandHeight=Math.max(bandHeight,component.height+component.extraTransit.reduce((sum,bundle)=>sum+bundle.height,0));
   const deviceColumns=new Map();
   for(const branch of queue){
     const {id,col,row,children,local,columns}=branch;
     const anchorColumn=col+(overview?0:(columns-1)/2);
     points.push({id,col:anchorColumn,row:row+branch.anchor});
     deviceColumns.set(id,anchorColumn);
     for(const item of local)points.push({id:item.id,col:col+item.col,row:row+item.row});
     width=Math.max(width,col+columns);
     let childRow=row;
     for(const child of children){
       child.col=col+columns+child.shift+Number(Boolean(child.transit));
       child.row=childRow+(child.blockHeight-child.height)/2;
       if(child.transit){
         const top=childRow+(child.blockHeight-child.transit.height)/2;
         child.transit.points.forEach((id,i)=>points.push({id,col:child.col-1,row:top+i*transitStep}));
       }
       childRow+=child.blockHeight;
     }
   }
   let transitRow=component.row+component.height;
   for(const {pair,points:transit,height:rows} of component.extraTransit){
     const col=(deviceColumns.get(pair[0])+deviceColumns.get(pair[1]))/2;
     transit.forEach((id,i)=>points.push({id,col,row:transitRow+i*transitStep}));
     transitRow+=rows;
   }
 }
 height+=bandHeight;
 if(isolated.length){
   const columns=Math.min(across,isolated.length);
   isolated.forEach((id,i)=>points.push({id,col:i%columns,row:height+Math.floor(i/columns)}));
   height+=Math.ceil(isolated.length/columns);
   width=Math.max(width,columns);
 }
 return {points,width,height};
}
function vpnRoots(vpn,internal,edges){
 const vpnIds=new Set(vpn.map(n=>n.id)),internalIds=new Set(internal.map(n=>n.id));
 const structural=new Set(),observed=new Set();
 for(const e of edges){
   const [branch,gateway]=vpnIds.has(e.source)?[e.source,e.target]:[e.target,e.source];
   if(!vpnIds.has(branch)||!internalIds.has(gateway))continue;
   if(['subnet','vpn','tunnel-peer','tunnel-interface','neighbor'].includes(e.kind))structural.add(branch);
   if(e.kind==='traffic'&&e.ipsec)observed.add(branch);
 }
 // A discovered tunnel interface takes precedence when both sides of a link face the perimeter.
 const order=n=>n.role==='Tunnel network'?0:n.kind==='vpn'?1:2;
 return [...vpn].sort((a,b)=>order(a)-order(b)||a.label.localeCompare(b.label)).filter(n=>structural.has(n.id)).map(n=>n.id)
   .concat(vpn.filter(n=>observed.has(n.id)&&!structural.has(n.id)).map(n=>n.id));
}
function groupVpnSections(nodes){
 const unestablished=new Set(nodes.filter(n=>n.kind==='vpn'&&n.status!=='established').map(n=>n.id));
 const unestablishedPrefixes=new Set(nodes.filter(n=>n.vpn&&unestablished.has(n.vpn)).map(n=>n.id));
 const tentative=nodes.filter(n=>n.kind==='ipsec-request'||n.kind==='vpn-conflict'||unestablished.has(n.id)
   ||unestablished.has(n.vpn)||(n.group_id&&unestablishedPrefixes.has(n.group_id))
   ||(n.status&&n.status!=='established'&&n.kind!=='ipsec'));
 const tentativeIds=new Set(tentative.map(n=>n.id));
 return {
   established:nodes.filter(n=>n.kind!=='ipsec'&&!tentativeIds.has(n.id)),
   observed:nodes.filter(n=>n.kind==='ipsec'),
   tentative,
 };
}
function layout(nodes){
 const [internet,vpn]=lanes.map(([id])=>nodes.filter(n=>n.zone===id));
 const order=n=>({'Remote subnet':0,'Site VPN':1}[n.role]??(n.highlight==='deny'?0:n.highlight==='high'?1:n.highlight==='vpn'?2:n.highlight==='regular'?3:4));
 const sorted=items=>items.sort((a,b)=>order(a)-order(b)||a.label.localeCompare(b.label));
 const outside=sorted(internet.filter(n=>n.kind!=='internet-request'));
 const internetRequests=sorted(internet.filter(n=>n.kind==='internet-request'));
 vpnSections=groupVpnSections(vpn);
 const peers=sorted(vpnSections.established);
 const observedIpsec=sorted(vpnSections.observed);
 const vpnRequests=sorted(vpnSections.tentative);
 const overview=!data?.map_device;
 const aspect=viewportAspect();
 const wide=canvas.clientWidth>=1050&&aspect>=1.45;
 const internetColumns=wide?4:3;
 const internetRequestColumns=wide?3:2;
 const vpnColumns=wide?4:3;
 const margin=20,zoneTop=24,gap=24,rowStep=118;
 const rowSpan=(items,columns)=>items.length?(Math.ceil(items.length/columns)-1)*rowStep:0;
 const internetHeight=Math.max(218,90+rowSpan(outside,internetColumns)+78,62+152+rowSpan(internetRequests,internetRequestColumns));
 const vpnObservedHeight=Math.max(84,74+Math.ceil(observedIpsec.length/vpnColumns)*rowStep);
 const vpnRequestHeight=Math.max(84,74+Math.ceil(vpnRequests.length/vpnColumns)*rowStep);
 const internal=nodes.filter(n=>n.zone!=='S1'&&n.zone!=='S2');
 const edges=mapEdges(data.edges);
 const edgeDevices=internal.filter(n=>n.kind==='device'&&n.role?.startsWith('edge-'));
 const roots=data?.map_device?[data.map_device]:edgeDevices.sort((a,b)=>Number(b.id===data?.observation_node)-Number(a.id===data?.observation_node)||a.label.localeCompare(b.label)).map(n=>n.id);
 const branches=topologyLayout(internal,edges,roots,overview);
 const vpnBranches=topologyLayout(peers,edges,vpnRoots(peers,internal,edges),true,true);
 const graphHeight=graph=>Math.max(0,graph.height-1)*topologyRowHeight;
 const vpnEstablishedHeight=Math.max(180,142+graphHeight(vpnBranches));
 const vpnContentHeight=58+vpnEstablishedHeight+vpnObservedHeight+vpnRequestHeight+24;
 const lowerHeight=Math.max(330,(overview?176:224)+graphHeight(branches),overview?vpnContentHeight:0);
 const lowerTop=overview?zoneTop+internetHeight+gap:zoneTop;
 layoutHeight=lowerTop+lowerHeight+18;
 const fillWidth=(hasExpandedDeviceHosts()?Math.min(layoutHeight,900):layoutHeight)*aspect;
 const regionWidth=Math.max(680,branches.width*networkColumnWidth,vpnBranches.width*vpnColumnWidth,
   overview?(fillWidth-2*margin-gap)/2:fillWidth-2*margin);
 const overviewWidth=2*regionWidth+gap;
 zoneRects=new Map([
   ['S1',{x:margin,y:zoneTop,w:overviewWidth,h:internetHeight}],
   ['S2',{x:margin,y:lowerTop,w:regionWidth,h:lowerHeight}],
   ['topology',{x:overview?margin+regionWidth+gap:margin,y:lowerTop,w:regionWidth,h:lowerHeight}],
 ]);
 ordinaryRects=new Map();
 requestRects=new Map();
 nodeRects=new Map();
 vpnPanelRects={};
 positions.clear();
 function place(id,x,y){positions.set(id,{x,y,...pinned.get(id)});}
 const columnX=(region,index,columns)=>region.x+region.w*(index+.5)/columns;
 function placeRows(items,region,columns,top){
   columns=Math.max(1,Math.min(columns,items.length));
   items.forEach((n,i)=>place(n.id,columnX(region,i%columns,columns),top+Math.floor(i/columns)*rowStep));
 }
 function placeBranches(graph,region,columnWidth,mirror=false){
   const pitch=Math.max(columnWidth,Math.min(columnWidth*1.45,(region.w-36)/Math.max(1,graph.width)));
   const graphWidth=graph.width*pitch;
   const left=region.x+(region.w-graphWidth)/2;
   const top=region.y+(overview?76+(region.h-76-65-graphHeight(graph))/2:104);
   for(const {id,col,row} of graph.points){
     const column=mirror?graph.width-col-1:col;
     place(id,left+pitch*(column+.5),top+row*topologyRowHeight);
   }
 }
 const topology=zoneRects.get('topology');
 layoutWidth=topology.x+topology.w+margin;
 placeBranches(branches,topology,networkColumnWidth);
 if(overview){
   const upper=zoneRects.get('S1'),lower=zoneRects.get('S2');
   const requestLeft=upper.x+upper.w*.61;
   const internetRegion={...upper,w:requestLeft-upper.x-12};
   const requests={x:requestLeft,y:upper.y+57,w:upper.x+upper.w-requestLeft-12,h:upper.h-69};
   ordinaryRects.set('S1',internetRegion);
   requestRects.set('internet-request',requests);
   const panelX=lower.x+12,panelWidth=lower.w-24;
   let panelY=lower.y+56;
   const establishedPanel={x:panelX,y:panelY,w:panelWidth,h:vpnEstablishedHeight};
   panelY+=vpnEstablishedHeight+8;
   const observedPanel={x:panelX,y:panelY,w:panelWidth,h:vpnObservedHeight};
   panelY+=vpnObservedHeight+8;
   const tentativePanel={x:panelX,y:panelY,w:panelWidth,h:vpnRequestHeight};
   vpnPanelRects={established:establishedPanel,observed:observedPanel,tentative:tentativePanel};
   ordinaryRects.set('S2',establishedPanel);
   for(const n of peers)nodeRects.set(n.id,establishedPanel);
   for(const n of observedIpsec)nodeRects.set(n.id,observedPanel);
   for(const n of vpnRequests)nodeRects.set(n.id,tentativePanel);
   placeBranches(vpnBranches,establishedPanel,vpnColumnWidth,true);
   placeRows(observedIpsec,observedPanel,vpnColumns,observedPanel.y+68);
   placeRows(vpnRequests,tentativePanel,vpnColumns,tentativePanel.y+68);
   for(const n of internetRequests)nodeRects.set(n.id,requests);
   const targets=new Map(outside.map(n=>[n.id,new Set()]));
   for(const {source,target} of edges){
     if(positions.has(source))targets.get(target)?.add(source);
     if(positions.has(target))targets.get(source)?.add(target);
   }
   const alignment=new Map([...targets].map(([id,ids])=>[id,ids.size?[...ids].reduce((sum,peer)=>sum+positions.get(peer).x,0)/ids.size:Infinity]));
   outside.sort((a,b)=>alignment.get(a.id)-alignment.get(b.id)||order(a)-order(b)||a.label.localeCompare(b.label));
   placeRows(outside,internetRegion,internetColumns,upper.y+96);
   placeRows(internetRequests,requests,internetRequestColumns,requests.y+76);
   placeRows(vpnRequests,tentativePanel,vpnColumns,tentativePanel.y+76);
 }
 // Re-clamp dragged nodes when the layout changes.
 for(const n of nodes){const r=nodeBounds(n),p=positions.get(n.id);p.x=Math.max(r.x+40,Math.min(r.x+r.w-40,p.x));p.y=Math.max(r.y+76,Math.min(r.y+r.h-65,p.y));}
}
function drawLanes(){for(let i=0;i<(zoneRects.get('topology').x===20?0:2);i++){const [id,sub]=lanes[i],r=zoneRects.get(id),{x,y,w,h}=r;canvas.append(svg('rect',{'data-zone':id,x,y,width:w,height:h,rx:12,fill:['#251b26','#201b35','#102a3a','#142d2c','#132536'][i],stroke:['#523541','#493d69','#2d5369','#30564e','#31485b'][i],'stroke-width':1}),svg('text',{x:x+14,y:y+25,fill:['var(--danger)','var(--purple)','var(--cyan)','var(--green)','var(--neighbor)'][i],'font-size':11,'font-weight':700},sectionNames[id]),svg('text',{x:x+14,y:y+45,fill:'var(--muted)','font-size':10,stroke:'var(--surface-map)','stroke-width':2,'paint-order':'stroke'},sub));}
 const {x,y,w,h}=zoneRects.get('topology');
 canvas.append(svg('rect',{'data-section':'internal-topology',x,y,width:w,height:h,rx:12,fill:'#132536',stroke:'#31485b'}),
   svg('text',{x:x+14,y:y+25,fill:'#d1e5fa','font-size':13,'font-weight':700},data?.map_device?'DEVICE TOPOLOGY':sectionNames.S3));
}

function drawRequests(nodes,kind,title){
 const {x,y,w,h}=requestRects.get(kind);
 canvas.append(svg('rect',{'data-section':kind,x,y,width:w,height:h,rx:9,fill:'#30253a',stroke:'#755c46','stroke-width':1}),
   svg('text',{x:x+14,y:y+25,fill:'#f3c374','font-size':11,'font-weight':700},title));
 if(!nodes.some(n=>n.kind===kind))canvas.append(svg('text',{x:x+14,y:y+47,fill:'#a6b7cb','font-size':10},'No requests shown for this view'));
}
function drawVpnPanel(key,title,nodes){
 const {x,y,w,h}=vpnPanelRects[key];
 canvas.append(svg('rect',{'data-section':'vpn-'+key,x,y,width:w,height:h,rx:9,fill:key==='established'?'#1b2b40':'#30253a',stroke:key==='established'?'#493d69':'#755c46','stroke-width':1}),
   svg('text',{x:x+14,y:y+24,fill:key==='established'?'#c6b4fa':'#f3c374','font-size':11,'font-weight':700},title));
 if(!nodes.length)canvas.append(svg('text',{x:x+14,y:y+48,fill:'#a6b7cb','font-size':10},'No items in this category'));
}
function setView(){canvas.setAttribute('viewBox',`${view.x} ${view.y} ${view.w} ${view.h}`);}
function viewportAspect(){
 const size=canvas.getBoundingClientRect();
 return size.width&&size.height?size.width/size.height:2;
}
function fit(whole=true){
 const aspect=viewportAspect();
 const useOverview=whole||!hasExpandedDeviceHosts();
 const w=Math.max(layoutWidth,(useOverview?layoutHeight:Math.min(layoutHeight,900))*aspect);
 view={x:useOverview?(layoutWidth-w)/2:0,y:0,w,h:w/aspect};manualView=whole;setView();
}
function zoom(factor,point){const p=point||{x:view.x+view.w/2,y:view.y+view.h/2};const maxWidth=Math.max(15000,layoutWidth,layoutHeight*viewportAspect()),w=Math.max(200,Math.min(maxWidth,view.w*factor)),f=w/view.w;manualView=true;view={x:p.x+(view.x-p.x)*f,y:p.y+(view.y-p.y)*f,w,h:view.h*f};setView();}
function point(ev){const p=canvas.createSVGPoint();p.x=ev.clientX;p.y=ev.clientY;return p.matrixTransform(canvas.getScreenCTM().inverse());}
function buckets(){
 const cells=new Map(),size=144;
 function cellKeys(left,top,right,bottom){
   const keys=[];
   for(let x=Math.floor(left/size);x<=Math.floor(right/size);x++){
     for(let y=Math.floor(top/size);y<=Math.floor(bottom/size);y++)keys.push(`${x}:${y}`);
   }
   return keys;
 }
 return {
   add(box,item){for(const key of cellKeys(...box)){if(!cells.has(key))cells.set(key,[]);cells.get(key).push(item);}},
   near(box){return new Set(cellKeys(...box).flatMap(key=>cells.get(key)||[]));},
 };
}
function bounds(a,b){return [Math.min(a.x,b.x),Math.min(a.y,b.y),Math.max(a.x,b.x),Math.max(a.y,b.y)];}
function hitsBox(a,b,box){
 let enter=0,exit=1;
 for(const [axis,min,max] of [['x',box[0],box[2]],['y',box[1],box[3]]]){
   const delta=b[axis]-a[axis];
   if(!delta){if(a[axis]<min||a[axis]>max)return false;continue;}
   const start=(min-a[axis])/delta,end=(max-a[axis])/delta;
   enter=Math.max(enter,Math.min(start,end));exit=Math.min(exit,Math.max(start,end));
   if(enter>exit)return false;
 }
 return true;
}
function segmentsCross(a,b,c,d){
 const side=(p,q,r)=>(q.x-p.x)*(r.y-p.y)-(q.y-p.y)*(r.x-p.x);
 return side(a,b,c)*side(a,b,d)<0&&side(c,d,a)*side(c,d,b)<0;
}
function connectionPorts(edges){
 const ports=new Map(edges.map(e=>[e.id,{source:{},target:{}}])),groups=new Map();
 for(const edge of edges){
   if(edge.source===edge.target)continue;
   for(const [end,other] of [['source','target'],['target','source']]){
     const a=positions.get(edge[end]),b=positions.get(edge[other]);
     for(const [axis,side] of [['y','x'],['x','y']]){
       const key=JSON.stringify([edge[end],axis,Math.sign(b[side]-a[side])]);
       if(!groups.has(key))groups.set(key,[]);
       groups.get(key).push({id:edge.id,end,axis,coordinate:b[axis]});
     }
   }
 }
 for(const group of groups.values()){
   group.sort((a,b)=>a.coordinate-b.coordinate||a.id.localeCompare(b.id));
   const spacing=Math.min(8,36/Math.max(1,group.length-1));
   group.forEach(({id,end,axis},i)=>{ports.get(id)[end][axis]=(i-(group.length-1)/2)*spacing;});
 }
 return ports;
}
function routeCandidates(edge,lane,nodes,ports){
 const a=positions.get(edge.source),b=positions.get(edge.target);
 if(edge.source===edge.target)return [[{x:a.x-16,y:a.y-19},{x:a.x-95,y:a.y-98},{x:a.x+95,y:a.y-98},{x:a.x+16,y:a.y-19}]];
 const xSide=Math.sign(b.x-a.x)||1,ySide=Math.sign(b.y-a.y)||1;
 const middleX=(a.x+b.x)/2,middleY=(a.y+b.y)/2;
 const source=nodes.get(edge.source),target=nodes.get(edge.target);
 const spread=lane*1.5;
 const viaTop=source.zone!==target.zone&&(source.zone==='S1'||target.zone==='S1');
 const corridorY=viaTop?zoneRects.get('S1').y+zoneRects.get('S1').h+12:middleY;
 const acrossPerimeter=!data.map_device&&!viaTop&&(source.zone==='S2')!==(target.zone==='S2');
 const corridorX=acrossPerimeter?(zoneRects.get('S2').x+zoneRects.get('S2').w+zoneRects.get('topology').x)/2:middleX;
 const start=ports.source,end=ports.target;
 const radius=shift=>Math.sqrt(24**2-shift**2);
 const horizontal=bend=>[
   {x:a.x+xSide*(radius(start.y)+1),y:a.y+start.y},{x:corridorX,y:a.y+start.y+spread+bend},
   {x:corridorX,y:b.y+end.y+spread+bend},{x:b.x-xSide*(radius(end.y)+5),y:b.y+end.y},
 ];
 const vertical=bend=>[
   {x:a.x+start.x,y:a.y+ySide*(radius(start.x)+1)},{x:a.x+start.x+spread+bend,y:corridorY},
   {x:b.x+end.x+spread+bend,y:corridorY},{x:b.x+end.x,y:b.y-ySide*(radius(end.x)+5)},
 ];
 const around=side=>{
   const margin=145+Math.abs(spread),x=side<0?Math.min(a.x,b.x)-margin:Math.max(a.x,b.x)+margin;
   return [{x:a.x+side*(radius(start.y)+1),y:a.y+start.y},{x,y:a.y+start.y+spread},
     {x,y:b.y+end.y+spread},{x:b.x+side*(radius(end.y)+5),y:b.y+end.y}];
 };
 return viaTop?[vertical(0),horizontal(0),horizontal(-90),horizontal(90),vertical(-154),vertical(154),around(-1),around(1),vertical(-260),vertical(260)]
   :[horizontal(0),horizontal(-90),horizontal(90),around(-1),around(1),vertical(0),vertical(-120),vertical(120),horizontal(-210),horizontal(210)];
}
function sampleCurve([a,c,d,b]){
 const span=Math.hypot(c.x-a.x,c.y-a.y)+Math.hypot(d.x-c.x,d.y-c.y)+Math.hypot(b.x-d.x,b.y-d.y);
 const steps=Math.max(8,Math.min(180,Math.ceil(span/32)));
 return Array.from({length:steps+1},(_,i)=>{
   const t=i/steps,u=1-t,weights=[u**3,3*u*u*t,3*u*t*t,t**3];
   return {x:a.x*weights[0]+c.x*weights[1]+d.x*weights[2]+b.x*weights[3],y:a.y*weights[0]+c.y*weights[1]+d.y*weights[2]+b.y*weights[3]};
 });
}
function routeEdges(edges,nodes,nodeElements){
 const paths=new Map(),parallel=new Map(),blockers=buckets(),routed=buckets(),activeRoutes=new Map(),contested=new Set();
 for(const edge of edges){
   const key=JSON.stringify([edge.source,edge.target].sort());
   if(!parallel.has(key))parallel.set(key,[]);
   parallel.get(key).push(edge.id);
 }
 const lanes=new Map();
 const ports=connectionPorts(edges);
 for(const peers of parallel.values())peers.sort().forEach((id,i)=>lanes.set(id,(i-(peers.length-1)/2)*9));
 const dragging=Boolean(drag?.id&&drag.moved);
 if(!dragging)for(const [id,element] of nodeElements){
   const {x,y}=positions.get(id),box=element.getBBox();
   const outer=[x+box.x-7,y+box.y-6,x+box.x+box.width+7,y+box.y+box.height+7];
   blockers.add(outer,{id,outer,label:[outer[0],y+29,outer[2],outer[3]]});
 }
 const priority=edge=>edge.kind==='traffic'?1:0;
 const ordered=[...edges].sort((a,b)=>priority(a)-priority(b)||a.id.localeCompare(b.id));
 function route(edge){
   const options=routeCandidates(edge,lanes.get(edge.id),nodes,ports.get(edge.id));
   let best=options[0],bestSamples=[],bestCrossings=new Set(),bestScore=Infinity;
   if(!dragging)for(const [index,curve] of options.entries()){
     for(const control of curve.slice(1,-1)){
       control.x=Math.max(12,Math.min(layoutWidth-12,control.x));
       control.y=Math.max(12,Math.min(layoutHeight-12,control.y));
     }
     const points=sampleCurve(curve),hits=new Set(),crossings=new Set();
     let length=0;
     for(let i=1;i<points.length;i++){
       const a=points[i-1],b=points[i],box=bounds(a,b);
       length+=Math.hypot(b.x-a.x,b.y-a.y);
       for(const obstacle of blockers.near(box)){
         const endpoint=obstacle.id===edge.source||obstacle.id===edge.target;
         if(!hits.has(obstacle.id)&&hitsBox(a,b,endpoint?obstacle.label:obstacle.outer))hits.add(obstacle.id);
       }
       for(const segment of routed.near(box)){
         const other=segment.edge;
         if(activeRoutes.get(other.id)!==segment.route)continue;
         if(crossings.has(other.id)||[other.source,other.target].some(id=>id===edge.source||id===edge.target))continue;
         if(segmentsCross(a,b,segment.a,segment.b))crossings.add(other.id);
       }
     }
     const score=hits.size*10000+crossings.size*640+length+index*12;
     if(score<bestScore){best=curve;bestSamples=points;bestCrossings=crossings;bestScore=score;}
   }
   activeRoutes.set(edge.id,bestSamples);
   if(bestCrossings.size){
     contested.add(edge.id);
     for(const id of bestCrossings)contested.add(id);
   }
   for(let i=1;i<bestSamples.length;i++){
     const a=bestSamples[i-1],b=bestSamples[i];
     routed.add(bounds(a,b),{a,b,edge,route:bestSamples});
   }
   const [a,c,d,b]=best;
   paths.set(edge.id,`M${a.x} ${a.y} C${c.x} ${c.y} ${d.x} ${d.y} ${b.x} ${b.y}`);
 }
 for(const edge of ordered)route(edge);
 // Revisit the earliest constrained links once the surrounding routes are known.
 const revisit=ordered.filter(e=>contested.has(e.id)).slice(0,2*Math.ceil(Math.sqrt(edges.length)));
 for(const edge of revisit)route(edge);
 return paths;
}
function displayLabel(node){
 const short=node.label.split('.')[0];
 const label=['device','neighbor'].includes(node.kind)&&short!==node.label&&/[a-z]/i.test(short)?short:node.label;
 return label.length>29?label.slice(0,27)+'…':label;
}
function mapEdges(edges){
 const device=data.map_device;
 const nodes=new Map(data.nodes.map(n=>[n.id,n]));
 const tunnelInterfaces=new Set(edges.filter(e=>e.tunnel&&['subnet','tunnel-interface'].includes(e.kind)).map(e=>JSON.stringify([e.source,e.target].sort())));
 const peersWithTunnel=new Set();
 const peerPaths=new Map();
 for(const e of edges){
   if(e.kind!=='tunnel-peer')continue;
   const [peer,network]=nodes.get(e.source)?.kind==='vpn'?[e.source,e.target]:[e.target,e.source];
   const gateway=nodes.get(peer)?.gateway;
   if(gateway&&tunnelInterfaces.has(JSON.stringify([gateway,network].sort()))){
     peersWithTunnel.add(peer);
     if(!peerPaths.has(peer))peerPaths.set(peer,new Set());
     peerPaths.get(peer).add(network);
   }
 }
 // The gateway is already visible through the tunnel. Keep the direct peer relationship in Details.
 edges=edges.filter(e=>e.kind!=='vpn'||(!peersWithTunnel.has(e.source)&&!peersWithTunnel.has(e.target)));
 const branch=vpnNeighborhood(data,expandedVpn);
 edges=edges.filter(e=>e.kind!=='vpn-counterpart'||e.id===selected||branch.has(e.source)||branch.has(e.target)
   ||![...(peerPaths.get(e.source)||[])].some(network=>peerPaths.get(e.target)?.has(network)));
 if(!device)return edges;
 const networks=new Set();
 for(const e of edges){
   if(e.kind==='subnet'&&e.source===device)networks.add(e.target);
   if(e.kind==='subnet'&&e.target===device)networks.add(e.source);
 }
 const covered=new Set();
 for(const e of edges){
   if(e.kind!=='subnet')continue;
   const [network,host]=networks.has(e.source)?[e.source,e.target]:[e.target,e.source];
   if(networks.has(network)&&['group','internal'].includes(nodes.get(host)?.kind))covered.add(host);
 }
 // The subnet already connects these hosts to the device. ARP evidence stays in Details.
 return edges.filter(e=>e.kind!=='arp'||!((e.source===device&&covered.has(e.target))||(e.target===device&&covered.has(e.source))));
}
function renderMap(autoFit=false){
if(!data)return;
mapPanel.classList.toggle('map-overview',!data.map_device);
$('map-collapse').hidden=!expanded.size&&!expandedVpn;
const layer=$('map-layer');
for(const option of layer.options){
 if(['vpn-requests','internet-requests'].includes(option.value))option.hidden=option.disabled=Boolean(data.map_device);
}
if(layer.selectedOptions[0]?.disabled)layer.value='all';
$('map-direction').disabled=connectionLayer();
$('map-expand-hosts').hidden=!data.map_device;const relationships=filtered(),es=mapEdges(relationships),ns=getVisible(relationships);layout(data.nodes);canvas.replaceChildren();drawLanes();if(zoneRects.get('topology').x!==20){drawRequests(ns,'internet-request','TENTATIVE INTERNET REQUESTS');const visible=new Set(ns.map(n=>n.id));drawVpnPanel('established','ESTABLISHED VPNs / DISCOVERED TUNNELS',vpnSections.established.filter(n=>visible.has(n.id)));drawVpnPanel('observed','OBSERVED IPSEC FLOWS · NOT SESSION-VERIFIED',vpnSections.observed.filter(n=>visible.has(n.id)));drawVpnPanel('tentative','TENTATIVE REQUESTS / OTHER UNCONFIRMED',vpnSections.tentative.filter(n=>visible.has(n.id)));}const defs=svg('defs');const inks=[...new Set(es.map(ink))];for(const c of inks){const m=svg('marker',{id:markerId(c),markerWidth:11,markerHeight:11,refX:9,refY:5,orient:'auto',markerUnits:'userSpaceOnUse'});m.append(svg('path',{d:'M0 0 L11 5 L0 10 Z',fill:c}));defs.append(m);}canvas.append(defs);
const adjacent=new Set([selected]);
const branchEdges=new Set();
const expandedBranch=selected&&selected===expandedVpn;
for(const e of es){
 if(e.source===selected)adjacent.add(e.target);
 if(e.target===selected)adjacent.add(e.source);
}
if(expandedBranch){
 const peers=vpnNeighborhood(data,selected);
 const tunnelTargets=new Set(es.filter(e=>e.kind==='tunnel-peer'&&(peers.has(e.source)||peers.has(e.target)))
   .map(e=>peers.has(e.source)?e.target:e.source));
 for(const e of es){
   if(peers.has(e.source)||peers.has(e.target)||e.vpn_context?.some(id=>peers.has(id))||(e.tunnel&&(tunnelTargets.has(e.source)||tunnelTargets.has(e.target)))){
     adjacent.add(e.source);adjacent.add(e.target);branchEdges.add(e.id);
   }
 }
}
const selectedEdge=es.find(e=>e.id===selected);
if(selectedEdge){
 adjacent.add(selectedEdge.source);adjacent.add(selectedEdge.target);
 for(const detail of selectedEdge.details){
   if(directionFilter()!=='all'&&detail.direction!==directionFilter())continue;
   for(const tunnel of detail.tunnel_interfaces||[])for(const id of tunnel.targets)adjacent.add(id);
 }
}
const focus=ns.some(n=>n.id===selected)||Boolean(selectedEdge);
const edgeLayer=svg('g',{}),nodeElements=new Map();canvas.append(edgeLayer);
for(const n of ns){const p=positions.get(n.id),c=({deny:'#ff7882',high:'#f3c374',vpn:'#d5a2ff',regular:'#55c9f1'}[n.highlight])||palette[n.kind]||({S1:'#e7a76a',S5:'#51d8aa'}[n.zone])||'#94a3b8';const g=svg('g',{class:'map-node',opacity:focus&&!adjacent.has(n.id) ? .4 : 1,'data-zone':n.zone,tabindex:0,role:'button','aria-label':n.label,transform:`translate(${p.x} ${p.y})`});g.append(svg('circle',{r:24,fill:'#14263b',stroke:c,'stroke-width':selected===n.id?4:2,'stroke-dasharray':n.stale?'4 4':'none'}));let symbol=({'edge-router':'R','tunnel-router':'R','Remote tunnel router':'R','Remote tunnel endpoint':'PEER','edge-firewall':'FW','internal-firewall':'FW','Remote subnet':'NET','Tunnel interface':'TUN'}[n.role])||({device:'N',exporter:'E',neighbor:'N',internal:'H',external:'IP',vpn:'VPN',ipsec:'VPN','ipsec-request':'IKE','internet-request':'IP',icmp:'ICMP',subnet:'NET','vpn-selector':'SEL',group:String(n.members?.length||0)}[n.kind])||'?';g.append(svg('text',{x:0,y:4,'text-anchor':'middle',fill:c,'font-size':symbol.length>2?10:13,'font-weight':700},symbol));g.append(svg('text',{x:0,y:40,'text-anchor':'middle',fill:'#e5edf7','font-size':13,'font-weight':650,stroke:'#101d2c','stroke-width':3,'paint-order':'stroke'},displayLabel(n)));const sub=n.kind==='group'?`${n.members.length} IPs · ${n.highlight==='deny'?(n.denied_events||0)+' denies':bytes(n.bytes_in+n.bytes_out)}`:n.kind==='internet-request'?(n.request_ports.length?n.request_ports.length+' destination ports':'Tentative'):n.kind==='ipsec-request'?'Tentative':n.kind==='ipsec'?'Observed flow · '+bytes(n.bytes_in+n.bytes_out):n.kind==='vpn'?n.state||'Not observed':n.role==='Remote tunnel endpoint'?'Identity unverified':n.role==='Remote subnet'?(n.members?.length||0)+' observed IPs':n.label!==n.id&&!n.id.startsWith('subnet:')?n.id:'';if(sub)g.append(svg('text',{x:0,y:54,'text-anchor':'middle',fill:'#9fb0c4','font-size':10,stroke:'#101d2c','stroke-width':2,'paint-order':'stroke'},sub));g.append(svg('title',{},n.label+' · '+n.id));g.addEventListener('pointerdown',ev=>{if(ev.button!==0)return;ev.stopPropagation();const pt=point(ev);drag={id:n.id,dx:p.x-pt.x,dy:p.y-pt.y,startX:ev.clientX,startY:ev.clientY,moved:false};canvas.setPointerCapture(ev.pointerId);});g.addEventListener('keydown',ev=>{if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();select(n.id);}});canvas.append(g);
 for(const label of [...g.children].filter(child=>['40','54'].includes(child.getAttribute('y')))){
   if(label.getComputedTextLength()>164){label.setAttribute('textLength',164);label.setAttribute('lengthAdjust','spacingAndGlyphs');}
 }
 nodeElements.set(n.id,g);
}
const paths=routeEdges(es,new Map(ns.map(n=>[n.id,n])),nodeElements);
for(const e of es){const c=ink(e),w=e.kind==='traffic'?2:1.8;const g=svg('g',{class:'map-edge',opacity:focus&&e.id!==selected&&e.source!==selected&&e.target!==selected&&!branchEdges.has(e.id) ? .18 : 1,tabindex:0,role:'button','aria-label':`${e.kind}: ${e.source} to ${e.target}`});const d=paths.get(e.id);g.append(svg('path',{d,stroke:'transparent','stroke-width':Math.max(14,w+6),fill:'none'}));const attr={d,stroke:c,'stroke-width':selected===e.id?w+2:w,'stroke-opacity':selected===e.id?1:e.kind==='traffic'?.60:.66,fill:'none',class:'edge-visible'};if(['traffic','blocked','allowed','attempt','invalid'].includes(e.kind))attr['marker-end']=`url(#${markerId(c)})`;else attr['stroke-dasharray']=e.kind==='neighbor'?'none':'6 5';g.append(svg('path',attr));g.append(svg('title',{},`${e.kind}: ${e.source} → ${e.target}${e.kind==='traffic'?' · '+bytes(volume(e)):''}`));g.addEventListener('click',ev=>{ev.stopPropagation();select(e.id);});g.addEventListener('keydown',ev=>{if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();select(e.id);}});edgeLayer.append(g);}
if(!ns.length)canvas.append(svg('text',{x:550,y:300,'text-anchor':'middle',fill:'#9fb0c4','font-size':18},'No observations for this layer / time range'));if(autoFit)fit(false);}
function section(t){inspector.append(el('p',t,'subheading'));}
function fields(obj){const dl=el('dl');for(const [k,v] of Object.entries(obj)){dl.append(el('dt',k),el('dd',String(v??'—')));}inspector.append(dl);}
function items(arr){if(!arr.length)return;const ul=el('ul');for(const v of arr)ul.append(el('li',v));inspector.append(ul);}
function select(id){selected=id;inspect();renderMap();showDetails(Boolean(id));}
function vpnControls(node){
 if(node.kind!=='vpn')return;
 if(node.local_endpoints?.length)fields({'Reported local IPsec endpoints':node.local_endpoints.join(', ')});
 if(node.matched_gateways?.length>1)fields({'Correlated gateways':node.matched_gateways.join(', ')});
 if(node.matched_peers?.length>1)fields({'Correlated peer addresses':node.matched_peers.join(', ')});
 if(node.matched_evidence?.length){section('Cross-device correlation evidence');items(node.matched_evidence);}
 const open=expandedVpn===node.id;
 const button=el('button',open?'Collapse VPN relationships':'Expand VPN relationships');
 button.setAttribute('aria-expanded',String(open));
 button.onclick=()=>{
   expandedVpn=open?null:node.id;
   const layer=$('map-layer');
   if(!open&&!['all','vpn','topology'].includes(layer.value))layer.value='vpn';
   reproject(false);
 };
 inspector.append(button);
 for(const id of vpnNeighborhood(data,node.id)){
   if(id===node.id)continue;
   const matched=data.nodes.find(n=>n.id===id);
   if(!matched)continue;
   const owner=data.nodes.find(n=>n.id===matched.gateway);
   const link=el('button','Inspect matched gateway · '+(owner?displayLabel(owner):matched.gateway));
   link.onclick=()=>{
     if(open){expandedVpn=id;reproject(false);}
     select(id);
   };
   inspector.append(link);
 }
}
function vpnLinks(edge){
 const peers=data.nodes.filter(n=>edge.vpn_context?.includes(n.id)&&n.kind==='vpn');
 if(!peers.length)return;
 section('Related VPN peers');
 for(const peer of peers){
   const button=el('button',peer.label+' via '+(data.nodes.find(n=>n.id===peer.gateway)?.label||peer.gateway));
   button.onclick=()=>select(peer.id);
   inspector.append(button);
 }
}
function originalMember(n){return n.kind==='group'&&!expanded.has(n.id)?n.id:n.kind==='group'?n.members[0].id:n.id;}
function inspect(){inspector.replaceChildren();if(!data)return;const n=data.nodes.find(n=>n.id===selected),e=data.edges.find(e=>e.id===selected);if(n){inspector.append(el('h4',n.label));fields({'IP / identifier':n.ip??n.id,'Section':data.map_device?'Device topology':sectionNames[n.zone]||sectionNames.S3,'Role':n.role,'Placement evidence':n.placement,'Type':n.kind,'VPN peer':n.peer,'VPN state':n.kind==='ipsec'?'Unverified from flow records':n.state,'Relationship status':n.status||'observed','Confidence':n.confidence||'—','Logged denials':n.denied_events,'Inbound attempts':n.inbound_records,'Observed destination ports':n.request_ports?.join(', ')||undefined,'Source':n.source||'Observed relationship','Discovery status':n.stale?'Stale discovery':'Observed','Displayed receive volume':bytes(n.bytes_in),'Displayed send volume':bytes(n.bytes_out),...(n.last_incoming_echo?{'Last incoming ping':new Date(n.last_incoming_echo*1000).toLocaleString()}:{}),'Last discovery':n.seen?new Date(n.seen*1000).toLocaleString():'—'});vpnControls(n);if(n.sessions?.length){section('Reported IPsec sessions');items(n.sessions.map(session=>[session.id,session['dynamic-address'],session.uptime,session['ph2-total']&&session['ph2-total']+' phase 2 SAs'].filter(Boolean).join(' ? ')));}if(n.selectors?.length){section('Active IPsec traffic selectors');items(n.selectors.map(([source,target,protocol])=>source+' \u2192 '+target+' \u00b7 '+protocol));}if(n.remote_subnets?.length){section('Protected remote prefixes');items(n.remote_subnets);}if(n.members?.length){section('Group members · '+n.members.length);const toggle=el('button',n.expanded?'Collapse members':'Expand on map');toggle.onclick=()=>{if(expanded.has(n.id))expanded.delete(n.id);else expanded.add(n.id);selected=originalMember(n);reproject();};inspector.append(toggle);for(const m of n.members.slice(0,100)){const b=el('button',`${m.label} · ${m.last_incoming_echo?'ping '+new Date(m.last_incoming_echo*1000).toLocaleTimeString():(m.denied_events?m.denied_events+' denies '+ '· ': '')+bytes(m.bytes_in+m.bytes_out)}`);b.onclick=()=>{expanded.add(n.id);selected=m.id;reproject();};inspector.append(b);}}if(n.addresses?.length){section('Configured interfaces');items(n.addresses.map(a=>a.interface+' · '+a.cidr));}if(n.interfaces?.length){section('Interface status');items(n.interfaces.slice(0,60).map(a=>a.name+' · '+(a.status||(a.up===null?'unknown':a.up?'up':'down'))));}if(n.warnings?.length){section('Partial collection');items(n.warnings);}section('Relationships');for(const l of data.edges.filter(e=>e.source===n.id||e.target===n.id).slice(0,60)){const other=data.nodes.find(x=>x.id===(l.source===n.id?l.target:l.source));const b=el('button',`${l.kind} · ${other?.label||'unknown'}${l.kind==='traffic'?' · '+bytes(l.bytes):''}`);b.addEventListener('click',()=>select(l.id));inspector.append(b);}}
else if(e){inspector.append(el('h4',e.kind==='invalid'?'Invalid inbound packet':e.ipsec_request?'Tentative IPsec request':e.internet_request?'Tentative internet request':e.kind==='traffic'&&e.ipsec?'Observed IPsec flow':e.kind==='vpn-counterpart'?'Matched VPN gateways':e.kind+' relationship'));fields({'Source':data.nodes.find(n=>n.id===e.source)?.label||e.source,'Destination':data.nodes.find(n=>n.id===e.target)?.label||e.target,'Merged relationships':e.original_count,'Observation / interface':e.interface||data.exporter||'—','Map path':(e.ipsec_request||e.internet_request)?'Observed source to destination':e.kind==='traffic'?'Observed endpoints only':'Discovery evidence only','Remote interface':e.remote_interface,...(e.kind==='traffic'&&e.ipsec?{'Direction':Object.keys(e.directions).join(', ')}:{}),'VPN state':e.kind==='traffic'&&e.ipsec&&!e.ipsec_request?'Unverified from flow records':e.state,'Firewall state':e.firewall_state,'Volume':e.kind==='traffic'?bytes(volume(e)):'Not measured','Average rate':e.kind==='traffic'?rate(totalRate(volume(e),data.minutes)):'Not measured','Records':e.records});section('Evidence');items(e.evidence);vpnLinks(e);if(e.protocols){section('IP protocols');items(Object.entries(e.protocols).map(([k,v])=>k+' · '+bytes(v)));section('Service hints');items(Object.entries(e.services).map(([k,v])=>k+' · '+bytes(v)));}if(e.details){const tunnels=[...new Set(e.details.filter(d=>directionFilter()==='all'||d.direction===directionFilter()).flatMap(d=>(d.tunnel_interfaces||[]).map(t=>t.direction+' \u00b7 '+t.interface+(t.networks.length?' \u00b7 '+t.networks.join(', '):''))))];if(tunnels.length){section('Tunnel interfaces observed by the exporter');items(tunnels);}section('Observed conversations / events');items(e.details.filter(d=>e.kind!=='traffic'||directionFilter()==='all'||d.direction===directionFilter()).slice(0,30).map(d=>`${d.src}${e.ipsec&&d.max_sp?':'+d.min_sp+(d.min_sp===d.max_sp?'':'–'+d.max_sp):''} → ${d.dst}${d.port?':'+d.port:d.max_dp?':'+d.min_dp+(d.min_dp===d.max_dp?'':'–'+d.max_dp):''} · ${d.proto}${d.observed_input||d.observed_output?' ? interfaces '+(d.observed_input||'?')+' ? '+(d.observed_output||'?'):''}${d.incoming_echo?' echo request':d.icmp_type!=null?' type '+d.icmp_type:''} · ${d.service||d.action||''} · ${d.bytes!==undefined?bytes(d.bytes):d.records+' events'}${(e.ipsec_request||e.internet_request||d.icmp_type!=null)&&d.last_seen?' · '+new Date(d.last_seen*1000).toLocaleString():''}`));}}
else {inspector.append(el('h4','Inspect a node'),el('p','Select a circle or connection. Discovery evidence and traffic details will appear here.','hint'));if(Object.keys(data.discovery.errors).length){section('Discovery errors');items(Object.entries(data.discovery.errors).map(([k,v])=>k+' · '+v));}}}
const topologyQuery=()=>new URLSearchParams({
 exporter:$('exporter').value,minutes:$('minutes').value,device:$('map-device').value
}).toString();
function layoutLinks(graph){
 return new Set((graph?.edges||[]).filter(e=>e.kind!=='traffic'||(e.ipsec&&!e.ipsec_request)).map(e=>JSON.stringify([e.id,Boolean(e.tunnel)])));
}
function layoutNodeKey(n){return JSON.stringify([n.id,n.kind,n.zone,n.role]);}
function applyTopology(next,key){
if(drag){pendingTopology={next,key};return;}
const first=!data||requestKey!==key||(!data.nodes.length&&next.nodes.length);
requestKey=key;raw=next;
if(expandedVpn&&!next.nodes.some(n=>n.id===expandedVpn&&n.kind==='vpn'))expandedVpn=null;
const picker=$('map-device'),selection=picker.value;
const devices=[...(next.map_devices||[])].sort((a,b)=>a.label.localeCompare(b.label)||a.id.localeCompare(b.id));
picker.replaceChildren(new Option('All devices',''),...devices.map(d=>new Option(d.label+' ('+d.id+')',d.id)));
picker.value=selection;
const prevIds=new Set(data?.nodes.map(layoutNodeKey)||[]),prevLinks=layoutLinks(data);data=project(raw);
const links=layoutLinks(data);
const changed=data.nodes.length!==prevIds.size||data.nodes.some(n=>!prevIds.has(layoutNodeKey(n)))||links.size!==prevLinks.size||[...links].some(id=>!prevLinks.has(id));
if(first)pinned.clear();
const valid=new Set(data.nodes.map(n=>n.id));for(const id of pinned.keys())if(!valid.has(id))pinned.delete(id);
const sourceLabel=data.exporter?'Traffic from '+data.exporter:data.map_device?'No matching NetFlow exporter for this device':'';
const configError=data.discovery.errors.Configuration;
$('map-status').textContent=(sourceLabel?sourceLabel+' · ':'')+`${data.demo?'DEMO · ':''}${data.nodes.length} visible objects · ${raw.nodes.length} discovered objects · ${data.edges.length} relationships · ${data.discovery.managed} polled devices · ${data.discovery.last?'Discovery '+new Date(data.discovery.last*1000).toLocaleTimeString():data.discovery.enabled?'Discovery awaiting results':'Active discovery disabled'}${data.total_bytes?' · '+Math.round(data.shown_flow_bytes/data.total_bytes*100)+'% of selected exporter bytes represented':''}${data.omitted_nodes?' · '+data.omitted_nodes+' nodes omitted':''}${Object.keys(data.discovery.errors).length?' · '+Object.keys(data.discovery.errors).length+' discovery errors':''}`;renderMap(first||(changed&&!manualView));inspect();
if(configError)$('map-status').append(' · '+configError);
}
function finishDrag(){
 if(!pendingTopology)return;
 const {next,key}=pendingTopology;
 pendingTopology=null;
 if(key===topologyQuery())applyTopology(next,key);
}
canvas.addEventListener('pointerdown',ev=>{if(ev.button!==0||ev.target.closest('.map-edge'))return;drag={pan:true,startX:ev.clientX,startY:ev.clientY,moved:false};canvas.setPointerCapture(ev.pointerId);});canvas.addEventListener('pointermove',ev=>{if(!drag)return;if(Math.hypot(ev.clientX-drag.startX,ev.clientY-drag.startY)>3)drag.moved=true;if(!drag.moved)return;if(drag.pan){manualView=true;const a=point(ev),b=point({clientX:drag.startX,clientY:drag.startY});view.x+=b.x-a.x;view.y+=b.y-a.y;drag.startX=ev.clientX;drag.startY=ev.clientY;setView();}else{const pt=point(ev);const n=data.nodes.find(n=>n.id===drag.id),r=nodeBounds(n);pinned.set(drag.id,{x:Math.max(r.x+40,Math.min(r.x+r.w-40,pt.x+drag.dx)),y:Math.max(r.y+76,Math.min(r.y+r.h-65,pt.y+drag.dy))});renderMap();}});canvas.addEventListener('pointerup',ev=>{if(!drag)return;const d=drag;drag=null;if(canvas.hasPointerCapture(ev.pointerId))canvas.releasePointerCapture(ev.pointerId);if(!d.moved)select(d.pan?null:d.id);else if(!d.pan)renderMap();finishDrag();});canvas.addEventListener('pointercancel',()=>{drag=null;finishDrag();});canvas.addEventListener('wheel',ev=>{ev.preventDefault();zoom(ev.deltaY>0?1.13:.885,point(ev));},{passive:false});
const mapPanel=canvas.closest('.topology-panel'),fullButton=$('map-fullscreen'),detailsButton=$('map-details');
function showDetails(enabled){
 mapPanel.classList.toggle('show-map-details',enabled);
 detailsButton.setAttribute('aria-pressed',String(enabled));
}
function showFullscreen(enabled){
 mapPanel.classList.toggle('map-fullscreen',enabled);
 document.body.classList.toggle('map-fullscreen-active',enabled);
 fullButton.setAttribute('aria-pressed',String(enabled));
 fullButton.textContent=enabled?'Exit full screen':'Full screen';
 showDetails(false);
 if(data)requestAnimationFrame(()=>renderMap(true));
}
fullButton.onclick=async()=>{
 if(mapPanel.classList.contains('map-fullscreen')){
   if(document.fullscreenElement===mapPanel)await document.exitFullscreen();
   showFullscreen(false);
   return;
 }
 showFullscreen(true);
 if(mapPanel.requestFullscreen){
   try{await mapPanel.requestFullscreen();}catch{ /* The fixed viewport also works in embedded pages. */ }
 }
};
new ResizeObserver(()=>{if(data&&!drag)renderMap(!manualView);}).observe(canvas);
detailsButton.onclick=()=>showDetails(!mapPanel.classList.contains('show-map-details'));
document.addEventListener('fullscreenchange',()=>{
 if(document.fullscreenElement!==mapPanel&&mapPanel.classList.contains('map-fullscreen'))showFullscreen(false);
});
document.addEventListener('keydown',ev=>{
 if(ev.key==='Escape'&&!document.fullscreenElement&&mapPanel.classList.contains('map-fullscreen'))showFullscreen(false);
});
canvas.addEventListener('keydown',ev=>{
 if(ev.target!==canvas)return;
 const delta={ArrowLeft:[-1,0],ArrowRight:[1,0],ArrowUp:[0,-1],ArrowDown:[0,1]}[ev.key];
 if(!delta)return;
 ev.preventDefault();manualView=true;
 view.x+=delta[0]*view.w*.12;view.y+=delta[1]*view.h*.12;setView();
});
$('map-plus').onclick=()=>zoom(.8);$('map-minus').onclick=()=>zoom(1.25);$('map-fit').onclick=()=>fit();$('map-reset').onclick=()=>{pinned.clear();renderMap(true);};$('map-expand-hosts').onclick=()=>{if(!raw?.map_device)return;for(const n of raw.nodes){if(n.kind==='internal'){const id=groupId(n);if(id)expanded.add(id);}}selected=null;reproject();};$('map-collapse').onclick=()=>{expanded.clear();expandedVpn=null;selected=null;if(raw)reproject();};for(const id of ['map-layer','map-direction'])$(id).addEventListener('change',()=>{renderMap(true);inspect();});refreshTopology=refreshTask('/api/topology',topologyQuery,applyTopology,error=>{
 $('map-status').textContent='Map refresh failed: '+error.message;
});
for(const id of ['exporter','minutes','map-device'])$(id).addEventListener('change',()=>refreshTopology(true));
refreshTopology();
setInterval(refreshTopology,10000);
})();
