'use strict';
const $=id=>document.getElementById(id), ns='http://www.w3.org/2000/svg';
const colors={inbound:'var(--cyan)',outbound:'var(--green)',internal:'var(--purple)',external:'var(--grey)'};
const labels={inbound:'Incoming traffic',outbound:'Outbound',internal:'Internal',external:'External / other'};
let current=null,refreshTopology;
function refreshTask(path,query,apply,showError){
 let active=null,queued=false;
 return function refresh(force=false){
  if(active){queued||=force;return active;}
  active=(async()=>{
   let ok=false;
   do{
    queued=false;
    const key=query();
    try{
     const response=await fetch(path+'?'+key,{cache:'no-store'});
     if(!response.ok)throw Error('HTTP '+response.status);
     const snapshot=await response.json();
     if(key!==query()){queued=true;continue;}
     apply(snapshot,key);ok=true;
    }catch(error){
     if(key!==query()){queued=true;continue;}
     showError(error);ok=false;
    }
   }while(queued);
   return ok;
  })().finally(()=>{active=null;});
  return active;
 };
}
function el(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e;}
function svg(tag,attrs={},text){const e=document.createElementNS(ns,tag);for(const [k,v] of Object.entries(attrs))e.setAttribute(k,String(v));if(text!==undefined)e.textContent=text;return e;}
function bytes(n){n=Number(n)||0;let units=['B','KB','MB','GB','TB','PB'],i=0;while(n>=1000&&i<units.length-1){n/=1000;i++;}return `${n.toFixed(i?1:0)} ${units[i]}`;}
function rate(n){return n>=1000?`${(n/1000).toFixed(2)} Gbps`:n>=1?`${n.toFixed(2)} Mbps`:`${(n*1000).toFixed(1)} Kbps`;}
function totalRate(n,m){return n*8/(m*60*1e6);}
function showBars(id,rows,color){const box=$(id);box.replaceChildren();if(!rows.length){box.append(el('div','No flow data yet.','empty'));return;}const max=Math.max(1,...rows.map(x=>x.bytes));for(const r of rows.slice(0,12)){const item=el('div'),head=el('div',undefined,'bar-head');head.append(el('span',r.name??r.ip),el('span',bytes(r.bytes)));const track=el('div',undefined,'bar-track'),chart=svg('svg',{viewBox:'0 0 100 7',preserveAspectRatio:'none'});chart.append(svg('rect',{width:r.bytes/max*100,height:7,fill:color,rx:1}));track.append(chart);item.append(head,track);box.append(item);}}
function table(id,rows,cols){const b=$(id);b.replaceChildren();if(!rows.length){const tr=el('tr'),td=el('td','No matching records.','empty');td.colSpan=cols.length;tr.append(td);b.append(tr);return;}for(const r of rows){const tr=el('tr');for(const fn of cols)tr.append(el('td',String(fn(r))));b.append(tr);}}
function endpoint(addr,port){return port?`${addr.includes(':')?'['+addr+']':addr}:${port}`:addr;}
function drawMap(d){const s=$('map');s.replaceChildren();const defs=svg('defs');for(const [key,c] of Object.entries(colors)){const marker=svg('marker',{id:'arr-'+key,markerWidth:5,markerHeight:5,refX:4.5,refY:2.5,orient:'auto',markerUnits:'strokeWidth'});marker.append(svg('path',{d:'M0 0 L5 2.5 L0 5 Z',fill:c}));defs.append(marker);}s.append(defs);const values=d.directions,max=Math.max(1,...Object.values(values).map(x=>x.bytes));function line(key,path,x,y){const v=values[key].bytes,w=v?2+12*Math.sqrt(v/max):1.2;s.append(svg('path',{d:path,stroke:colors[key],'stroke-width':w,fill:'none','stroke-opacity':v?0.88:0.25,'stroke-dasharray':v?'none':'4 5','marker-end':v?`url(#arr-${key})`:'none'}));s.append(svg('text',{x,y,'text-anchor':'middle',fill:colors[key],'font-size':13,'font-weight':600},`${labels[key]} · ${bytes(v)}`));}
function node(x,y,w,h,title,sub){s.append(svg('rect',{x,y,width:w,height:h,rx:12,fill:'#15283b',stroke:'#39516a'}));s.append(svg('text',{x:x+w/2,y:y+24,'text-anchor':'middle',fill:'#e5edf7','font-size':16,'font-weight':650},title));s.append(svg('text',{x:x+w/2,y:y+43,'text-anchor':'middle',fill:'#98aabe','font-size':11},sub));}
line('inbound','M170 91 C210 108 285 108 343 91',270,72);line('outbound','M343 132 C285 152 225 152 170 132',270,177);line('internal','M420 156 C515 180 515 242 420 235 C350 230 350 194 386 170',420,266);line('external','M85 156 C12 188 20 230 95 230 C155 230 163 190 125 170',95,266);node(20,87,150,69,'Internet / other','Non-local prefixes');node(343,87,177,69,'Internal network','Configured prefixes');}
function drawTrend(d){const s=$('trend');s.replaceChildren();const w=Math.max(360,s.clientWidth),h=Math.max(230,s.clientHeight),L=55,R=15,T=25,B=44,step=d.bucket_seconds,start=Math.floor(d.start/step)*step,end=Math.floor(d.now/step)*step;s.setAttribute('viewBox',[0,0,w,h].join(' '));const buckets=[];for(let t=start;t<=end;t+=step)buckets.push(t);const by=new Map(d.trends.map(r=>[`${r.bucket}/${r.direction}`,r.bytes*8/(step*1e6)]));const max=Math.max(0.001,...by.values())*1.1;const x=i=>L+i/(Math.max(1,buckets.length-1))*(w-L-R),y=v=>T+(1-v/max)*(h-T-B);for(let i=0;i<=4;i++){const val=max*i/4,yy=y(val);s.append(svg('line',{x1:L,y1:yy,x2:w-R,y2:yy,stroke:'#243549'}),svg('text',{x:L-7,y:yy+4,'text-anchor':'end',fill:'#98aabe','font-size':10},val.toFixed(val<1?2:0)));}s.append(svg('text',{x:L,y:13,fill:'#98aabe','font-size':11},'Mbps'));for(const key of Object.keys(colors)){const path=buckets.map((t,i)=>`${i?'L':'M'}${x(i)} ${y(by.get(`${t}/${key}`)||0)}`).join(' ');s.append(svg('path',{d:path,fill:'none',stroke:colors[key],'stroke-width':2,'stroke-linejoin':'round'}));}for(const i of [0,Math.floor((buckets.length-1)/2),buckets.length-1]){s.append(svg('text',{x:x(i),y:h-15,'text-anchor':i===0?'start':i===buckets.length-1?'end':'middle',fill:'#98aabe','font-size':11},new Date(buckets[i]*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'})));}}
function pairs(){if(!current)return;const dir=$('direction').value;table('pairs',current.pairs.filter(r=>dir==='all'||r.direction===dir),[r=>endpoint(r.src,r.sp),r=>endpoint(r.dst,r.dp),r=>r.proto,r=>r.service,r=>labels[r.direction],r=>bytes(r.bytes),r=>r.records]);}
function render(d){current=d;const sel=$('exporter');const opts=[['','Auto-select'],...d.exporters.map(x=>[x.exporter,x.exporter])];if(d.exporter&&!opts.some(x=>x[0]===d.exporter))opts.push([d.exporter,d.exporter]);const selected=sel.value||d.exporter;sel.replaceChildren(...opts.map(([v,l])=>{const o=el('option',l);o.value=v;return o;}));sel.value=selected;
$('status').textContent=d.demo?'● DEMO / simulated':d.collector.running?'● Collector running':'● Collector unavailable';let note=d.demo?'DEMO MODE — generated traffic; not your network. ':'';note+=d.last_seen?`Last flow received ${new Date(d.last_seen*1000).toLocaleString()}. `:'No flows received for this exporter. Check export target, templates and forwarding visibility. ';if(d.collector.dropped||d.collector.write_failed)note+=`Warning: ${d.collector.dropped} queue drops, ${d.collector.write_failed} failed writes. `;if(Object.values(d.directions).some(x=>x.sampled>0))note+='Sampling estimates are included. ';note+='Rates reflect exported records, not real-time interface counters.';$('notice').textContent=note;
const k=$('kpis');k.replaceChildren();for(const key of Object.keys(labels)){const v=d.directions[key],r=totalRate(v.bytes,d.minutes),cap=d.capacity[key]||0,card=el('div',undefined,'kpi');card.append(el('span',labels[key]),el('strong',rate(r),key==='inbound'?'cyan':key==='outbound'?'green':key==='internal'?'purple':'grey'),el('span',`${bytes(v.bytes)} · ${v.records.toLocaleString()} records`));if(cap){const p=r/cap*100;card.append(el('small',`~${p.toFixed(1)}% of configured ${cap} Mbps`,p>=90?'critical':p>=75?'warn':''));}k.append(card);}
drawMap(d);drawTrend(d);showBars('protocols',d.protocols,colors.inbound);showBars('services',d.services,colors.internal);showBars('hosts',d.hosts,colors.outbound);
const inboundPanel=$('inbound-panel');
inboundPanel.hidden=!d.inbound_attempts.length&&!d.inbound_new_targets.length;
inboundPanel.parentElement.classList.toggle('inbound-empty',inboundPanel.hidden);
if(!inboundPanel.hidden){
 table('inbound',d.inbound_attempts,[r=>r.src,r=>endpoint(r.dst,r.dp),r=>r.proto,r=>r.records]);
 table('new-targets',d.inbound_new_targets,[r=>endpoint(r.dst,r.dp),r=>r.proto,r=>r.sources,r=>r.records]);
}
pairs();$('coverage').textContent=`Local prefixes: ${d.networks.join(', ')}`;$('updated').textContent=`Updated ${new Date(d.now*1000).toLocaleTimeString()} · 10s refresh`;}
const refreshDashboard=refreshTask('/api/dashboard',
 ()=>new URLSearchParams({minutes:$('minutes').value,exporter:$('exporter').value}).toString(),
 render,error=>{
  $('status').textContent='● API unavailable';
  $('notice').textContent='Unable to refresh: '+error.message;
 });
const refreshButton=$('refresh'),refreshStatus=$('refresh-status');
let resetRefreshLabel;
async function refreshAll(){
 clearTimeout(resetRefreshLabel);
 refreshButton.disabled=true;
 refreshButton.textContent='Refreshing…';
 refreshStatus.textContent='Refreshing dashboard and device map';
 const results=await Promise.all([refreshDashboard(true),refreshTopology?.(true)]);
 const ok=results.every(Boolean);
 refreshButton.textContent=ok?'Refreshed':'Retry refresh';
 refreshStatus.textContent=ok?'Dashboard and device map refreshed':'Refresh failed. See the dashboard or map status.';
 refreshButton.disabled=false;
 if(ok)resetRefreshLabel=setTimeout(()=>{refreshButton.textContent='Refresh';},2200);
}
new ResizeObserver(()=>{if(current)drawTrend(current);}).observe($('trend'));
refreshButton.addEventListener('click',refreshAll);
for(const id of ['minutes','exporter'])$(id).addEventListener('change',()=>refreshDashboard(true));
$('direction').addEventListener('change',pairs);
refreshDashboard();
setInterval(refreshDashboard,10000);
