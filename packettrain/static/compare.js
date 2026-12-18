function syncCompareOptions(){
 const selected=$('compareFile').value;
 $('compareFile').replaceChildren(...[...$('file').options].map(o=>new Option(o.textContent,o.value)));
 if([...$('compareFile').options].some(o=>o.value===selected))$('compareFile').value=selected;
 else choosePeer();
}
function choosePeer(){
 const el=$('compareFile'),other=[...el.options].find(o=>o.value!==$('file').value);
 if(other&&el.value===$('file').value)el.value=other.value;
}
syncCompareOptions();
new MutationObserver(syncCompareOptions).observe($('file'),{childList:true});
for(const id of ['compareFile','compareStream','compareOffset','compareNear']){
 $(id).oninput=resetComparison;
}
$('findPeer').onclick=()=>runComparison(true);
$('runCompare').onclick=()=>runComparison(false);
function cmpNode(parent,tag,text,cls){
 const el=document.createElement(tag);if(cls)el.className=cls;
 el.textContent=text;parent.append(el);return el
}
async function runComparison(search){
 const file=$('file').value,stream=$('stream').value,other=$('compareFile').value,other_stream=$('compareStream').value;
 resetComparison();
 const box=$('compareOutput');
 if(!file||!other||!flow||String(flow.summary.id)!==stream){box.textContent='Load a stream in capture A first.';return}
 if(!search&&!/^\d+$/.test(other_stream)){box.textContent='Choose a stream number or find a match.';return}
 const near=$('compareNear').value;
 const token=comparisonRequest,valid=()=>token===comparisonRequest&&file===$('file').value&&stream===$('stream').value;
 box.textContent=search?'Checking candidate streams…':'Comparing sequence ranges…';
 $('runCompare').disabled=$('findPeer').disabled=true;
 try{
  const args=new URLSearchParams({file,stream,other,other_stream,near,search:search?'1':'0',clock_offset_ms:$('compareOffset').value});
  const d=await workspaceApi(BASE+'/api/compare?'+args,valid);if(!d||!valid())return;
  box.replaceChildren();
  if(search){
   cmpNode(box,'p','Checked '+d.candidates.length+' of '+d.eligible+' eligible B streams ('+d.total+' total). Shortlist uses endpoints, bytes and duration.');
   for(const c of d.candidates){
    const row=cmpNode(box,'div','','cmpCandidate');
    evidenceButton(row,'Compare #'+c.id,()=>{$('compareStream').value=c.id;runComparison(false)});
    cmpNode(row,'strong',c.status+' · '+c.matches+' unique matches');
    cmpNode(row,'span',c.client+' → '+c.server+' · '+c.bytes.toLocaleString()+' B · '+c.duration_ms+' ms');
   }
   if(d.candidates.length&&d.candidates[0].status==='correlated')$('compareStream').value=d.candidates[0].id;
   return
  }
  renderComparison(box,d,other,other_stream,near);
 }catch(e){if(valid())box.textContent=e.message}finally{if(valid())$('runCompare').disabled=$('findPeer').disabled=false}
}
function renderComparison(box,d,other,stream,near){
 const num=n=>n==null?'—':n.toLocaleString('en-US',{maximumFractionDigits:4});
 const label=side=>side==='out'?'Client → server':'Server → client';
 const note=t=>cmpNode(box,'p',t,'hint');
 const heading=t=>cmpNode(box,'h3',t);
 function frame(parent,side,id){
  if(side==='A')evidenceButton(parent,'A #'+id,()=>{clearSelection();selectPacket(flow.packets.find(p=>p.frame===id))});
  else{
   const link=cmpNode(parent,'a','B #'+id+' ↗');
   link.href=location.pathname+'?'+new URLSearchParams({file:other,stream,frame:id});
   link.target='_blank';link.rel='noopener';
  }
 }
 function table(columns){
  const wrap=cmpNode(box,'div','','table-wrap'),t=cmpNode(wrap,'table','','packet-table');
  const h=t.createTHead().insertRow();for(const col of columns)cmpNode(h,'th',col);
  const body=t.createTBody();
  return values=>{const row=body.insertRow();for(const v of values)row.insertCell().textContent=v;return row}
 }
 const ok=d.compatibility==='correlated',tr=d.transport_transformation;
 heading((ok?'Correlated TCP streams':'Behavior comparison only')+' · A #'+flow.summary.id+' / B #'+stream);
 note(d.compatibility+' · '+d.unique_matches+' unique matches · '+d.ambiguous_signatures+' ambiguous signatures excluded from timing.'+(d.reoriented?' B directions realigned using packet signatures.':''));
 const add=table(['Capture','Start UTC','Duration (ms)','Records','Client payload (B)','Server payload (B)','Retries','Sliced','TLS SNI']);
 d.behavior.forEach((r,i)=>add([i?'B':'A',new Date(r.first_epoch*1000).toISOString(),num(r.duration_ms),num(r.records),num(r.out_bytes),num(r.in_bytes),num(r.retries),num(r.sliced),r.sni||'—']));
 note('Payload totals include repeated bytes. Start times use each capture clock.');
 if(!ok){
  if(d.separate_sessions){
   const lines=table(['Capture','Client SYN sequence','Server SYN-ACK sequence']);
   d.separate_sessions.handshakes.forEach((h,i)=>lines([i?'B':'A',h.syn??'—',h.synack??'—']));
   if(d.separate_sessions.same_sni)note('Both sessions offered the same TLS server name. This can occur with separate connections to the same service or a proxy.');
  }
  note(d.compatibility==='different sequence spaces'?'Handshake sequences differ. Separate sessions, a terminating proxy or sequence rewriting are possible.':'Too few independent bidirectional matches. Check capture overlap, stream choice and visibility.');
  return
 }
 if(tr.changed_fields.length){
  const fields=tr.changed_fields.map(k=>k+' '+tr.tuple_a[k]+' → '+tr.tuple_b[k]).join(' · ');
  note('Endpoint changes · '+fields+'. '+tr.limitation);
 }
 const clock=d.clock,raw=clock.method==='raw';
 heading('Clock alignment · '+clock.method);
 if(raw)note('Too few samples or incompatible timing bounds. Showing signed B − A timestamps only.');
 else note('B − A offset '+num(clock.offset_ms)+' ms at the first match. '+(clock.method==='estimated'?'Midpoint assumes symmetric minimum delay. Estimated times include alignment uncertainty.':'Using the supplied constant offset.'));
 note((clock.consistent?'Offset bounds '+num(clock.lower_ms)+' to '+num(clock.upper_ms)+' ms. ':'Inconsistent bounds. Verify capture order and clock settings. ')+
  (clock.drift_ppm==null?'No reliable drift estimate.':'Apparent drift '+num(clock.drift_ppm)+' ppm'+(clock.method==='estimated'?' applied.':' for reference only.'))+
  (clock.negative_samples?' '+clock.negative_samples+' negative transit estimates. Check the clock offset and capture order.':''));
 const deltas=table(['Direction','Exact pairs','A-only records','B-only records','Median B − A (ms)','Shared bytes','A-only bytes','B-only bytes']);
 for(const r of d.directions){
  const c=d.coverage[r.direction];
  deltas([label(r.direction),r.unique_matches,r.only_a_records,r.only_b_records,num(r.median_timestamp_delta_ms),num(c?.shared),num(c?.only_a.bytes),num(c?.only_b.bytes)]);
 }
 note('Byte coverage merges overlapping sequence ranges across different segment sizes. Missing bytes can also reflect capture boundaries or drops. '+d.basis);
 for(const direction of ['out','in']){
  const c=d.coverage[direction];
  if(!c){note(label(direction)+' · Ambiguous sequence wrap. Byte comparison withheld.');continue}
  for(const side of ['A','B']){
   const group=side==='A'?c.only_a:c.only_b;
   if(!group.bytes)continue;
   const list=cmpNode(box,'details','');
   cmpNode(list,'summary',label(direction)+' · '+side+' only · '+num(group.bytes)+' bytes · showing '+group.examples.length+' of '+group.pieces+' pieces');
   for(const gap of group.examples){
    const line=cmpNode(list,'div','SEQ '+gap.seq+' · '+gap.bytes+' B ');
    frame(line,side,gap.frame)
   }
  }
 }
 const retry=d.retries;
 if(retry.total){
  heading('Repeated ranges · '+retry.rows.length+' of '+retry.total);
  const append=table(['Direction / raw SEQ','Copies A / B','Frames A','Frames B','Copy evidence']);
  for(const r of retry.rows){
   const row=append([label(r.direction)+' · '+r.seq+' +'+r.length,r.count_a+' / '+r.count_b,'','','']);
   r.a.forEach(id=>frame(row.cells[2],'A',id));r.b.forEach(id=>frame(row.cells[3],'B',id));
   row.cells[4].textContent=r.observation+' · '+(r.links.map(([a,b,why])=>'A #'+a+' ↔ B #'+b+' ('+why+')').join(' · ')||'No unique copy match');
  }
  note('Downstream follows the selected capture order. An unmatched first copy with a matched retry is consistent with loss between capture points if both captures are complete. Up to eight frames per side. Unequal copy counts may reflect offload, loss or visibility. A unique TCP timestamp can distinguish repeated copies but cannot prove delivery.');
 }
 heading(raw?'Signed capture deltas':'Directional transit estimates');
 note('Showing '+d.samples.length+' of '+d.unique_matches+' exact pairs. Click a point to locate the pair in the ladder. Dashed endpoint legs are schematic. Select an A frame here or open a B frame in a new tab.');
 const plotEl=cmpNode(box,'div','','cmpPlot'),nav=cmpNode(box,'div','','controls'),ladder=cmpNode(box,'div','','cmpLadder');
 let pos=0;
 const selected=cmpNode(box,'div','','controls');
 evidenceButton(nav,'Previous',()=>select(pos-1));
 const info=cmpNode(nav,'span','');
 evidenceButton(nav,'Next',()=>select(pos+1));
 const origin=near==='out'?'A':'B',far=origin==='A'?'B':'A';
 function draw(index){
  pos=Math.max(0,Math.min(d.samples.length-1,index));
  const pair=d.samples[pos];
  info.textContent=(pos+1)+' / '+d.samples.length+' · SEQ '+pair.seq+' · ACK '+pair.ack+' · '+pair.length+' B · TCP flags 0x'+(pair.flags||0).toString(16);
  nav.firstChild.disabled=pos===0;nav.lastChild.disabled=pos===d.samples.length-1;
  ladder.replaceChildren();
  const start=Math.max(0,Math.min(pos-4,d.samples.length-10)),items=d.samples.slice(start,start+10);
  const pct=x=>x/960*100+'%';
  const canvas=svg('svg',{height:50+items.length*50,role:'group','aria-label':'Paired frames in capture A order'},ladder);
  const textAt=(x,y,t,color='#cee3eb')=>{const node=svg('text',{x:pct(x),y,fill:color,'text-anchor':'middle','font-size':13},canvas);node.textContent=t;return node};
  ['Client','Capture '+origin,'Capture '+far,'Server'].forEach((title,i)=>{
   const x=60+i*280;textAt(x,20,title);svg('line',{x1:pct(x),x2:pct(x),y1:30,y2:40+items.length*50,stroke:'#476678'},canvas);
  });
  items.forEach((s,i)=>{
   const y=56+i*50,forward=s.direction==='out',color=forward?'#76d8cc':'#daafff';
   if(start+i===pos)svg('rect',{x:0,y:y-23,width:'100%',height:48,fill:'#34637c',opacity:.38},canvas);
   for(const [a,b] of [[60,340],[340,620],[620,900]]){
    const left=y+(a-480)/70*(forward?1:-1),right=y+(b-480)/70*(forward?1:-1);
    svg('line',{x1:pct(a),x2:pct(b),y1:left,y2:right,stroke:color,'stroke-width':1.6,'stroke-dasharray':a===340?'none':'4 5'},canvas);
    const x=forward?b:a,tip=forward?right:left;
    const head=svg('svg',{x:pct(x),y:tip,width:1,height:1,overflow:'visible'},canvas);
    svg('path',{d:'M0 0 l'+(forward?-9:9)+' -4 v8 z',fill:color},head);
   }
   textAt(185,y-11,'+'+num(s.time_ms)+' ms',color);
   textAt(480,y-9,num(s.value_ms)+' ms',color);
   textAt(765,y-11,s.length+' B',color);
   for(const [side,x] of [[origin,340],[far,620]]){
    const id=side==='A'?s.frame_a:s.frame_b;
    const node=textAt(x,y+19,side+' #'+id);node.style.cursor='pointer';node.style.textDecoration='underline';
    node.onclick=()=>{select(start+i);selected.children[side==='A'?0:1].click()};
   }
  });
 }

 function select(i){
  draw(i);selected.replaceChildren();frame(selected,'A',d.samples[pos].frame_a);frame(selected,'B',d.samples[pos].frame_b)
 }
 select(0);
 if(window.Plotly){
  const traces=['out','in'].map(dir=>{
   const values=d.samples.map((s,i)=>({...s,i})).filter(s=>s.direction===dir);
   return {x:values.map(s=>s.time_ms),y:values.map(s=>s.value_ms),customdata:values.map(s=>s.i),
    mode:'markers',name:label(dir),marker:{color:dir==='out'?'#76d8cc':'#daafff',size:6}}
  });
  plot(plotEl,traces,{xaxis:{title:{text:'ms from first match at A'}},yaxis:{title:{text:raw?'B − A (ms)':'Transit estimate (ms)'},automargin:true}});
  plotEl.on('plotly_click',e=>select(e.points[0].customdata));
 }else plotEl.hidden=true;
}

// Baseline comparison does not require the same session or aligned clocks.
window.resetBaseline=(()=>{
  let generation=0;
  const summary=$('baseSummary'),detail=$('baseDetail');
  function reset(){
    generation++;
    summary.replaceChildren();detail.replaceChildren();
    $('baseLoad').disabled=$('baseDirect').disabled=false;
  }
  function fmt(v){
    if(v==null)return 'N/A';
    if(v!==0&&Math.abs(v)<.001)return Number(v.toPrecision(3)).toString();
    return v.toLocaleString('en-US',{maximumFractionDigits:3});
  }
  function delta(a,b){
    if(a==null||b==null)return 'N/A';
    const diff=a-b;
    return (diff>0?'+':'')+fmt(diff)+(b>0?' ('+fmt(100*diff/b)+'%)':'');
  }
  function table(parent,headers){
    const t=cmpNode(parent,'table','','baseTable');
    const head=t.createTHead().insertRow();
    for(const h of headers)cmpNode(head,'th',h);
    const body=t.createTBody();
    return cells=>{
      const row=body.insertRow();
      for(const c of cells)row.insertCell().textContent=c;
    };
  }
  function renderSummary(d,a,file){
    if(!d.count){
      summary.textContent='No matches in '+file+'. Try a wider match or select Stream B directly.';
      return;
    }
    cmpNode(summary,'p','Stream A #'+a.id+' · '+a.server+' port '+a.server_port+' · '+fmt(d.count)+
      (d.count===1?' reference stream in ':' reference streams in ')+file+(d.count<20?' · Fewer than 20 samples. P95 withheld.':''));
    const row=table(summary,['Metric','Selected A','Median B','P95 B','A − median B']);
    for(const [key,label] of [['duration_ms','Lifetime (ms)'],['bytes','Payload (B)'],['packets','Packets']]){
      const s=d.stats[key];
      row([label,fmt(a[key]),fmt(s.median),fmt(s.p95),delta(a[key],s.median)]);
    }
    const examples=cmpNode(summary,'div','','cmpCandidate');
    cmpNode(examples,'span','Inspect a B stream by lifetime');
    for(const r of d.examples)
      evidenceButton(examples,r.label+' #'+r.id+' · '+fmt(r.duration_ms)+' ms',()=>run(r.id));
  }
  function renderDetail(a,b,file){
    const link=cmpNode(detail,'a','Open '+file+' stream #'+b.summary.id+' in a new tab');
    link.href=location.pathname+'?'+new URLSearchParams({file,stream:b.summary.id});
    link.target='_blank';link.rel='noopener';
    cmpNode(detail,'p','A #'+a.summary.id+' · '+a.summary.server+' port '+a.summary.server_port+
      ' · B #'+b.summary.id+' · '+b.summary.server+' port '+b.summary.server_port);
    if(a.summary.server!==b.summary.server||a.summary.server_port!==b.summary.server_port)
      cmpNode(detail,'p','Different server endpoints. Confirm these sessions exercise the same service.');
    cmpNode(detail,'p','Capture side and RTT source · A '+a.capture_side+' / '+a.rtt_source+
      ' · B '+b.capture_side+' / '+b.rtt_source+'. Timing differences can reflect capture position and workload.');
    const row=table(detail,['Metric','Selected A','Reference B','A − B']);
    const metric=(name,read)=>{
      const x=read(a),y=read(b);
      row([name,fmt(x),fmt(y),delta(x,y)]);
    };
    metric('Lifetime (ms)',d=>d.summary.duration_ms);
    metric('Payload (B)',d=>d.summary.bytes);
    metric('Estimated RTT (ms)',d=>d.rtt_ms);
    metric('TCP handshake (ms)',d=>d.handshake_legs_ms?d.handshake_legs_ms[0]+d.handshake_legs_ms[1]:null);
    metric('Retransmission flags',d=>d.facts.retransmissions);
    for(const [dir,label] of [['out','Client'],['in','Server']]){
      const sender=d=>d.triage.directions.find(r=>r.direction===dir);
      metric(label+' goodput (Mbps)',d=>sender(d)?.goodput_mbps);
      metric(label+' sender · peer window (B)',d=>sender(d)?.median_window);
    }
    const timing=(d,key)=>d.triage.timing.rows.find(r=>r.label===key);
    metric('Longest client → server turn (ms)',d=>timing(d,'Client to server turn')?.longest_ms);
    const labels=new Set([...a.triage.timing.rows,...b.triage.timing.rows].map(r=>r.label));
    for(const key of labels)metric(key+' (ms)',d=>timing(d,key)?.duration_ms);
    cmpNode(detail,'p','N/A indicates missing evidence. Turn times include network delay. RTT uses capture estimates, independent of playback overrides.','hint small');
  }
  async function run(id){
    const a=flow,file=$('compareFile').value,same=file===$('file').value;
    const group=id==null;
    if(group)reset();
    detail.replaceChildren();
    if(!file||!a||String(a.summary.id)!==$('stream').value){
      detail.textContent='Load stream A and choose capture B first.';return;
    }
    if(!group&&(!/^\d{1,8}$/.test(id)||(same&&Number(id)===a.summary.id))){
      detail.textContent='Choose a different reference stream.';return;
    }
    const token=++generation,valid=()=>token===generation&&flow===a&&file===$('compareFile').value;
    const target=group?summary:detail;
    const params=new URLSearchParams({file});
    if(group){
      params.set('port',a.summary.server_port);
      if($('baseMatch').value==='server')params.set('server',a.summary.server);
      if($('baseSize').checked)params.set('size',a.summary.bytes);
      if(same)params.set('exclude',a.summary.id);
    }else params.set('stream',id);
    target.textContent=group?'Finding reference streams…':'Analyzing reference stream…';
    $('baseLoad').disabled=$('baseDirect').disabled=true;
    try{
      const d=await workspaceApi(BASE+'/api/baseline?'+params,valid);
      if(!valid()||!d)return;
      target.replaceChildren();
      if(group)renderSummary(d,a.summary,file);
      else renderDetail(a,d,file);
    }catch(e){if(valid())target.textContent=e.message}
    finally{if(valid())$('baseLoad').disabled=$('baseDirect').disabled=false}
  }
  $('baseSize').onchange=$('baseMatch').onchange=reset;
  $('baseLoad').onclick=()=>run(null);
  $('baseDirect').onclick=()=>run($('compareStream').value);
  return reset;
})();
