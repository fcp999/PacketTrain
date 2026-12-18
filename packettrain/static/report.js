// Build a stand-alone, script-free document from explicitly selected fields.
// Never serialize the live DOM, decoded payload, or entire stream object.
const tcpReport = (() => {
  const esc=value=>String(value??'').replace(/[&<>"']/g,ch=>({
    '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'
  })[ch]);
  const num=n=>Number.isFinite(n)?n.toLocaleString('en-US',{maximumFractionDigits:3}):'Unavailable';
  const ms=n=>Number.isFinite(n)?num(n)+' ms':'Unavailable';
  const ids=frames=>[...new Set(frames.filter(n=>Number.isSafeInteger(n)&&n>0))];
  function filter(frames){
    const list=ids(frames);
    if(!list.length)return '';
    const expr=list.map(frame=>'frame.number == '+frame).join(' || ');
    return '<code>'+expr+'</code>';
  }
  function context(flow,selection){
    const packets=flow.packets;
    const point=selection.frame==null?-1:packets.findIndex(p=>p.frame===selection.frame);
    const rows=flow.triage.timing.rows;
    const longest=rows.find(r=>r.label==='Client to server turn')||rows[0];
    const range=Number.isFinite(selection.from)&&Number.isFinite(selection.to)&&selection.to>selection.from;
    let first=point,last=point,label='Selected frame';
    if(point<0&&(range||longest)){
      const start=range?selection.from:longest.start_ms;
      const end=range?selection.to:longest.end_ms;
      first=packets.findIndex(p=>p.time_ms>=start&&p.time_ms<=end);
      last=packets.findLastIndex(p=>p.time_ms>=start&&p.time_ms<=end);
      label=range?'Selected interval':'Longest interval · '+longest.label;
    }
    if(first<0){first=last=0;label='Opening packets'}
    const start=Math.max(0,first-2),end=Math.min(packets.length,last+3);
    const positions=[];
    for(let i=start;i<end;i++){
      if(end-start>8&&i===start+4)i=end-4;
      positions.push({p:packets[i],focus:i===first||i===last,skip:i===end-4?Math.max(0,end-start-8):0});
    }
    return {label,positions};
  }
  function flags(p){
    return [p.syn&&'SYN',p.ack_flag&&'ACK',p.fin&&'FIN',p.rst&&'RST',p.psh&&'PSH',
      p.retrans&&'RETRY',p.dup_ack&&'DUP ACK',p.sack&&'SACK',p.window_present&&p.window===0&&'WIN 0']
      .filter(Boolean).join(' ')||'TCP';
  }
  function ladder({label,positions}){
    const height=50+positions.length*65;
    let lines='';
    for(const [i,{p,focus,skip}] of positions.entries()){
      const y=47+65*i,out=p.direction==='out';
      const color=focus?'#a54408':'#105e6c';
      const [x1,x2,back]=out?[70,810,798]:[810,70,82];
      const caption='#'+p.frame+' · '+ms(p.time_ms)+' · '+flags(p)+' · '+num(p.length)+' B';
      const sequence='Seq '+p.seq+(p.ack_flag?' · Ack '+p.ack:'')+(p.window_present?' · Win '+p.window:'');
      if(skip)lines+='<text x="440" y="'+(y-17)+'" fill="#64748b">'+num(skip)+' intervening records omitted</text>';
      lines+='<g fill="'+color+'"><text x="440" y="'+(y+5)+'" font-weight="'+(focus?700:400)+'">'+esc(caption)+'</text>'+
        '<line x1="'+x1+'" y1="'+(y+10)+'" x2="'+x2+'" y2="'+(y+22)+'" stroke="'+color+'" stroke-width="2"/>'+
        '<polygon points="'+x2+','+(y+22)+' '+back+','+(y+16)+' '+back+','+(y+28)+'"/>'+
        '<text x="440" y="'+(y+32)+'" font-size="13">'+esc(sequence)+'</text></g>';
    }
    return '<section><h2>Packet ladder</h2><p>'+esc(label)+' · Orange marks the focus. Spacing follows capture order. Times are relative to the first stream record. Seq, Ack and Win use raw header values.</p>'+
      '<svg role="img" aria-label="Packet directions and capture times" viewBox="0 0 880 '+height+'" text-anchor="middle" font-size="15">'+
      '<text x="70" y="18">Client</text><text x="810" y="18">Server</text>'+
      '<path d="M70 25V'+height+' M810 25V'+height+'" stroke="#94a3b8"/>'+lines+'</svg>'+
      filter(positions.map(r=>r.p.frame))+'</section>';
  }
  function timing(t){
    if(!t.rows.length)return '<p>'+esc(t.reason||'No timing evidence.')+'</p>';
    return '<section><h2>Where time went</h2>'+t.rows.map(r=>
      '<div class="bar"><span>'+esc(r.label)+'</span><svg viewBox="0 0 300 12" aria-hidden="true">'+
      '<rect width="300" height="12" fill="#e4edf1"/><rect width="'+Math.max(0,Math.min(300,r.share*3))+'" height="12" fill="#167884"/></svg>'+
      '<b>'+ms(r.duration_ms)+' · '+num(r.share)+'%</b></div>').join('')+
      '<p>Intervals are counted once. Payload turns include path delay and can contain multiple application operations.</p></section>';
  }
  function evidence(title,list,empty){
    const limit=10;
    return '<h2>'+title+'</h2>'+(!list.length?'<p>'+empty+'</p>':'')+
      list.slice(0,limit).map(r=>'<article><b>'+esc(r.kind)+'</b>'+
        (r.strength?' · '+esc(r.strength):'')+
        (r.interval?' · '+ms(r.interval[0])+' to '+ms(r.interval[1]):'')+
        '<p>'+esc(r.evidence)+'</p>'+filter(r.frames||[])+'</article>').join('')+
      (list.length>limit?'<p>Showing the first '+limit+' of '+list.length+' entries.</p>':'');
  }
  function rankedLeads(ranking){
    if(!ranking)return '';
    const rows=ranking.leads.map((lead,i)=>({
      ...lead,kind:(i+1)+' · '+lead.area+' · '+lead.kind,
      evidence:lead.evidence+' '+lead.caveat+' Next check · '+lead.check
    }));
    return evidence('Root-cause leads',rows,'No clear lead in this stream.')+
      '<p>'+esc(ranking.basis)+'</p>';
  }
  function recovery(report){
    if(!report?.recovery?.length)return '';
    return '<h2>Repeated sequence ranges</h2><p>Showing '+Math.min(3,report.recovery.length)+' of '+num(report.recovery_count)+' groups. Elapsed time runs from original record to observed acknowledgment.</p>'+
      report.recovery.slice(0,3).map(e=>'<article><b>'+esc(e.direction)+' · Seq '+num(e.seq)+' · '+num(e.length)+' B</b> · '+esc(e.status)+
        '<p>Original '+(e.original_frame?'#'+esc(e.original_frame):'unseen')+' · Repeats ('+e.retry_frames.length+' of '+num(e.attempts)+') '+esc(e.retry_frames.join(', '))+' · ACK '+(e.ack_frame?'#'+esc(e.ack_frame):'unseen')+' · '+ms(e.elapsed_ms)+'</p>'+
        filter([e.original_frame,...e.retry_frames,e.ack_frame,...Object.values(e.context||{}).map(v=>v.frame)])+'</article>').join('');
  }
  const css=`
    *{box-sizing:border-box}body{margin:0 auto;max-width:950px;padding:30px;color:#152d3d;background:white;font:15px/1.45 system-ui,sans-serif;overflow-wrap:anywhere}
    header{border-top:5px solid #167884;padding-top:14px;color:#12606a;font-weight:650}
    h1{font-size:28px;margin:6px 0}h2{font-size:19px;margin:22px 0 8px;break-after:avoid}
    p{margin:5px 0 9px;color:#415869}section,article,svg,.stats{break-inside:avoid}
    .stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0}
    .stats div{border-top:2px solid #9bbdc6;padding:7px 0}.stats b{display:block;font-size:1.18em}
    .bar{display:grid;grid-template-columns:30% 1fr 28%;gap:10px;align-items:center;padding:4px 0}.bar b{text-align:right}
    svg{display:block;width:100%}article{padding:10px 0;border-bottom:1px solid #cfdee5}
    code{display:block;color:#075265;padding:5px 8px;border-left:3px solid #25949b;background:#eff7f7;user-select:all}
    .notes{white-space:pre-wrap;border-left:3px solid #ad580f;padding-left:10px}
    @media screen and (max-width:600px){body{padding:14px;font-size:13px}.stats{grid-template-columns:1fr 1fr}}
    @page{margin:15mm}@media print{body{padding:0;font-size:10pt}h1{font-size:19pt}h2{font-size:14pt}}
  `;
  function build(data,{selection={},notes='',identity=false,file='',version='',date=new Date().toISOString()}={}){
    const s=data.summary;
    const endpoint=(host,port)=>(host.includes(':')?'['+host+']':host)+':'+port;
    const identityLine=identity?esc(file)+' · '+esc(endpoint(s.client,s.client_port))+' → '+esc(endpoint(s.server,s.server_port)):'Filename and endpoints withheld';
    const stat=(label,value)=>'<div>'+label+'<b>'+value+'</b></div>';
    const focus=context(data,selection);
    return '<!doctype html><html lang="en"><head><meta charset="utf-8">'+
      '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'+
      '<meta name="viewport" content="width=device-width,initial-scale=1"><title>TCP stream '+esc(s.id)+' report</title><style>'+css+'</style></head><body>'+
      '<header>PACKETTRAIN '+esc(version)+' · '+esc(date)+'</header><h1>TCP stream '+esc(s.id)+' · Troubleshooting report</h1>'+
      '<p>'+identityLine+'</p><div class="stats">'+stat('Stream duration',ms(data.triage.timing.duration_ms))+stat('Captured records',num(s.packets))+
      stat('Estimated RTT',ms(data.rtt_ms))+stat('Retransmission flags',num(data.facts.retransmissions))+'</div>'+
      '<p>Capture side · '+esc(data.capture_side)+' · RTT source · '+esc(data.rtt_source)+' · Endpoint roles based on '+esc(data.integrity.role_basis)+'. Estimates exclude playback overrides.</p>'+
      (notes.trim()?'<h2>Analyst notes</h2><p class="notes">'+esc(notes)+'</p>':'')+
      rankedLeads(data.diagnosis.ranking)+timing(data.triage.timing)+ladder(focus)+
      '<p>Use these Wireshark display filters on the original capture. Frame numbers are specific to that file. PacketTrain stream IDs can differ from Wireshark stream numbers.</p>'+
      evidence('Capture integrity',data.integrity.issues,'No warnings detected. Completeness is unverified.')+
      evidence('Diagnostic evidence',data.diagnosis.findings,'No configured rule fired. A healthy flow is not guaranteed.')+
      '<p>'+esc(data.diagnosis.basis)+'</p>'+recovery(data.retransmissions)+'</body></html>';
  }
  let current;
  function load(data){
    current=data;
    $('reportCard').hidden=!data;
    $('reportNotes').value='';
    $('reportIdentity').checked=false;
    $('reportStatus').textContent='';
  }
  function exportReport(preview){
    if(!current||current!==flow||String(current.summary.id)!==$('stream').value)return;
    const html=build(current,{selection,notes:$('reportNotes').value,identity:$('reportIdentity').checked,
      file:$('file').value,version:$('appVersion').textContent});
    const url=URL.createObjectURL(new Blob([html],{type:'text/html;charset=utf-8'}));
    const a=document.createElement('a');
    a.href=url;
    if(preview){a.target='_blank';a.rel='noopener'}
    else a.download='PacketTrain-stream-'+current.summary.id+'.html';
    a.click();
    $('reportStatus').textContent=preview?'Use Print in the preview tab to save a PDF.':'HTML export requested.';
    setTimeout(()=>URL.revokeObjectURL(url),60000);
  }
  if(typeof document!=='undefined'){
    $('reportPreview').onclick=()=>exportReport(true);
    $('reportDownload').onclick=()=>exportReport(false);
    load(flow);
  }
  return {load,build,context};
})();
if(typeof window!=='undefined')window.tcpReport=tcpReport;
if(typeof module!=='undefined')module.exports=tcpReport;
