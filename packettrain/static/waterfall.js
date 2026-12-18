// Payload turns are observation windows, independent of application parsing.
function payloadWaits(packets){
  const waits=[];
  const longest=(a,b)=>(b.end-b.start)-(a.end-a.start);
  let last=null;
  for(const p of packets){
    if(!p.length||p.retrans)continue;
    if(p.direction==='out')last=p;
    else if(last){
      if(p.time_ms>last.time_ms&&last.time_ms>=0)
        waits.push({start:last.time_ms,end:p.time_ms,first:last.frame,last:p.frame});
      if(waits.length>=1000)waits.sort(longest).length=100;
      last=null;
    }
  }
  return waits.sort(longest).slice(0,100);
}
if(typeof module!=='undefined')module.exports={payloadWaits};
if(typeof document!=='undefined')window.flowWaterfall=(()=>{
  const ui=name=>document.getElementById('wf'+name);
  const fmt=n=>Number(n.toFixed(3)).toLocaleString('en-US',{maximumFractionDigits:3});
  const ms=n=>fmt(n)+' ms';
  let requestId=0, choices=[], current;
  function reset(){
    requestId++;
    ui('Result').replaceChildren();
    ui('Load').disabled=false;
    ui('Inspect').disabled=true;
    ui('Note').textContent=current?'Stream '+current.summary.id+' · '+current.summary.client+' → '+current.summary.server+
      ' · Up to 100 longest payload waits. Times relative to stream start.':'';
  }
  function load(data){
    current=data;
    $('waterfallCard').hidden=!data;
    reset();
    if(!data){choices=[];return}
    choices=payloadWaits(data.packets);
    const options=choices.map((w,i)=>new Option(ms(w.end-w.start)+' wait · frames '+w.first+' → '+w.last,i));
    options.push(new Option('Full TCP stream',choices.length));
    ui('Interval').replaceChildren(...options);
    ui('Scope').value='server';
  }
  function add(parent,tag,content,cls){
    const el=document.createElement(tag);
    el.textContent=content;
    if(cls)el.className=cls;
    parent.append(el);
    return el;
  }
  function render(d,file){
    const out=ui('Result'), span=d.end_ms-d.start_ms;
    const summary=current.summary;
    ui('Note').textContent='Stream '+d.stream+' · '+summary.client+' → '+summary.server+
      ' · '+ms(span)+' selected · '+d.flows.length+' of '+d.total+' matching connections shown. '+
      ms(d.covered_ms)+' overlapped at least one lifetime · '+ms(d.parallel_ms)+' overlapped multiple · Peak '+d.peak+
      (d.total>d.flows.length?'. Totals include hidden rows. New connections shown first by priority, then longest overlap.':'');
    const top=add(out,'div','','wfRow wfTop');
    add(top,'span','Open stream in new tab');
    const axis=add(top,'span','','wfAxis');
    for(const f of [0,.5,1])add(axis,'span',ms(d.start_ms+span*f));
    add(top,'span','Overlap');
    function bar(row,a,b,kind){
      const track=add(row,'div','','wfTrack');
      const mark=add(track,'i','',kind);
      mark.style.left=100*(Math.max(d.start_ms,a)-d.start_ms)/span+'%';
      mark.style.width=100*(Math.min(d.end_ms,b)-Math.max(d.start_ms,a))/span+'%';
    }
    if(d.longest_gap_ms){
      const gap=add(out,'div','','wfRow');
      const label=add(gap,'span','Longest gap without a matching lifetime');
      bar(gap,d.gap_start_ms,d.gap_end_ms,'gap');
      add(gap,'span',ms(d.longest_gap_ms));
      add(label,'small',ms(d.gap_start_ms)+' → '+ms(d.gap_end_ms));
    }
    for(const f of d.flows){
      const row=add(out,'a','','wfRow');
      row.href=location.pathname+'?'+new URLSearchParams({file,stream:f.id});
      row.target='_blank';row.rel='noopener';
      const addr=f.server.includes(':')?'['+f.server+']':f.server;
      const label=add(row,'span','#'+f.id+' · '+addr+':'+f.port);
      add(label,'small','From '+f.kind+' · '+fmt(f.packets)+' packets · '+fmt(f.bytes)+' B');
      bar(row,f.first_ms,f.last_ms,f.kind);
      const value=add(row,'span',ms(f.overlap_ms));
      add(value,'small',(f.first_ms<d.start_ms?'Already open':'Starts here')+
        (f.last_ms>d.end_ms?' · continues':''));
      row.title='Lifetime relative to stream '+d.stream+' · '+ms(f.first_ms)+' to '+ms(f.last_ms);
    }
    ui('Inspect').disabled=false;
    ui('Inspect').onclick=()=>{
      stop();setTime(d.start_ms);setSelection(null,d.start_ms,d.end_ms);
      $('rangeNote').textContent='Waterfall · '+ms(d.start_ms)+' to '+ms(d.end_ms);
      $('bounceCard').scrollIntoView({block:'start'});
    };
  }
  ui('Interval').onchange=ui('Scope').onchange=reset;
  ui('Load').onclick=async()=>{
    if(!current)return;
    reset();
    const token=requestId,file=$('file').value;
    const valid=()=>requestId===token&&file===$('file').value&&current===flow;
    const interval=choices[Number(ui('Interval').value)];
    const params=new URLSearchParams({file,stream:current.summary.id,scope:ui('Scope').value});
    if(interval){params.set('start',interval.start);params.set('end',interval.end)}
    ui('Load').disabled=true;
    ui('Note').textContent='Comparing connection lifetimes…';
    try{
      const data=await workspaceApi(BASE+'/api/waterfall?'+params,valid);
      if(data&&valid())render(data,file);
    }catch(e){if(valid())ui('Note').textContent=e.message}
    finally{if(valid())ui('Load').disabled=false}
  };
  load(flow);
  return {load};
})();
