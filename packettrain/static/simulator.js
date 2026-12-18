// A bounded flight model. This file can also be required directly by Node tests.
const PacketTrainSim = (() => {
  const fields = [
    ['rtt','RTT (ms)',0.001,60000],
    ['rate','Link (Mbps)',0.001,1000000],
    ['window','Receive window (B)',0,1073741824,true],
    ['mss','MSS (B)',1,65535,true],
    ['loss','Data loss (%)',0,99],
    ['server','Server delay (ms)',0,3600000],
    ['iw','Initial window (segments)',1,100000,true],
    ['ack','ACK delay per flight (ms)',0,60000]
  ];
  const parts = [
    ['rtt','Request round trip','#82baff'],
    ['server','Server delay','#e3b279'],
    ['wire','Data on link','#66cebf'],
    ['waiting','Waiting for ACKs','#c0a2ff'],
    ['recovery','Loss allowance','#ff8585']
  ];

  function estimate(bytes, p, header=40) {
    if(!Number.isSafeInteger(bytes)||bytes<1||bytes>1e12)throw Error('Enter 1 to 1 trillion whole payload bytes.');
    for(const [key,label,min,max,whole] of fields){
      const v=p[key];
      if(!Number.isFinite(v)||v<min||v>max||(whole&&!Number.isInteger(v)))
        throw Error(label+' must be '+(whole?'a whole number ':'')+'between '+min+' and '+max+'.');
    }
    const bdp=p.rate*125*p.rtt;
    if(p.window===0)return {blocked:true,bdp};
    const segment=Math.min(p.window,p.mss);
    const serialize=bytes=>bytes/(125*p.rate);
    const spacing=p.rtt+p.ack+serialize(segment+header);
    const probability=p.loss/100;
    // Double the flight cap until the receiver or link becomes limiting.
    // Combine steady-state flights arithmetically, even for a 1-byte window.
    let left=bytes,cap=Math.min(p.iw*segment,p.window);
    let wire=0,waiting=0,recovery=0,count=0,flights=0;
    while(left>0){
      const size=Math.min(cap,left);
      const n=Math.ceil(size/segment);
      const tx=serialize(size+n*header);
      const steady=cap===p.window||tx>=spacing;
      const batches=steady?Math.floor(left/size):1;
      left-=size*batches;
      const gaps=left?batches:batches-1;
      const idle=Math.max(0,spacing-tx);
      wire+=tx*batches;
      waiting+=idle*gaps;
      // Independent segment losses, geometric retransmitted bytes and
      // one recovery RTT per affected flight. No congestion-window backoff.
      const affected=-Math.expm1(n*Math.log1p(-probability));
      recovery+=batches*(affected*p.rtt+tx*probability/(1-probability));
      count+=n*batches;
      flights+=batches;
      cap=Math.min(cap*2,p.window);
    }
    const total=p.rtt+p.server+wire+waiting+recovery;
    return {total,rtt:p.rtt,server:p.server,wire,waiting,recovery,flights,count,bdp,
      goodput:bytes*0.008/total,retries:count*probability/(1-probability)};
  }

  let current, config, choices, workload, header;
  const el=id=>document.getElementById(id);
  const fmt=v=>Number(v.toFixed(4)).toLocaleString('en-US',{maximumFractionDigits:4});
  const ms=v=>v>0&&v<0.0001?'<0.0001 ms':fmt(v)+' ms';
  function node(parent,tag,text,cls){
    const n=document.createElement(tag);n.textContent=text;
    if(cls)n.className=cls;
    parent.append(n);return n;
  }
  function read(side){
    return Object.fromEntries(fields.map(([k])=>[k,el('sim-'+side+'-'+k).valueAsNumber]));
  }
  function write(side,values){
    for(const [k] of fields)el('sim-'+side+'-'+k).value=values[k];
  }
  function draw(){
    const output=el('simOutput'),note=el('simError');
    output.replaceChildren();note.textContent='';
    const bytes=el('simBytes').valueAsNumber;
    const a=read('a'),b=read('b');
    let x,y;
    try{x=estimate(bytes,a,header);y=estimate(bytes,b,header)}
    catch(e){note.textContent=e.message;return}
    const max=Math.max(x.total||0,y.total||0,Number.EPSILON);
    const delta=x.total-y.total;
    const headline=x.blocked||y.blocked?'Closed receive window prevents completion':
      Math.abs(delta)<1e-7?'Same modeled completion time':
      ms(Math.abs(delta))+(delta>0?' faster':' slower')+' ('+fmt(Math.abs(delta)*100/x.total)+'%)';
    node(output,'strong',headline,'simHeadline');
    const legend=node(output,'div','','simLegend');
    for(const [,label,color] of parts)node(legend,'span',label).style.borderLeftColor=color;
    const body=node(node(output,'table','','simResults'),'tbody','');
    for(const [label,r] of [['Baseline',x],['Scenario',y]]){
      const row=body.insertRow();
      node(row,'th',label);
      const track=node(row.insertCell(),'div','','simTrack');
      if(!r.blocked)for(const [key,title,color] of parts){
        const bar=node(track,'span','');
        bar.style.width=(100*r[key]/max)+'%';bar.style.backgroundColor=color;
        bar.title=title+' · '+ms(r[key]);
      }
      row.insertCell().textContent=r.blocked?'Blocked':ms(r.total);
    }
    const table=node(output,'table','','simNumbers');
    const title=table.createTHead().insertRow();
    for(const label of ['Model output','Baseline','Scenario'])node(title,'th',label);
    const rows=table.createTBody();
    for(const [k,label,unit] of [['goodput','End-to-end goodput',' Mbps'],['bdp','Bandwidth-delay product',' B'],
      ['count','Data segments',''],['flights','Flights',''],['retries','Expected retries',''],
      ...parts.map(([key,name])=>[key,name,' ms'])]){
      const row=rows.insertRow();node(row,'th',label);
      for(const r of [x,y])row.insertCell().textContent=r[k]==null?'—':unit===' ms'?ms(r[k]):fmt(r[k])+unit;
    }
    if(!x.blocked&&!y.blocked){
      const changes=fields.filter(([k])=>a[k]!==b[k]).map(([k,name])=>({
        name,delta:x.total-estimate(bytes,{...a,[k]:b[k]},header).total
      })).sort((u,v)=>Math.abs(v.delta)-Math.abs(u.delta));
      if(changes.length){
        node(output,'p','Change one setting at a time from baseline. These effects can overlap.','hint small');
        for(const change of changes){
          const row=node(output,'div','','simImpact');
          node(row,'span',change.name);
          node(row,'b',Math.abs(change.delta)<1e-7?'No change':
            ms(Math.abs(change.delta))+(change.delta>0?' saved':' added'));
        }
      }
    }
  }
  function seed(){
    workload=choices[Number(el('simWork').value)];
    const {direction,bytes,exchange}=workload;
    const {rtt,rate,side}=config;
    const peer=direction==='in'?'out':'in';
    const syn=current.packets.find(p=>p.syn&&p.direction===peer&&p.mss);
    const median=current.triage?.directions.find(d=>d.direction===direction)?.median_window;
    const server=exchange?(side==='server'?exchange.response_delay_ms:
      side==='client'&&rtt>0?Math.max(0,exchange.response_delay_ms-rtt):null):null;
    header=current.summary.client.includes(':')?60:40;
    const defaults={rate,rtt:rtt||40,mss:syn?.mss||1460,window:median==null?65536:Math.round(median),
      server:server==null?0:Number(server.toFixed(3)),loss:0,iw:10,ack:0};
    el('simBytes').value=bytes;write('a',defaults);write('b',defaults);
    el('simInspect').hidden=!exchange;
    const basis=exchange?'Inferred exchange #'+exchange.id+' · '+exchange.confidence+' confidence'+
      (exchange.right_censored?' · response may be incomplete':'')+' · observed span '+ms(exchange.duration_ms):
      workload.example?'No payload captured. Using a 1 MiB example.':
      'Observed stream span '+ms(current.summary.duration_ms)+' · all unique bytes in the selected direction modeled as one transfer.';
    el('simBasis').textContent=basis+' Starting payload '+fmt(bytes)+' B.';
    el('simAssumptions').textContent=[
      rtt?('RTT from '+(Number(el('rttOverride').value)>0?'override':current.rtt_source)):'40 ms example RTT',
      median==null?'64 KiB example window':'Median advertised peer window',
      syn?'Peer SYN MSS':'1,460 B example MSS',
      server==null?'No server delay assumed':'Server delay estimated from observed wait',
      'Link rate from model control','Loss defaults to zero','IW 10','No extra ACK delay'
    ].join(' · ')+'.';
    draw();
  }
  function init(){
    const grid=el('simInputs');
    for(const [k,label,min,max,whole] of fields){
      const row=grid.insertRow();node(row,'th',label);
      for(const side of ['a','b']){
        const input=node(row.insertCell(),'input','');
        input.type='number';input.min=min;input.max=max;input.step=whole?'1':'any';
        input.id='sim-'+side+'-'+k;input.required=true;
        input.setAttribute('aria-label',(side==='a'?'Baseline ':'Scenario ')+label);
        input.oninput=draw;
      }
    }
    el('simBytes').oninput=draw;
    el('simWork').onchange=seed;
    el('simReset').onclick=seed;
    el('simCopy').onclick=()=>{write('b',read('a'));draw()};
    for(const button of el('simPresets').querySelectorAll('button')){
      button.onclick=()=>{
        const values=read('a');
        const k=button.dataset.key;
        values[k]=k==='rate'?Math.min(1e6,values.rate*10):k==='rtt'?Math.max(.001,values.rtt/2):k==='loss'?1:0;
        write('b',values);draw();
      };
    }
    el('simInspect').onclick=()=>{
      const x=workload.exchange;
      if(!x)return;
      stop();setTime(x.start_ms);setSelection(null,x.start_ms,x.end_ms);
      el('rangeNote').textContent='Exchange #'+x.id+' · frames '+x.first_frame+' to '+x.last_frame;
      el('bounceCard').scrollIntoView({block:'start'});
    };
  }
  function load(data,rtt,rate,side){
    const card=el('simCard');card.hidden=!data;
    if(!data){current=null;return}
    if(current===data&&config.rtt===rtt&&config.rate===rate&&config.side===side)return;
    if(!el('simInputs').rows.length)init();
    const old=current===data?el('simWork').value:null;
    current=data;config={rtt,rate,side};
    choices=(data.triage?.directions||[]).filter(d=>d.unique_bytes>0).map(d=>({
      direction:d.direction,bytes:d.unique_bytes,label:d.direction==='in'?'Server → client':'Client → server'
    })).sort((a,b)=>b.bytes-a.bytes);
    for(const x of data.transactions?.exchanges||[])if(x.response_bytes>0)
      choices.push({direction:'in',bytes:x.response_bytes,exchange:x,label:'Exchange #'+x.id+' response'});
    if(!choices.length)choices.push({direction:'in',bytes:1048576,label:'Example transfer',example:true});
    el('simWork').replaceChildren(...choices.map((w,i)=>new Option(w.label+' · '+fmt(w.bytes)+' B',i)));
    el('simWork').value=old??'0';seed();
  }
  return {load,estimate};
})();
if(typeof module!=='undefined')module.exports=PacketTrainSim;
