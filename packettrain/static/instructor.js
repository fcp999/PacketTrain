// Questions follow packet order even when the RTT model reorders departures.
function lessonQuestions(packets, type, notes) {
  const result=[];
  let sender;
  packets.forEach((p,i)=>{
    const turn=p.length>0 && sender!=null && sender!==p.direction;
    if(p.length>0)sender=p.direction;
    const zero=p.window_present && p.window===0 && p.ack_flag && !p.syn && !p.rst;
    const control=p.syn||p.fin||p.rst;
    const ack=p.dup_ack||p.sack;
    if(type==='all'||(type==='saved'&&notes.has(p.frame))||
      (type==='events'&&(control||p.retrans||ack||zero))||
      (type==='retry'&&p.retrans)||(type==='ack'&&ack)||
      (type==='zero'&&zero)||(type==='control'&&control)||(type==='turn'&&turn))
      result.push(i);
  });
  return result;
}

function lessonNotes(doc, key, frames) {
  if(doc?.key!==key||!Array.isArray(doc.notes)||doc.notes.length>frames.size)
    throw Error('Choose bookmarks from this capture and stream.');
  const result=new Map();
  for(const entry of doc.notes){
    if(!Array.isArray(entry)||entry.length!==2||!frames.has(entry[0])||
       typeof entry[1]!=='string'||entry[1].length>160)
      throw Error('Invalid bookmark or missing frame.');
    result.set(...entry);
  }
  return result;
}

if(typeof module!=='undefined')module.exports={lessonQuestions,lessonNotes};
if(typeof document!=='undefined')window.lessonPlayer=(()=>{
  const ui=name=>document.getElementById('lesson'+name);
  let masked=[],minimumSpeed=0;
  let packets=[],frames,key,notes,questions=[],pos=0,target=null;
  const message=text=>ui('Msg').textContent=text;
  const current=()=>packets[questions[pos]];
  const sender=p=>p.direction==='out'?'Client':'Server';
  const info=p=>[p.frame,p.time_ms.toFixed(3),sender(p),flags(p),p.seq,p.ack_flag?p.ack:'–',p.length,p.window_present?p.window:'–'];
  function load(data){
    cancel();
    packets=data?.packets||[];
    ui('').hidden=!packets.length;
    if(!packets.length){ui('').open=false;return}
    // Build indexes only on demand, including when changing streams mid-lesson.
    if(ui('').open)begin();
  }
  function begin(){
    frames=new Map(packets.map((p,i)=>[p.frame,i]));
    key=JSON.stringify(['packettrain-lesson-v1',$('file').value,flow.summary.id,
      packets.length,packets[0].frame,packets[0].seq,packets.at(-1).frame,packets.at(-1).seq]);
    notes=new Map();
    message('Bookmarks stay in this browser. Export JSON to reuse them with the same capture.');
    try{
      const saved=localStorage.getItem(key);
      if(saved)notes=lessonNotes(JSON.parse(saved),key,frames);
    }catch{message('Could not read local bookmarks. Import a lesson or export your work before closing.')}
    reset();
  }
  function reset(frame){
    questions=lessonQuestions(packets,ui('Type').value,notes);
    pos=Math.max(0,questions.indexOf(frames.get(frame)));
    show(false);
  }
  function context(reveal){
    const i=questions[pos];
    return packets.slice(Math.max(0,i-6),i+Number(reveal));
  }
  function show(reveal){
    stop();
    const p=current();
    ui('Rows').replaceChildren();
    ui('Answer').hidden=!reveal||!p;
    ui('Prev').disabled=pos===0;
    ui('Next').disabled=pos+1>=questions.length;
    ui('Reveal').disabled=!p||reveal;
    ui('Play').disabled=!p||!events.length||questions[pos]===0;
    ui('Mark').disabled=!frames.has(selection.frame);
    ui('Export').disabled=!notes.size;
    ui('Export').textContent='Export bookmarks ('+notes.size+')';
    if(!p){
      ui('Prompt').textContent='No matches. Try Every packet or choose another event.';
      return;
    }
    const rows=context(reveal);
    for(const packet of rows){
      const row=ui('Rows').insertRow();
      if(packet===p)row.className='answer';
      for(const value of info(packet))row.insertCell().textContent=value;
    }
    const title='Question '+(pos+1)+' of '+questions.length+' · ';
    ui('Prompt').textContent=title+(reveal?
      sender(p)+' sent frame '+p.frame+' · '+flags(p)+(p.window_present&&p.window===0?' · Window 0':''):
      'Predict the next captured packet. Which side sends it? What flags, Seq and ACK do you expect?');
    if(!reveal)return;
    ui('Filter').value='tcp.stream == '+flow.summary.id+' && frame.number >= '+rows[0].frame+' && frame.number <= '+p.frame;
    ui('Note').value=notes.get(p.frame)||'';
    ui('Delete').disabled=!notes.has(p.frame);
    setSelection(p.frame,null,null);
    ui('Mark').disabled=false;
    if(events.length)setTime(events[questions[pos]].start);
  }
  function cancel(){
    target=null;
    minimumSpeed=0;
    for(const node of masked)node.style.removeProperty('visibility');
    masked=[];
    document.body.classList.remove('lessonPlaying');
    ui('Play').textContent='Play to question';
  }
  function pauseAt(next){
    if(target===null||next<target)return false;
    const end=target;
    stop();
    setTime(Math.max(timeStart,end-.001));
    message('Paused before the next packet.');
    ui('').scrollIntoView({block:'nearest'});
    return true;
  }
  function play(){
    if(target!==null){stop();return}
    if(!events.length)return;
    show(false);
    clearSelection();
    ui("Mark").disabled=true;
    const i=questions[pos];
    target=events[i].start;
    // Don't display later capture records that depart earlier in the model.
    let start=target;
    for(let j=Math.max(i-6,0);j<i;j++)start=Math.min(start,events[j].start);
    if(start>=target){
      message('No earlier departures in this context. The question is ready.');
      cancel();return;
    }
    // RTT/2 can place a later frame on screen before this question.
    for(let j=i+1;j<events.length;j++){
      const e=events[j];
      if(e.start<target && e.start+travel>=start){
        masked.push(e.dot);
        if(e.label)masked.push(e.label);
      }
    }
    for(const node of masked)node.style.visibility='hidden';
    minimumSpeed=(target-start)*CLOCK_SCALE/8000;
    message('Replaying up to six preceding frames. Long intervals are accelerated.');
    document.body.classList.add('lessonPlaying');
    ui('Play').textContent='Pause';
    setTime(start);
    $('play').click();
  }
  function json(){return JSON.stringify({key,notes:[...notes]})}
  function persist(){
    try{localStorage.setItem(key,json());message('Saved '+notes.size+' bookmarks in this browser.')}
    catch{message('Browser storage unavailable. Export bookmarks before closing.')}
  }
  function download(contents,type,ext){
    const link=document.createElement('a');
    link.href=URL.createObjectURL(new Blob([contents],{type}));
    link.download='stream-'+flow.summary.id+(ext==='svg'?'-frame-'+current().frame:'-lesson')+'.'+ext;
    link.click();
    setTimeout(()=>URL.revokeObjectURL(link.href),10000);
  }
  function chart(){
    const rows=context(true);
    const ns='http://www.w3.org/2000/svg';
    const root=document.createElementNS(ns,'svg');
    const height=148+rows.length*65;
    root.setAttribute('viewBox','0 0 1100 '+height);
    root.setAttribute('width',1100);root.setAttribute('height',height);
    function add(tag,attrs,text){
      const el=document.createElementNS(ns,tag);
      for(const [k,v] of Object.entries(attrs))el.setAttribute(k,v);
      if(text!=null)el.textContent=text;
      root.append(el);
    }
    const label=(x,y,text,fill='#e3f3ff')=>add('text',{x,y,fill,'font-family':'monospace','font-size':18},text);
    add('rect',{width:1100,height,fill:'#091822'});
    label(40,32,'Client');label(985,32,'Server');label(415,32,'TCP stream '+flow.summary.id+' · Capture order');
    for(const x of [75,1020])add('line',{x1:x,x2:x,y1:45,y2:height-100,stroke:'#69879a'});
    rows.forEach((p,i)=>{
      const y=55+65*i, color=p===current()?'#ffcd78':'#83e4ce';
      const [x1,x2]=p.direction==='out'?[75,1020]:[1020,75];
      const back=x2+Math.sign(x1-x2)*17;
      add('line',{x1,x2,y1:y+18,y2:y+40,stroke:color,'stroke-width':3});
      add('polygon',{points:x2+','+(y+40)+' '+back+','+(y+32)+' '+back+','+(y+48),fill:color});
      const [f,t,,fl,seq,ack,len,win]=info(p);
      label(88,y+14,'#'+f+'  '+t+'ms  '+fl+'  Seq '+seq+'  Ack '+ack+'  Len '+len+'  Win '+win,color);
    });
    const note=Array.from(ui('Note').value);
    for(let i=0;i<2;i++)label(40,height-55+i*26,note.slice(80*i,80*i+80).join(''),'#ffcd78');
    download(new XMLSerializer().serializeToString(root),'image/svg+xml','svg');
  }
  ui('').ontoggle=()=>{if(ui('').open&&packets.length)begin();else stop()};
  ui('End').onclick=()=>ui('').open=false;
  ui('Type').onchange=()=>reset();
  ui('Next').onclick=()=>{pos++;show(false)};
  ui('Prev').onclick=()=>{pos--;show(false)};
  ui('Play').onclick=play;
  ui('Reveal').onclick=()=>show(true);
  ui('Save').onclick=()=>{notes.set(current().frame,ui('Note').value);persist();show(true)};
  ui('Delete').onclick=()=>{notes.delete(current().frame);persist();if(ui('Type').value==='saved')reset();else show(true)};
  ui('Mark').onclick=()=>{
    const frame=selection.frame;
    if(!frames.has(frame))return;
    if(!notes.has(frame))notes.set(frame,'');
    persist();ui('Type').value='saved';reset(frame);show(true);
  };
  ui('Copy').onclick=async()=>{
    try{await navigator.clipboard.writeText(ui('Filter').value);message('Filter copied.')}
    catch{ui('Filter').select();message('Press Ctrl+C or Cmd+C to copy the selected filter.')}
  };
  ui('Svg').onclick=chart;
  ui('Export').onclick=()=>download(json(),'application/json','json');
  ui('Import').onchange=async()=>{
    const file=ui('Import').files[0],expected=key;
    ui('Import').value='';
    if(!file)return;
    try{
      if(file.size>8*1024*1024)throw Error('Lesson exceeds 8 MiB.');
      const doc=JSON.parse(await file.text());
      if(key!==expected||!ui('').open)return;
      const incoming=lessonNotes(doc,key,frames);
      for(const [frame,note] of incoming)if(!notes.has(frame))notes.set(frame,note);
      persist();ui('Type').value='saved';reset();
    }catch(e){message('Import failed. '+e.message)}
  };
  load(flow);
  return {load,cancel,pauseAt,get minimumSpeed(){return minimumSpeed}};
})();
