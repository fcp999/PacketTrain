"""Check event selection and portable lessons without a live capture."""
from pathlib import Path
import shutil
import subprocess

import pytest


@pytest.mark.skipif(not shutil.which("node"), reason="requires Node.js")
def test_instructor():
    subprocess.run(["node", "-e", """
const {lessonQuestions,lessonNotes}=require('./packettrain/static/instructor.js');
const assert=require('node:assert/strict');
const packets=[
  {frame:10,syn:true,window_present:true,window:0,ack_flag:true},
  {frame:11,direction:'out',length:42},
  {frame:13,direction:'in',length:0,dup_ack:true,sack:true},
  {frame:15,direction:'out',length:42,retrans:true},
  {frame:16,direction:'in',length:12},
  {frame:18,window:0,ack_flag:true,window_present:false},
  {frame:19,window:0,ack_flag:true,window_present:true},
  {frame:20,rst:true,window:0,ack_flag:true,window_present:true}
];
const frames=new Set(packets.map(p=>p.frame));
const doc={key:'capture',notes:[[15,'Check sequence'],[10,'Start']]};
const notes=lessonNotes(doc,'capture',frames);
const check=(type,result)=>assert.deepEqual(lessonQuestions(packets,type,notes),result);
check('events',[0,2,3,6,7]);
check('turn',[4]);
check('control',[0,7]);
check('retry',[3]);
check('zero',[6]);
check('ack',[2]);
check('saved',[0,3]);
assert.throws(()=>lessonNotes(doc,'other',frames));
for(const bad of [[12,'missing'],[10,{}],[10,'x'.repeat(161)]])
  assert.throws(()=>lessonNotes({...doc,notes:[bad]},'capture',frames));
"""], cwd=Path(__file__).resolve().parents[1], check=True, timeout=10)
