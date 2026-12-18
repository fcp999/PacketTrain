"""Test the browser's actual flight model with both endpoint orientations."""
import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.skipif(not shutil.which("node"), reason="requires Node.js")
def test_capture_clock():
    subprocess.run(["node", "-e", """
const assert=require('node:assert/strict');
const {model,start,end,position}=require('./packettrain/static/flight');
const close=(a,b)=>assert.ok(Math.abs(a-b)<1e-8,a+' != '+b);
const trace=(a,b)=>[
  {frame:1,direction:'out',time_ms:0,syn:true,seq:0xffffffff,length:0},
  {frame:2,direction:'in',time_ms:a,syn:true,ack_flag:true,seq:500,ack:0,length:0},
  {frame:3,direction:'out',time_ms:a+b,ack_flag:true,seq:0,ack:501,length:20},
  {frame:4,direction:'in',time_ms:a+b+100,ack_flag:true,seq:501,ack:20,length:0}
];
for(const [a,b] of [[1,20],[20,1],[10,10],[0,5],[5,0],[.001,.002]]){
  const packets=trace(a,b);
  for(const side of ['client','server','unknown']){
    for(const rtt of [null,1,20,50]){
      const m=model(packets,rtt,side,side==='unknown');
      assert.equal(m.legs.ackFrame,3);
      close(m.travel,Math.min(rtt||a+b,a+b)/2);
      assert.ok(end(packets[0],m)<=start(packets[1],m)+1e-9);
      assert.ok(end(packets[1],m)<=start(packets[2],m)+1e-9);
      for(const p of packets){
        close(position(p,m,p.time_ms),m.fraction);
        close(position(p,m,start(p,m)),p.direction==='out'?0:1);
        close(position(p,m,end(p,m)),p.direction==='out'?1:0);
        const fraction=p.direction==='out'?m.fraction:1-m.fraction;
        close(start(p,m)+fraction*m.travel,p.time_ms);
      }
    }
  }
}
const p=trace(20,1);
close(model(p,20,'server',true).fraction,1/21);
p[2].ack=502;
assert.equal(model(p,20,'unknown',true),null);
assert.equal(model(p,20,'client',false).fraction,0);
assert.equal(model(p,20,'server',false).fraction,1);
assert.equal(model(p,null,'client',true),null);
assert.equal(model(trace(0,0),null,'unknown',true),null);
"""], cwd=Path(__file__).resolve().parents[1], check=True, timeout=10)
