"""Offline report boundary, selection and output checks."""
import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.skipif(not shutil.which("node"), reason="requires Node.js")
def test_offline_report():
    subprocess.run(["node", "-e", """
const assert=require('node:assert/strict');
const {build,context}=require('./packettrain/static/report');
const packets=Array.from({length:30},(_,i)=>({
  frame:i*2+1,seq:i,ack:i+1,ack_flag:true,length:50,time_ms:i,direction:'out',
  payload:'PRIVATE_PAYLOAD',tls_sni:'PRIVATE_NAME'
}));
const flow={
  packets,summary:{id:12,client:'192.0.2.1',server:'2001:db8::1',
    client_port:12345,server_port:443,packets:30},
  facts:{retransmissions:1},rtt_ms:null,
  integrity:{role_basis:'first sender',issues:[]},
  diagnosis:{findings:[{kind:'Example',evidence:'<img src=x>',frames:[1,3,1,null]}]},
  triage:{timing:{duration_ms:29,rows:[
    {label:'Client to server turn',start_ms:2,end_ms:26,duration_ms:24,share:82.76}]}},
  retransmissions:{recovery_count:1,recovery:[
    {original_frame:null,retry_frames:[15],attempts:1,ack_frame:null,elapsed_ms:null}]}
};
const html=build(flow,{notes:'<script>alert(1)</script>',file:'private.pcap'});
for(const value of ['192.0.2.1','2001:db8','private.pcap','PRIVATE_PAYLOAD','PRIVATE_NAME',
                     '<img','<script','Original #null','NaN'])
  assert.ok(!html.includes(value),value);
for(const value of ['&lt;script&gt;','Content-Security-Policy','frame.number in {1, 3}',
                     'frame.number == 15','intervening records omitted','Unavailable','Seq 2'])
  assert.ok(html.includes(value),value);
const disclosed=build(flow,{file:'<private>.pcap',identity:true});
assert.ok(disclosed.includes('&lt;private&gt;.pcap'));
assert.ok(disclosed.includes('[2001:db8::1]:443'));
const frames=s=>context(flow,s).positions.filter(r=>r.focus).map(r=>r.p.frame);
assert.deepEqual(frames({}),[5,53]);
assert.deepEqual(frames({from:3,to:25}),[7,51]);
assert.deepEqual(frames({frame:15,from:3,to:25}),[15]);
assert.equal(context(flow,{}).positions.length,8);
flow.triage.timing={duration_ms:null,rows:[],reason:'Timestamp reversal'};
assert.ok(build(flow).includes('Timestamp reversal'));
assert.deepEqual(frames({}),[1]);
"""], cwd=Path(__file__).resolve().parents[1], check=True, timeout=10)
