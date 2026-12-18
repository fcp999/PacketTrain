"""Exercise the same estimator loaded by the browser."""
import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.skipif(not shutil.which("node"), reason="requires Node.js")
def test_flight_model():
    subprocess.run(["node", "-e", """
const assert = require('node:assert/strict');
const {estimate} = require('./packettrain/static/simulator.js');
const p = {rtt:20, rate:100, window:65536, mss:1460, loss:0, server:0, iw:10, ack:0};
const run = (bytes, changes={}) => estimate(bytes, {...p,...changes});
assert.equal(run(1460).total, 20.12);
assert.equal(estimate(1460,p,60).total, 20+1520/12500);
assert.equal(run(14600).flights, 1);
assert.equal(run(14601).flights, 2);
assert.ok(Math.abs(run(14601,{ack:40}).waiting-run(14601).waiting-40)<1e-9);
assert.equal(run(2000,{window:0}).blocked,true);
const base=run(1048576);
assert.equal(base.bdp,250000);
assert.ok(Math.abs(run(1048576,{server:2000}).total-base.total-2000)<1e-9);
assert.ok(run(1048576,{loss:1}).total>base.total);
assert.ok(run(1048576,{mss:500}).count>base.count);
assert.ok(run(1048576,{window:500000}).waiting<base.waiting);
assert.ok(Number.isFinite(run(1e12,{window:1,loss:99}).total));
for (const bad of [{rate:0},{window:-1},{loss:100},{mss:1.5},{ack:NaN}])
    assert.throws(()=>run(1,bad));
assert.throws(()=>run(0));
"""], cwd=Path(__file__).resolve().parents[1], check=True, timeout=10)
