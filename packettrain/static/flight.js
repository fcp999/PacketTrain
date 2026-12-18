// All times are relative to the first packet in this stream, in milliseconds.
const PacketFlight = (() => {
  const nextSeq = p => (p.seq + 1 + p.length) >>> 0;

  function handshake(packets) {
    let syn, reply;
    for (const p of packets) {
      if (p.rst || p.fin) return null;
      if (p.syn && !p.ack_flag && p.direction === 'out') {
        syn = p;
        reply = null;
      } else if (syn && p.syn && p.ack_flag && p.direction === 'in' && p.ack === nextSeq(syn)) {
        reply = p;
      } else if (reply && !p.syn && p.ack_flag && p.direction === 'out' &&
                 p.ack === nextSeq(reply) && p.seq === reply.ack) {
        // Each observed gap includes a round trip on just one side of the tap,
        // plus any time the endpoint took to respond.
        const server = reply.time_ms - syn.time_ms;
        const client = p.time_ms - reply.time_ms;
        if (server < 0 || client < 0 || server + client === 0) return null;
        return {server, client, ackFrame:p.frame};
      } else if (p.length) return null;
    }
    return null;
  }

  function model(packets, rtt, side, automatic) {
    const legs = handshake(packets);
    const budget = legs ? legs.server + legs.client : 0;
    const requested = rtt > 0 && Number.isFinite(rtt) ? rtt : budget;
    if (!requested || (!legs && side !== 'client' && side !== 'server')) return null;
    const travel = (legs ? Math.min(requested, budget) : requested) / 2;
    // Auto distributes flight time proportionally. An explicit endpoint
    // preference goes as close as the two observed turnaround bounds allow.
    let client = side === 'server' ? travel : 0;
    if (legs) {
      if (automatic) client = travel * (legs.client / budget);
      client = Math.max(travel - legs.server / 2, Math.min(client, legs.client / 2));
    }
    const server = travel - client;
    return {client, server, travel, fraction:client / travel, legs,
            limited:requested > 2 * travel};
  }

  // Both directions cross the same point at p.time_ms. The dot center is
  // the timestamp reference even for a long payload rectangle.
  function start(p, m) { return p.time_ms - (p.direction === 'out' ? m.client : m.server); }
  function end(p, m) { return p.time_ms + (p.direction === 'out' ? m.server : m.client); }
  function position(p, m, clock) {
    const delta = (clock - p.time_ms) / m.travel;
    return m.fraction + (p.direction === 'out' ? delta : -delta);
  }
  return {model, start, end, position};
})();
if(typeof module!=='undefined')module.exports=PacketFlight;
