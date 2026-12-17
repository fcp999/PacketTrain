# PacketTrain technical audit — December 2026

## Executive result

The application is unusually careful about separating observations from fault
attribution, but two transport conclusions were materially wrong:

1. `tcp.window_size` from TShark is already scaled. PacketTrain called it raw
   and shifted it again. The decoder now requests `tcp.window_size_value`, so a
   raw 32,768 window with shift 7 is 4,194,304, not 536,870,912.
2. A duplicate sequence range seen quickly without duplicate ACKs was called
   reordering, while retransmissions in only one direction were called a capture
   artifact. Neither inference follows from those facts. The analyzer now keeps
   TShark's retransmission, fast-retransmission, spurious-retransmission,
   out-of-order, and sequence-gap evidence distinct and leaves unclassified
   duplicate sequence space ambiguous.

The fixes are covered by 172 passing tests and a deterministic 40-packet
fixture at `tests/fixtures/tcp_edge_cases.pcap`.

## Evidence standard

- **Observed:** field or byte present in this capture.
- **Derived:** deterministic calculation from observed fields.
- **Inference:** interpretation that depends on capture point or endpoint state.
- **Unknown:** the capture cannot support the conclusion.

PacketTrain should never promote a TShark `tcp.analysis.*` indication above an
observation. Those fields are dissector judgments based on packets available to
that TShark process, not proof of physical loss or endpoint intent.

## Review matrix

### Sequence, ACK, loss, and reordering

- Relative 32-bit sequence arithmetic and wraparound handling are present.
- Unique payload now uses exact interval-union accounting, including the new
  tail of a partially overlapping retransmission.
- Explicit spurious, fast-retransmission, out-of-order, and preceding-gap
  evidence is preserved instead of collapsed into `retrans=True`.
- A repeated range without dissector evidence is reported as
  `duplicate_sequence`; possible causes include retransmission, SPAN duplication,
  replay, or a capture artifact.
- A labelled retransmission whose original is absent is `capture_gap`; capture
  start, asymmetry, and loss at the observation point remain alternatives.
- Remaining gap: ACK/SACK recovery uses booleans, not a byte-range scoreboard.
  **Implemented since:** `packettrain/sack.py` decodes every SACK left/right
  edge, reports the distinct ranges the receiver claimed to hold, flags DSACK
  (block below the cumulative ACK, or TShark's D-SACK field), and reports
  reneging *candidates* when a previously reported range disappears while the
  cumulative ACK is still below it. Reneging stays a candidate because a
  receiver may legitimately drop SACK state under buffer pressure.
  Still open: whether a specific retransmission filled a specific reported hole.
- Remaining gap: RACK/TLP cannot be proven from a single capture. A probable TLP
  can be described only as a one-segment tail probe with timing consistent with
  RFC 8985; label it an inference.

### Duplicate ACK and SACK interpretation

- Duplicate ACK and SACK presence are visible and frame-linked.
- Do not count every repeated ACK number as a duplicate ACK: window updates,
  keepalives, reordering, and ACKs carrying new SACK information have different
  semantics. Continue relying on explicit decoder evidence until a local ACK
  classifier exists.
- `tcp.options.sack_re`, `sack.count`, and both D-SACK fields are now decoded and
  paired into blocks in sequence space.
- Never declare packet loss solely because a SACK block exposes a gap. The
  missing range may arrive out of order, be absent only from the capture, or be
  reneged later.

### Receiver window and scaling

- Each direction's SYN option determines its own shift; SYN/SYN-ACK window
  values remain unscaled.
- Absence of the option on an observed SYN means shift zero. Absence of the SYN
  means unknown, not zero.
- Zero-window episodes are coalesced until the same endpoint advertises a
  non-zero value and unresolved capture endings remain bounded observations.
- The corrected raw field is `tcp.window_size_value`; `tcp.window_size` must not
  be shifted again.
- Probes, probe ACKs and window updates are now taken from TShark's explicit
  `tcp.analysis.*` fields and reported alongside the derived episodes, so a
  probe is named rather than inferred from a sequence-number guess.
- Remaining gap: track the window right edge (`ACK + scaled window`) to
  distinguish a shrinking raw value from actual window retraction.
- Receive-window limitation is not congestion-window limitation. A full receive
  window can limit the sender, but the sender's cwnd is not visible on the wire.

### RTT

- Handshake-leg timing is useful for capture-side inference when one leg is
  orders of magnitude shorter, but server SYN processing and delayed final ACK
  can make intermediate captures ambiguous.
- `tcp.analysis.ack_rtt` is a decoder-matched sample; retransmitted data invokes
  Karn ambiguity and must not create a clean RTT sample.
- Report sample count, exclusions, median, tail, and capture timestamp precision.
- Current `rtt.py` rejects an ACK-RTT sample after a five-second inter-packet
  idle. That is conservative but not theoretically required: ACK RTT already
  refers to a matched segment, while the preceding capture packet may be
  unrelated. Future work should reject based on ambiguity of the matched segment,
  not adjacency to the previous frame.
- ACK compression can produce implausibly tight ACK trains and bursty delivery;
  packet-pair spacing is not path capacity without capture-point controls.

### Application response time and attribution

- Plain HTTP/1 can support request-end to first-response-byte and response-span
  measurements when framing is complete and request/response order is known.
- TLS exchange rows are directional ciphertext turns, not transactions.
  HTTP/2 multiplexing, TLS 1.3 handshake records, 0-RTT, tickets, alerts, and
  coalesced records can all violate one-request/one-response assumptions.
- At a client-side capture, subtracting one RTT from observed request-to-response
  wait is only a lower-bound service estimate. RTT is variable and request bytes
  may serialize over multiple flights.
- At a server-side capture, request-last-byte to response-first-byte is closer to
  server residence time but still includes kernel scheduling, proxying, and the
  location of the capture hook.
- A single midpoint capture cannot uniquely split client, server, forward-path,
  and reverse-path delay. Report bounds and required corroboration instead.

### Delayed ACK and Nagle

- A 40–500 ms pause plus small writes is not proof of delayed-ACK/Nagle
  interaction. `packettrain/delayed_ack.py` now flags only the full observable
  sequence: a sub-MSS write, a covering ACK 40–500 ms later, and another
  sub-MSS write within 10 ms of that ACK.
- Nagle is a sender policy and delayed ACK is a receiver policy; PCAP reveals
  their compatible symptom, not socket configuration. Application pacing,
  scheduler delay, ACK thinning, and capture timing remain alternatives.
- Confirm endpoint policy separately with `TCP_NODELAY`, delayed-ACK settings,
  outstanding unacknowledged bytes, and a change in policy that relieves the
  timing pattern.

### Asymmetry, missing packets, and capture artifacts

- A flow carrying data in one direction normally has retransmissions in that
  same direction. One-sided recovery is not an asymmetry test.
- Stronger evidence includes an entire missing ACK direction, impossible ACKs
  for unseen bytes, TShark preceding-gap indicators, capture-drop counters,
  SPAN deduplication signatures, and conflicting simultaneous observations.
- TSO/GSO can expose payload far above MSS on transmit-side captures; GRO/LRO
  can coalesce receive records. Bad checksums before NIC completion and large
  records are capture-location artifacts, not malformed wire packets.
- Surface capinfos drop counters, interface metadata, snaplen, timestamp
  resolution, and monotonicity before transport diagnosis.
- PacketTrain now reports per-direction packet counts and a factual
  `one_direction_only`/`missing_direction` visibility result. It explicitly
  leaves capture placement, asymmetric routing, filtering, capture loss, and an
  incomplete exchange as alternatives.

### TLS

- Visible ClientHello/ServerHello, SNI, offered ALPN, record direction, and
  handshake timing are useful observations.
- Offered ALPN is not negotiated ALPN. ECH can hide SNI. TLS 1.3 outer type 23
  can carry encrypted handshake or application content.
- Add optional TLS key-log support in an isolated analysis path. It would allow
  confirmed HTTP/2 stream IDs and transaction timing without pretending
  ciphertext sizes are application boundaries.
- Distinguish full handshake, resumption, HelloRetryRequest, 0-RTT, and capture
  beginning after the hello.

### HTTP object recovery and connection reuse

- The current HTTP/1 recovery path is binary-safe, sequence-aware, rejects
  conflicting overlap, enforces framing, and supports multiple ordered objects.
- It correctly fails closed on gaps and unsupported 206 reconstruction.
- The extraction result now carries a `summary` (exchange count, methods,
  statuses, and an explicit reason per skipped exchange), so a `HEAD` response, a
  truncated body, or a non-GET request is distinguishable from "not HTTP".
  Informational responses, upgrade/tunnel boundaries, pipelining ambiguity,
  trailers and multipart ranges remain unsupported.
- Connection reuse must be represented as many transactions on one TCP stream;
  endpoint tuple or stream ID is not an application transaction identifier.
- Memory risk remains approximately reassembled stream + decoded body + response
  buffers per concurrent request. Add a global export concurrency semaphore and
  stream large bodies to bounded temporary storage.

### Fingerprinting and NAT

- SYN option order, MSS, shift, timestamps, initial window, and TTL create a
  passive candidate signature, not an operating-system identification.
- Middleboxes, SYN proxies, MSS clamping, virtualization, and stack tuning alter
  signatures. Keep confidence low unless several independent fields agree.
- A private address, TTL, or port choice does not prove NAT. NAT requires
  cross-vantage tuple transformation, protocol payload evidence, or known
  topology. PacketTrain should say `NAT-compatible`, not `NAT detected`, from a
  single ordinary TCP capture.
- Cross-capture comparison now reports
  `address_or_port_translation_compatible` only when at least three unique
  transport signatures match, both directions match, and the selected stream
  tuples differ. The result always carries `proves_nat=false` and lists NAT,
  load balancing, and transparent proxying as alternatives.

### Performance and memory

- The Rust classic-PCAP Ethernet index limits full-capture scans and extracts a
  selected flow before TShark; this is the strongest scalability feature.
- PCAPNG and non-Ethernet captures still take the bounded TShark fallback.
- Retransmission interval accounting now uses a fast append path and binary
  search for disordered ranges; avoid a quadratic pairwise overlap scan.
- TShark field output is still materialized as Python text for selected flows.
  Keep `MAX_PACKETS`, subprocess timeout, and output-size controls explicit.
- Cache identity based on name, size, and mtime is fast but not content-strong.
  A same-size in-place rewrite preserving mtime could reuse stale data; add a
  sampled or full content hash where adversarial replacement matters.

## Differentiating capabilities worth building

1. Byte-range ACK/SACK scoreboard with DSACK, reneging, recovery epochs, and
   evidence-linked retransmission outcomes.
2. Capture-quality scorecard before diagnosis: asymmetry, slicing, offload,
   timestamp precision, drops, SPAN duplication, and checksum context.
3. Counterfactual latency bounds: observed wait, minimum network component,
   server-residence bound, and uncertainty interval instead of one point value.
4. Multi-vantage packet matching with clock-offset estimation and NAT/proxy
   transformation evidence.
5. RACK/TLP-compatible timing view showing send time, ACK time, reordering
   window, and tail probes without asserting hidden kernel state.
6. TLS key-log and HTTP/2 stream-aware analysis; QUIC Initial decryption and
   packet-number-space loss analysis.
7. BDP/window/capture-offload consistency checks that explain why apparent
   throughput ceilings disagree.

## Verification

```bash
python3 -m pytest -q
python3 tests/fixtures/build_tcp_edge_cases.py
capinfos tests/fixtures/tcp_edge_cases.pcap
tshark -n -r tests/fixtures/tcp_edge_cases.pcap \
  -Y 'tcp.analysis.flags || tcp.window_size_value == 0'
```

Expected: 172 tests pass when the release indexer is built (162 otherwise); two
fixture builds have identical SHA-256
`d09d3409065cd0c05da28085eb9e3c63ed3daf92f2c9a993831a51ca656eb964`;
capinfos reports 40 packets in strict timestamp order; TShark exposes spurious,
fast-retransmission, SACK/duplicate-ACK, sequence-gap/out-of-order, and zero-window
evidence on the planned streams. Wireshark's expert view intentionally reports
three warnings because they are the test story: one preceding-segment gap, one
out-of-order segment, and one zero-window advertisement. It reports no checksum
failure.

Rust indexer verification (2026-12-05): `cargo test --locked` passes 6/6 unit
tests; `cargo build --release --locked` succeeds with Rust 1.97.1 from Rocky
Linux 9.8. Indexing the fixture yields 40 TCP packets, 6 flows and 40 refs in
2 ms. Each extracted flow's `seq/ack/len` triples match the corresponding source
frames exactly. `tests/test_indexer_integration.py` (5 tests) locks the manifest,
topology aggregation, zero-window count, activity rows and exact extraction.

### Flow-generation limitation found and narrowed

The indexer originally opened a new flow generation only for a SYN that arrived
after a teardown it had itself detected. A tuple reused mid-capture without a
captured SYN, FIN or RST was therefore summed into the previous flow. The fix
opens a new generation when a lone SYN arrives after any non-SYN traffic has
already been seen on that tuple, or after a captured two-sided FIN/RST teardown.

Probing also exposed that `handshake_seen` was initialised to true, so a SYN in
a later generation could never be recognised as a reopen. It now records only a
SYN actually captured in that generation, and the teardown test uses a two-sided
FIN because a lone FIN is correctly a half-close and does not close the flow.

Two tempting alternatives were tested and rejected because they broke healthy
flows: splitting on a repeated sequence range also splits ordinary
retransmissions, and splitting on ACK regression produced false positives from
sequence-space baselines taken across directions. Both now have regression
tests (`retransmission_within_a_session_does_not_split_the_flow`,
`handshake_then_sequence_continues_in_one_flow`).

Remaining limitation: a tuple reused with no captured SYN remains one generation,
because sequence numbers alone cannot distinguish a reopen from a
retransmission. `synless_reuse_after_teardown_is_not_split` pins that behaviour
deliberately rather than guessing. Such captures are reported with no
SYN-separated reopen, which is honest but less precise than a capture that
includes the handshake.

### PCAPNG indexing

PCAPNG is a block format: section header blocks set byte order, interface
description blocks carry link type, snaplen and timestamp resolution, and
enhanced/simple packet blocks carry frames. The indexer parses SHB, IDB,
EPB, obsolete Packet Block and SPB records, stores per-interface timestamp
parameters in the index, and synthesises a classic nanosecond PCAP when
extracting a flow. Malformed or truncated blocks fail the index instead of
being skipped. Non-Ethernet interfaces are skipped because `parse_tcp`
requires Ethernet framing; those captures still use the TShark fallback.
