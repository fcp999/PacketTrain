# Advanced TCP, HTTP/2, and QUIC troubleshooting

This guide is written for packet analysts. It distinguishes protocol state that
is visible on the wire from endpoint state that a PCAP cannot reveal.

## 1. Start with capture validity

Before interpreting transport behavior, record:

1. Capture point and direction coverage.
2. Interface type, snaplen, capture drops, timestamp source/resolution, and
   whether files were merged.
3. Host/NIC offloads at that point: checksum, TSO/GSO, GRO/LRO, RSC, and RSS.
4. Whether a SYN handshake and both directions are present.
5. Evidence of SPAN duplication, asymmetric routing, sequence gaps, and packets
   acknowledged despite being absent from the file.

Large pre-NIC transmit records and coalesced receive records are not the wire
segmentation. Linux documents TSO/GSO and GRO as deliberate aggregation and
segmentation mechanisms. A checksum captured before hardware completion can
look invalid even when the emitted packet is correct.

## 2. Congestion control: CUBIC versus BBR

### CUBIC

RFC 9438 defines a loss-based congestion controller whose window grows using a
cubic function around the previous maximum. Its visible pattern can include
growth after recovery, a multiplicative decrease after congestion, and renewed
probing. A PCAP can estimate bytes in flight only when both data and cumulative
ACK/SACK evidence are sufficiently complete. It cannot directly read `cwnd`,
`ssthresh`, pacing rate, or application-limited state.

### BBR

BBR models bottleneck bandwidth and minimum RTT and uses pacing plus an inflight
target. It does not require loss as its primary congestion signal. Bursty or
smooth pacing, periodic RTT probing, and an operating point near estimated BDP
may be compatible with BBR, but are not a passive fingerprint. Application
behavior, qdisc, NIC offload, ACK aggregation, and other paced controllers can
look similar.

### Comparison discipline

- Do not infer the algorithm from an OS fingerprint; stacks can select another
  controller per namespace, route, or socket.
- Confirm on Linux with endpoint telemetry such as `ss -ti`, qdisc state, and
  congestion-control sysctls. Confirm on Windows with `Get-NetTCPSetting` and
  relevant ETW/provider data.
- Compare delivered rate, RTT/min-RTT, loss/recovery, ECN marks, application-
  limited intervals, and queue delay. Throughput alone does not identify the
  controller.

## 3. RACK and Tail Loss Probe

RFC 8985 uses per-segment transmit time and SACK/ACK feedback. RACK makes
time-based loss inferences; TLP sends a probe near the tail to obtain feedback
without waiting for a full retransmission timeout.

Packet evidence compatible with TLP is a one-segment probe after an otherwise
unacknowledged tail, followed by ACK/SACK feedback. The probe may retransmit old
data or send new data. Call it `TLP-compatible`; endpoint instrumentation is
needed to prove the recovery path. Three duplicate ACKs are no longer a
necessary precursor for modern recovery.

## 4. Pacing and Appropriate Byte Counting

- Pacing spreads transmissions over time to reduce bursts. Capture timestamp
  spacing is contaminated by capture batching, offload, scheduling, and mirror
  transport. Validate pacing near the sender and compare against NIC/qdisc data.
- RFC 3465 Appropriate Byte Counting increases `cwnd` based on newly
  acknowledged bytes rather than ACK count. Delayed ACKs therefore need not
  halve growth. ACK division attacks and ACK compression complicate naive
  packet-count reasoning.
- Never estimate cwnd solely from one burst. Report observed outstanding bytes
  and the capture assumptions that make it a lower or upper bound.

## 5. SACK, DSACK, reneging, and spurious retransmission

RFC 2018 defines SACK blocks; RFC 6675 describes conservative SACK-based loss
recovery. Build a scoreboard from cumulative ACK plus every left/right edge.

- A hole is not proven loss until recovery evidence or endpoint state supports
  that conclusion; the segment may be reordered or absent only from the PCAP.
- DSACK evidence can show duplicate sequence space reached the receiver and is
  useful when diagnosing spurious recovery.
- A receiver may renege on SACK information. The sender cannot discard all
  recovery state merely because a range was once SACKed. An analyzer should
  flag a later cumulative-ACK/SACK pattern inconsistent with the earlier
  scoreboard rather than invent impossible delivery.
- Wireshark's spurious-retransmission indication is valuable evidence, not proof
  of the sender's algorithm or root cause.

## 6. ACK compression and ACK thinning

ACK compression turns ACKs that were spaced on the return path into a tight
train. The sender can emit a data burst even when the forward path did not
increase capacity. Look for:

- uneven ACK inter-arrival with cumulative ACK advancing in large rapid steps;
- data bursts immediately after compressed ACK trains;
- different behavior at captures before and after the suspect queue/middlebox;
- stable end-to-end delivery rate despite burstier sender-side timing.

ACK thinning, filtering, wireless aggregation, and delayed ACK policy can
produce related symptoms. One vantage point rarely separates them.

## 7. TCP timestamps

RFC 7323 defines the Timestamp and Window Scale options. Timestamps support RTT
measurement and PAWS protection against wrapped sequences.

- TSval is an endpoint clock-like counter, not capture time and not generally a
  wall clock.
- TSecr echoes eligible peer timestamps; it can support sender-side RTT analysis
  when option semantics and retransmission ambiguity are respected.
- Timestamp frequency and monotonicity can contribute to a passive signature,
  but virtualization, suspend, proxies, and stack changes weaken attribution.
- Do not derive host uptime unless implementation, clock rate, reset behavior,
  and path are independently known.

## 8. Receive-window autotuning

Window Scale is negotiated only in SYNs. Each side chooses the scale applied to
its own later advertised receive-window values; the SYN window itself is never
scaled. If the SYN is absent, the scale is unknown.

Linux exposes receive-buffer/autotuning controls in its networking sysctls;
Windows documents Receive Window Autotuning and `Get-NetTCPSetting`. In a PCAP:

- calculate raw window, negotiated shift, scaled window, and right edge;
- distinguish zero-window stalls, window updates, and actual right-edge
  retraction;
- compare the scaled receive window with estimated BDP and outstanding bytes;
- do not call the receiver window `cwnd`.

A small advertised window can cap throughput at approximately window / RTT, but
only if the sender has data, congestion control and application limits are not
lower, and the capture sees the relevant ACK stream.

## 9. Linux and Windows endpoint corroboration

### Linux

Collect close in time to the PCAP:

```bash
ss -tin
sysctl net.ipv4.tcp_congestion_control net.ipv4.tcp_available_congestion_control
sysctl net.ipv4.tcp_rmem net.ipv4.tcp_wmem
tc -s qdisc show
ethtool -k INTERFACE
nstat -az
```

Use `/proc/net/netstat`, tracepoints, `tcp_info`, and eBPF where per-connection
state is needed. Kernel version matters: defaults and recovery behavior evolve.

### Windows

Collect `Get-NetTCPSetting`, `Get-NetAdapter*` offload/RSS/RSC state, performance
counters, and an ETW/netsh trace when endpoint state matters. Microsoft Learn's
TCP/IP performance guidance documents receive-window autotuning, RSS, offload,
and diagnostic commands. A Windows SYN signature alone does not establish the
active congestion provider or autotuning policy.

## 10. Segmentation, reassembly, and misleading captures

- TCP is a byte stream. Application messages can split across segments or share
  one segment; PSH is not a universal message delimiter.
- Reassembly must use 32-bit modular sequence arithmetic, account for SYN/FIN
  sequence consumption, deduplicate overlap, and fail closed on conflicting
  bytes or unseen holes.
- Host-side TSO/GSO can show one huge TCP record that the NIC later segments.
  GRO/LRO/RSC can show one aggregated receive record. Do not count it as one wire
  packet or use its apparent serialization time.
- Overlap policy can differ across endpoints and security devices. Ambiguous,
  conflicting overlap should remain an error, not be silently first- or
  last-wins for file recovery.

## 11. ECN and Accurate ECN

Classic ECN is specified by RFC 3168. It uses IP ECT/CE marking and TCP ECE/CWR
feedback. RFC 9768 (2026) defines more accurate AccECN feedback in TCP so the
sender can learn more than one congestion signal per RTT.

Analysis requirements:

- preserve IP ECN codepoints and TCP negotiation/feedback flags;
- distinguish negotiation, CE marks, ECE echo, CWR response, and AccECN
  counters/options;
- account for capture loss and offload before declaring counter inconsistency;
- report congestion marking separately from packet loss;
- do not assume L4S solely from ECT(1); validate negotiated behavior and path
  context. RFCs 9330–9332 describe the L4S architecture/protocol/AQM framework.

## 12. HTTP/2 multiplexing

RFC 9113 multiplexes independent streams as frames on one TCP connection.
Consequences:

- TCP direction turns do not equal request/response transactions.
- One lost TCP segment can delay bytes for every HTTP/2 stream behind that gap
  at the receiver even though streams are logically independent.
- With TLS keys, correlate HEADERS/DATA frames by stream ID, HPACK state, END_STREAM,
  priorities, resets, and connection/stream flow-control windows.
- Without keys, report connection-level ciphertext timing and concurrency-compatible
  patterns only. Offered `h2` ALPN is not proof it was selected.

## 13. QUIC and HTTP/3

RFC 9000 defines QUIC transport; RFC 9001 maps TLS; RFC 9002 defines loss
detection and congestion control; RFC 9114 defines HTTP/3.

- QUIC has packet-number spaces, ACK ranges, connection IDs, stream offsets,
  path migration, and encrypted transport metadata. TCP sequence heuristics do
  not transfer directly.
- Initial packets can usually be decrypted from public handshake material;
  Handshake and 1-RTT analysis needs secrets/key logs.
- Loss is inferred from ACK ranges and time/packet thresholds. Packet number
  gaps alone do not prove loss because not every packet number must be observed
  at the capture point.
- HTTP/3 avoids TCP connection-level head-of-line blocking across streams, but
  QUIC stream, flow-control, congestion, QPACK, application, and path delays
  remain.
- Connection migration and NAT rebinding mean a five-tuple is not the connection
  identity; use connection IDs with privacy-aware handling.

## 14. Measuring latency in encrypted traffic

Use a hierarchy of claims:

1. **Exact application timing:** decrypted protocol frames or endpoint spans.
2. **Protocol phase timing:** visible handshake packets and confirmed record/frame
   types.
3. **Directional flight timing:** ciphertext bytes grouped by direction and idle
   threshold, explicitly not called transactions.
4. **Traffic-shape hypothesis:** size/cadence patterns with low confidence.

For one apparent encrypted exchange, retain:

- request-flight first/last captured time;
- response-flight first/last captured time;
- capture location and timestamp error;
- RTT distribution near the event;
- retransmission, SACK, zero-window, and offload overlap;
- multiplexing/resumption/0-RTT uncertainty;
- right-censoring when capture ends before the next turn.

At a client capture, observed request-end to response-start contains path out,
server/proxy residence, and path back. Subtracting one RTT gives a rough lower
bound only under strong symmetry and contemporaneous-RTT assumptions. At a
server capture it is closer to server-side residence but still includes capture
hook placement and local stack scheduling.

## 15. Practical lab sequence

1. Generate the deterministic PacketTrain edge-case fixture twice and compare
   SHA-256.
2. Validate checksums, strict timestamp order, handshakes, and expected TShark
   analysis flags.
3. Record PacketTrain JSON for each stream and compare observed fields against
   the fixture story, not merely against TShark's labels.
4. Add controlled delay, reordering, loss, and rate with `tc netem` between two
   namespaces while capturing at sender, midpoint, and receiver.
5. Repeat with TSO/GSO/GRO enabled and disabled to learn the capture artifacts.
6. Repeat HTTP/1, HTTP/2, and QUIC with key logs; compare exact transactions with
   ciphertext-only inference.
7. Save kernel/socket telemetry next to each PCAP so hidden endpoint state is
   known ground truth.

## Primary sources

- [RFC 9293 — Transmission Control Protocol](https://www.rfc-editor.org/rfc/rfc9293.html)
- [RFC 5681 — TCP Congestion Control](https://www.rfc-editor.org/rfc/rfc5681.html)
- [RFC 9438 — CUBIC](https://www.rfc-editor.org/rfc/rfc9438.html)
- [RFC 8985 — RACK-TLP](https://www.rfc-editor.org/rfc/rfc8985.html)
- [RFC 3465 — Appropriate Byte Counting](https://www.rfc-editor.org/rfc/rfc3465.html)
- [RFC 2018 — TCP Selective Acknowledgment](https://www.rfc-editor.org/rfc/rfc2018.html)
- [RFC 6675 — SACK loss recovery](https://www.rfc-editor.org/rfc/rfc6675.html)
- [RFC 7323 — Window Scale and Timestamps](https://www.rfc-editor.org/rfc/rfc7323.html)
- [RFC 3168 — ECN](https://www.rfc-editor.org/rfc/rfc3168.html)
- [RFC 9768 — Accurate ECN feedback in TCP](https://www.rfc-editor.org/rfc/rfc9768.html)
- [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html)
- [RFC 9000, QUIC transport](https://www.rfc-editor.org/rfc/rfc9000.html),
  [RFC 9001, QUIC TLS](https://www.rfc-editor.org/rfc/rfc9001.html), and
  [RFC 9002, QUIC loss detection](https://www.rfc-editor.org/rfc/rfc9002.html)
- [RFC 9114 — HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html)
- [Linux segmentation-offload documentation](https://docs.kernel.org/networking/segmentation-offloads.html)
- [Linux networking sysctls](https://docs.kernel.org/networking/ip-sysctl.html)
- [Linux TCP BBR implementation](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/tcp_bbr.c)
- [Microsoft TCP/IP performance overview](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/overview-of-tcpip-performance)
