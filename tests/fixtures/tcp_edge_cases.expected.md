# TCP edge-case fixture expectations

`build_tcp_edge_cases.py` creates six connections in strict timestamp order:

1. `tcp.srcport == 41001`: data is acknowledged before the same sequence range
   is repeated. TShark should expose spurious-retransmission evidence.
2. `tcp.srcport == 41002`: three duplicate ACKs and SACK evidence precede a
   repeat of the missing range. The repeat is sender recovery, not proof of
   where the original was lost.
3. `tcp.srcport == 41003`: a higher sequence range arrives before the lower
   range that fills the gap. This is out-of-order arrival, not a retransmission.
4. `tcp.srcport == 41004`: the server negotiates window shift 8, advertises a
   zero receive window, observes a probe, then reopens to raw window 128
   (scaled value 32,768). SYN windows remain unscaled.
5. `tcp.srcport == 41005`: only client-to-server packets are present. The
   analyzer must report one-direction visibility without claiming asymmetric
   routing, capture loss, or server failure.
6. `tcp.srcport == 41006`: a one-byte write is acknowledged after 200 ms and a
   second one-byte write follows 1 ms later. This is evidence compatible with
   delayed-ACK/Nagle interaction, not proof of either endpoint policy.

The fixture uses fixed sequence-number seeds and timestamps. Two builds must
produce the same SHA-256 digest before the capture is accepted. The accepted
40-packet fixture digest is updated whenever the deterministic builder changes.

PacketTrain should report stream 0 as a spurious retransmission, stream 1 as a
fast retransmission with 300 unique and 100 repeated bytes, stream 2 with one
sequence-gap and one out-of-order event but no repeated bytes, and stream 3 as
one recovered server receive-window stall. The stream 3 raw reopened window is
128 and its scale shift is 8, producing a scaled window of 32,768.
Stream 4 reports `one_direction_only=true` and `missing_direction=server`.
Stream 5 reports one delayed-ACK/Nagle-compatible candidate with 200 ms ACK
delay and 1 ms ACK-to-next-write delay, retaining application pacing and
capture timing as alternatives.
