#!/usr/bin/env python3
"""Build a deterministic PCAP containing difficult TCP analysis cases.

The capture is intentionally small and uses documentation-only addresses.  It
contains independent connections: a spurious retransmission after an ACK,
a fast retransmission after duplicate ACKs, arrival reordering, and a scaled
receiver zero-window episode with a probe and recovery.
"""

import argparse
import hashlib
import random
from datetime import datetime
from pathlib import Path

from scapy.all import Ether, IP, Raw, TCP, wrpcap


BASE_TIME = datetime.fromisoformat("2026-12-05T20:00:00-05:00").timestamp()
CLIENT = "192.0.2.10"
SERVER = "198.51.100.20"
CLIENT_MAC = "02:00:00:00:00:10"
SERVER_MAC = "02:00:00:00:00:20"


class Flow:
    def __init__(self, packets, sport, offset, seed):
        self.packets = packets
        self.sport = sport
        self.time = BASE_TIME + offset
        rng = random.Random(seed)
        self.cseq = rng.randrange(1 << 20, 1 << 30)
        self.sseq = rng.randrange(1 << 20, 1 << 30)

    def emit(self, client, flags, seq, ack, *, payload=b"", window=32768,
             options=None, advance=0.001):
        src, dst = (CLIENT, SERVER) if client else (SERVER, CLIENT)
        smac, dmac = (CLIENT_MAC, SERVER_MAC) if client else (SERVER_MAC, CLIENT_MAC)
        sport, dport = (self.sport, 443) if client else (443, self.sport)
        packet = (Ether(src=smac, dst=dmac) /
                  IP(src=src, dst=dst, ttl=64, id=len(self.packets) + 1) /
                  TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack,
                      window=window, options=options or []))
        if payload:
            packet /= Raw(payload)
        packet = Ether(bytes(packet))
        packet.time = self.time
        self.packets.append(packet)
        self.time += advance

    def handshake(self, *, client_scale=7, server_scale=8):
        common = [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1000, 0))]
        self.emit(True, "S", self.cseq, 0, options=[*common, ("WScale", client_scale)])
        self.emit(False, "SA", self.sseq, self.cseq + 1,
                  options=[*common, ("WScale", server_scale)])
        self.emit(True, "A", self.cseq + 1, self.sseq + 1)


def build_packets():
    packets = []

    # Flow 1: the receiver ACKs the bytes, then the sender repeats them.
    flow = Flow(packets, 41001, 0, 1)
    flow.handshake()
    payload = b"SPURIOUS-RETRANSMISSION"
    flow.emit(True, "PA", flow.cseq + 1, flow.sseq + 1, payload=payload)
    flow.emit(False, "A", flow.sseq + 1, flow.cseq + 1 + len(payload))
    flow.time += 0.020
    flow.emit(True, "PA", flow.cseq + 1, flow.sseq + 1, payload=payload)

    # Flow 2: the second segment is observed before loss, a later segment
    # produces three duplicate ACKs, and the missing range is sent again.
    flow = Flow(packets, 41002, 1, 2)
    flow.handshake()
    first = b"A" * 100
    missing = b"B" * 100
    later = b"C" * 100
    flow.emit(True, "A", flow.cseq + 1, flow.sseq + 1, payload=first)
    flow.emit(False, "A", flow.sseq + 1, flow.cseq + 101)
    flow.emit(True, "A", flow.cseq + 101, flow.sseq + 1, payload=missing)
    flow.emit(True, "A", flow.cseq + 201, flow.sseq + 1, payload=later)
    for _ in range(3):
        flow.emit(False, "A", flow.sseq + 1, flow.cseq + 101,
                  options=[("SAck", (flow.cseq + 201, flow.cseq + 301))])
    flow.emit(True, "A", flow.cseq + 101, flow.sseq + 1, payload=missing)

    # Flow 3: higher sequence space arrives first, then the gap is filled.
    flow = Flow(packets, 41003, 2, 3)
    flow.handshake()
    flow.emit(True, "A", flow.cseq + 101, flow.sseq + 1, payload=b"Y" * 100)
    flow.emit(True, "A", flow.cseq + 1, flow.sseq + 1, payload=b"X" * 100)
    flow.emit(False, "A", flow.sseq + 1, flow.cseq + 201)

    # Flow 4: server's shift=8 is negotiated, then the server advertises zero,
    # the client probes the byte before ACK, and the server reopens its window.
    flow = Flow(packets, 41004, 3, 4)
    flow.handshake(client_scale=7, server_scale=8)
    flow.emit(True, "PA", flow.cseq + 1, flow.sseq + 1, payload=b"REQUEST")
    flow.emit(False, "A", flow.sseq + 1, flow.cseq + 8, window=0)
    flow.time += 0.250
    flow.emit(True, "A", flow.cseq + 7, flow.sseq + 1)
    flow.time += 0.500
    flow.emit(False, "A", flow.sseq + 1, flow.cseq + 8, window=128)

    # Flow 5: only the client-to-server direction was captured. This is an
    # observation-point visibility case, not proof of asymmetric routing.
    flow = Flow(packets, 41005, 4, 5)
    flow.emit(True, "S", flow.cseq, 0, options=[("MSS", 1460), ("WScale", 7)])
    flow.emit(True, "PA", flow.cseq + 1, 0, payload=b"ONE-SIDED-REQUEST-A")
    flow.emit(True, "PA", flow.cseq + 20, 0, payload=b"ONE-SIDED-REQUEST-B")

    # Flow 6: a one-byte write remains unacknowledged for 200 ms, then another
    # one-byte write follows immediately after the ACK. This timing is
    # compatible with delayed ACK releasing a Nagle-held write, but is not
    # proof of either socket policy because application pacing is an alternative.
    flow = Flow(packets, 41006, 5, 6)
    flow.handshake()
    flow.emit(True, "PA", flow.cseq + 1, flow.sseq + 1, payload=b"A")
    flow.time += 0.199
    flow.emit(False, "A", flow.sseq + 1, flow.cseq + 2)
    flow.emit(True, "PA", flow.cseq + 2, flow.sseq + 1, payload=b"B")
    flow.emit(False, "A", flow.sseq + 1, flow.cseq + 3)

    return packets


def write_capture(path):
    packets = build_packets()
    wrpcap(str(path), packets)
    return hashlib.sha256(path.read_bytes()).hexdigest(), len(packets)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path, nargs="?",
                        default=Path(__file__).with_name("tcp_edge_cases.pcap"))
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    digest, count = write_capture(args.output)
    print(f"{args.output} packets={count} sha256={digest}")


if __name__ == "__main__":
    main()
