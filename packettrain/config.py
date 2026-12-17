"""Configuration and captured-file access limits."""
import os
import subprocess
from pathlib import Path

from flask import abort

PCAP_DIR = Path(os.environ.get("PCAP_DIR", "/pcaps")).resolve()
MAX_BYTES = int(os.environ.get("MAX_PCAP_BYTES", str(256 * 1024**2)))
MAX_PACKETS = int(os.environ.get("MAX_PACKETS", "100000"))
EXTENSIONS = {".pcap", ".pcapng", ".cap"}

# Fields requested from TShark, in order. parse_rows zips these with each row.
FIELDS = [
    "frame.number", "frame.time_epoch", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "tcp.stream", "tcp.seq_raw", "tcp.ack_raw",
    "tcp.len", "frame.len", "frame.cap_len", "tcp.flags", "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.fin",
    "tcp.flags.reset", "tcp.flags.push", "tcp.analysis.retransmission",
    "tcp.analysis.fast_retransmission", "tcp.analysis.spurious_retransmission",
    "tcp.analysis.out_of_order", "tcp.analysis.lost_segment",
    "tcp.analysis.zero_window", "tcp.analysis.zero_window_probe",
    "tcp.analysis.zero_window_probe_ack", "tcp.analysis.window_update",
    "tcp.analysis.window_full",
    "tcp.analysis.duplicate_ack", "tcp.options.sack_le", "tcp.options.sack_re",
    "tcp.options.sack.count", "tcp.options.sack.dsack_le", "tcp.options.sack.dsack_re",
    "tcp.window_size_value",
    "tcp.analysis.ack_rtt", "tcp.options.mss_val",
    "tls.handshake.type", "tls.record.content_type", "tls.handshake.extensions_server_name",
    "tls.handshake.extensions_alpn_str", "tls.handshake.version",
    "tls.handshake.extensions.supported_version", "tls.handshake.ciphersuite",
    "tls.handshake.extensions_supported_group",
    "tls.handshake.extensions_key_share_group", "tls.handshake.server_named_curve",
    "tls.handshake.sig_hash_alg",
    "tls.alert_message.level", "tls.alert_message.desc",
    "x509af.utcTime", "x509af.generalizedTime", "x509sat.printableString",
    "x509sat.uTF8String", "x509ce.dNSName", "pkcs1.modulus", "x509af.algorithm.id",
    "ip.ttl", "ipv6.hlim", "tcp.options.wscale.shift",
    "tcp.options.sack_perm", "tcp.options.timestamp.tsval", "tcp.options",
]

# Fingerprint fields exist in Wireshark 4.2+ but not in older TShark builds.
# A field name TShark does not know makes the whole extraction fail, so only
# request them when the installed TShark reports them.
_OPTIONAL_FIELDS = [
    "tcp.analysis.rto",
    "tls.handshake.ja3", "tls.handshake.ja3_full", "tls.handshake.ja3s",
    "tls.handshake.ja4", "tls.handshake.ja4_r",
]


def _tshark_field_names():
    try:
        result = subprocess.run(["tshark", "-G", "fields"], capture_output=True,
                                text=True, timeout=30, check=False)
    except Exception:
        return set()
    names = set()
    for line in result.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) > 2 and parts[0] == "F":
            names.add(parts[2])
    return names


_available = _tshark_field_names()
FIELDS.extend([field for field in _OPTIONAL_FIELDS if field in _available])


def capture_dir():
    """Return the current capture directory.

    Read at call time, not import time, so an override stays visible to every
    caller. Binding PCAP_DIR directly into another module would freeze the value
    and silently ignore later changes.
    """
    return PCAP_DIR


def capture_path(name):
    """Resolve a capture filename inside PCAP_DIR, rejecting escapes and oversize files."""
    if not name or Path(name).name != name or Path(name).suffix.lower() not in EXTENSIONS:
        abort(400, "Invalid capture filename")
    candidate = PCAP_DIR / name
    if candidate.is_symlink() or not candidate.is_file() or candidate.resolve().parent != PCAP_DIR:
        abort(404, "Capture not found")
    if candidate.stat().st_size > MAX_BYTES:
        abort(413, "Capture exceeds MAX_PCAP_BYTES")
    return candidate
