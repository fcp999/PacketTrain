"""Turn TShark field output into packet dictionaries."""
import re
import subprocess

from flask import abort

from .config import FIELDS, MAX_PACKETS


def num(value, default=0):
    try:
        return int(value)
    except (ValueError, TypeError):
        return default


def flag_bits(value):
    try:
        return int(value, 0) if value else None
    except ValueError:
        return None


def flag_set(fields, bitmask, field, bit):
    if bitmask is not None:
        return bool(bitmask & bit)
    return fields[field].strip().lower() in {"1", "true", "yes", "set"}


def decimal(value):
    try:
        return float(value)
    except (ValueError, TypeError):
        return None


def parse_rows(lines):
    packets = []
    for line in lines:
        columns = line.rstrip("\r\n").split("\t")
        columns += [""] * (len(FIELDS) - len(columns))
        p = dict(zip(FIELDS, columns))
        ts = decimal(p["frame.time_epoch"])
        if ts is None or not p["tcp.stream"]:
            continue
        bits = flag_bits(p["tcp.flags"])
        packets.append({
            "frame": num(p["frame.number"]), "ts": ts, "stream": num(p["tcp.stream"]),
            "src": p["ip.src"] or p["ipv6.src"], "dst": p["ip.dst"] or p["ipv6.dst"],
            "sport": num(p["tcp.srcport"]), "dport": num(p["tcp.dstport"]),
            "seq": num(p["tcp.seq_raw"]), "ack": num(p["tcp.ack_raw"]),
            "length": num(p["tcp.len"]), "frame_length": num(p["frame.len"]),
            "cap_length": num(p["frame.cap_len"]),
            "sliced": (num(p["frame.cap_len"]) > 0
                       and num(p["frame.cap_len"]) < num(p["frame.len"])),
            "flags_raw": bits,
            "syn": flag_set(p, bits, "tcp.flags.syn", 0x02),
            "ack_flag": flag_set(p, bits, "tcp.flags.ack", 0x10),
            "fin": flag_set(p, bits, "tcp.flags.fin", 0x01),
            "rst": flag_set(p, bits, "tcp.flags.reset", 0x04),
            "psh": flag_set(p, bits, "tcp.flags.push", 0x08),
            "rto_s": decimal(p.get("tcp.analysis.rto")),
            "retransmission": bool(p["tcp.analysis.retransmission"]),
            "fast_retransmission": bool(p["tcp.analysis.fast_retransmission"]),
            "spurious_retransmission": bool(p["tcp.analysis.spurious_retransmission"]),
            "out_of_order": bool(p["tcp.analysis.out_of_order"]),
            "previous_segment_not_captured": bool(p["tcp.analysis.lost_segment"]),
            # TShark's own zero-window classification. Kept separate from the raw
            # window value so a probe/update can be named rather than inferred
            # from sequence numbers.
            "zero_window_flag": bool(p["tcp.analysis.zero_window"]),
            "zero_window_probe": bool(p["tcp.analysis.zero_window_probe"]),
            "zero_window_probe_ack": bool(p["tcp.analysis.zero_window_probe_ack"]),
            "window_update": bool(p["tcp.analysis.window_update"]),
            "window_full": bool(p["tcp.analysis.window_full"]),
            # Backward-compatible aggregate used by the existing UI. Keep the
            # specific evidence above so analysis does not collapse three
            # different TShark conclusions into one boolean.
            "retrans": any(p[field] for field in (
                "tcp.analysis.retransmission", "tcp.analysis.fast_retransmission",
                "tcp.analysis.spurious_retransmission")),
            "dup_ack": bool(p["tcp.analysis.duplicate_ack"]),
            "sack": bool(p["tcp.options.sack_le"]),
            # SACK blocks are multi-value fields: index i of each list is one
            # block's left and right edge. Keeping them paired is what makes a
            # scoreboard possible; a bare "has SACK" flag cannot show DSACK or
            # reneging.
            "sack_blocks": _sack_blocks(p),
            "dsack": bool(p["tcp.options.sack.dsack_le"]),
            # TShark's tcp.window_size is already scaled. Request the literal
            # 16-bit header value and apply the negotiated shift exactly once.
            "window": num(p["tcp.window_size_value"]),
            # Distinguishes "advertised 0" from "field absent": a sliced capture
            # or a non-TCP row leaves the field empty and must not be read as a
            # receiver zero-window stall.
            "window_present": p["tcp.window_size_value"] != "",
            "ack_rtt_ms": (decimal(p["tcp.analysis.ack_rtt"]) or 0) * 1000,
            "mss": num(p["tcp.options.mss_val"]),
            "tls_handshake": p["tls.handshake.type"],
            "tls_record": p["tls.record.content_type"],
            "tls_sni": p["tls.handshake.extensions_server_name"],
            "tls_alpn": p["tls.handshake.extensions_alpn_str"],
            "tls_version": p["tls.handshake.version"],
            "tls_supported_version": _hex_codes(p["tls.handshake.extensions.supported_version"]),
            "tls_cipher_suites": _hex_codes(p["tls.handshake.ciphersuite"]),
            "tls_supported_groups": _hex_codes(p["tls.handshake.extensions_supported_group"]),
            "tls_key_share_group": _first(_hex_codes(p["tls.handshake.extensions_key_share_group"])),
            "tls_server_named_curve": _first(_hex_codes(p["tls.handshake.server_named_curve"])),
            "tls_sig_algs": _hex_codes(p["tls.handshake.sig_hash_alg"]),
            "tls_alert_level": num(p["tls.alert_message.level"], None),
            "tls_alert_desc": num(p["tls.alert_message.desc"], None),
            "tls_ja3": p.get("tls.handshake.ja3", ""),
            "tls_ja3_full": p.get("tls.handshake.ja3_full", ""),
            "tls_ja3s": p.get("tls.handshake.ja3s", ""),
            "tls_ja4": p.get("tls.handshake.ja4", ""),
            "tls_ja4_r": p.get("tls.handshake.ja4_r", ""),
            "x509_utc_times": _csv(p["x509af.utcTime"]),
            "x509_gen_times": _csv(p["x509af.generalizedTime"]),
            "x509_printable": _csv(p["x509sat.printableString"]),
            "x509_utf8": _csv(p["x509sat.uTF8String"]),
            "x509_dns": _csv(p["x509ce.dNSName"]),
            "x509_modulus": _first(_csv(p["pkcs1.modulus"])),
            "x509_algorithm_oids": _csv(p["x509af.algorithm.id"]),
            "ttl": num(p["ip.ttl"]) or num(p["ipv6.hlim"]),
            # Window scale shift advertised in this packet's own options, if any.
            # Only SYNs carry it; the value in a SYN's window field is unscaled.
            "wscale": num(p["tcp.options.wscale.shift"], -1),
            # Fingerprint inputs. Raw option bytes preserve order and padding,
            # which is what a p0f-style signature keys on.
            "sack_perm": p["tcp.options.sack_perm"] != "",
            "has_timestamp": p["tcp.options.timestamp.tsval"] != "",
            # Kept as a number: the endpoint clock measures when the sender
            # handed the burst off, independent of the capture clock. Absent
            # (None) when the timestamp option was not negotiated.
            "tsval": num(p["tcp.options.timestamp.tsval"], None),
            "options_raw": p["tcp.options"],
        })
    return packets



def _value_list(text):
    """TShark multi-occurrence field as a list of ints, dropping blanks."""
    if not text:
        return []
    out = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            out.append(int(part))
        except ValueError:
            continue
    return out


def _csv(text):
    """TShark multi-occurrence string field as a list, dropping blanks."""
    if not text:
        return []
    return [part.strip() for part in text.split(",") if part.strip()]


def _hex_codes(text):
    """Normalise TShark codes (0x0304 or decimal 772) into 0x hex strings."""
    out = []
    for part in _csv(text):
        value = part.lower()
        if value.startswith("0x"):
            value = "0x" + value[2:].zfill(4)
        elif value.isdigit():
            value = "0x%04x" % int(value)
        out.append(value)
    return out


def _first(values):
    return values[0] if values else None


def _sack_blocks(fields):
    """Pair SACK left/right edges into blocks, preserving wire order."""
    lefts = _value_list(fields["tcp.options.sack_le"])
    rights = _value_list(fields["tcp.options.sack_re"])
    blocks = []
    for left, right in zip(lefts, rights):
        if right >= left:
            blocks.append({"left": left, "right": right, "bytes": right - left})
    return blocks


def slicing_report(packets):
    """Describe packet slicing (snaplen truncation) for a capture.

    A sliced capture stores fewer bytes than the frame claimed on the wire.
    When the cut lands inside a record, the decoder sees a valid header with an
    incomplete body and correctly declines to dissect it, so fields such as SNI
    or ALPN come back empty even though the traffic is real. Reporting the loss
    distinguishes "nothing there" from "not captured".
    """
    total = len(packets)
    if not total:
        return {"sliced": False, "total": 0, "sliced_frames": 0, "lost_bytes": 0,
                "sliced_fraction": 0.0, "advice": None}
    sliced = [p for p in packets if p["sliced"]]
    lost = sum(p["frame_length"] - p["cap_length"] for p in sliced)
    fraction = len(sliced) / total
    if not sliced:
        advice = None
    elif fraction >= 0.5:
        advice = ("This capture is heavily sliced: most frames are stored shorter than "
                  "they were on the wire, so payload records and TLS fields may be "
                  "unreadable. Recapture with a full snaplen (-s 0).")
    else:
        advice = ("Some frames are stored shorter than they were on the wire. Any field "
                  "missing from a sliced frame was never captured; recapture with "
                  "-s 0 to recover it.")
    return {"sliced": bool(sliced), "total": total, "sliced_frames": len(sliced),
            "lost_bytes": lost, "sliced_fraction": round(fraction, 4), "advice": advice}


def _field_command(path):
    command = ["tshark", "-n", "-r", str(path), "-Y", "tcp", "-T", "fields"]
    for field in FIELDS:
        command += ["-e", field]
    command += ["-E", "occurrence=a", "-E", "quote=n"]
    return command


def _run_tshark(command):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=180,
                                check=False, errors="replace")
    except subprocess.TimeoutExpired:
        abort(504, "TShark timed out")
    except FileNotFoundError:
        abort(500, "TShark is unavailable")
    if result.returncode:
        abort(422, "TShark could not read this capture: " + result.stderr[-500:])
    return result.stdout


def _parse_field_text(text):
    lines = text.splitlines()
    if len(lines) > MAX_PACKETS:
        abort(413, "Capture exceeds MAX_PACKETS; split or filter it first")
    return parse_rows(lines)


def read_capture(path):
    return _parse_field_text(_run_tshark(_field_command(path)))


def read_capture_with_follow(path, stream):
    """Decode all TCP fields and follow one stream in one TShark traversal.

    TShark writes normal ``-T fields`` rows first, then the ``-z follow`` report.
    Splitting at the stable follow header lets callers derive the stream index and
    selected flow from the field rows while reusing the same dissection pass for
    the TCP-reassembled payload preview.
    """
    command = _field_command(path)
    command += ["-z", f"follow,tcp,raw,{int(stream)}"]
    output = _run_tshark(command)
    marker = re.search(r"(?m)^={20,}\r?\nFollow: tcp,raw\r?$", output)
    if marker is None:
        abort(422, "TShark did not return the requested TCP follow report")
    packets = _parse_field_text(output[:marker.start()])
    return packets, output[marker.start():]


