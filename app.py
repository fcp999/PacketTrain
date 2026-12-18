"""PacketTrain: PCAP flow explorer.

Thin Flask surface. Packet extraction lives in packettrain.decode, TCP summary
and capture-side inference in packettrain.accounting, traffic-shape rules in
packettrain.behavior, and TLS handling in packettrain.https.
"""
import io
import math
import re
import sqlite3
import subprocess
from pathlib import Path

from flask import Flask, abort, jsonify, request, send_file, send_from_directory

from packettrain.ranking import rank_streams, packet_counts
from packettrain.integrity import endpoints
from packettrain.accounting import stream_detail, summarize
from packettrain.behavior import classify_stream
from packettrain.baseline import population
from packettrain.config import EXTENSIONS, FIELDS, MAX_BYTES, MAX_PACKETS, capture_dir, capture_path  # noqa: F401
from packettrain.decode import (decimal, flag_bits, flag_set, num, parse_rows,
                               read_capture, read_capture_with_follow, slicing_report)
from packettrain.https import analyze_https
from packettrain.cross_capture import activity_timeline, compare_streams, match_summary
from packettrain.correlation import shortlist
from packettrain.waterfall import waterfall
from packettrain.http_objects import (extract_http_objects, ExportsBusy,
                                         MAX_HTTP_EXPORT_BYTES)
from packettrain.payload import (CONVERSATION_PREVIEW_BYTES, MAX_CONVERSATION_PAGE_BYTES,
                                 conversation_from_follow_output, decode_conversation, decode_segment)
from packettrain.accounting_tcp import tcp_accounting
from packettrain.position import infer_capture_side, position_evidence
from packettrain import accounting_tcp, fingerprint, idle, phases, indexing
from packettrain.topology import build_topology, topology_from_pairs

# Re-exported so callers that imported these from the app module keep working.
# The package modules are the real owners; this is a compatibility surface.
__all__ = [
    "app", "analyze_https", "capture_dir", "capture_path", "classify_stream", "decimal",
    "flag_bits", "flag_set", "infer_capture_side", "num", "parse_rows", "position_evidence",
    "read_capture", "slicing_report", "stream_detail", "summarize", "decode_segment",
]

ROOT = Path(__file__).resolve().parent
app = Flask(__name__, static_folder=None)


@app.get("/")
def index():
    return send_from_directory(ROOT, "index.html")


@app.get("/static/<path:name>")
def static_assets(name):
    """Serve vendored front-end assets. Only static/ is reachable."""
    return send_from_directory(ROOT / "packettrain" / "static", name)



@app.get("/topology")
def topology_page():
    return send_from_directory(ROOT, "topology.html")


@app.get("/api/topology")
def topology_data():
    """Bounded, indexed TCP host-pair overview; no full capture decode."""
    path = capture_path(request.args.get("file", ""))
    raw = request.args.get("limit", "25")
    if not re.fullmatch(r"\d{1,3}", raw) or not 1 <= int(raw) <= 500:
        abort(400, "Invalid topology limit")
    if not indexing.supported(path):
        abort(422, "Topology requires an indexed Ethernet .pcap or .pcapng")
    state = indexing.request_index(path)
    if state["state"] != "ready":
        return jsonify(state), (202 if state["state"] == "indexing" else 422)
    return jsonify(topology_from_pairs(indexing.topology_pairs(path, int(raw))))


@app.get("/api/waterfall", defaults={"is_waterfall": True})
@app.get("/api/activity", defaults={"is_waterfall": False})
def activity(is_waterfall=False):
    path = capture_path(request.args.get("file", ""))
    if is_waterfall:
        try:
            stream = int(request.args["stream"])
            start = float(request.args.get("start", 0))
            end = float(request.args["end"]) if "end" in request.args else None
        except ValueError:
            abort(400, "Invalid stream or interval")
    if indexing.supported(path):
        state = indexing.request_index(path)
        if state["state"] != "ready":
            return jsonify(state), (202 if state["state"] == "indexing" else 422)
        rows = indexing.activity_rows(path)
    else:
        packets = read_capture(path)
        summaries = summarize(packets)
        times = {}
        for p in packets:
            t = p["ts"]
            bounds = times.setdefault(p["stream"], [t,t])
            bounds[0],bounds[1] = min(bounds[0],t),max(bounds[1],t)
        rows = [{**r,"first_ts":times[r["id"]][0],"last_ts":times[r["id"]][1]} for r in summaries]
    if is_waterfall:
        try:
            return jsonify(waterfall(rows, stream, start, end, request.args.get("scope", "server")))
        except KeyError:
            abort(404, "TCP stream not found")
        except ValueError as exc:
            abort(400, str(exc))
    return jsonify(activity_timeline(rows, request.args.get("client") or None))


def _comparison_packets(path, selected):
    if indexing.supported(path) and indexing.is_ready(path):
        if indexing.flow_packet_count(path, selected) > MAX_PACKETS:
            abort(413, "Selected flow exceeds MAX_PACKETS")
        originals = indexing.original_frames(path, selected)
        with indexing.extracted_flow(path, selected) as extracted:
            packets = read_capture(extracted)
        for p in packets:
            p["frame"] = originals[p["frame"]-1]
            p["stream"] = selected
    else:
        packets = [p for p in read_capture(path) if p["stream"] == selected]
    return _orient_packets(packets)


def _orient_packets(packets):
    if not packets:
        abort(404, "Comparison stream not found")
    client, _, _ = endpoints(packets)
    for p in packets:
        p["direction"] = "out" if (p["src"],p["sport"]) == client else "in"
    return packets


def _candidates(paths, stream):
    source = _comparison_packets(paths[0], stream)
    summary = summarize(source)[0]
    other = paths[1]
    indexed = indexing.supported(other) and indexing.is_ready(other)
    if indexed:
        summaries = indexing.stream_summaries(other)
    else:
        packets = read_capture(other)
        summaries = summarize(packets)
        groups = {}
        for p in packets:
            groups.setdefault(p["stream"], []).append(p)
    eligible = [s for s in summaries if s["packets"] <= MAX_PACKETS and
                (paths[0] != other or s["id"] != stream)]
    candidates = []
    for row in shortlist(summary, eligible):
        records = (_comparison_packets(other, row["id"]) if indexed else
                   _orient_packets(groups[row["id"]]))
        candidates.append({**row, **match_summary(source, records)})
    candidates.sort(key=lambda c: (c["status"] != "correlated", -c["matches"]))
    return jsonify({"candidates": candidates, "total": len(summaries), "eligible": len(eligible)})


@app.get("/api/compare")
def compare():
    paths = [capture_path(request.args.get(k,"")) for k in ("file","other")]
    raw = [request.args.get(k,"") for k in ("stream","other_stream")]
    search = request.args.get("search") == "1"
    near = request.args.get("near", "out")
    if near not in ("out", "in"):
        abort(400, "Invalid capture order")
    if any(not re.fullmatch(r"\d{1,8}", v) for v in (raw[:1] if search else raw)):
        abort(400,"Invalid comparison stream")
    offset = request.args.get("clock_offset_ms")
    try:
        offset = float(offset) if offset not in (None,"") else None
        if offset is not None and not math.isfinite(offset):
            raise ValueError()
    except ValueError:
        abort(400,"Invalid clock offset")
    try:
        for path in paths:
            if indexing.supported(path) and not indexing.is_ready(path):
                state = indexing.request_index(path)
                if state["state"] != "ready":
                    return jsonify(state), (202 if state["state"]=="indexing" else 422)
        if search:
            return _candidates(paths, int(raw[0]))
        if paths[0] == paths[1] and int(raw[0]) == int(raw[1]):
            abort(400, "Choose another capture or a different stream.")
        return jsonify(compare_streams(*[_comparison_packets(p,int(s)) for p,s in zip(paths,raw)],offset,near))
    except KeyError:
        abort(404,"Comparison stream not found")
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        abort(422,"Comparison failed: "+str(exc))


@app.get("/api/baseline")
def baseline():
    path = capture_path(request.args.get("file", ""))
    args = request.args
    for key, digits in (("stream", 8), ("exclude", 8), ("port", 5), ("size", 16)):
        if key in args and not re.fullmatch(r"[0-9]{1,%d}" % digits, args[key]):
            abort(400, "Invalid baseline " + key)
    if "stream" not in args and ("port" not in args or int(args["port"]) > 65535):
        abort(400, "Choose a valid server port")
    try:
        indexed = indexing.supported(path)
        if indexed:
            state = indexing.request_index(path)
            if state["state"] != "ready":
                return jsonify(state), (202 if state["state"] == "indexing" else 422)
        if "stream" in args:
            stream = int(args["stream"])
            detail = stream_detail(_comparison_packets(path, stream), stream)
            return jsonify({key: detail[key] for key in (
                "summary", "rtt_ms", "rtt_source", "capture_side", "triage", "facts",
                "handshake_legs_ms")})
        rows = indexing.stream_summaries(path) if indexed else summarize(read_capture(path))
        return jsonify(population(rows, args.get("server"), int(args["port"]),
                                  args.get("size", type=int), args.get("exclude", type=int)))
    except KeyError:
        abort(404, "Baseline stream not found")
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        abort(422, "Baseline analysis failed: " + str(exc))


@app.get("/api/conversation-payload")
def conversation_payload():
    """TCP-reassembled payload transcript, previewed at 5,000 bytes by default."""
    path = capture_path(request.args.get("file", ""))
    raw = request.args.get("stream", "")
    if not re.fullmatch(r"\d{1,8}", raw):
        abort(400, "Invalid stream")
    full = request.args.get("full", "") == "1"
    limit = MAX_CONVERSATION_PAGE_BYTES if full else CONVERSATION_PREVIEW_BYTES
    offset_raw = request.args.get("offset", "0")
    if not re.fullmatch(r"\d{1,12}", offset_raw):
        abort(400, "Invalid payload offset")
    selected = int(raw)
    if indexing.supported(path) and indexing.is_ready(path):
        try:
            if indexing.flow_packet_count(path, selected) > MAX_PACKETS:
                abort(413, "Selected flow exceeds MAX_PACKETS")
            with indexing.extracted_flow(path, selected) as extracted:
                result = decode_conversation(extracted, 0, limit, int(offset_raw))
            result["stream"] = selected
            return jsonify(result)
        except KeyError:
            abort(404, "TCP stream not found")
        except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
            abort(422, "Indexed flow extraction failed: " + str(exc))
    return jsonify(decode_conversation(path, selected, limit, int(offset_raw)))


@app.get("/api/http-objects")
def http_objects():
    """List or download complete HTTP/1.x GET bodies from the selected stream."""
    path = capture_path(request.args.get("file", ""))
    raw = request.args.get("stream", "")
    if not re.fullmatch(r"\d{1,8}", raw):
        abort(400, "Invalid stream")
    selected = int(raw)
    object_id = request.args.get("object")
    if object_id is not None and not re.fullmatch(r"\d{1,4}", object_id):
        abort(400, "Invalid HTTP object id")
    try:
        if indexing.supported(path) and indexing.is_ready(path):
            if indexing.flow_packet_count(path, selected) > MAX_PACKETS:
                abort(413, "Selected flow exceeds MAX_PACKETS")
            with indexing.extracted_flow(path, selected) as extracted:
                objects, warnings, summary = extract_http_objects(extracted, 0)
        else:
            objects, warnings, summary = extract_http_objects(path, selected)
    except KeyError:
        abort(404, "TCP stream not found")
    except ExportsBusy as exc:
        abort(503, str(exc))
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        abort(422, "HTTP object extraction failed: " + str(exc))
    if object_id is None:
        return jsonify({"stream": selected, "warnings": warnings,
                        "summary": summary,
                        "max_bytes": MAX_HTTP_EXPORT_BYTES,
                        "objects": [{k: v for k, v in obj.items() if k != "data"} for obj in objects]})
    idx = int(object_id)
    if idx >= len(objects):
        abort(404, "HTTP object not found")
    obj = objects[idx]
    expected = request.args.get("sha256")
    if expected is not None and expected != obj["sha256"]:
        abort(422, "HTTP object changed; list the objects again")
    response = send_file(io.BytesIO(obj["data"]), mimetype="application/octet-stream",
                         as_attachment=True, download_name=obj["filename"], max_age=0)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "sandbox"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/payload")
def payload():
    """Raw and decoded payload for one captured frame.

    Read on demand rather than with the flow, so a large capture does not pay to
    hex-encode every segment it will never show.
    """
    path = capture_path(request.args.get("file", ""))
    frame = request.args.get("frame", "")
    if not frame.isdigit():
        abort(400, "frame must be a packet number")
    original_frame = int(frame)
    raw_stream = request.args.get("stream", "")
    if raw_stream and re.fullmatch(r"\d{1,8}", raw_stream) and indexing.supported(path) \
            and indexing.is_ready(path):
        selected = int(raw_stream)
        try:
            if indexing.flow_packet_count(path, selected) > MAX_PACKETS:
                abort(413, "Selected flow exceeds MAX_PACKETS")
            frames = indexing.original_frames(path, selected)
            local_frame = frames.index(original_frame) + 1
            with indexing.extracted_flow(path, selected) as extracted:
                result = decode_segment(extracted, local_frame)
            result["frame"] = original_frame
            return jsonify(result)
        except (KeyError, ValueError):
            abort(404, "Frame not found in indexed flow")
        except (OSError, RuntimeError, sqlite3.Error) as exc:
            abort(422, "Indexed flow extraction failed: " + str(exc))
    return jsonify(decode_segment(path, original_frame))


@app.get("/api/files")
def files():
    directory = capture_dir()
    if not directory.is_dir():
        return jsonify({"files": [], "directory": str(directory), "error": "Directory not mounted"})
    entries = sorted((p for p in directory.iterdir() if p.is_file() and not p.is_symlink()
                      and p.suffix.lower() in EXTENSIONS and p.stat().st_size <= MAX_BYTES),
                     key=lambda p: p.name.lower())
    return jsonify({"files": [{"name": p.name, "bytes": p.stat().st_size} for p in entries],
                    "directory": str(directory)})


@app.get("/api/index")
def capture_index():
    """Start or inspect the lightweight flow index for one capture."""
    path = capture_path(request.args.get("file", ""))
    state = indexing.request_index(path)
    if state["state"] == "ready":
        try:
            state["streams"] = indexing.stream_summaries(path)
            state["ranking"] = rank_streams(state["streams"], indexing.ranking_counts(path))
        except (OSError, sqlite3.Error, ValueError) as exc:
            abort(422, "Could not read flow index: " + str(exc))
    return jsonify(state), (202 if state["state"] == "indexing" else 200)


@app.get("/api/bootstrap")
def bootstrap():
    """Stream index, selected flow, and payload preview from one TShark pass."""
    path = capture_path(request.args.get("file", ""))
    raw = request.args.get("stream", "0")
    if not re.fullmatch(r"\d{1,8}", raw):
        abort(400, "Invalid stream")
    selected = int(raw)
    indexed = indexing.supported(path)
    if indexed:
        state = indexing.request_index(path)
        if state["state"] == "indexing":
            return jsonify(state), 202
        if state["state"] == "error":
            abort(422, "Flow indexing failed: " + state.get("error", "unknown error"))
    try:
        if indexed and indexing.is_ready(path):
            if indexing.flow_packet_count(path, selected) > MAX_PACKETS:
                abort(413, "Selected flow exceeds MAX_PACKETS")
            frames = indexing.original_frames(path, selected)
            with indexing.extracted_flow(path, selected) as extracted:
                packets, follow_output = read_capture_with_follow(extracted, 0)
            for packet in packets:
                local_frame = packet["frame"]
                if local_frame < 1 or local_frame > len(frames):
                    abort(422, "Indexed frame mapping is inconsistent")
                packet["frame"] = frames[local_frame - 1]
                packet["stream"] = selected
            include_streams = request.args.get("include_streams", "1") != "0"
            summaries = indexing.stream_summaries(path, None if include_streams else selected)
        else:
            packets, follow_output = read_capture_with_follow(path, selected)
            summaries = summarize(packets)
    except KeyError:
        abort(404, "TCP stream not found")
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        abort(422, "Indexed flow analysis failed: " + str(exc))
    if selected not in {item["id"] for item in summaries}:
        abort(404, "TCP stream not found")
    detail = stream_detail(packets, selected)
    effective_speed = idle.auto_speed(detail.get("rtt_ms"))
    detail["playback"] = idle.timeline(
        detail["packets"], mode="smart", speed=effective_speed
    )
    return jsonify({
        "streams": summaries if not indexed or request.args.get("include_streams", "1") != "0" else [],
        "ranking": None if indexed else rank_streams(summaries, packet_counts(packets)),
        "flow": detail,
        "payload": conversation_from_follow_output(
            follow_output, selected, CONVERSATION_PREVIEW_BYTES, 0
        ),
        "tshark_passes": 1,
        "indexed": indexed and indexing.is_ready(path),
    })


@app.get("/api/streams")
def streams():
    packets = read_capture(capture_path(request.args.get("file", "")))
    summaries = summarize(packets)
    return jsonify({"streams": summaries, "ranking": rank_streams(summaries, packet_counts(packets))})


@app.get("/api/flow")
def flow():
    raw = request.args.get("stream", "")
    if not re.fullmatch(r"\d{1,8}", raw):
        abort(400, "Invalid stream")
    path = capture_path(request.args.get("file", ""))
    selected = int(raw)
    if indexing.supported(path) and indexing.is_ready(path):
        try:
            if indexing.flow_packet_count(path, selected) > MAX_PACKETS:
                abort(413, "Selected flow exceeds MAX_PACKETS")
            frames = indexing.original_frames(path, selected)
            with indexing.extracted_flow(path, selected) as extracted:
                packets = read_capture(extracted)
            for packet in packets:
                local_frame = packet["frame"]
                if local_frame < 1 or local_frame > len(frames):
                    abort(422, "Indexed frame mapping is inconsistent")
                packet["frame"] = frames[local_frame - 1]
                packet["stream"] = selected
        except KeyError:
            abort(404, "TCP stream not found")
        except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
            abort(422, "Indexed flow analysis failed: " + str(exc))
    else:
        packets = read_capture(path)
    detail = stream_detail(packets, selected)
    # Compression is a playback concern, so it is computed only when asked for.
    mode = request.args.get("mode", "")
    # Validate speed whenever it is supplied, even without a mode, rather than
    # silently ignoring a value the caller took the trouble to send.
    speed_arg = request.args.get("speed", "")
    speed = 1.0
    if speed_arg:
        try:
            speed = float(speed_arg)
        except ValueError:
            abort(400, "Invalid speed")
        # Bounds come from the playback module so the slider range and this
        # validation cannot drift apart.
        if not idle.SPEED_MIN <= speed <= idle.SPEED_MAX:
            abort(400, "Speed out of range")
    if mode:
        if mode not in idle.MODES:
            abort(400, "Unknown playback mode")
        # Pass the packets unchanged: the gap classifier consults the same
        # sequence accounting as /api/flow, so a partial projection would break
        # the outstanding-payload check it relies on.
        detail["playback"] = idle.timeline(detail["packets"], mode=mode, speed=speed)
    return jsonify(detail)


@app.get("/api/match")
def match():
    """Cross-connection consistency for one capture.

    Fingerprints every stream, then reports which families recur. A family seen
    once is weak evidence; the same family across many connections is stronger.
    """
    packets = read_capture(capture_path(request.args.get("file", "")))
    groups = {}
    for packet in packets:
        groups.setdefault(packet["stream"], []).append(packet)
    per_stream = []
    for stream, group in sorted(groups.items()):
        client, server, basis = endpoints(group)
        fp = fingerprint.fingerprint_endpoint(group, client)
        row = {"id": stream, "client_ip": client[0], "server_ip": server[0],
               "port": server[1], "role_basis": basis}
        for side in ("client", "server"):
            row[side] = fp.get(side) or {}
        per_stream.append(row)
    return jsonify({"streams": len(per_stream),
                    "entries": per_stream,
                    **fingerprint.cross_connection_consistency(per_stream)})


@app.get("/api/slicing")
def slicing():
    """Report packet slicing for one capture without reading full packet detail."""
    path = capture_path(request.args.get("file", ""))
    command = ["tshark", "-n", "-r", str(path), "-Y", "tcp", "-T", "fields",
               "-e", "frame.len", "-e", "frame.cap_len"]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=180,
                                check=False, errors="replace")
    except subprocess.TimeoutExpired:
        abort(504, "TShark timed out")
    if result.returncode:
        abort(422, "TShark could not read this capture: " + result.stderr[-500:])
    total = sliced = lost = 0
    for line in result.stdout.splitlines():
        columns = line.rstrip("\r\n").split("\t")
        if len(columns) < 2:
            continue
        total += 1
        claimed = num(columns[0])
        stored = num(columns[1])
        if 0 < stored < claimed:
            sliced += 1
            lost += claimed - stored
    fraction = (sliced / total) if total else 0.0
    if sliced and fraction >= 0.5:
        advice = ("This capture is heavily sliced: most frames are stored shorter than "
                  "they were on the wire, so payload records and TLS fields may be "
                  "unreadable. Recapture with a full snaplen (-s 0).")
    elif sliced:
        advice = ("Some frames are stored shorter than they were on the wire. Any field "
                  "missing from a sliced frame was never captured; recapture with "
                  "-s 0 to recover it.")
    else:
        advice = None
    return jsonify({"file": path.name, "total": total, "sliced_frames": sliced,
                    "lost_bytes": lost, "sliced_fraction": round(fraction, 4),
                    "sliced": bool(sliced), "advice": advice})


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(413)
@app.errorhandler(422)
@app.errorhandler(500)
@app.errorhandler(504)
def error(exc):
    return jsonify({"error": exc.description}), exc.code


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
