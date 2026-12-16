"""Visible TLS phases, handshake details and encrypted-traffic behaviour."""
import re
from datetime import datetime, timezone

from .behavior import classify_stream

TLS_VERSIONS = {
    "0x0300": "SSL 3.0",
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2",
    "0x0304": "TLS 1.3",
}

# Names follow the common suite naming without the TLS_ prefix so the UI stays
# compact. Unknown code points are reported by hex, never guessed.
TLS_CIPHERS = {
    "0x0004": "RSA_WITH_RC4_128_MD5",
    "0x0005": "RSA_WITH_RC4_128_SHA",
    "0x000a": "RSA_WITH_3DES_EDE_CBC_SHA",
    "0x000d": "DH_RSA_WITH_3DES_EDE_CBC_SHA",
    "0x0010": "DH_RSA_WITH_3DES_EDE_CBC_SHA",
    "0x002f": "RSA_WITH_AES_128_CBC_SHA",
    "0x0033": "DHE_RSA_WITH_AES_128_CBC_SHA",
    "0x0035": "RSA_WITH_AES_256_CBC_SHA",
    "0x0039": "DHE_RSA_WITH_AES_256_CBC_SHA",
    "0x003c": "RSA_WITH_AES_128_CBC_SHA256",
    "0x003d": "RSA_WITH_AES_256_CBC_SHA256",
    "0x0067": "DHE_RSA_WITH_AES_128_CBC_SHA256",
    "0x006b": "DHE_RSA_WITH_AES_256_CBC_SHA256",
    "0x009c": "RSA_WITH_AES_128_GCM_SHA256",
    "0x009d": "RSA_WITH_AES_256_GCM_SHA384",
    "0x009e": "DHE_RSA_WITH_AES_128_GCM_SHA256",
    "0x009f": "DHE_RSA_WITH_AES_256_GCM_SHA384",
    "0x00a2": "DHE_DSS_WITH_AES_128_GCM_SHA256",
    "0x00a3": "DHE_DSS_WITH_AES_256_GCM_SHA384",
    "0xc004": "ECDH_ECDSA_WITH_AES_128_CBC_SHA",
    "0xc005": "ECDH_ECDSA_WITH_AES_256_CBC_SHA",
    "0xc009": "ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    "0xc00a": "ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    "0xc00e": "ECDH_RSA_WITH_AES_128_CBC_SHA",
    "0xc00f": "ECDH_RSA_WITH_AES_256_CBC_SHA",
    "0xc013": "ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "0xc014": "ECDHE_RSA_WITH_AES_256_CBC_SHA",
    "0xc023": "ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    "0xc024": "ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    "0xc025": "ECDH_ECDSA_WITH_AES_128_CBC_SHA256",
    "0xc026": "ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
    "0xc027": "ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    "0xc028": "ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    "0xc029": "ECDH_RSA_WITH_AES_128_CBC_SHA256",
    "0xc02a": "ECDH_RSA_WITH_AES_256_CBC_SHA384",
    "0xc02b": "ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "0xc02c": "ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "0xc02d": "ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
    "0xc02e": "ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
    "0xc02f": "ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "0xc030": "ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "0xc031": "ECDH_RSA_WITH_AES_128_GCM_SHA256",
    "0xc032": "ECDH_RSA_WITH_AES_256_GCM_SHA384",
    "0xc09c": "RSA_WITH_AES_128_CCM",
    "0xc09d": "RSA_WITH_AES_256_CCM",
    "0xc09e": "DHE_RSA_WITH_AES_128_CCM",
    "0xc09f": "DHE_RSA_WITH_AES_256_CCM",
    "0xc0ac": "ECDHE_ECDSA_WITH_AES_128_CCM",
    "0xc0ad": "ECDHE_ECDSA_WITH_AES_256_CCM",
    "0xcca8": "ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "0xcca9": "ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "0xccaa": "DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "0x1301": "TLS_AES_128_GCM_SHA256",
    "0x1302": "TLS_AES_256_GCM_SHA384",
    "0x1303": "TLS_CHACHA20_POLY1305_SHA256",
    "0x1304": "TLS_AES_128_CCM_SHA256",
    "0x1305": "TLS_AES_128_CCM_8_SHA256",
}

TLS_GROUPS = {
    "0x0017": "secp256r1",
    "0x0018": "secp384r1",
    "0x0019": "secp521r1",
    "0x001a": "secp224r1",
    "0x001b": "secp192r1",
    "0x001d": "x25519",
    "0x001e": "x448",
    "0x0100": "ffdhe2048",
    "0x0101": "ffdhe3072",
    "0x0102": "ffdhe4096",
    "0x0103": "ffdhe6144",
    "0x0104": "ffdhe8192",
    "0x11eb": "SecP256r1MLKEM768",
    "0x11ec": "X25519MLKEM768",
    "0x11ed": "SecP384r1MLKEM1024",
    "0x6399": "X25519Kyber768Draft00",
}

TLS_ALERTS = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
    21: "decryption_failed", 22: "record_overflow", 30: "decompression_failure",
    40: "handshake_failure", 41: "no_certificate", 42: "bad_certificate",
    43: "unsupported_certificate", 44: "certificate_revoked",
    45: "certificate_expired", 46: "certificate_unknown", 47: "illegal_parameter",
    48: "unknown_ca", 49: "access_denied", 50: "decode_error", 51: "decrypt_error",
    60: "export_restriction", 70: "protocol_version", 71: "insufficient_security",
    80: "internal_error", 86: "inappropriate_fallback", 90: "user_canceled",
    100: "no_renegotiation", 109: "missing_extension", 110: "unsupported_extension",
    112: "unrecognized_name", 113: "bad_certificate_status_response",
    115: "unknown_psk_identity", 116: "certificate_required",
    120: "no_application_protocol",
}

SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "sha256WithRSA",
    "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.10045.2.1": "id-ecPublicKey",
}

WEAK_SUITE_TOKENS = ("RC4", "3DES", "NULL", "EXPORT", "ANON", "MD5", "_DES_")


def _suite_name(code):
    return TLS_CIPHERS.get(code, f"Unknown suite ({code})")


def _group_name(code):
    return TLS_GROUPS.get(code, f"Unknown group ({code})")


def _version_name(code):
    return TLS_VERSIONS.get(code, f"Unknown version ({code})")


def _is_weak_suite(name):
    upper = name.upper()
    return any(token in upper for token in WEAK_SUITE_TOKENS)


def _rate_connection(version, selected_hex, selected_name, offered, versions_offered,
                     selected_was_offered):
    """Rate the negotiated TLS parameters from visible handshake fields.

    Only the selected suite and negotiated version drive the rating. Offers are
    reported as warnings because an offered weak suite that was not selected
    does not weaken the negotiated connection.
    """
    rating = "Good"
    reasons = []
    if not version and not selected_hex:
        return "Unknown", ["No negotiated TLS version or cipher suite was decoded."]
    vname = _version_name(version) if version else "unknown version"
    legacy = version in ("0x0300", "0x0301", "0x0302")
    if version == "0x0304":
        rating = "Excellent"
        reasons.append(f"{vname} encrypts the handshake and uses AEAD suites with forward secrecy.")
    elif version == "0x0303":
        rating = "Good"
        reasons.append(f"{vname} negotiated; suite strength depends on key exchange and cipher mode.")
    elif legacy:
        rating = "Weak"
        reasons.append(f"{vname} is deprecated and does not provide modern protection.")

    if selected_hex:
        upper = selected_name.upper()
        if selected_name.startswith("Unknown suite"):
            rating = "Unknown"
            reasons.append(f"No strength rating exists for {selected_hex}; it is reported verbatim.")
        elif _is_weak_suite(selected_name):
            rating = "Suspicious"
            reasons.append(f"Selected suite {selected_name} uses a deprecated or weak primitive.")
        elif version != "0x0304":
            forward_secret = "ECDHE_" in upper or "DHE_" in upper or upper.startswith("DHE_")
            aead = any(token in upper for token in ("GCM", "CHACHA20", "CCM"))
            if not forward_secret:
                rating = "Weak" if rating in ("Good", "Excellent") else rating
                reasons.append("Selected suite has no forward secrecy (static RSA or ECDH key exchange).")
            if not aead or "CBC" in upper:
                rating = "Weak" if rating in ("Good", "Excellent") else rating
                reasons.append("Selected suite uses a CBC/non-AEAD record cipher.")
            if rating == "Good":
                reasons.append(f"Selected suite {selected_name} uses AEAD with forward secrecy.")
        else:
            reasons.append(f"Selected suite {selected_name} is an AEAD TLS 1.3 suite.")
    else:
        rating = "Unknown"
        reasons.append("ServerHello did not expose a selected cipher suite.")

    if selected_was_offered is False:
        rating = "Suspicious"
        reasons.append("Selected cipher suite was not in the observed ClientHello offer list.")

    if offered:
        weak = [_suite_name(code) for code in offered if _is_weak_suite(_suite_name(code))]
        if weak:
            reasons.append(f"Client offered {len(weak)} deprecated/weak suite(s): {', '.join(weak[:5])}"
                           + (" …" if len(weak) > 5 else ""))
        else:
            reasons.append(f"Client offered {len(offered)} cipher suite(s); none use known weak primitives.")
    if versions_offered:
        legacy_versions = [v for v in versions_offered if v in ("0x0300", "0x0301", "0x0302")]
        if legacy_versions:
            reasons.append("Client still offers legacy versions: "
                           + ", ".join(_version_name(v) for v in legacy_versions))
    return rating, reasons


def _certificate_analysis(packets):
    """Extract the first readable X.509 certificate (TLS 1.2 and below)."""
    cert_packet = next((p for p in packets if p.get("x509_utc_times") or p.get("x509_gen_times")
                        or p.get("x509_algorithm_oids") or p.get("x509_dns")), None)
    if cert_packet is None:
        return None
    times = cert_packet.get("x509_utc_times") or []
    if len(times) < 2:
        times = times + (cert_packet.get("x509_gen_times") or [])
    parsed = [t for t in (_parse_cert_time(value) for value in times) if t]
    not_before = parsed[0] if len(parsed) >= 2 else None
    not_after = parsed[1] if len(parsed) >= 2 else None

    names = cert_packet.get("x509_printable") or cert_packet.get("x509_utf8") or []
    issuer = subject = None
    self_signed = None
    if len(names) >= 2 and len(names) % 2 == 0:
        half = len(names) // 2
        issuer, subject = names[:half], names[half:]
        self_signed = issuer == subject
    common_name = subject[-1] if subject else (names[-1] if names else None)

    oids = cert_packet.get("x509_algorithm_oids") or []
    signature_oid = oids[0] if oids else None
    public_key_oid = oids[1] if len(oids) > 1 else None
    modulus = (cert_packet.get("x509_modulus") or "").strip()
    if modulus.lower().startswith("00"):
        modulus = modulus[2:]
    key_bits = len(modulus) * 4 if modulus and len(modulus) % 2 == 0 else None

    capture_time = datetime.fromtimestamp(cert_packet["ts"], tz=timezone.utc)
    days_at_capture = days_now = None
    valid_at_capture = False
    if not_after:
        days_at_capture = int((not_after - capture_time).total_seconds() // 86400)
        days_now = int((not_after - datetime.now(timezone.utc)).total_seconds() // 86400)
        if not_before:
            valid_at_capture = not_before <= capture_time <= not_after
    return {
        "frame": cert_packet["frame"],
        "not_before": not_before.isoformat() if not_before else None,
        "not_after": not_after.isoformat() if not_after else None,
        "days_to_expiry_at_capture": days_at_capture,
        "days_to_expiry_now": days_now,
        "valid_at_capture": valid_at_capture,
        "issuer": issuer,
        "subject": subject,
        "common_name": common_name,
        "self_signed": self_signed,
        "san": cert_packet.get("x509_dns") or [],
        "key_bits": key_bits,
        "signature_algorithm": SIGNATURE_OIDS.get(signature_oid, signature_oid),
        "public_key_algorithm": SIGNATURE_OIDS.get(public_key_oid, public_key_oid),
    }


def _parse_cert_time(text):
    value = text.replace(" (UTC)", "").replace(" UTC", "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%b %d, %Y %H:%M:%S"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def analyze_https(packets, client):
    """Describe visible TLS phases and classify encrypted traffic behavior.

    TLS 1.3 encrypted handshake records look like application data on the wire.
    We therefore never call a ciphertext record an HTTP request or response.
    """
    ordered = sorted(packets, key=lambda p: p["ts"])
    client_packets = [p for p in ordered if (p["src"], p["sport"]) == client]
    server_packets = [p for p in ordered if (p["src"], p["sport"]) != client]
    handshake_types = lambda p: set(re.split(r"[,;]", p.get("tls_handshake", "")))
    hello = next((p for p in client_packets if "1" in handshake_types(p)), None)
    server_hello = next((p for p in server_packets if "2" in handshake_types(p)
                         and (hello is None or p["ts"] >= hello["ts"])), None)
    if not hello and not server_hello:
        # No handshake was dissected. Say so when TLS records are present, so a
        # sliced or undissected handshake cannot read as "this stream has no TLS".
        if any(p.get("tls_record") or p.get("tls_version") for p in ordered):
            return {"detected": False, "handshake_decoded": False,
                    "sni": None, "alpn_offered": None, "behavior": None,
                    "limitation": ("TLS records are present but no handshake was decoded, "
                                   "so SNI, ALPN and encrypted behaviour are unavailable. "
                                   "A sliced capture (-s 0 needed) or an undissected "
                                   "handshake can cause this.")}
        return None

    def elapsed(later, earlier):
        return round((later["ts"] - earlier["ts"]) * 1000, 3) if later and earlier else None

    # Explicit 23 is the TLS outer application_data record. For TLS 1.3 it
    # also carries encrypted handshake messages; this is a phase boundary only.
    encrypted = [p for p in ordered if "23" in re.split(r"[,;]", p.get("tls_record", ""))]
    # Membership by frame number: a list search here is quadratic in packet count.
    server_frames = {p["frame"] for p in server_packets}
    client_frames = {p["frame"] for p in client_packets}
    first_server_cipher = next((p for p in encrypted if p["frame"] in server_frames and
                                (server_hello is None or p["ts"] >= server_hello["ts"])), None)
    first_client_cipher = next((p for p in encrypted if p["frame"] in client_frames and
                                (server_hello is None or p["ts"] >= server_hello["ts"])), None)
    sni = next((p["tls_sni"] for p in client_packets if p.get("tls_sni")), None)
    alpn = next((p["tls_alpn"] for p in client_packets if p.get("tls_alpn")), None)
    alpn_selected = next((p["tls_alpn"] for p in server_packets if p.get("tls_alpn")), None)

    offered_versions = []
    for code in (hello["tls_supported_version"] if hello else []) or []:
        if code not in offered_versions:
            offered_versions.append(code)
    if not offered_versions and hello and hello.get("tls_version"):
        offered_versions = [hello["tls_version"]]
    offered_ciphers = list(hello["tls_cipher_suites"]) if hello else []
    offered_groups = list(hello["tls_supported_groups"]) if hello else []
    selected_hex = (server_hello["tls_cipher_suites"][0]
                    if server_hello and server_hello.get("tls_cipher_suites") else None)
    version_hex = None
    if server_hello:
        versions = server_hello.get("tls_supported_version") or []
        version_hex = versions[0] if versions else server_hello.get("tls_version") or None
    selected_group = None
    if server_hello:
        selected_group = server_hello.get("tls_key_share_group")
    if not selected_group:
        selected_group = next((p.get("tls_server_named_curve") for p in ordered
                               if p.get("tls_server_named_curve")), None)
    signature_algs = list(hello["tls_sig_algs"]) if hello and hello.get("tls_sig_algs") else []
    weak_sig_algs = [code for code in signature_algs if code in ("0x0201", "0x0202", "0x0203")]

    selected_name = _suite_name(selected_hex) if selected_hex else None
    selected_was_offered = None
    if selected_hex and offered_ciphers:
        selected_was_offered = selected_hex in offered_ciphers
    rating, reasons = _rate_connection(version_hex, selected_hex, selected_name or "",
                                       offered_ciphers, offered_versions, selected_was_offered)

    certificate = _certificate_analysis(ordered)
    if certificate is None:
        if version_hex == "0x0304":
            cert_note = ("TLS 1.3 encrypts the Certificate handshake message, so certificate "
                         "subject, issuer and expiry are not visible without a keylog.")
        else:
            cert_note = ("No certificate message was decoded in this stream; a sliced capture "
                         "or a resumed/abbreviated handshake can omit it.")
    else:
        cert_note = None

    alerts = []
    for p in ordered:
        if p.get("tls_alert_desc") is not None:
            code = p["tls_alert_desc"]
            alerts.append({
                "frame": p["frame"],
                "level": {1: "warning", 2: "fatal"}.get(p.get("tls_alert_level"),
                                                         p.get("tls_alert_level")),
                "code": code,
                "name": TLS_ALERTS.get(code, f"alert {code}"),
            })

    fingerprints = {}
    ja3 = next((p["tls_ja3"] for p in ordered if p.get("tls_ja3")), None)
    ja3_full = next((p["tls_ja3_full"] for p in ordered if p.get("tls_ja3_full")), None)
    ja3s = next((p["tls_ja3s"] for p in ordered if p.get("tls_ja3s")), None)
    ja4 = next((p["tls_ja4"] for p in ordered if p.get("tls_ja4")), None)
    ja4_r = next((p["tls_ja4_r"] for p in ordered if p.get("tls_ja4_r")), None)
    if any((ja3, ja3_full, ja3s, ja4, ja4_r)):
        fingerprints = {"ja3": ja3, "ja3_full": ja3_full, "ja3s": ja3s,
                        "ja4": ja4, "ja4_raw": ja4_r}

    # Guard: a TLS-bearing stream whose records the decoder did not identify
    # must not be classified. Handshake, ChangeCipherSpec and undecoded
    # ciphertext all look like one-directional payload, which would otherwise
    # produce a confident "bulk upload/download" label from key material.
    decoded_records = sum(1 for p in ordered if p.get("tls_record"))
    undecoded_note = None
    if decoded_records == 0:
        undecoded_note = ("TLS records present but the decoder identified no record types, "
                          "so no encrypted traffic shape can be classified.")
        behavior = {"label": "Undetermined encrypted traffic", "confidence": "unknown",
                    "evidence": [f"{len(ordered)} records with no decoded TLS record type",
                                 "Decoded record types unavailable; handshake bytes are not payload"],
                    "metrics": {"decoded_records": 0},
                    "scope": "Traffic behavior not established for this stream."}
    elif not encrypted:
        undecoded_note = ("No application-data (type 23) records were identified, so the "
                          "stream carries no classifiable encrypted payload.")
        behavior = {"label": "Handshake / control only", "confidence": "moderate",
                    "evidence": [f"{decoded_records} decoded TLS records, none application-data",
                                 "No encrypted payload records to classify"],
                    "metrics": {"decoded_records": decoded_records, "application_data_records": 0},
                    "scope": "Traffic behavior not established; no encrypted payload observed."}
    else:
        # Drop visible handshake packets and the first encrypted flights on both
        # sides. This is deliberately approximate; coalesced records remain opaque.
        excluded = {p["frame"] for p in ordered if p.get("tls_handshake")}
        excluded.update(p["frame"] for p in (first_client_cipher, first_server_cipher) if p)
        traffic = [p for p in ordered if p["frame"] not in excluded]
        behavior = classify_stream(traffic, client)

    result = {
        "detected": True, "handshake_decoded": True, "sni": sni, "alpn_offered": alpn,
        "alpn_selected": alpn_selected,
        "client_hello_frame": hello["frame"] if hello else None,
        "server_hello_frame": server_hello["frame"] if server_hello else None,
        "client_hello_to_server_hello_ms": elapsed(server_hello, hello),
        # Usually ~0-1 ms: the ServerHello and first ciphertext record share a
        # flight, so this is an ordering marker, not a key-exchange duration.
        "server_hello_to_first_record_ms": elapsed(first_server_cipher, server_hello),
        "server_hello_to_first_server_cipher_ms": elapsed(first_server_cipher, server_hello),
        "first_client_cipher_frame": first_client_cipher["frame"] if first_client_cipher else None,
        "first_server_cipher_frame": first_server_cipher["frame"] if first_server_cipher else None,
        "decoded_records": decoded_records,
        "undecoded_records": decoded_records == 0,
        "tls_version_offered": [{"hex": code, "name": _version_name(code)}
                                for code in offered_versions],
        "tls_version_negotiated": ({"hex": version_hex, "name": _version_name(version_hex)}
                                   if version_hex else None),
        "cipher_suites_offered": [{"hex": code, "name": _suite_name(code)}
                                  for code in offered_ciphers],
        "cipher_suite_selected": ({"hex": selected_hex, "name": selected_name}
                                  if selected_hex else None),
        "cipher_selected_was_offered": selected_was_offered,
        "key_exchange_groups_offered": [{"hex": code, "name": _group_name(code)}
                                        for code in offered_groups],
        "key_exchange_group_selected": ({"hex": selected_group, "name": _group_name(selected_group)}
                                        if selected_group else None),
        "signature_algorithms_offered": signature_algs,
        "weak_signature_algorithms": weak_sig_algs,
        "crypto_rating": rating,
        "crypto_reasons": reasons,
        "certificate": certificate,
        "certificate_note": cert_note,
        "alerts": alerts,
        "fingerprints": fingerprints,
        "behavior": behavior,
        "limitation": "Ciphertext cannot identify an HTTP method, status, URL, file, or exact request boundary. TLS 1.3 encrypts most handshake messages; outer type 23 can still be handshake data. Timings at one capture point include path delay.",
    }
    if undecoded_note:
        result["limitation"] = undecoded_note + " " + result["limitation"]
    return result
