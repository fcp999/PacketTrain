use anyhow::{bail, Context, Result};
use memmap2::Mmap;
use rusqlite::{params, Connection};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

const REF_SIZE: usize = 32;
const NO_REF: u64 = u64::MAX;

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

fn u32_at(data: &[u8], off: usize, e: Endian) -> Result<u32> {
    let b: [u8; 4] = data
        .get(off..off + 4)
        .context("truncated u32")?
        .try_into()?;
    Ok(match e {
        Endian::Little => u32::from_le_bytes(b),
        Endian::Big => u32::from_be_bytes(b),
    })
}

fn u16_at(data: &[u8], off: usize, e: Endian) -> Result<u16> {
    let b: [u8; 2] = data
        .get(off..off + 2)
        .context("truncated u16")?
        .try_into()?;
    Ok(match e {
        Endian::Little => u16::from_le_bytes(b),
        Endian::Big => u16::from_be_bytes(b),
    })
}

fn u64_at(data: &[u8], off: usize, e: Endian) -> Result<u64> {
    let b: [u8; 8] = data
        .get(off..off + 8)
        .context("truncated u64")?
        .try_into()?;
    Ok(match e {
        Endian::Little => u64::from_le_bytes(b),
        Endian::Big => u64::from_be_bytes(b),
    })
}

#[derive(Clone, Copy, Debug)]
struct TsResolution {
    binary: bool,
    exponent: u8,
    offset_sec: i64,
}

impl Default for TsResolution {
    fn default() -> Self {
        Self {
            binary: false,
            exponent: 6,
            offset_sec: 0,
        }
    }
}

#[derive(Clone, Debug)]
struct InterfaceInfo {
    linktype: u16,
    snaplen: u32,
    ts: TsResolution,
}

fn pow10(n: u32) -> u128 {
    let mut value = 1u128;
    for _ in 0..n {
        value = value.saturating_mul(10);
    }
    value
}

fn ts_to_ns(units: u64, ts: &TsResolution) -> i64 {
    let ns: u128 = if ts.binary {
        let shift = (ts.exponent as u32).min(127);
        ((units as u128).saturating_mul(1_000_000_000u128)) >> shift
    } else {
        let exp = ts.exponent as u32;
        if exp <= 9 {
            (units as u128).saturating_mul(pow10(9 - exp))
        } else {
            (units as u128) / pow10(exp - 9)
        }
    };
    let offset = (ts.offset_sec as i128).saturating_mul(1_000_000_000);
    let total = (ns as i128).saturating_add(offset);
    total.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Endpoint {
    addr: [u8; 16],
    port: u16,
}
impl Ord for Endpoint {
    fn cmp(&self, other: &Self) -> Ordering {
        self.addr.cmp(&other.addr).then(self.port.cmp(&other.port))
    }
}
impl PartialOrd for Endpoint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FlowKey {
    family: u8,
    left: Endpoint,
    right: Endpoint,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FragmentKey {
    family: u8,
    src: [u8; 16],
    dst: [u8; 16],
    ident: u32,
}

struct ParsedPacket {
    key: Option<FlowKey>,
    fragment: Option<FragmentKey>,
    non_initial_fragment: bool,
    src_is_left: bool,
    flags: u8,
    payload: u32,
    zero_window: bool,
    seq: u32,
}

#[derive(Debug)]
struct Flow {
    id: u32,
    generation: u32,
    key: FlowKey,
    // Teardown observed in a generation that never captured a handshake. A SYN
    // afterwards is then unambiguous evidence of a new session.
    fin_seen: bool,
    rst_seen_once: bool,
    handshake_seen: bool,
    // True once any non-SYN packet belongs to this generation. A lone SYN seen
    // afterwards is a reopen, not a handshake retransmission.
    saw_traffic_after_syn: bool,
    first_frame: u32,
    last_frame: u32,
    first_ts_ns: i64,
    last_ts_ns: i64,
    packets: u64,
    captured_bytes: u64,
    payload_bytes: u64,
    left_payload_bytes: u64,
    right_payload_bytes: u64,
    client_is_left: bool,
    syn_seen: bool,
    fin_mask: u8,
    rst_seen: bool,
    zero_window_events: u64,
    payload_frontier: [Option<u32>; 2],
    behind_frontier: u64,
    syn_attempts: u64,
    synack_count: u64,
    closed: bool,
    first_ref: u64,
    last_ref: u64,
}

fn addr4(v: &[u8]) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[..4].copy_from_slice(v);
    a
}
fn canonical(family: u8, src: [u8; 16], sport: u16, dst: [u8; 16], dport: u16) -> (FlowKey, bool) {
    let a = Endpoint {
        addr: src,
        port: sport,
    };
    let b = Endpoint {
        addr: dst,
        port: dport,
    };
    if a <= b {
        (
            FlowKey {
                family,
                left: a,
                right: b,
            },
            true,
        )
    } else {
        (
            FlowKey {
                family,
                left: b,
                right: a,
            },
            false,
        )
    }
}

fn parse_tcp(packet: &[u8], linktype: u32) -> Option<ParsedPacket> {
    if linktype != 1 || packet.len() < 14 {
        return None;
    }
    let mut off = 14usize;
    let mut eth = u16::from_be_bytes(packet[12..14].try_into().ok()?);
    while matches!(eth, 0x8100 | 0x88a8 | 0x9100) {
        if packet.len() < off + 4 {
            return None;
        }
        eth = u16::from_be_bytes(packet[off + 2..off + 4].try_into().ok()?);
        off += 4;
    }
    let (family, src, dst, tcp_off, declared_end, fragment, non_initial) = if eth == 0x0800 {
        if packet.len() < off + 20 {
            return None;
        }
        let ihl = ((packet[off] & 0x0f) as usize) * 4;
        if ihl < 20 || packet.len() < off + ihl || packet[off + 9] != 6 {
            return None;
        }
        let frag = u16::from_be_bytes(packet[off + 6..off + 8].try_into().ok()?);
        let ident = u16::from_be_bytes(packet[off + 4..off + 6].try_into().ok()?) as u32;
        let src = addr4(&packet[off + 12..off + 16]);
        let dst = addr4(&packet[off + 16..off + 20]);
        let fk = if frag & 0x3fff != 0 {
            Some(FragmentKey {
                family: 4,
                src,
                dst,
                ident,
            })
        } else {
            None
        };
        let total = u16::from_be_bytes(packet[off + 2..off + 4].try_into().ok()?) as usize;
        (
            4,
            src,
            dst,
            off + ihl,
            off.saturating_add(total),
            fk,
            frag & 0x1fff != 0,
        )
    } else if eth == 0x86dd {
        if packet.len() < off + 40 || packet[off] >> 4 != 6 {
            return None;
        }
        let mut src = [0u8; 16];
        src.copy_from_slice(&packet[off + 8..off + 24]);
        let mut dst = [0u8; 16];
        dst.copy_from_slice(&packet[off + 24..off + 40]);
        let declared_end =
            off + 40 + u16::from_be_bytes(packet[off + 4..off + 6].try_into().ok()?) as usize;
        let mut next = packet[off + 6];
        let mut cur = off + 40;
        let mut fk = None;
        let mut non_initial = false;
        while matches!(next, 0 | 43 | 44 | 51 | 60) {
            if packet.len() < cur + 2 {
                return None;
            }
            let old = next;
            next = packet[cur];
            if old == 44 {
                if packet.len() < cur + 8 {
                    return None;
                }
                let frag = u16::from_be_bytes(packet[cur + 2..cur + 4].try_into().ok()?);
                let ident = u32::from_be_bytes(packet[cur + 4..cur + 8].try_into().ok()?);
                non_initial = frag & 0xfff8 != 0;
                fk = Some(FragmentKey {
                    family: 6,
                    src,
                    dst,
                    ident,
                });
                cur += 8;
            } else if old == 51 {
                cur += ((packet[cur + 1] as usize) + 2) * 4;
            } else {
                cur += ((packet[cur + 1] as usize) + 1) * 8;
            }
        }
        if next != 6 {
            return None;
        }
        (6, src, dst, cur, declared_end, fk, non_initial)
    } else {
        return None;
    };
    if non_initial {
        return Some(ParsedPacket {
            key: None,
            fragment,
            non_initial_fragment: true,
            src_is_left: false,
            flags: 0,
            payload: 0,
            zero_window: false,
            seq: 0,
        });
    }
    if packet.len() < tcp_off + 20 {
        return None;
    }
    let sport = u16::from_be_bytes(packet[tcp_off..tcp_off + 2].try_into().ok()?);
    let dport = u16::from_be_bytes(packet[tcp_off + 2..tcp_off + 4].try_into().ok()?);
    let data_off = ((packet[tcp_off + 12] >> 4) as usize) * 4;
    if data_off < 20 || packet.len() < tcp_off + data_off || declared_end < tcp_off + data_off {
        return None;
    }
    let (key, src_is_left) = canonical(family, src, sport, dst, dport);
    Some(ParsedPacket {
        key: Some(key),
        fragment,
        non_initial_fragment: false,
        src_is_left,
        flags: packet[tcp_off + 13],
        seq: u32::from_be_bytes(packet[tcp_off+4..tcp_off+8].try_into().ok()?),
        payload: declared_end.saturating_sub(tcp_off + data_off) as u32,
        zero_window: u16::from_be_bytes(packet[tcp_off+14..tcp_off+16].try_into().ok()?) == 0
            && (packet[tcp_off+13] & 0x10 != 0)
            && (packet[tcp_off+13] & 0x02 == 0),
    })
}

fn endpoint_text(family: u8, ep: Endpoint) -> String {
    if family == 4 {
        Ipv4Addr::new(ep.addr[0], ep.addr[1], ep.addr[2], ep.addr[3]).to_string()
    } else {
        Ipv6Addr::from(ep.addr).to_string()
    }
}

fn write_ref(
    w: &mut BufWriter<File>,
    source_offset: u64,
    source_len: u32,
    frame: u32,
    previous: u64,
    flow_id: u32,
    meta: u32,
) -> Result<()> {
    let mut b = [0u8; REF_SIZE];
    b[0..8].copy_from_slice(&source_offset.to_le_bytes());
    b[8..12].copy_from_slice(&source_len.to_le_bytes());
    b[12..16].copy_from_slice(&frame.to_le_bytes());
    b[16..24].copy_from_slice(&previous.to_le_bytes());
    b[24..28].copy_from_slice(&flow_id.to_le_bytes());
    b[28..32].copy_from_slice(&meta.to_le_bytes());
    w.write_all(&b)?;
    Ok(())
}

struct StreamIndex {
    flows: Vec<Flow>,
    active: HashMap<FlowKey, usize>,
    generations: HashMap<FlowKey, u32>,
    fragments: HashMap<FragmentKey, usize>,
    refs: BufWriter<File>,
    ref_count: u64,
    tcp_packets: u64,
    started: Instant,
}

impl StreamIndex {
    fn new(refs: BufWriter<File>, started: Instant) -> Self {
        Self {
            flows: Vec::new(),
            active: HashMap::new(),
            generations: HashMap::new(),
            fragments: HashMap::new(),
            refs,
            ref_count: 0,
            tcp_packets: 0,
            started,
        }
    }

    fn observe(
        &mut self,
        parsed: ParsedPacket,
        frame: u32,
        ts_ns: i64,
        rec_offset: u64,
        rec_len: u32,
        rec_meta: u32,
        captured_len: usize,
    ) -> Result<()> {
        self.tcp_packets += 1;
        let flow_index = if parsed.non_initial_fragment {
            let Some(fk) = parsed.fragment else {
                return Ok(());
            };
            let Some(i) = self.fragments.get(&fk).copied() else {
                return Ok(());
            };
            i
        } else {
            let key = parsed.key.unwrap();
            // A payload-bearing segment whose SYN is absent can belong to a
            // different session that reused the tuple. Sequence numbers that
            // restart below the running maximum are the only reliable signal
            // when no handshake or teardown was captured; opening a new
            // generation stops the two sessions from being summed as one flow.
            // A lone SYN starts a new session when the tuple has already
            // carried traffic, or when the previous generation was closed by a
            // captured FIN/RST. A retransmitted SYN arrives before any traffic
            // and before teardown, so it does not qualify.
            let syn_set = parsed.flags & 0x02 != 0;
            let ack_set = parsed.flags & 0x10 != 0;
            let reopening_syn = syn_set && !ack_set && self.active.get(&key).is_some_and(|i| {
                let flow = &self.flows[*i];
                flow.packets > 0
                    && ((flow.handshake_seen && flow.saw_traffic_after_syn) || flow.closed)
            });
            let make_new = match self.active.get(&key) {
                None => true,
                // A reopen without a SYN is not split: a retransmission and a
                // new session are indistinguishable once the handshake and
                // teardown are both outside the capture.
                Some(_) => reopening_syn,
            };
            if make_new {
                let generation = *self.generations.entry(key).and_modify(|g| *g += 1).or_insert(0);
                let i = self.flows.len();
                self.flows.push(Flow {
                    id: i as u32,
                    generation,
                    key,
                    fin_seen: false,
                    rst_seen_once: false,
                    // True only when this generation was opened by a SYN we
                    // captured; otherwise the handshake lies outside the file.
                    handshake_seen: false,
                    saw_traffic_after_syn: false,
                    first_frame: frame,
                    last_frame: frame,
                    first_ts_ns: 0,
                    last_ts_ns: 0,
                    packets: 0,
                    captured_bytes: 0,
                    payload_bytes: 0,
                    left_payload_bytes: 0,
                    right_payload_bytes: 0,
                    client_is_left: parsed.src_is_left,
                    syn_seen: false,
                    fin_mask: 0,
                    rst_seen: false,
                    zero_window_events: 0,
                    payload_frontier: [None; 2],
                    behind_frontier: 0,
                    syn_attempts: 0,
                    synack_count: 0,
                    closed: false,
                    first_ref: NO_REF,
                    last_ref: NO_REF,
                });
                self.active.insert(key, i);
                i
            } else {
                *self.active.get(&key).unwrap()
            }
        };
        if let Some(fk) = parsed.fragment {
            self.fragments.insert(fk, flow_index);
        }
        let flow = &mut self.flows[flow_index];
        if flow.packets == 0 {
            flow.first_ts_ns = ts_ns;
        }
        flow.last_ts_ns = ts_ns;
        flow.last_frame = frame;
        flow.packets += 1;
        flow.captured_bytes += captured_len as u64;
        if !parsed.non_initial_fragment {
            flow.payload_bytes += parsed.payload as u64;
            if parsed.src_is_left {
                flow.left_payload_bytes += parsed.payload as u64;
            } else {
                flow.right_payload_bytes += parsed.payload as u64;
            }
            let syn = parsed.flags & 2 != 0;
            let fin = parsed.flags & 1 != 0;
            let rst = parsed.flags & 4 != 0;
            flow.handshake_seen |= syn;
            if syn {
                if parsed.flags & 0x10 == 0 {
                    flow.syn_attempts += 1;
                } else {
                    flow.synack_count += 1;
                }
            }
            // A low sequence can be reordering or duplication as well as a retry.
            if parsed.payload > 0 {
                let side = parsed.src_is_left as usize;
                let start = parsed.seq.wrapping_add(syn as u32);
                let end = start.wrapping_add(parsed.payload);
                let frontier = flow.payload_frontier[side];
                if let Some(high) = frontier {
                    if (start.wrapping_sub(high) as i32) < 0 {
                        flow.behind_frontier += 1;
                    }
                }
                if frontier.map_or(true, |high| (end.wrapping_sub(high) as i32) > 0) {
                    flow.payload_frontier[side] = Some(end);
                }
            }
            // Any ACK-without-SYN or payload-bearing segment proves the
            // handshake, if captured at all, is behind us. A SYN that follows
            // is therefore a reopen rather than a retransmitted handshake.
            if !syn && (parsed.flags & 0x10 != 0 || parsed.payload > 0) {
                flow.saw_traffic_after_syn = true;
            }
            flow.syn_seen |= syn;
            if fin {
                flow.fin_mask |= if parsed.src_is_left { 1 } else { 2 };
            }
            flow.rst_seen |= rst;
            flow.rst_seen_once |= rst;
            flow.fin_seen |= fin;
            flow.zero_window_events += u64::from(parsed.zero_window);
            flow.closed |= rst || flow.fin_mask == 3;
        }
        let last_ref = self.flows[flow_index].last_ref;
        let flow_id = self.flows[flow_index].id;
        let idx = self.ref_count;
        write_ref(
            &mut self.refs,
            rec_offset,
            rec_len,
            frame,
            last_ref,
            flow_id,
            rec_meta,
        )?;
        let flow = &mut self.flows[flow_index];
        if flow.first_ref == NO_REF {
            flow.first_ref = idx;
        }
        flow.last_ref = idx;
        self.ref_count += 1;
        if frame % 1_000_000 == 0 {
            eprintln!(
                "indexed frame={frame} flows={} elapsed={:.2}s",
                self.flows.len(),
                self.started.elapsed().as_secs_f64()
            );
        }
        Ok(())
    }
}

fn scan(source: &Path, out: &Path) -> Result<()> {
    fs::create_dir_all(out)?;
    let ready = out.join("READY");
    if ready.exists() {
        fs::remove_file(&ready)?;
    }
    let started = Instant::now();
    let file = File::open(source)?;
    let map = unsafe { Mmap::map(&file)? };
    if map.len() < 4 {
        bail!("capture is too short to identify its format");
    }
    let refs_tmp = out.join("refs.bin.tmp");
    let mut state = StreamIndex::new(
        BufWriter::with_capacity(4 << 20, File::create(&refs_tmp)?),
        started,
    );
    let mut frame = 0u32;
    let is_pcapng = map[0..4] == [0x0a, 0x0d, 0x0d, 0x0a];
    // (section, interface, linktype, snaplen, ts_binary, ts_exponent, ts_offset, big_endian)
    let mut interface_rows: Vec<(u32, u32, u16, u32, u8, u8, i64, u8)> = Vec::new();
    let format: &str;
    let timestamp_precision: String;
    let linktype_meta: String;

    if !is_pcapng {
        if map.len() < 24 {
            bail!("capture is shorter than a PCAP header");
        }
        let (endian, nanos) = match &map[0..4] {
            [0xd4, 0xc3, 0xb2, 0xa1] => (Endian::Little, false),
            [0xa1, 0xb2, 0xc3, 0xd4] => (Endian::Big, false),
            [0x4d, 0x3c, 0xb2, 0xa1] => (Endian::Little, true),
            [0xa1, 0xb2, 0x3c, 0x4d] => (Endian::Big, true),
            _ => bail!("unrecognised capture header: only classic PCAP and PCAPNG are supported"),
        };
        let linktype = u32_at(&map, 20, endian)?;
        if linktype != 1 {
            bail!("stage A supports Ethernet PCAP only (linktype {linktype})");
        }
        format = "pcap";
        linktype_meta = linktype.to_string();
        timestamp_precision = if nanos { "nanosecond".into() } else { "microsecond".into() };
        let mut pos = 24usize;
        while pos + 16 <= map.len() {
            let rec = pos;
            let sec = u32_at(&map, pos, endian)?;
            let frac = u32_at(&map, pos + 4, endian)?;
            let incl = u32_at(&map, pos + 8, endian)? as usize;
            pos += 16;
            if incl > map.len() - pos {
                bail!("truncated packet record at frame {}", frame + 1);
            }
            frame = frame
                .checked_add(1)
                .context("capture exceeds u32 frame numbers")?;
            let packet = &map[pos..pos + incl];
            pos += incl;
            let ts_ns = (sec as i64) * 1_000_000_000 + (frac as i64) * if nanos { 1 } else { 1000 };
            if let Some(parsed) = parse_tcp(packet, linktype) {
                state.observe(
                    parsed,
                    frame,
                    ts_ns,
                    rec as u64,
                    (16 + incl) as u32,
                    0,
                    incl,
                )?;
            }
        }
    } else {
        format = "pcapng";
        linktype_meta = "mixed".into();
        timestamp_precision = "pcapng-interface".into();
        let mut pos = 0usize;
        let mut endian = Endian::Little;
        let mut sections: Vec<Vec<InterfaceInfo>> = Vec::new();
        let mut section_big: Vec<bool> = Vec::new();
        while pos + 12 <= map.len() {
            if map[pos..pos + 4] == [0x0a, 0x0d, 0x0d, 0x0a] {
                if pos + 28 > map.len() {
                    bail!("truncated pcapng section header at offset {pos}");
                }
                endian = match &map[pos + 8..pos + 12] {
                    [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
                    [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
                    _ => bail!("invalid pcapng byte-order magic at offset {pos}"),
                };
                let bl = u32_at(&map, pos + 4, endian)? as usize;
                if bl < 28
                    || bl % 4 != 0
                    || pos.checked_add(bl).map_or(true, |e| e > map.len())
                {
                    bail!("malformed pcapng section header at offset {pos}");
                }
                if u32_at(&map, pos + bl - 4, endian)? as usize != bl {
                    bail!("pcapng section block length mismatch at offset {pos}");
                }
                sections.push(Vec::new());
                section_big.push(matches!(endian, Endian::Big));
                pos += bl;
                continue;
            }
            if sections.is_empty() {
                bail!("pcapng packet data appears before a section header");
            }
            let btype = u32_at(&map, pos, endian)?;
            let bl = u32_at(&map, pos + 4, endian)? as usize;
            if bl < 12
                || bl % 4 != 0
                || pos.checked_add(bl).map_or(true, |e| e > map.len())
            {
                bail!("malformed pcapng block at offset {pos}");
            }
            if u32_at(&map, pos + bl - 4, endian)? as usize != bl {
                bail!("pcapng block length mismatch at offset {pos}");
            }
            let section_index = sections.len() - 1;
            match btype {
                0x00000001 => {
                    if bl < 20 {
                        bail!("truncated pcapng interface block at offset {pos}");
                    }
                    let linktype = u16_at(&map, pos + 8, endian)?;
                    let snaplen = u32_at(&map, pos + 12, endian)?;
                    let mut ts = TsResolution::default();
                    let option_end = pos + bl - 4;
                    let mut o = pos + 16;
                    while o + 4 <= option_end {
                        let code = u16_at(&map, o, endian)?;
                        let olen = u16_at(&map, o + 2, endian)? as usize;
                        if code == 0 {
                            break;
                        }
                        let vstart = o + 4;
                        if vstart + olen > option_end {
                            bail!("truncated pcapng interface option at offset {o}");
                        }
                        match code {
                            9 if olen >= 1 => {
                                let b = map[vstart];
                                if b & 0x80 != 0 {
                                    ts.binary = true;
                                    ts.exponent = b & 0x7f;
                                } else {
                                    ts.binary = false;
                                    ts.exponent = b;
                                }
                            }
                            14 if olen >= 8 => {
                                ts.offset_sec = u64_at(&map, vstart, endian)? as i64;
                            }
                            _ => {}
                        }
                        o = vstart + ((olen + 3) & !3);
                    }
                    sections[section_index].push(InterfaceInfo {
                        linktype,
                        snaplen,
                        ts,
                    });
                }
                0x00000006 | 0x00000002 => {
                    if bl < 32 {
                        bail!("truncated pcapng packet block at offset {pos}");
                    }
                    let iface = if btype == 6 {
                        u32_at(&map, pos + 8, endian)?
                    } else {
                        u16_at(&map, pos + 8, endian)? as u32
                    };
                    let Some(info) = sections[section_index].get(iface as usize) else {
                        bail!("pcapng packet references unknown interface {iface}");
                    };
                    let ts_high = u32_at(&map, pos + 12, endian)? as u64;
                    let ts_low = u32_at(&map, pos + 16, endian)? as u64;
                    let caplen = u32_at(&map, pos + 20, endian)? as usize;
                    if caplen > bl - 32 {
                        bail!("pcapng packet data exceeds its block at offset {pos}");
                    }
                    frame = frame
                        .checked_add(1)
                        .context("capture exceeds u32 frame numbers")?;
                    let packet = &map[pos + 28..pos + 28 + caplen];
                    let ts_ns = ts_to_ns((ts_high << 32) | ts_low, &info.ts);
                    let meta = (iface & 0xffff)
                        | ((section_index as u32) << 16)
                        | (if section_big[section_index] { 1u32 << 31 } else { 0 });
                    if let Some(parsed) = parse_tcp(packet, info.linktype as u32) {
                        state.observe(parsed, frame, ts_ns, pos as u64, bl as u32, meta, caplen)?;
                    }
                }
                0x00000003 => {
                    if bl < 16 {
                        bail!("truncated pcapng simple packet block at offset {pos}");
                    }
                    let Some(info) = sections[section_index].get(0) else {
                        bail!("pcapng simple packet block has no interface");
                    };
                    let origlen = u32_at(&map, pos + bl - 8, endian)? as usize;
                    let data_area = bl - 16;
                    let snaplen = info.snaplen as usize;
                    let caplen = if origlen <= data_area {
                        origlen
                    } else if snaplen > 0 {
                        snaplen.min(data_area)
                    } else {
                        data_area
                    };
                    if caplen > data_area {
                        bail!("invalid pcapng simple packet length at offset {pos}");
                    }
                    frame = frame
                        .checked_add(1)
                        .context("capture exceeds u32 frame numbers")?;
                    let packet = &map[pos + 8..pos + 8 + caplen];
                    let meta = ((section_index as u32) << 16)
                        | (if section_big[section_index] { 1u32 << 31 } else { 0 });
                    if let Some(parsed) = parse_tcp(packet, info.linktype as u32) {
                        state.observe(parsed, frame, 0, pos as u64, bl as u32, meta, caplen)?;
                    }
                }
                _ => {}
            }
            pos += bl;
        }
        if sections.is_empty() {
            bail!("pcapng capture has no section header block");
        }
        for (section, list) in sections.iter().enumerate() {
            for (interface, info) in list.iter().enumerate() {
                interface_rows.push((
                    section as u32,
                    interface as u32,
                    info.linktype,
                    info.snaplen,
                    if info.ts.binary { 1 } else { 0 },
                    info.ts.exponent,
                    info.ts.offset_sec,
                    if section_big[section] { 1 } else { 0 },
                ));
            }
        }
    }

    state.refs.flush()?;
    state.refs.get_ref().sync_all()?;
    let db_tmp = out.join("capture.sqlite.tmp");
    if db_tmp.exists() {
        fs::remove_file(&db_tmp)?;
    }
    let mut db = Connection::open(&db_tmp)?;
    db.execute_batch("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
      CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
      CREATE TABLE interfaces(section INTEGER NOT NULL,interface INTEGER NOT NULL,
       linktype INTEGER NOT NULL,snaplen INTEGER NOT NULL,ts_binary INTEGER NOT NULL,
       ts_exponent INTEGER NOT NULL,ts_offset INTEGER NOT NULL,big_endian INTEGER NOT NULL,
       PRIMARY KEY(section,interface));
      CREATE TABLE flows(id INTEGER PRIMARY KEY,generation INTEGER NOT NULL,family INTEGER NOT NULL,
       left_addr TEXT NOT NULL,left_port INTEGER NOT NULL,right_addr TEXT NOT NULL,right_port INTEGER NOT NULL,
       first_frame INTEGER NOT NULL,last_frame INTEGER NOT NULL,first_ts_ns INTEGER NOT NULL,last_ts_ns INTEGER NOT NULL,
       packets INTEGER NOT NULL,captured_bytes INTEGER NOT NULL,payload_bytes INTEGER NOT NULL,
       left_payload_bytes INTEGER NOT NULL,right_payload_bytes INTEGER NOT NULL,client_is_left INTEGER NOT NULL,
       syn_seen INTEGER NOT NULL,fin_mask INTEGER NOT NULL,rst_seen INTEGER NOT NULL,zero_window_events INTEGER NOT NULL,closed INTEGER NOT NULL,first_ref INTEGER NOT NULL,last_ref INTEGER NOT NULL,
       behind_frontier INTEGER NOT NULL,syn_attempts INTEGER NOT NULL,synack_count INTEGER NOT NULL,
       analysis_state TEXT NOT NULL DEFAULT 'pending');")?;
    let meta = fs::metadata(source)?;
    let mtime = meta.modified()?.duration_since(UNIX_EPOCH)?.as_nanos();
    let entries = [
        ("format", format.to_string()),
        (
            "source_path",
            fs::canonicalize(source)?.display().to_string(),
        ),
        ("source_size", meta.len().to_string()),
        ("source_mtime_ns", mtime.to_string()),
        ("linktype", linktype_meta),
        ("timestamp_precision", timestamp_precision),
        ("frames", frame.to_string()),
        ("tcp_packets", state.tcp_packets.to_string()),
        ("flows", state.flows.len().to_string()),
        ("refs", state.ref_count.to_string()),
        ("index_seconds", started.elapsed().as_secs_f64().to_string()),
        ("index_version", env!("CARGO_PKG_VERSION").into()),
    ];
    {
        let tx = db.transaction()?;
        for (k, v) in entries {
            tx.execute(
                "INSERT INTO metadata(key,value) VALUES(?1,?2)",
                params![k, v],
            )?;
        }
        {
            let mut st = tx.prepare(
                "INSERT INTO interfaces(section,interface,linktype,snaplen,ts_binary,ts_exponent,ts_offset,big_endian) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            )?;
            for row in &interface_rows {
                st.execute(params![
                    row.0, row.1, row.2, row.3, row.4, row.5, row.6, row.7
                ])?;
            }
        }
        {
            let mut st=tx.prepare("INSERT INTO flows(id,generation,family,left_addr,left_port,right_addr,right_port,first_frame,last_frame,first_ts_ns,last_ts_ns,packets,captured_bytes,payload_bytes,left_payload_bytes,right_payload_bytes,client_is_left,syn_seen,fin_mask,rst_seen,zero_window_events,closed,first_ref,last_ref,behind_frontier,syn_attempts,synack_count) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27)")?;
            for f in &state.flows {
                st.execute(params![
                    f.id,
                    f.generation,
                    f.key.family,
                    endpoint_text(f.key.family, f.key.left),
                    f.key.left.port,
                    endpoint_text(f.key.family, f.key.right),
                    f.key.right.port,
                    f.first_frame,
                    f.last_frame,
                    f.first_ts_ns,
                    f.last_ts_ns,
                    f.packets,
                    f.captured_bytes,
                    f.payload_bytes,
                    f.left_payload_bytes,
                    f.right_payload_bytes,
                    f.client_is_left as u8,
                    f.syn_seen as u8,
                    f.fin_mask,
                    f.rst_seen as u8,
                    f.zero_window_events,
                    f.closed as u8,
                    f.first_ref,
                    f.last_ref,
                    f.behind_frontier,
                    f.syn_attempts,
                    f.synack_count
                ])?;
            }
        }
        tx.commit()?;
    }
    db.close().map_err(|(_, e)| e)?;
    let refs_final = out.join("refs.bin");
    let db_final = out.join("capture.sqlite");
    if refs_final.exists() {
        fs::remove_file(&refs_final)?;
    }
    if db_final.exists() {
        fs::remove_file(&db_final)?;
    }
    fs::rename(refs_tmp, refs_final)?;
    fs::rename(db_tmp, db_final)?;
    fs::write(
        &ready,
        format!("packettrain-index {}\n", env!("CARGO_PKG_VERSION")),
    )?;
    println!(
        "indexed frames={frame} tcp_packets={} flows={} refs={} seconds={:.3}",
        state.tcp_packets,
        state.flows.len(),
        state.ref_count,
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

fn metadata_value(db: &Connection, key: &str) -> Result<String> {
    Ok(
        db.query_row("SELECT value FROM metadata WHERE key=?1", [key], |r| {
            r.get(0)
        })?,
    )
}
fn extract(index: &Path, flow_id: u32, out: &Path) -> Result<()> {
    let started = Instant::now();
    if !index.join("READY").is_file() {
        bail!("index is incomplete; rebuild it");
    }
    let db = Connection::open(index.join("capture.sqlite"))?;
    let source = PathBuf::from(metadata_value(&db, "source_path")?);
    let expected_size: u64 = metadata_value(&db, "source_size")?.parse()?;
    let expected_mtime: u128 = metadata_value(&db, "source_mtime_ns")?.parse()?;
    let source_meta = fs::metadata(&source)?;
    let actual_mtime = source_meta
        .modified()?
        .duration_since(UNIX_EPOCH)?
        .as_nanos();
    if source_meta.len() != expected_size || actual_mtime != expected_mtime {
        bail!("source capture changed; rebuild the index");
    }
    let format = metadata_value(&db, "format").unwrap_or_else(|_| "pcap".into());
    let mut interfaces: HashMap<(u32, u16), InterfaceInfo> = HashMap::new();
    if format == "pcapng" {
        let mut stmt = db.prepare(
            "SELECT section,interface,linktype,snaplen,ts_binary,ts_exponent,ts_offset FROM interfaces",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, u32>(0)?,
                r.get::<_, u16>(1)?,
                InterfaceInfo {
                    linktype: r.get::<_, u16>(2)?,
                    snaplen: r.get::<_, u32>(3)?,
                    ts: TsResolution {
                        binary: r.get::<_, u8>(4)? != 0,
                        exponent: r.get::<_, u8>(5)?,
                        offset_sec: r.get::<_, i64>(6)?,
                    },
                },
            ))
        })?;
        for row in rows {
            let (section, interface, info) = row?;
            interfaces.insert((section, interface), info);
        }
    }
    let (last_ref, packets): (u64, u64) = db.query_row(
        "SELECT last_ref,packets FROM flows WHERE id=?1",
        [flow_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let refs_file = File::open(index.join("refs.bin"))?;
    let refs = unsafe { Mmap::map(&refs_file)? };
    let mut chain = Vec::with_capacity(packets as usize);
    let mut current = last_ref;
    while current != NO_REF {
        let off = (current as usize)
            .checked_mul(REF_SIZE)
            .context("reference offset overflow")?;
        let row = refs
            .get(off..off + REF_SIZE)
            .context("reference outside refs.bin")?;
        let source_offset = u64::from_le_bytes(row[0..8].try_into()?);
        let source_len = u32::from_le_bytes(row[8..12].try_into()?);
        let frame = u32::from_le_bytes(row[12..16].try_into()?);
        let previous = u64::from_le_bytes(row[16..24].try_into()?);
        let owner = u32::from_le_bytes(row[24..28].try_into()?);
        let meta = u32::from_le_bytes(row[28..32].try_into()?);
        if owner != flow_id {
            bail!("reference chain crossed into flow {owner}");
        }
        chain.push((frame, source_offset, source_len, meta));
        current = previous;
        if chain.len() > packets as usize {
            bail!("reference chain cycle detected");
        }
    }
    chain.reverse();
    if chain.len() != packets as usize {
        bail!("flow expected {packets} references, found {}", chain.len());
    }
    let source_file = File::open(&source)?;
    let capture = unsafe { Mmap::map(&source_file)? };
    let temp = out.with_extension("part");
    let mut writer = BufWriter::with_capacity(
        1 << 20,
        OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temp)?,
    );
    if format == "pcapng" {
        // Synthesize a classic nanosecond PCAP from the referenced PCAPNG
        // packet blocks. TShark reads it exactly like a native capture while
        // the extracted file stays bounded to this flow.
        let mut header = [0u8; 24];
        header[0..4].copy_from_slice(&[0x4d, 0x3c, 0xb2, 0xa1]);
        header[4..6].copy_from_slice(&2u16.to_le_bytes());
        header[6..8].copy_from_slice(&4u16.to_le_bytes());
        header[16..20].copy_from_slice(&262144u32.to_le_bytes());
        header[20..24].copy_from_slice(&1u32.to_le_bytes());
        writer.write_all(&header)?;
        for (frame, off, block_len, meta) in &chain {
            let e = if meta & (1u32 << 31) != 0 {
                Endian::Big
            } else {
                Endian::Little
            };
            let section = (meta >> 16) & 0x7fff;
            let interface = (meta & 0xffff) as u16;
            let info = interfaces
                .get(&(section, interface))
                .with_context(|| format!("missing PCAPNG interface metadata for frame {frame}"))?;
            let off = *off as usize;
            let bl = *block_len as usize;
            let btype = u32_at(&capture, off, e)?;
            let (ts_ns, caplen, origlen, data_off) = match btype {
                6 | 2 => {
                    let ts_high = u32_at(&capture, off + 12, e)? as u64;
                    let ts_low = u32_at(&capture, off + 16, e)? as u64;
                    let caplen = u32_at(&capture, off + 20, e)? as usize;
                    let origlen = u32_at(&capture, off + 24, e)?;
                    if bl < 32 || caplen > bl - 32 {
                        bail!("truncated PCAPNG packet block in index for frame {frame}");
                    }
                    (
                        ts_to_ns((ts_high << 32) | ts_low, &info.ts),
                        caplen,
                        origlen,
                        off + 28,
                    )
                }
                3 => {
                    if bl < 16 {
                        bail!("truncated PCAPNG simple packet block in index for frame {frame}");
                    }
                    let origlen = u32_at(&capture, off + bl - 8, e)? as usize;
                    let data_area = bl - 16;
                    let snaplen = info.snaplen as usize;
                    let caplen = if origlen <= data_area {
                        origlen
                    } else if snaplen > 0 {
                        snaplen.min(data_area)
                    } else {
                        data_area
                    };
                    if caplen > data_area {
                        bail!("invalid PCAPNG simple packet length for frame {frame}");
                    }
                    (0i64, caplen, origlen as u32, off + 8)
                }
                _ => bail!("index reference for frame {frame} is not a PCAPNG packet block"),
            };
            let ts_sec = ts_ns.div_euclid(1_000_000_000);
            let ts_nsec = ts_ns.rem_euclid(1_000_000_000);
            if !(0..=u32::MAX as i64).contains(&ts_sec) {
                bail!("PCAPNG timestamp for frame {frame} is outside classic PCAP range");
            }
            writer.write_all(&(ts_sec as u32).to_le_bytes())?;
            writer.write_all(&(ts_nsec as u32).to_le_bytes())?;
            writer.write_all(&(caplen as u32).to_le_bytes())?;
            writer.write_all(&origlen.to_le_bytes())?;
            writer.write_all(
                capture
                    .get(data_off..data_off + caplen)
                    .context("PCAPNG packet data outside capture")?,
            )?;
        }
    } else {
        writer.write_all(&capture[0..24])?;
        for (_, off, len, _) in &chain {
            let a = *off as usize;
            let b = a + *len as usize;
            writer.write_all(capture.get(a..b).context("source record outside capture")?)?;
        }
    }
    writer.flush()?;
    writer.get_ref().sync_all()?;
    fs::rename(&temp, out)?;
    println!(
        "extracted flow={flow_id} packets={} bytes={} seconds={:.4}",
        chain.len(),
        fs::metadata(out)?.len(),
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_packet(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut p = vec![0u8; 14 + total];
        p[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = 14;
        p[ip] = 0x45;
        p[ip + 2..ip + 4].copy_from_slice(&(total as u16).to_be_bytes());
        p[ip + 8] = 64;
        p[ip + 9] = 6;
        p[ip + 12..ip + 16].copy_from_slice(&src);
        p[ip + 16..ip + 20].copy_from_slice(&dst);
        let t = ip + 20;
        p[t..t + 2].copy_from_slice(&sport.to_be_bytes());
        p[t + 2..t + 4].copy_from_slice(&dport.to_be_bytes());
        p[t + 12] = 0x50;
        p[t + 13] = flags;
        p[t + 20..].copy_from_slice(payload);
        p
    }
    fn write_fixture(path: &Path) -> Result<()> {
        let mut f = File::create(path)?;
        let mut h = [0u8; 24];
        h[0..4].copy_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        h[4..6].copy_from_slice(&2u16.to_le_bytes());
        h[6..8].copy_from_slice(&4u16.to_le_bytes());
        h[16..20].copy_from_slice(&65535u32.to_le_bytes());
        h[20..24].copy_from_slice(&1u32.to_le_bytes());
        f.write_all(&h)?;
        let a = [192, 0, 2, 1];
        let b = [198, 51, 100, 2];
        let c = [203, 0, 113, 3];
        let packets = vec![
            tcp_packet(a, b, 50000, 80, 0x02, &[]),
            tcp_packet(b, a, 80, 50000, 0x12, &[]),
            // Teardown is FIN+ACK, not RST: the next SYN must open a new
            // generation rather than being read as a handshake retransmission.
            tcp_packet(a, b, 50000, 80, 0x11, &[]),
            tcp_packet(a, b, 50000, 80, 0x02, &[]),
            tcp_packet(b, a, 80, 50000, 0x04, &[]),
            tcp_packet(c, b, 40000, 443, 0x18, b"hello"),
        ];
        for (i, p) in packets.iter().enumerate() {
            f.write_all(&(i as u32 + 1).to_le_bytes())?;
            f.write_all(&0u32.to_le_bytes())?;
            f.write_all(&(p.len() as u32).to_le_bytes())?;
            f.write_all(&(p.len() as u32).to_le_bytes())?;
            f.write_all(p)?;
        }
        Ok(())
    }
    fn packet_count(path: &Path) -> Result<u32> {
        let d = fs::read(path)?;
        let mut p = 24;
        let mut n = 0;
        while p + 16 <= d.len() {
            let l = u32::from_le_bytes(d[p + 8..p + 12].try_into()?) as usize;
            p += 16 + l;
            n += 1;
        }
        Ok(n)
    }
    #[test]
    fn zero_window_requires_ack_and_excludes_syn() {
        let a = [192, 0, 2, 1];
        let b = [198, 51, 100, 2];
        let mut ack = tcp_packet(a, b, 40000, 443, 0x10, &[]);
        assert!(parse_tcp(&ack, 1).unwrap().zero_window);
        ack[14 + 20 + 14..14 + 20 + 16].copy_from_slice(&2048u16.to_be_bytes());
        assert!(!parse_tcp(&ack, 1).unwrap().zero_window);
        let synack = tcp_packet(a, b, 40000, 443, 0x12, &[]);
        assert!(!parse_tcp(&synack, 1).unwrap().zero_window);
    }

    /// Build one classic-PCAP file from pre-serialized Ethernet frames.
    fn write_frames(path: &Path, frames: &[Vec<u8>]) -> Result<()> {
        let mut f = File::create(path)?;
        let mut h = [0u8; 24];
        h[0..4].copy_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        h[4..6].copy_from_slice(&2u16.to_le_bytes());
        h[6..8].copy_from_slice(&4u16.to_le_bytes());
        h[16..20].copy_from_slice(&65535u32.to_le_bytes());
        h[20..24].copy_from_slice(&1u32.to_le_bytes());
        f.write_all(&h)?;
        for (i, p) in frames.iter().enumerate() {
            f.write_all(&(i as u32 + 1).to_le_bytes())?;
            f.write_all(&0u32.to_le_bytes())?;
            f.write_all(&(p.len() as u32).to_le_bytes())?;
            f.write_all(&(p.len() as u32).to_le_bytes())?;
            f.write_all(p)?;
        }
        Ok(())
    }

    fn write_pcapng(path: &Path, frames: &[Vec<u8>], e: Endian) -> Result<()> {
        let u16b = |v: u16| match e {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        };
        let u32b = |v: u32| match e {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        };
        let mut f = File::create(path)?;
        // Section Header Block (28 bytes).
        f.write_all(&u32b(0x0a0d0d0a))?;
        f.write_all(&u32b(28))?;
        f.write_all(&match e {
            Endian::Little => [0x4d, 0x3c, 0x2b, 0x1a],
            Endian::Big => [0x1a, 0x2b, 0x3c, 0x4d],
        })?;
        f.write_all(&u16b(1))?;
        f.write_all(&u16b(0))?;
        f.write_all(&(-1i64).to_le_bytes())?;
        f.write_all(&u32b(28))?;
        // Interface Description Block (20 bytes), Ethernet.
        f.write_all(&u32b(1))?;
        f.write_all(&u32b(20))?;
        f.write_all(&u16b(1))?;
        f.write_all(&u16b(0))?;
        f.write_all(&u32b(262144))?;
        f.write_all(&u32b(20))?;
        for (i, packet) in frames.iter().enumerate() {
            let padded = (packet.len() + 3) & !3;
            let total = (32 + padded) as u32;
            let units = (1_700_000_000u64 + i as u64) * 1_000_000;
            f.write_all(&u32b(6))?;
            f.write_all(&u32b(total))?;
            f.write_all(&u32b(0))?;
            f.write_all(&u32b((units >> 32) as u32))?;
            f.write_all(&u32b(units as u32))?;
            f.write_all(&u32b(packet.len() as u32))?;
            f.write_all(&u32b(packet.len() as u32))?;
            f.write_all(packet)?;
            f.write_all(&vec![0u8; padded - packet.len()])?;
            f.write_all(&u32b(total))?;
        }
        Ok(())
    }

    fn with_ack(mut packet: Vec<u8>, ack: u32) -> Vec<u8> {
        packet[14 + 20 + 8..14 + 20 + 12].copy_from_slice(&ack.to_be_bytes());
        packet
    }

    fn flow_shapes(root: &Path, frames: &[Vec<u8>]) -> Result<Vec<(i64, i64)>> {
        fs::create_dir_all(root)?;
        let source = root.join("f.pcap");
        let index = root.join("f.ptindex");
        write_frames(&source, frames)?;
        scan(&source, &index)?;
        let db = Connection::open(index.join("capture.sqlite"))?;
        let shapes = db
            .prepare("SELECT generation,packets FROM flows ORDER BY id")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(shapes)
    }

    fn scratch(name: &str) -> PathBuf {
        env::temp_dir().join(format!(
            "packettrain-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn retransmission_within_a_session_does_not_split_the_flow() -> Result<()> {
        let a = [192, 0, 2, 1];
        let b = [198, 51, 100, 2];
        let retransmitted = tcp_packet(a, b, 50000, 80, 0x18, b"abcdef");
        let frames = vec![retransmitted.clone(), retransmitted];
        let root = scratch("retrans");
        let shapes = flow_shapes(&root, &frames)?;
        assert_eq!(shapes, vec![(0, 2)]);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn handshake_then_sequence_continues_in_one_flow() -> Result<()> {
        let a = [192, 0, 2, 1];
        let b = [198, 51, 100, 2];
        let syn = tcp_packet(a, b, 50000, 80, 0x02, &[]);
        let synack = with_ack(tcp_packet(b, a, 80, 50000, 0x12, &[]), 5001);
        let third = with_ack(tcp_packet(a, b, 50000, 80, 0x10, &[]), 9001);
        let data = with_ack(tcp_packet(a, b, 50000, 80, 0x18, b"hello"), 9001);
        let root = scratch("handshake");
        let shapes = flow_shapes(&root, &[syn, synack, third, data])?;
        assert_eq!(shapes, vec![(0, 4)]);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn closing_and_reopening_with_syn_makes_a_new_generation() -> Result<()> {
        let a = [192, 0, 2, 1];
        let b = [198, 51, 100, 2];
        let first = tcp_packet(a, b, 50000, 80, 0x02, &[]);
        // Both sides must FIN for the flow to be marked closed; a lone FIN is
        // correctly treated as a half-close.
        let client_fin = tcp_packet(a, b, 50000, 80, 0x11, &[]);
        let server_fin = tcp_packet(b, a, 80, 50000, 0x11, &[]);
        let reopened = tcp_packet(a, b, 50000, 80, 0x02, &[]);
        let root = scratch("reopen");
        let shapes = flow_shapes(&root, &[first, client_fin, server_fin, reopened])?;
        assert_eq!(shapes, vec![(0, 3), (1, 1)]);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn synless_reuse_after_teardown_is_not_split() -> Result<()> {
        // Honest limitation: with no SYN captured, a reopen is indistinguishable
        // from a retransmission, so the segments must stay in one generation
        // rather than being guessed apart.
        let a = [192, 0, 2, 1];
        let b = [198, 51, 100, 2];
        let first = tcp_packet(a, b, 50000, 80, 0x18, b"first");
        let client_fin = tcp_packet(a, b, 50000, 80, 0x11, &[]);
        let server_fin = tcp_packet(b, a, 80, 50000, 0x11, &[]);
        let reused = tcp_packet(a, b, 50000, 80, 0x18, b"second");
        let root = scratch("synless");
        let shapes = flow_shapes(&root, &[first, client_fin, server_fin, reused])?;
        assert_eq!(shapes, vec![(0, 4)]);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn indexes_tuple_reuse_and_extracts_exact_membership() -> Result<()> {
        let root = env::temp_dir().join(format!(
            "packettrain-index-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .as_nanos()
        ));
        fs::create_dir_all(&root)?;
        let source = root.join("fixture.pcap");
        let index = root.join("fixture.ptindex");
        write_fixture(&source)?;
        scan(&source, &index)?;
        let db = Connection::open(index.join("capture.sqlite"))?;
        let rows: i64 = db.query_row("SELECT count(*) FROM flows", [], |r| r.get(0))?;
        assert_eq!(rows, 3);
        let values: Vec<(i64, i64)> = db
            .prepare("SELECT generation,packets FROM flows ORDER BY id")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        assert_eq!(values, vec![(0, 3), (1, 2), (0, 1)]);
        drop(db);
        let out = root.join("flow0.pcap");
        extract(&index, 0, &out)?;
        assert_eq!(packet_count(&out)?, 3);
        assert_eq!(
            fs::metadata(index.join("refs.bin"))?.len(),
            6 * REF_SIZE as u64
        );
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn pcapng_indexes_extracts_and_preserves_timestamps() -> Result<()> {
        let a = [192, 0, 2, 1];
        let b = [198, 51, 100, 2];
        let syn = tcp_packet(a, b, 50000, 80, 0x02, &[]);
        let synack = with_ack(tcp_packet(b, a, 80, 50000, 0x12, &[]), 5001);
        let third = with_ack(tcp_packet(a, b, 50000, 80, 0x10, &[]), 9001);
        let data = with_ack(tcp_packet(a, b, 50000, 80, 0x18, b"hello"), 9001);
        for (label, endian) in [("le", Endian::Little), ("be", Endian::Big)] {
            let root = scratch(&format!("pcapng-{label}"));
            fs::create_dir_all(&root)?;
            let source = root.join("f.pcapng");
            let index = root.join("f.ptindex");
            write_pcapng(&source, &[syn.clone(), synack.clone(), third.clone(), data.clone()], endian)?;
            scan(&source, &index)?;
            let db = Connection::open(index.join("capture.sqlite"))?;
            let (packets, first, last): (i64, i64, i64) = db.query_row(
                "SELECT packets,first_ts_ns,last_ts_ns FROM flows",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            assert_eq!(packets, 4);
            assert_eq!(first, 1_700_000_000 * 1_000_000_000);
            assert_eq!(last, 1_700_000_003 * 1_000_000_000);
            drop(db);
            let out = root.join("flow0.pcap");
            extract(&index, 0, &out)?;
            let raw = fs::read(&out)?;
            assert_eq!(&raw[0..4], &[0x4d, 0x3c, 0xb2, 0xa1]);
            assert_eq!(packet_count(&out)?, 4);
            fs::remove_dir_all(root)?;
        }
        Ok(())
    }
}


fn topology(index: &Path, limit: u32) -> Result<()> {
    if !index.join("READY").is_file() {
        bail!("index is incomplete");
    }
    let db = Connection::open_with_flags(
        index.join("capture.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    // Group in SQLite, return only bounded aggregate rows, never every flow.
    // Output fields are tab-delimited; IP literals cannot contain tabs.
    let mut stmt = db.prepare(
        "SELECT CASE WHEN left_addr < right_addr THEN left_addr ELSE right_addr END AS a,
                CASE WHEN left_addr < right_addr THEN right_addr ELSE left_addr END AS b,
                SUM(payload_bytes), SUM(packets), COUNT(*),
                MIN(id),
                MIN(CASE WHEN client_is_left=1 THEN right_port ELSE left_port END),
                SUM(captured_bytes), SUM(CASE WHEN rst_seen=1 THEN 1 ELSE 0 END),
                SUM(CASE WHEN syn_seen=1 THEN 1 ELSE 0 END),
                SUM(CASE WHEN closed=1 THEN 1 ELSE 0 END),
                MIN(first_ts_ns), MAX(last_ts_ns), SUM(zero_window_events)
         FROM flows GROUP BY a,b ORDER BY SUM(payload_bytes) DESC, SUM(packets) DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit], |row| {
        Ok((
            row.get::<_, String>(0)?, row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?, row.get::<_, i64>(3)?,
            row.get::<_, i64>(4)?, row.get::<_, i64>(5)?,
            row.get::<_, i64>(6)?, row.get::<_, i64>(7)?,
            row.get::<_, i64>(8)?, row.get::<_, i64>(9)?,
            row.get::<_, i64>(10)?, row.get::<_, i64>(11)?,
            row.get::<_, i64>(12)?, row.get::<_, i64>(13)?,
        ))
    })?;
    for row in rows {
        let (a,b,bytes,packets,flows,stream,port,wire,rsts,syns,closed,first,last,zeros) = row?;
        println!("{a}\t{b}\t{bytes}\t{packets}\t{flows}\t{stream}\t{port}\t{wire}\t{rsts}\t{syns}\t{closed}\t{first}\t{last}\t{zeros}");
    }
    Ok(())
}

fn usage() -> ! {
    eprintln!("usage:\n  packettrain-index scan <capture.pcap> --output <index-dir>\n  packettrain-index extract --index <index-dir> --flow <id> --output <flow.pcap>\n  packettrain-index topology --index <index-dir> --limit <1..500>");
    std::process::exit(2)
}
fn option(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}
fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage()
    }
    match args[1].as_str() {
        "scan" => {
            if args.len() < 3 {
                usage()
            }
            scan(
                Path::new(&args[2]),
                Path::new(&option(&args, "--output").unwrap_or_else(|| usage())),
            )
        }
        "extract" => {
            let idx = option(&args, "--index").unwrap_or_else(|| usage());
            let flow: u32 = option(&args, "--flow").unwrap_or_else(|| usage()).parse()?;
            let out = option(&args, "--output").unwrap_or_else(|| usage());
            extract(Path::new(&idx), flow, Path::new(&out))
        }
        "topology" => {
            let idx = option(&args, "--index").unwrap_or_else(|| usage());
            let limit: u32 = option(&args, "--limit").unwrap_or_else(|| "25".into()).parse()?;
            if !(1..=500).contains(&limit) { bail!("topology limit must be 1..500"); }
            topology(Path::new(&idx), limit)
        }
        _ => usage(),
    }
}
