//! Reassembly in front of the dissectors: industrial PDUs split over several TCP segments, and
//! fragmented IPv4 datagrams.
//!
//! A command cut in two is still executed by the device, so it must be recognised here as well.
//! Nothing is kept for conversations whose segments carry whole PDUs, which is nearly all industrial
//! traffic: state exists only between the first and the last piece of a split PDU, and it is bounded
//! in flows, bytes and time. When the last piece never comes (mirror ports do lose packets), the
//! beginning is handed over by itself: it usually names the command.

use crate::decode::{be16, be32, le16, FragmentInfo, Frame, Transport};
use crate::dissect::{enip, iso_tsap, misc, modbus, omron, power};
use rustc_hash::FxHashMap;

const MAX_FLOWS: usize = 4096;
/// Largest PDU group put together for one flow (EtherNet/IP and TPKT lengths are 16 bit).
const MAX_FLOW_BYTES: usize = 72 * 1024;
const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Segments of one flow kept while an earlier one is still missing.
const MAX_HELD: usize = 8;
const FLOW_TIMEOUT_MS: i64 = 5_000;
/// A shorter beginning does not say which command it is.
const MIN_REMAINS: usize = 8;

const SYN_OR_RST: u8 = 0x06;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    Modbus,
    Tpkt,
    Enip,
    Dnp3,
    Iec104,
    Fins,
    /// Recognised by content, on any port.
    Slmp,
    ClientHello,
}

enum Unit {
    /// The buffer starts with one whole PDU of this length.
    Whole(usize),
    /// A valid beginning, but bytes are missing.
    Partial,
    Invalid,
}

/// Whether the bytes present match the expected ones (a shorter buffer matches by prefix).
fn starts(b: &[u8], expected: &[u8]) -> bool {
    b.iter().zip(expected).all(|(x, y)| x == y)
}

fn sized(b: &[u8], total: usize) -> Unit {
    if total > MAX_FLOW_BYTES { Unit::Invalid } else if b.len() >= total { Unit::Whole(total) } else { Unit::Partial }
}

/// TPKT packets up to the one that ends the COTP message (EOT bit): S7 and MMS messages may be cut
/// into several COTP data units, each in its own TPKT.
fn tpkt_unit(b: &[u8]) -> Unit {
    let mut at = 0;
    loop {
        let rest = &b[at.min(b.len())..];
        if !starts(rest, &[3, 0]) {
            // The continuation is not TPKT: what came before is all there is of this message.
            return if at == 0 { Unit::Invalid } else { Unit::Whole(at) };
        }
        let Some(len) = be16(rest, 2).map(usize::from) else { return Unit::Partial };
        if len < 7 {
            return if at == 0 { Unit::Invalid } else { Unit::Whole(at) };
        }
        if at + len > MAX_FLOW_BYTES {
            return if at == 0 { Unit::Invalid } else { Unit::Whole(at) };
        }
        if rest.len() < len {
            return Unit::Partial;
        }
        at += len;
        if !iso_tsap::continues(&rest[..len]) {
            return Unit::Whole(at);
        }
    }
}

impl Protocol {
    fn unit(self, b: &[u8]) -> Unit {
        match self {
            Protocol::Modbus => {
                if !starts(b.get(2..).unwrap_or(&[]), &[0, 0, 0]) {
                    return Unit::Invalid;
                }
                match b.get(5) {
                    Some(len) if !(2..=254).contains(len) => Unit::Invalid,
                    Some(len) => sized(b, 6 + *len as usize),
                    None => Unit::Partial,
                }
            }
            Protocol::Tpkt => tpkt_unit(b),
            Protocol::Enip => {
                let known = match (b.first(), le16(b, 0)) {
                    (_, Some(cmd)) => enip::is_command(cmd),
                    (Some(low), None) => enip::is_command(*low as u16),
                    _ => true,
                };
                match le16(b, 2) {
                    _ if !known => Unit::Invalid,
                    Some(len) => sized(b, 24 + len as usize),
                    None => Unit::Partial,
                }
            }
            Protocol::Dnp3 => match (starts(b, &[0x05, 0x64]), b.get(2)) {
                (true, Some(len)) if *len >= 5 => sized(b, power::dnp3_frame_len(*len)),
                (true, None) => Unit::Partial,
                _ => Unit::Invalid,
            },
            Protocol::Iec104 => match (starts(b, &[0x68]), b.get(1)) {
                (true, Some(len)) if *len >= 4 => sized(b, 2 + *len as usize),
                (true, None) => Unit::Partial,
                _ => Unit::Invalid,
            },
            Protocol::Fins => match (starts(b, b"FINS"), be32(b, 4)) {
                (true, Some(len)) if (8..=65_535).contains(&len) => sized(b, 8 + len as usize),
                (true, None) => Unit::Partial,
                _ => Unit::Invalid,
            },
            Protocol::Slmp => match misc::slmp_len(b) {
                misc::SlmpLen::Known(total) => sized(b, total),
                misc::SlmpLen::Short => Unit::Partial,
                misc::SlmpLen::NotSlmp => Unit::Invalid,
            },
            Protocol::ClientHello => {
                if !starts(b, &[0x16, 3]) || b.get(5).is_some_and(|t| *t != 1) {
                    return Unit::Invalid;
                }
                match be16(b, 3) {
                    Some(len) if !(42..=16_640).contains(&len) => Unit::Invalid,
                    Some(len) => sized(b, 5 + len as usize),
                    None => Unit::Partial,
                }
            }
        }
    }

    /// The protocol of a conversation, by its server port.
    fn of_ports(frame: &Frame) -> Option<Protocol> {
        [frame.dst_port, frame.src_port].into_iter().find_map(|port| Some(match port {
            modbus::PORT => Protocol::Modbus,
            iso_tsap::PORT => Protocol::Tpkt,
            enip::PORT => Protocol::Enip,
            power::DNP3_PORT => Protocol::Dnp3,
            power::IEC104_PORT => Protocol::Iec104,
            omron::PORT => Protocol::Fins,
            _ => return None,
        }))
    }

    fn of_content(b: &[u8]) -> Option<Protocol> {
        match b.first()? {
            0x50 | 0x54 | 0xD0 | 0xD4 => Some(Protocol::Slmp),
            0x16 => Some(Protocol::ClientHello),
            _ => None,
        }
    }
}

/// How far a buffer consists of whole PDUs, and what follows them.
struct Walk {
    whole: usize,
    /// The rest is the beginning of another PDU (false: empty, or not this protocol).
    partial: bool,
}

fn walk(protocol: Protocol, b: &[u8]) -> Walk {
    let mut whole = 0;
    while whole < b.len() {
        match protocol.unit(&b[whole..]) {
            Unit::Whole(n) => whole += n,
            Unit::Partial => return Walk { whole, partial: true },
            Unit::Invalid => break,
        }
        if protocol == Protocol::ClientHello {
            break; // what follows the greeting is of no interest
        }
    }
    Walk { whole, partial: false }
}

/// What the dissectors should look at for one TCP segment.
#[derive(Debug, PartialEq)]
pub enum Segment {
    /// The segment as it is.
    AsIs,
    /// Its first bytes: whole PDUs. The rest waits for the next segment.
    Head(usize),
    /// Nothing yet: a piece of a PDU that is still incomplete.
    Wait,
    /// Whole PDUs put together from this and earlier segments.
    Joined(Vec<u8>),
}

/// The beginning of a message whose end never came.
pub struct Remains {
    pub frame: Frame<'static>,
    pub data: Vec<u8>,
}

type FlowKey = (u32, u32, u16, u16);

struct Flow {
    protocol: Protocol,
    /// The beginning of an incomplete PDU, and the sequence number of the byte that continues it.
    /// Empty when only out-of-order segments are held.
    buffer: Vec<u8>,
    next_seq: u32,
    held: Vec<(u32, Vec<u8>)>,
    last: i64,
    envelope: Frame<'static>,
}

impl Flow {
    fn size(&self) -> usize {
        self.buffer.len() + self.held.iter().map(|(_, d)| d.len()).sum::<usize>()
    }

    /// Append held segments that continue the buffer.
    fn drain_held(&mut self) {
        while let Some(i) = self.held.iter().position(|(seq, d)| {
            let ahead = seq.wrapping_sub(self.next_seq) as i32;
            ahead <= 0 && ahead + d.len() as i32 > 0
        }) {
            let (seq, data) = self.held.swap_remove(i);
            let fresh = &data[self.next_seq.wrapping_sub(seq) as usize..];
            self.next_seq = self.next_seq.wrapping_add(fresh.len() as u32);
            self.buffer.extend_from_slice(fresh);
        }
        let next = self.next_seq;
        self.held.retain(|(seq, d)| seq.wrapping_add(d.len() as u32).wrapping_sub(next) as i32 > 0);
    }

    /// The missing piece is not coming (lost by the mirror port, usually): recover the whole PDUs
    /// among the segments held since, and carry on from the last of them.
    fn give_up(&mut self, remains: &mut Vec<Remains>) -> Vec<u8> {
        let base = self.next_seq;
        let mut held = std::mem::take(&mut self.held);
        held.sort_by_key(|(seq, _)| seq.wrapping_sub(base));
        self.abandon(remains);
        let mut data = Vec::new();
        for (seq, piece) in held {
            if seq != self.next_seq {
                self.abandon(remains);
            }
            self.buffer.extend_from_slice(&piece);
            self.next_seq = seq.wrapping_add(piece.len() as u32);
            let found = walk(self.protocol, &self.buffer);
            data.extend(self.buffer.drain(..found.whole));
            if !found.partial {
                self.buffer.clear();
            }
        }
        data
    }

    /// The buffered beginning will not be completed.
    fn abandon(&mut self, remains: &mut Vec<Remains>) {
        let data = std::mem::take(&mut self.buffer);
        if data.len() >= MIN_REMAINS {
            remains.push(Remains { frame: Frame { ts_ms: self.last, ..self.envelope }, data });
        }
    }

    fn hold(&mut self, seq: u32, data: &[u8]) {
        if !self.held.iter().any(|(s, d)| *s == seq && d.len() >= data.len()) {
            if self.held.len() >= MAX_HELD {
                self.held.remove(0);
            }
            self.held.push((seq, data.to_vec()));
        }
    }
}

#[derive(Default)]
pub struct Reassembler {
    flows: FxHashMap<FlowKey, Flow>,
    bytes: usize,
    remains: Vec<Remains>,
    next_expiry: i64,
}

impl Reassembler {
    /// Beginnings of messages that were given up since the last call.
    pub fn take_remains(&mut self) -> Vec<Remains> {
        std::mem::take(&mut self.remains)
    }

    /// Give up what has waited too long, or (`all`) everything: no more packets are coming.
    pub fn expire(&mut self, now: i64, all: bool) {
        // Packet time may jump back (an old capture imported during live capture): look again then.
        if self.flows.is_empty() || !all && (self.next_expiry - 1000..self.next_expiry).contains(&now) {
            return;
        }
        self.next_expiry = now + 1000;
        self.drop_flows(|f| all || now - f.last > FLOW_TIMEOUT_MS);
    }

    fn drop_flows(&mut self, stale: impl Fn(&Flow) -> bool) {
        let remains = &mut self.remains;
        self.flows.retain(|_, f| {
            let stale = stale(f);
            if stale {
                f.abandon(remains);
            }
            !stale
        });
        self.bytes = self.flows.values().map(Flow::size).sum();
    }

    #[cfg(test)]
    pub fn usage(&self) -> (usize, usize) {
        assert_eq!(self.bytes, self.flows.values().map(Flow::size).sum::<usize>());
        (self.flows.len(), self.bytes)
    }

    pub fn push(&mut self, frame: &Frame) -> Segment {
        if frame.transport != Transport::Tcp {
            return Segment::AsIs;
        }
        let payload = frame.payload;
        let key = (frame.src_ip.unwrap_or(0), frame.dst_ip.unwrap_or(0), frame.src_port, frame.dst_port);
        let reset = frame.tcp_flags & SYN_OR_RST != 0;
        if payload.is_empty() && !reset {
            return Segment::AsIs;
        }
        let mut flow = if self.flows.is_empty() { None } else { self.take(&key) };
        // A new connection, a reset, or a stale leftover: whatever was waiting is void. Bytes the
        // capture itself cut off leave a hole that cannot be filled.
        let stale = |f: &Flow| (frame.ts_ms - f.last).abs() > FLOW_TIMEOUT_MS;
        if let Some(mut void) = flow.take_if(|f| reset || frame.truncated || stale(f)) {
            void.abandon(&mut self.remains);
        }
        if payload.is_empty() || frame.truncated {
            return Segment::AsIs;
        }
        match flow {
            Some(flow) => self.resume(key, flow, frame),
            None => self.begin(key, None, frame.tcp_seq, payload, frame),
        }
    }

    fn take(&mut self, key: &FlowKey) -> Option<Flow> {
        let flow = self.flows.remove(key)?;
        self.bytes -= flow.size();
        Some(flow)
    }

    fn keep(&mut self, key: FlowKey, flow: Flow) {
        let size = flow.size();
        if size == 0 || size > MAX_FLOW_BYTES + 4096 {
            return;
        }
        if self.flows.len() >= MAX_FLOWS || self.bytes + size > MAX_TOTAL_BYTES {
            // Too many unfinished PDUs at once: the older half is given up.
            let mut ages: Vec<i64> = self.flows.values().map(|f| f.last).collect();
            let middle = ages.len() / 2;
            if let Some((_, median, _)) = (!ages.is_empty()).then(|| ages.select_nth_unstable(middle)) {
                let median = *median;
                self.drop_flows(|f| f.last <= median);
            }
        }
        self.bytes += size;
        self.flows.insert(key, flow);
    }

    /// A segment that continues nothing we are waiting for.
    fn begin(&mut self, key: FlowKey, held: Option<Flow>, seq: u32, payload: &[u8], frame: &Frame) -> Segment {
        let by_port = Protocol::of_ports(frame);
        let Some(protocol) = by_port.or_else(|| Protocol::of_content(payload)) else { return Segment::AsIs };
        let found = walk(protocol, payload);
        let held = held.map(|f| f.held).unwrap_or_default();
        let next_seq = seq.wrapping_add(payload.len() as u32);
        if !found.partial {
            let mut flow = Flow { protocol, buffer: Vec::new(), next_seq, held, last: frame.ts_ms, envelope: frame.envelope() };
            if found.whole == 0 && by_port.is_some() {
                // Not the start of a PDU: perhaps the end of one whose beginning arrives late.
                flow.hold(seq, payload);
            }
            self.keep(key, flow);
            return Segment::AsIs;
        }
        let mut flow = Flow { protocol, buffer: payload[found.whole..].to_vec(), next_seq, held, last: frame.ts_ms,
                              envelope: frame.envelope() };
        flow.drain_held();
        let joined = walk(protocol, &flow.buffer);
        if joined.whole > 0 {
            // The missing end had already arrived.
            let mut data = payload[..found.whole].to_vec();
            data.extend_from_slice(&flow.buffer[..joined.whole]);
            self.retain_rest(key, flow, joined);
            return Segment::Joined(data);
        }
        self.keep(key, flow);
        if found.whole > 0 { Segment::Head(found.whole) } else { Segment::Wait }
    }

    fn retain_rest(&mut self, key: FlowKey, mut flow: Flow, found: Walk) {
        if found.partial {
            flow.buffer.drain(..found.whole);
        } else {
            flow.buffer.clear();
        }
        self.keep(key, flow);
    }

    fn resume(&mut self, key: FlowKey, mut flow: Flow, frame: &Frame) -> Segment {
        let (seq, payload) = (frame.tcp_seq, frame.payload);
        if flow.buffer.is_empty() {
            return self.begin(key, Some(flow), seq, payload, frame);
        }
        let protocol = flow.protocol;
        flow.last = frame.ts_ms;
        let ahead = seq.wrapping_sub(flow.next_seq) as i32;
        let behind = ahead.wrapping_neg().max(0) as usize;
        if ahead > 0 || behind >= payload.len() {
            // Whole PDUs of their own need no context (an earlier piece is late, or never captured;
            // or this is a repeated segment).
            let alone = walk(protocol, payload);
            if alone.whole == payload.len() {
                self.keep(key, flow);
                return Segment::AsIs;
            }
            if ahead > 0 {
                flow.hold(seq, payload);
                if flow.held.len() >= MAX_HELD {
                    let data = flow.give_up(&mut self.remains);
                    self.keep(key, flow);
                    return if data.is_empty() { Segment::Wait } else { Segment::Joined(data) };
                }
            }
            self.keep(key, flow);
            return Segment::Wait;
        }
        flow.buffer.extend_from_slice(&payload[behind..]);
        flow.next_seq = seq.wrapping_add(payload.len() as u32);
        flow.drain_held();
        let found = walk(protocol, &flow.buffer);
        if !found.partial && found.whole < flow.buffer.len() {
            // Out of step: the segment does not continue the way the buffer promised. It may be a PDU
            // of its own, after a false start (keep-alive byte, capture begun in mid-stream).
            let mut data = flow.buffer[..found.whole].to_vec();
            let fresh = walk(protocol, payload);
            data.extend_from_slice(&payload[..fresh.whole]);
            flow.buffer = if fresh.partial { payload[fresh.whole..].to_vec() } else { Vec::new() };
            self.keep(key, flow);
            return if data.is_empty() { Segment::Wait } else { Segment::Joined(data) };
        }
        if found.whole == 0 {
            self.keep(key, flow);
            return Segment::Wait;
        }
        let data = if found.whole == flow.buffer.len() { std::mem::take(&mut flow.buffer) }
                   else { flow.buffer[..found.whole].to_vec() };
        self.retain_rest(key, flow, found);
        Segment::Joined(data)
    }
}

// -------------------------------------------------------------- IPv4 fragments
const MAX_DATAGRAMS: usize = 512;
const MAX_FRAGMENT_BYTES: usize = 8 * 1024 * 1024;
const MAX_PIECES: usize = 512;
const DATAGRAM_TIMEOUT_MS: i64 = 5_000;

#[derive(Default)]
struct Datagram {
    /// Link-layer and IP header of the first fragment.
    header: Vec<u8>,
    ip_offset: usize,
    pieces: Vec<(usize, Vec<u8>)>,
    total: Option<usize>,
    bytes: usize,
    started: i64,
}

#[derive(Default)]
pub struct Defragmenter {
    datagrams: FxHashMap<(u32, u32, u16, u8), Datagram>,
    bytes: usize,
    remains: Vec<(Vec<u8>, i64)>,
    next_expiry: i64,
}

impl Defragmenter {
    /// Packets cut short, up to their first missing fragment, given up since the last call.
    pub fn take_remains(&mut self) -> Vec<(Vec<u8>, i64)> {
        std::mem::take(&mut self.remains)
    }

    /// See `Reassembler::expire`.
    pub fn expire(&mut self, now: i64, all: bool) {
        if self.datagrams.is_empty() || !all && (self.next_expiry - 1000..self.next_expiry).contains(&now) {
            return;
        }
        self.next_expiry = now + 1000;
        self.drop_datagrams(|d| all || now - d.started > DATAGRAM_TIMEOUT_MS);
    }

    fn drop_datagrams(&mut self, stale: impl Fn(&Datagram) -> bool) {
        let remains = &mut self.remains;
        self.datagrams.retain(|_, d| {
            let stale = stale(d);
            if stale {
                remains.extend(d.beginning().map(|packet| (packet, d.started)));
            }
            !stale
        });
        self.bytes = self.datagrams.values().map(|d| d.bytes).sum();
    }

    /// Add one fragment; the complete packet is returned with the last missing one.
    pub fn push(&mut self, data: &[u8], info: FragmentInfo, now: i64) -> Option<Vec<u8>> {
        let key = (info.src, info.dst, info.id, info.proto);
        let mut d = self.datagrams.remove(&key).unwrap_or_default();
        self.bytes -= d.bytes;
        if d.pieces.is_empty() || (now - d.started).abs() > DATAGRAM_TIMEOUT_MS {
            d = Datagram { started: now, ..Default::default() };
        }
        let start = info.ip_offset + info.header_len;
        let body = &data[start..start + info.len];
        if info.offset == 0 && d.header.is_empty() {
            d.header = data[..start].to_vec();
            d.ip_offset = info.ip_offset;
        }
        if !info.more {
            d.total = Some(info.offset + info.len);
        }
        if !d.pieces.iter().any(|(at, p)| *at == info.offset && p.len() >= body.len()) {
            d.pieces.push((info.offset, body.to_vec()));
            d.bytes += body.len();
        }
        if d.pieces.len() > MAX_PIECES || d.bytes > 128 * 1024 {
            return None; // no sane sender does this: forget it
        }
        if let Some(packet) = d.assemble() {
            return Some(packet);
        }
        if self.datagrams.len() >= MAX_DATAGRAMS || self.bytes + d.bytes > MAX_FRAGMENT_BYTES {
            self.drop_datagrams(|d| (now - d.started).abs() >= 1000);
            if self.datagrams.len() >= MAX_DATAGRAMS || self.bytes > MAX_FRAGMENT_BYTES / 2 {
                self.drop_datagrams(|_| true);
            }
        }
        self.bytes += d.bytes;
        self.datagrams.insert(key, d);
        None
    }
}

impl Datagram {
    fn assemble(&mut self) -> Option<Vec<u8>> {
        let total = self.total?;
        if self.bytes < total {
            return None;
        }
        let mut packet = self.beginning()?;
        let whole = self.header.len() + total;
        if packet.len() < whole {
            return None; // a hole
        }
        packet.truncate(whole);
        let ip = self.ip_offset;
        let ip_len = (packet.len() - ip) as u16;
        packet[ip + 2..ip + 4].copy_from_slice(&ip_len.to_be_bytes());
        Some(packet)
    }

    /// The packet up to the first missing fragment.
    fn beginning(&mut self) -> Option<Vec<u8>> {
        if self.header.is_empty() {
            return None;
        }
        self.pieces.sort_by_key(|(at, _)| *at);
        let mut packet = self.header.clone();
        let base = packet.len();
        for (at, piece) in &self.pieces {
            let have = packet.len() - base;
            if *at > have {
                break;
            }
            if at + piece.len() > have {
                packet.extend_from_slice(&piece[have - at..]);
            }
        }
        let ip = self.ip_offset;
        let ip_len = u16::try_from(packet.len() - ip).ok()?;
        packet[ip + 2..ip + 4].copy_from_slice(&ip_len.to_be_bytes());
        packet[ip + 6..ip + 8].copy_from_slice(&[0, 0]);
        Some(packet)
    }
}
