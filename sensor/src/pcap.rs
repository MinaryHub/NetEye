//! Streaming pcap / pcapng reader, reusing one frame buffer. Captures without an Ethernet header
//! (Linux "any" interface, VPN tunnels, loopback) are converted to Ethernet frames.

use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;

const ETHERNET: u32 = 1;
const LOOPBACK: u32 = 0;
const LOOPBACK_BE: u32 = 108;
const LINUX_COOKED: u32 = 113;
const LINUX_COOKED_V2: u32 = 276;
/// Hilscher netANALYZER taps: a 4-byte header, then the Ethernet frame.
const NETANALYZER: u32 = 240;

/// Link types with a conversion. 101 is raw IP in files, 12 and 14 the same from live capture.
pub fn supported(linktype: u32) -> bool {
    matches!(linktype, ETHERNET | LOOPBACK | LOOPBACK_BE | LINUX_COOKED | LINUX_COOKED_V2 | NETANALYZER | 12 | 14 | 101 | 228)
}

/// The packet as an Ethernet frame. Hardware addresses the capture lacks are zero, which the engine
/// does not take for a device.
pub fn to_ethernet<'a>(linktype: u32, data: &'a [u8], scratch: &'a mut Vec<u8>) -> Option<&'a [u8]> {
    let (ethertype, source, payload): ([u8; 2], &[u8], &[u8]) = match linktype {
        ETHERNET => return Some(data),
        NETANALYZER => return data.get(4..),
        12 | 14 | 101 | 228 => (ip_ethertype(data)?, &[], data),
        LOOPBACK | LOOPBACK_BE => {
            let ip = data.get(4..)?;
            (ip_ethertype(ip)?, &[], ip)
        }
        LINUX_COOKED => {
            let header = data.get(..16)?;
            let len = u16::from_be_bytes([header[4], header[5]]);
            ([header[14], header[15]], if len == 6 { &header[6..12] } else { &[] }, &data[16..])
        }
        LINUX_COOKED_V2 => {
            let header = data.get(..20)?;
            ([header[0], header[1]], if header[11] == 6 { &header[12..18] } else { &[] }, &data[20..])
        }
        _ => return None,
    };
    scratch.clear();
    scratch.extend_from_slice(&[0; 6]);
    scratch.extend_from_slice(if source.len() == 6 { source } else { &[0; 6] });
    scratch.extend_from_slice(&ethertype);
    scratch.extend_from_slice(payload);
    Some(scratch)
}

fn ip_ethertype(ip: &[u8]) -> Option<[u8; 2]> {
    match ip.first()? >> 4 {
        4 => Some([0x08, 0x00]),
        6 => Some([0x86, 0xDD]),
        _ => None,
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ReadStats {
    pub frames: u64,
    /// Packets of a link type without a conversion.
    pub skipped: u64,
    /// The file ends in the middle of a record (capture interrupted, copy cut short) or is damaged
    /// further on; everything before that was read.
    pub incomplete: bool,
}

/// Hands frames on and keeps count.
struct Frames<F> {
    on_frame: F,
    scratch: Vec<u8>,
    stats: ReadStats,
    last_ms: i64,
}

impl<F: FnMut(&[u8], i64)> Frames<F> {
    fn push(&mut self, linktype: u32, data: &[u8], ms: i64) {
        self.last_ms = ms;
        match to_ethernet(linktype, data, &mut self.scratch) {
            Some(frame) => {
                (self.on_frame)(frame, ms);
                self.stats.frames += 1;
            }
            None => self.stats.skipped += 1,
        }
    }
}

fn read_exact_or_eof(r: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..])? {
            0 if filled == 0 => return Ok(false),
            0 => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated capture file")),
            n => filled += n,
        }
    }
    Ok(true)
}

/// Calls `on_frame(data, ts_ms)` for every packet in a pcap or pcapng file.
pub fn read_file(path: &Path, on_frame: impl FnMut(&[u8], i64)) -> io::Result<ReadStats> {
    let file = File::open(path)?;
    // For packets without a time of their own.
    let modified = file.metadata().and_then(|m| m.modified()).ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as i64);
    let mut reader = BufReader::with_capacity(1 << 20, file);
    let mut frames = Frames { on_frame, scratch: Vec::new(), stats: ReadStats::default(), last_ms: modified };
    let mut magic = [0u8; 4];
    if !read_exact_or_eof(&mut reader, &mut magic)? {
        return Ok(frames.stats);
    }
    let result = match magic {
        [0x0A, 0x0D, 0x0D, 0x0A] => read_pcapng(&mut reader, magic, &mut frames),
        _ => read_pcap(&mut reader, magic, &mut frames),
    };
    match result {
        Ok(()) => {}
        // What was read counts; a file with nothing readable is an error.
        Err(_) if frames.stats.frames + frames.stats.skipped > 0 => frames.stats.incomplete = true,
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof =>
            return Err(io::Error::new(e.kind(), "the capture file ends before its first packet")),
        Err(e) => return Err(e),
    }
    Ok(frames.stats)
}

fn read_pcap<F: FnMut(&[u8], i64)>(r: &mut impl Read, magic: [u8; 4], frames: &mut Frames<F>) -> io::Result<()> {
    let (swap, nanos) = match u32::from_le_bytes(magic) {
        0xA1B2C3D4 => (false, false),
        0xA1B23C4D => (false, true),
        0xD4C3B2A1 => (true, false),
        0x4D3CB2A1 => (true, true),
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "not a pcap or pcapng file")),
    };
    let u32_at = |b: &[u8], o: usize| {
        let v = [b[o], b[o + 1], b[o + 2], b[o + 3]];
        if swap { u32::from_be_bytes(v) } else { u32::from_le_bytes(v) }
    };
    let mut header = [0u8; 20];
    r.read_exact(&mut header)?;
    let linktype = u32_at(&header, 16) & 0x0FFF_FFFF;
    let mut rec = [0u8; 16];
    let mut buf = vec![0u8; 65536];
    while read_exact_or_eof(r, &mut rec)? {
        let (sec, frac, incl) = (u32_at(&rec, 0) as i64, u32_at(&rec, 4) as i64, u32_at(&rec, 8) as usize);
        if incl > 256 * 1024 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt pcap record length"));
        }
        if buf.len() < incl {
            buf.resize(incl, 0);
        }
        r.read_exact(&mut buf[..incl])?;
        frames.push(linktype, &buf[..incl], sec * 1000 + if nanos { frac / 1_000_000 } else { frac / 1000 });
    }
    Ok(())
}

struct Interface {
    linktype: u32,
    /// timestamp units per second
    resolution: u64,
}

fn read_pcapng<F: FnMut(&[u8], i64)>(r: &mut impl Read, first: [u8; 4], frames: &mut Frames<F>) -> io::Result<()> {
    let mut interfaces: Vec<Interface> = Vec::new();
    let mut big_endian = false;
    let mut block = vec![0u8; 65536];
    let mut pending_type = Some(first);
    loop {
        let mut head = [0u8; 8];
        match pending_type.take() {
            Some(t) => {
                head[..4].copy_from_slice(&t);
                r.read_exact(&mut head[4..])?;
            }
            None => {
                if !read_exact_or_eof(r, &mut head)? {
                    break;
                }
            }
        }
        let raw_type = [head[0], head[1], head[2], head[3]];
        if raw_type == [0x0A, 0x0D, 0x0D, 0x0A] {
            // Section header: the byte-order magic follows the length field.
            let mut bom = [0u8; 4];
            r.read_exact(&mut bom)?;
            big_endian = bom == [0x1A, 0x2B, 0x3C, 0x4D];
            interfaces.clear();
            let len = if big_endian { u32::from_be_bytes([head[4], head[5], head[6], head[7]]) }
                      else { u32::from_le_bytes([head[4], head[5], head[6], head[7]]) } as usize;
            if len < 12 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt pcapng section"));
            }
            skip(r, len - 12)?;
            continue;
        }
        let u32_of = |b: [u8; 4]| if big_endian { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) };
        let btype = u32_of(raw_type);
        let len = u32_of([head[4], head[5], head[6], head[7]]) as usize;
        if !(12..=256 * 1024 * 1024).contains(&len) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt pcapng block length"));
        }
        let body_len = len - 8;
        if block.len() < body_len {
            block.resize(body_len, 0);
        }
        r.read_exact(&mut block[..body_len])?;
        let body = &block[..body_len - 4]; // trailing length copy
        let rd32 = |o: usize| body.get(o..o + 4).map(|b| u32_of([b[0], b[1], b[2], b[3]]));
        let rd16 = |o: usize| body.get(o..o + 2).map(|b| if big_endian { u16::from_be_bytes([b[0], b[1]]) }
                                                         else { u16::from_le_bytes([b[0], b[1]]) });
        match btype {
            1 => {
                let linktype = rd16(0).unwrap_or(0) as u32;
                let mut resolution = 1_000_000u64;
                let mut o = 8;
                while let (Some(code), Some(olen)) = (rd16(o), rd16(o + 2)) {
                    if code == 0 {
                        break;
                    }
                    if code == 9 && olen >= 1 {
                        // A truncated option must not index past the block (malformed uploads).
                        let Some(&v) = body.get(o + 4) else { break };
                        resolution = if v & 0x80 != 0 { 1u64 << (v & 0x7F).min(63) } else { 10u64.pow((v as u32).min(18)) };
                    }
                    o += 4 + (olen as usize).div_ceil(4) * 4;
                }
                interfaces.push(Interface { linktype, resolution });
            }
            6 => {
                let (Some(iface), Some(hi), Some(lo), Some(cap)) = (rd32(0), rd32(4), rd32(8), rd32(12)) else { continue };
                let Some(info) = interfaces.get(iface as usize) else { frames.stats.skipped += 1; continue };
                let data = body.get(20..20 + cap as usize).unwrap_or(&body[20.min(body.len())..]);
                let ts = ((hi as u64) << 32) | lo as u64;
                let ms = (ts as u128 * 1000 / info.resolution as u128) as i64;
                frames.push(info.linktype, data, ms);
            }
            3 => {
                // Simple packet block: interface 0, no time (that of the packet before is closest).
                let (Some(info), Some(original)) = (interfaces.first(), rd32(0)) else {
                    frames.stats.skipped += 1;
                    continue;
                };
                let data = body.get(4..).unwrap_or(&[]);
                frames.push(info.linktype, &data[..data.len().min(original as usize)], frames.last_ms);
            }
            _ => {}
        }
    }
    Ok(())
}

fn skip(r: &mut impl Read, n: usize) -> io::Result<()> {
    if io::copy(&mut r.take(n as u64), &mut io::sink())? < n as u64 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}
