//! Attacks on the network itself, visible in ordinary frames: ARP spoofing, port scans, sweeps.
//!
//! Only connection attempts and ARP are looked at, so polling traffic costs nothing here. All state
//! is in memory, bounded, and measured in packet time.

use crate::decode::{is_unicast_ip, is_unicast_mac};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// Two network cards claim one address in turn: ARP spoofing, or a duplicate address.
    ArpConflict { ip: u32, first_mac: u64, second_mac: u64 },
    /// The address now belongs to another card and the earlier one is gone.
    MacChanged { ip: u32, old_mac: u64, new_mac: u64 },
    /// Many ports of one host tried without success.
    PortScan { src: u32, dst: u32, ports: Vec<u16>, repeat: bool },
    /// One port of many hosts tried without success (`port` None: ARP requests for unused addresses).
    Sweep { src: u32, port: Option<u16>, hosts: Vec<u32>, repeat: bool },
}

/// Two cards count as rivals when both claim the address within this time.
const CONFLICT_WINDOW_MS: i64 = 10 * 60_000;
/// An address has moved once its earlier card has been silent this long.
const MOVED_AFTER_MS: i64 = 60_000;
const MAX_CLAIMS: usize = 65_536;

const SCAN_WINDOW_MS: i64 = 5 * 60_000;
/// A connection attempt with no answer after this long has failed.
const ANSWER_MS: i64 = 1000;
/// Failed attempts (distinct ports of a host, or distinct hosts) that make a scan.
const SCAN_FAILED: usize = 20;
const ARP_SWEEP_FAILED: usize = 40;
/// Attempts on one host that make a scan before their answers can be judged.
const SCAN_BURST: usize = 50;
const MAX_TRIES: usize = 4096;
const MAX_SOURCES: usize = 4096;
const MAX_CONNECTED: usize = 200_000;
/// Port number that stands for an ARP request in the table of attempts.
const ARP: u16 = 0;

struct Claim {
    mac: u64,
    seen: i64,
}

struct Rival {
    mac: u64,
    first: i64,
    /// The first card was still active after this one claimed its address.
    contested: bool,
}

struct Attempt {
    at: i64,
    refused: bool,
}

struct Source {
    started: i64,
    tries: FxHashMap<(u32, u16), Attempt>,
    /// Failures at the last report, per host scanned and per port swept.
    reported: FxHashMap<(bool, u32), usize>,
}

#[derive(Default)]
pub struct NetWatch {
    claims: FxHashMap<(u16, u32), Claim>,
    rivals: FxHashMap<(u16, u32), Rival>,
    sources: FxHashMap<u32, Source>,
    /// Services reached before: a server that is down now is not being scanned.
    connected: FxHashSet<(u32, u32, u16)>,
    /// Unicast ARP replies are visible (mirror port, not an ordinary switch port), so a missing
    /// reply means something.
    sees_replies: bool,
    last_check: i64,
}

/// Cards that legitimately share an address: router redundancy (VRRP, HSRP, GLBP, CARP) and the
/// ports of one network adapter (teaming), which have consecutive addresses.
fn same_owner(a: u64, b: u64) -> bool {
    let shared = |m: u64| matches!(m >> 8, 0x00_00_5E_00_01 | 0x00_00_5E_00_02 | 0x00_00_0C_07_AC) || m >> 12 == 0x0_0000_C9FF
        || m >> 24 == 0x00_07_B4;
    a == b || (shared(a) && shared(b)) || (a >> 24 == b >> 24 && a.abs_diff(b) < 16)
}

impl NetWatch {
    #[cfg(test)]
    pub fn sources(&self) -> usize {
        self.sources.len()
    }

    /// An ARP packet: its sender claims `ip`. `request_for` is the address a request asks about.
    pub fn arp(&mut self, vlan: u16, ip: u32, mac: u64, request_for: Option<u32>, reply_to: Option<u32>, now: i64) -> Option<Event> {
        if !is_unicast_ip(ip) || !is_unicast_mac(mac) {
            return None;
        }
        if let Some(asker) = reply_to {
            self.sees_replies = true;
            self.forget(asker, ip, ARP);
        }
        let event = self.claim((vlan, ip), mac, now);
        if let Some(target) = request_for.filter(|t| *t != ip && is_unicast_ip(*t))
            && self.sees_replies && !self.claims.contains_key(&(vlan, target)) {
                self.attempt(ip, target, ARP, now);
            }
        event
    }

    fn claim(&mut self, key: (u16, u32), mac: u64, now: i64) -> Option<Event> {
        if self.claims.len() >= MAX_CLAIMS && !self.claims.contains_key(&key) {
            self.claims.clear();
            self.rivals.clear();
        }
        let claim = self.claims.entry(key).or_insert(Claim { mac, seen: now });
        if same_owner(claim.mac, mac) {
            claim.seen = now;
            if let Some(rival) = self.rivals.get_mut(&key) {
                rival.contested = true;
            }
            return None;
        }
        let first_mac = claim.mac;
        let rival = self.rivals.entry(key).or_insert(Rival { mac, first: now, contested: false });
        if rival.mac != mac {
            *rival = Rival { mac, first: now, contested: false };
            return None;
        }
        if rival.contested && now - claim.seen <= CONFLICT_WINDOW_MS {
            rival.contested = false; // reported again when the first card shows itself again
            return Some(Event::ArpConflict { ip: key.1, first_mac, second_mac: mac });
        }
        if claim.seen <= rival.first && now - rival.first >= MOVED_AFTER_MS || now - claim.seen > CONFLICT_WINDOW_MS {
            *claim = Claim { mac, seen: now };
            self.rivals.remove(&key);
            return Some(Event::MacChanged { ip: key.1, old_mac: first_mac, new_mac: mac });
        }
        None
    }

    /// IP traffic shows that a card is still using its address.
    #[inline]
    pub fn active(&mut self, vlan: u16, ip: u32, mac: u64, now: i64) {
        if self.rivals.is_empty() {
            return;
        }
        if let Some(rival) = self.rivals.get_mut(&(vlan, ip))
            && let Some(claim) = self.claims.get_mut(&(vlan, ip))
            && claim.mac == mac {
                claim.seen = now;
                rival.contested = true;
            }
    }

    /// A TCP segment with SYN or RST set, between two addresses of the site.
    pub fn tcp(&mut self, src: u32, dst: u32, src_port: u16, dst_port: u16, flags: u8, now: i64) -> Option<Event> {
        match flags & 0x16 {
            0x02 => {
                if self.connected.contains(&(src, dst, dst_port)) {
                    return None;
                }
                let source = self.attempt(src, dst, dst_port, now)?;
                let burst = source.tries.len() >= SCAN_BURST
                    && source.tries.keys().filter(|(host, _)| *host == dst).count() >= SCAN_BURST;
                if burst { source.report(src, false, dst, now, true) } else { None }
            }
            0x12 => {
                self.forget(dst, src, src_port);
                if self.connected.len() >= MAX_CONNECTED {
                    self.connected.clear();
                }
                self.connected.insert((dst, src, src_port));
                None
            }
            f if f & 0x04 != 0 => {
                let source = self.sources.get_mut(&dst)?;
                let attempt = source.tries.get_mut(&(src, src_port)).filter(|a| !a.refused)?;
                attempt.refused = true;
                if source.tries.len() < SCAN_FAILED {
                    return None;
                }
                source.report(dst, false, src, now, false).or_else(|| source.report(dst, true, src_port as u32, now, false))
            }
            _ => None,
        }
    }

    /// Remember a new attempt. `None` when there is nothing new about it.
    fn attempt(&mut self, src: u32, dst: u32, port: u16, now: i64) -> Option<&mut Source> {
        if self.sources.len() >= MAX_SOURCES && !self.sources.contains_key(&src) {
            self.sources.retain(|_, s| now - s.started < SCAN_WINDOW_MS && s.tries.len() > 3);
            if self.sources.len() >= MAX_SOURCES {
                self.sources.clear();
            }
        }
        let fresh = || Source { started: now, tries: Default::default(), reported: Default::default() };
        let source = self.sources.entry(src).or_insert_with(fresh);
        if (now - source.started).abs() > SCAN_WINDOW_MS {
            *source = fresh();
        }
        if source.tries.len() >= MAX_TRIES || source.tries.contains_key(&(dst, port)) {
            return None;
        }
        source.tries.insert((dst, port), Attempt { at: now, refused: false });
        Some(source)
    }

    fn forget(&mut self, src: u32, dst: u32, port: u16) {
        if let Some(source) = self.sources.get_mut(&src) {
            source.tries.remove(&(dst, port));
        }
    }

    /// Called with every packet; once a second, looks for attempts that stayed unanswered.
    pub fn check(&mut self, now: i64) -> Vec<Event> {
        // Packet time may also jump back: an old capture imported while live capture runs.
        if (0..1000).contains(&(now - self.last_check)) {
            return Vec::new();
        }
        self.last_check = now;
        let mut events = Vec::new();
        for (src, source) in self.sources.iter_mut().filter(|(_, s)| s.tries.len() >= SCAN_FAILED) {
            let mut hosts: FxHashMap<u32, usize> = FxHashMap::default();
            let mut ports: FxHashMap<u16, usize> = FxHashMap::default();
            for ((host, port), _) in source.tries.iter().filter(|(_, a)| a.failed(now)) {
                if *port != ARP {
                    *hosts.entry(*host).or_default() += 1;
                }
                *ports.entry(*port).or_default() += 1;
            }
            for (host, _) in hosts.into_iter().filter(|(_, n)| *n >= SCAN_FAILED) {
                events.extend(source.report(*src, false, host, now, false));
            }
            for (port, _) in ports.into_iter().filter(|(_, n)| *n >= SCAN_FAILED) {
                events.extend(source.report(*src, true, port as u32, now, false));
            }
        }
        events
    }
}

impl Attempt {
    fn failed(&self, now: i64) -> bool {
        self.refused || (ANSWER_MS..=SCAN_WINDOW_MS).contains(&(now - self.at))
    }
}

impl Source {
    /// The scan of one host (`sweep` false) or the sweep for one port, when it is large enough and
    /// has at least doubled since it was last reported.
    fn report(&mut self, src: u32, sweep: bool, subject: u32, now: i64, burst: bool) -> Option<Event> {
        let failed = self.tries.iter().filter(|((host, port), a)| {
            (burst || a.failed(now)) && if sweep { *port as u32 == subject } else { *host == subject && *port != ARP }
        });
        let minimum = if sweep && subject == ARP as u32 { ARP_SWEEP_FAILED } else { SCAN_FAILED };
        let last = self.reported.get(&(sweep, subject)).copied().unwrap_or(0);
        let count = failed.clone().count();
        if count < minimum || count < last * 2 {
            return None;
        }
        let event = if sweep {
            let mut hosts: Vec<u32> = failed.map(|((host, _), _)| *host).collect();
            hosts.sort_unstable();
            Event::Sweep { src, port: (subject != ARP as u32).then_some(subject as u16), hosts, repeat: last > 0 }
        } else {
            let mut ports: Vec<u16> = failed.map(|((_, port), _)| *port).collect();
            ports.sort_unstable();
            Event::PortScan { src, dst: subject, ports, repeat: last > 0 }
        };
        self.reported.insert((sweep, subject), count);
        Some(event)
    }
}
