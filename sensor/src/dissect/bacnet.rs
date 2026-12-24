//! BACnet/IP (ASHRAE 135, UDP 47808): BVLC, network header, application services.

use super::base::*;
use crate::decode::be16;

pub const PORT: u16 = 47808;

fn confirmed_service(choice: u8) -> Option<(&'static str, &'static str)> {
    Some(match choice {
        0 => ("AcknowledgeAlarm", COMMAND), 1 => ("COV Notification", MONITOR), 2 => ("Event Notification", MONITOR),
        3 => ("GetAlarmSummary", READ), 4 => ("GetEnrollmentSummary", READ), 5 => ("SubscribeCOV", SESSION),
        6 => ("AtomicReadFile", PROGRAM), 7 => ("AtomicWriteFile", PROGRAM),
        8 => ("AddListElement", CONFIG), 9 => ("RemoveListElement", CONFIG),
        10 => ("CreateObject", CONFIG), 11 => ("DeleteObject", CONFIG),
        12 => ("ReadProperty", READ), 13 => ("ReadPropertyConditional", READ), 14 => ("ReadPropertyMultiple", READ),
        15 => ("WriteProperty", WRITE), 16 => ("WritePropertyMultiple", WRITE),
        17 => ("DeviceCommunicationControl", CONTROL), 18 => ("PrivateTransfer", COMMAND),
        19 => ("TextMessage", MONITOR), 20 => ("ReinitializeDevice", CONTROL),
        21 => ("VT Open", SESSION), 22 => ("VT Close", SESSION), 23 => ("VT Data", SESSION),
        24 => ("Authenticate", SESSION), 25 => ("RequestKey", SESSION),
        26 => ("ReadRange", READ), 27 => ("LifeSafetyOperation", CONTROL), 28 => ("SubscribeCOVProperty", SESSION),
        29 => ("GetEventInformation", READ), 30 => ("SubscribeCOVPropertyMultiple", SESSION),
        31 => ("COV Notification Multiple", MONITOR), 32 => ("Audit Notification", MONITOR),
        33 => ("AuditLogQuery", READ),
        _ => return None,
    })
}

fn unconfirmed_service(choice: u8) -> Option<(&'static str, &'static str)> {
    Some(match choice {
        0 => ("I-Am", DISCOVERY), 1 => ("I-Have", DISCOVERY), 2 => ("COV Notification", MONITOR),
        3 => ("Event Notification", MONITOR), 4 => ("PrivateTransfer", COMMAND), 5 => ("TextMessage", MONITOR),
        6 => ("TimeSynchronization", SESSION), 7 => ("Who-Has", DISCOVERY), 8 => ("Who-Is", DISCOVERY),
        9 => ("UTCTimeSynchronization", SESSION), 10 => ("WriteGroup", WRITE),
        11 => ("COV Notification Multiple", MONITOR), 12 => ("Audit Notification", MONITOR),
        13 => ("Who-Am-I", DISCOVERY), 14 => ("You-Are", CONFIG),
        _ => return None,
    })
}

/// The commonest names in the ASHRAE vendor identifier list.
fn vendor(id: u32) -> Option<&'static str> {
    Some(match id {
        2 => "Trane", 5 => "Johnson Controls", 7 | 9 => "Siemens", 8 => "Delta Controls", 10 => "Schneider Electric",
        16 => "Carrier", 17 => "Honeywell", 18 => "Alerton / Honeywell", 24 => "Automated Logic",
        35 => "Reliable Controls", 36 => "Tridium", 95 => "Richards-Zeta", 98 => "Toshiba", 140 => "Viconics",
        222 => "WAGO",
        _ => return None,
    })
}

const DEVICE: u32 = 8;
const PRESENT_VALUE: u32 = 85;

/// BACnet tag-length-value reader. Every step is bounds-checked; `None` ends the parse.
struct Reader<'a> {
    b: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Tag<'a> {
    Open(u8),
    Close(u8),
    Context(u8, &'a [u8]),
    Application(u8, &'a [u8]),
}

impl<'a> Reader<'a> {
    fn next(&mut self) -> Option<Tag<'a>> {
        let first = *self.b.first()?;
        let mut at = 1;
        let mut number = first >> 4;
        if number == 15 {
            number = *self.b.get(at)?;
            at += 1;
        }
        let context = first & 0x08 != 0;
        let mut len = (first & 0x07) as usize;
        if context && (len == 6 || len == 7) {
            self.b = &self.b[at..];
            return Some(if len == 6 { Tag::Open(number) } else { Tag::Close(number) });
        }
        if len == 5 {
            len = *self.b.get(at)? as usize;
            at += 1;
            if len == 254 {
                len = be16(self.b, at)? as usize;
                at += 2;
            } else if len == 255 {
                return None; // 32-bit lengths do not fit a UDP datagram
            }
        }
        if !context && number == 1 {
            // Booleans carry their value in the length field.
            self.b = &self.b[at..];
            return Some(Tag::Application(1, if len != 0 { &[1] } else { &[0] }));
        }
        let data = self.b.get(at..at + len)?;
        self.b = &self.b[at + len..];
        Some(if context { Tag::Context(number, data) } else { Tag::Application(number, data) })
    }

    fn peek(&self) -> Option<Tag<'a>> {
        Reader { b: self.b }.next()
    }

    fn context(&mut self, number: u8) -> Option<&'a [u8]> {
        match self.peek() {
            Some(Tag::Context(n, data)) if n == number => {
                self.next();
                Some(data)
            }
            _ => None,
        }
    }

    /// The first value between an opening and its closing tag; the rest is skipped.
    fn enclosed(&mut self, number: u8) -> Option<Option<Tag<'a>>> {
        if self.peek()? != Tag::Open(number) {
            return None;
        }
        self.next();
        let mut first = None;
        let mut depth = 1;
        loop {
            match self.next()? {
                Tag::Open(_) => depth += 1,
                Tag::Close(_) => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(first);
                    }
                }
                value => {
                    first.get_or_insert(value);
                }
            }
        }
    }
}

fn uint(b: &[u8]) -> u32 {
    b.iter().take(4).fold(0, |acc, x| acc << 8 | *x as u32)
}

/// (object type, instance)
fn object(b: &[u8]) -> (u32, u32) {
    let v = uint(b);
    (v >> 22, v & 0x003F_FFFF)
}

fn object_name((kind, instance): (u32, u32)) -> String {
    let short = match kind {
        0 => "AI", 1 => "AO", 2 => "AV", 3 => "BI", 4 => "BO", 5 => "BV", DEVICE => "Device ", 10 => "File ",
        13 => "MI", 14 => "MO", 16 => "Program ", 17 => "Schedule ", 19 => "MV",
        _ => return format!("Object {kind}:{instance}"),
    };
    format!("{short}{instance}")
}

fn string(tag: Tag) -> Option<String> {
    let Tag::Application(7, data) = tag else { return None };
    let (charset, bytes) = data.split_first()?;
    let text = match charset {
        0 => String::from_utf8_lossy(bytes).into_owned(),
        4 => String::from_utf16_lossy(&bytes.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect::<Vec<_>>()),
        _ => latin1(bytes),
    };
    let text: String = text.chars().filter(|c| !c.is_control()).take(128).collect();
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// Value and whether it is a state rather than a quantity.
fn number(tag: Tag, kind: u32) -> Option<(f64, bool)> {
    let Tag::Application(t, d) = tag else { return None };
    let multistate = matches!(kind, 3 | 4 | 5 | 13 | 14 | 19);
    Some(match (t, d.len()) {
        (1, _) => (d[0] as f64, true),
        (2, 1..=4) => (uint(d) as f64, multistate),
        (3, 1..=4) => {
            let shift = 32 - 8 * d.len() as u32;
            (((uint(d) << shift) as i32 >> shift) as f64, multistate)
        }
        (4, 4) => (f32::from_be_bytes(d.try_into().ok()?) as f64, false),
        (5, 8) => (f64::from_be_bytes(d.try_into().ok()?), false),
        (9, 1..=4) => (uint(d) as f64, true),
        _ => return None,
    })
}

/// Whose properties a message carries.
#[derive(Clone, Copy)]
struct Subject<'a> {
    /// Written by a client (true) or reported by the device (false).
    written: bool,
    /// Network number and address of a device behind a BACnet router: several share one IP address.
    remote: Option<(u16, &'a [u8])>,
    /// The device answers for itself, from its own IP address.
    own: bool,
}

fn property(f: &mut Finding, target: (u32, u32), id: u32, value: Option<Tag>, subject: Subject) {
    let Some(value) = value else { return };
    if id == PRESENT_VALUE {
        if let Some((v, discrete)) = number(value, target.0) {
            let mut name = object_name(target);
            if let Some((network, address)) = subject.remote {
                let address: String = address.iter().map(|b| format!("{b:02x}")).collect();
                name = format!("{network}:{address}/{name}");
            }
            let point = PointId::Tag(name);
            if subject.written { f.value(point, v, discrete) } else { f.measure(point, v, discrete) }
        }
        return;
    }
    if subject.written || !subject.own || target.0 != DEVICE {
        return;
    }
    if let (120, Tag::Application(2, v)) = (id, value) {
        f.identity.vendor = vendor(uint(v)).map(Into::into);
    }
    let slot = match id {
        70 => &mut f.identity.model,
        44 => &mut f.identity.firmware,
        77 => &mut f.identity.name,
        372 => &mut f.identity.serial,
        _ => return,
    };
    if let Some(text) = string(value) {
        *slot = Some(text.into());
    }
}

/// ReadProperty-ACK and WriteProperty share one layout: object, property, index, value.
fn single(b: &[u8], f: &mut Finding, subject: Subject) -> Option<()> {
    let mut r = Reader { b };
    let target = object(r.context(0)?);
    let id = uint(r.context(1)?);
    let indexed = r.context(2).is_some();
    if subject.written {
        f.detail("object", Detail::Str(object_name(target)));
        f.detail("property", Detail::Int(id as i64));
    }
    let value = r.enclosed(3)?;
    if !indexed {
        property(f, target, id, value, subject);
    }
    Some(())
}

/// ReadPropertyMultiple-ACK and WritePropertyMultiple: a list of objects, each with a list of
/// properties. The two differ only in the tag numbers of the inner list.
fn multiple(b: &[u8], f: &mut Finding, subject: Subject) -> Option<()> {
    let (id_tag, value_tag) = if subject.written { (0, 2) } else { (2, 4) };
    let mut r = Reader { b };
    loop {
        let target = object(r.context(0)?);
        if r.next()? != Tag::Open(1) {
            return None;
        }
        while r.peek()? != Tag::Close(1) {
            let id = uint(r.context(id_tag)?);
            let indexed = r.context(id_tag + 1).is_some();
            match r.enclosed(value_tag) {
                Some(value) if !indexed => property(f, target, id, value, subject),
                Some(_) => {}
                None => {
                    r.enclosed(5)?; // access error for this property
                }
            }
            if subject.written {
                r.context(3); // priority
            }
        }
        r.next();
    }
}

fn control_alert(choice: u8, b: &[u8], f: &mut Finding) {
    let mut r = Reader { b };
    f.alert = match choice {
        20 => {
            let (name, severity) = match r.context(0).map(uint) {
                Some(0) => ("Cold Start", "critical"), Some(1) => ("Warm Start", "critical"),
                Some(2) => ("Start Backup", "high"), Some(3) => ("End Backup", "high"),
                Some(4) => ("Start Restore", "critical"), Some(5) => ("End Restore", "high"),
                Some(6) => ("Abort Restore", "high"), Some(7) => ("Activate Changes", "high"),
                _ => ("Unknown State", "high"),
            };
            Some((severity, format!("BACnet Reinitialize Device: {name}").into()))
        }
        17 => {
            r.context(0); // duration
            match r.context(1).map(uint) {
                Some(0) => Some(("medium", "BACnet Device Communication Enabled".into())),
                _ => Some(("critical", "BACnet Device Communication Disabled".into())),
            }
        }
        27 => Some(("critical", "BACnet Life Safety Operation".into())),
        7 => Some(("high", "BACnet File Write (AtomicWriteFile)".into())),
        10 => Some(("medium", "BACnet Object Created".into())),
        11 => Some(("high", "BACnet Object Deleted".into())),
        _ => None,
    };
}

type Address<'a> = Option<(u16, &'a [u8])>;

struct Network<'a> {
    /// None: a message between routers.
    application: Option<&'a [u8]>,
    destination: Address<'a>,
    source: Address<'a>,
}

fn network_header(n: &[u8]) -> Option<Network<'_>> {
    if *n.first()? != 1 {
        return None;
    }
    let control = *n.get(1)?;
    let mut at = 2;
    let mut address = |present: bool| -> Option<Address> {
        if !present {
            return Some(None);
        }
        let len = *n.get(at + 2)? as usize;
        let found = (be16(n, at)?, n.get(at + 3..at + 3 + len)?);
        at += 3 + len;
        Some((len > 0).then_some(found))
    };
    let destination = address(control & 0x20 != 0)?;
    let source = address(control & 0x08 != 0)?;
    if control & 0x20 != 0 {
        at += 1; // hop count
    }
    let rest = n.get(at..)?;
    Some(Network { application: (control & 0x80 == 0).then_some(rest), destination, source })
}

pub fn dissect(payload: &[u8], _to_server: bool, out: &mut Vec<Finding>) {
    if payload.len() < 4 || payload[0] != 0x81 {
        return;
    }
    let mut f = Finding::new("BACnet/IP").op("BVLC", MONITOR).hint("Building automation device", 0.7);
    let npdu = match payload[1] {
        0x01 => {
            f = f.op("Write Broadcast Distribution Table", CONFIG).req(Some(true));
            f.alert = Some(("high", "BACnet Broadcast Table (BBMD) Changed".into()));
            None
        }
        0x02 | 0x06 => {
            f = f.op("Read BBMD Table", READ).req(Some(true));
            None
        }
        0x04 => payload.get(10..), // after the address of the original sender
        0x05 => {
            f = f.op("Register Foreign Device", SESSION).req(Some(true));
            None
        }
        0x08 => {
            f = f.op("Delete Foreign Device Entry", CONFIG).req(Some(true));
            None
        }
        0x09..=0x0B => payload.get(4..),
        _ => None,
    };
    match npdu.and_then(network_header) {
        Some(n) => match n.application {
            Some(apdu) => {
                let own = n.source.is_none() && payload[1] != 0x04; // else relayed by a router or BBMD
                application(apdu, &n, own, &mut f);
            }
            None => f = f.op("Network Layer Message", SESSION),
        },
        None => {}
    }
    out.push(f);
}

fn application(a: &[u8], n: &Network, own: bool, f: &mut Finding) -> Option<()> {
    let write = Subject { written: true, remote: n.destination, own };
    let read = Subject { written: false, remote: n.source, own };
    let kind = a.first()? >> 4;
    let segmented = a[0] & 0x08 != 0;
    let request = |f: &mut Finding, is_request: bool| {
        f.is_request = Some(is_request);
        (f.role_src, f.role_dst) = if is_request { (Some("BACnet client"), Some("BACnet device")) }
                                   else { (Some("BACnet device"), Some("BACnet client")) };
    };
    match kind {
        0 => {
            let at = if segmented { 5 } else { 3 };
            let choice = *a.get(at)?;
            let first = !segmented || a[3] == 0;
            let (name, category): (Str, &str) = match confirmed_service(choice) {
                Some((n, c)) => (n.into(), c),
                None => (format!("Confirmed Service {choice}").into(), DIAGNOSTIC),
            };
            f.function_code = Some(choice as u32);
            f.operation = name;
            f.category = category;
            // Notifications are sent by the device to its subscriber.
            request(f, category != MONITOR);
            let body = &a[at + 1..];
            if first {
                control_alert(choice, body, f);
                match choice {
                    15 => { single(body, f, write); }
                    16 => { multiple(body, f, write); }
                    _ => {}
                }
            }
        }
        1 => {
            let choice = *a.get(1)?;
            let (name, category): (Str, &str) = match unconfirmed_service(choice) {
                Some((n, c)) => (n.into(), c),
                None => (format!("Unconfirmed Service {choice}").into(), DIAGNOSTIC),
            };
            f.function_code = Some(choice as u32 | 0x100);
            f.operation = name;
            f.category = category;
            match choice {
                0 if own => { i_am(&a[2..], f); }
                // Asking for devices does not make the asker a building controller.
                7 | 8 => f.device_hint = None,
                _ => {}
            }
        }
        2 | 3 => {
            let at = if kind == 3 && segmented { 4 } else { 2 };
            let choice = *a.get(at)?;
            let name = confirmed_service(choice).map_or("Service", |(n, _)| n);
            f.operation = format!("{name} (Ack)").into();
            f.category = MONITOR;
            f.function_code = Some(choice as u32);
            request(f, matches!(choice, 1 | 2 | 31 | 32)); // a subscriber confirming a notification
            if kind == 3 && !segmented {
                match choice {
                    12 => { single(&a[at + 1..], f, read); }
                    14 => { multiple(&a[at + 1..], f, read); }
                    _ => {}
                }
            }
        }
        // Answers without a service of their own; the sender may be either side.
        other => {
            f.operation = match other { 5 => "Error", 6 => "Reject", 7 => "Abort", _ => "Segment Ack" }.into();
            f.category = MONITOR;
        }
    }
    Some(())
}

/// I-Am: device object, maximum APDU, segmentation, vendor identifier.
fn i_am(b: &[u8], f: &mut Finding) -> Option<()> {
    let mut r = Reader { b };
    let Tag::Application(12, id) = r.next()? else { return None };
    let device = object(id);
    if device.0 == DEVICE {
        f.identity.description = Some(format!("BACnet device instance {}", device.1).into());
    }
    r.next()?;
    r.next()?;
    let Tag::Application(2, id) = r.next()? else { return None };
    f.identity.vendor = vendor(uint(id)).map(Into::into);
    f.detail("vendor_id", Detail::Int(uint(id) as i64));
    Some(())
}
