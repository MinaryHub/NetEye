//! Mitsubishi SLMP/MC, OPC UA and port-only signatures.

use super::base::*;
use crate::decode::le16;

fn slmp_command(code: u16) -> Option<(&'static str, &'static str)> {
    Some(match code {
        0x0401 => ("Batch Read", READ), 0x1401 => ("Batch Write", WRITE),
        0x0403 => ("Random Read", READ), 0x1402 => ("Random Write", WRITE),
        0x0406 => ("Multiple Block Batch Read", READ), 0x1406 => ("Multiple Block Batch Write", WRITE),
        0x0101 => ("Read CPU Model", DISCOVERY),
        0x1001 => ("Remote RUN", CONTROL), 0x1002 => ("Remote STOP", CONTROL),
        0x1003 => ("Remote PAUSE", CONTROL), 0x1005 => ("Remote Latch Clear", CONTROL),
        0x1006 => ("Remote RESET", CONTROL), 0x1630 => ("Remote Password Unlock", SESSION),
        0x1631 => ("Remote Password Lock", SESSION),
        _ => return None,
    })
}

pub enum SlmpLen {
    /// Total length of the frame that starts here.
    Known(usize),
    /// Could be SLMP; more bytes are needed to tell.
    Short,
    NotSlmp,
}

/// Offset of the access route in a 3E (50 00) or 4E (54 00, serial number, 00 00) binary frame.
fn slmp_route(b: &[u8]) -> usize {
    if matches!(b.first(), Some(0x54 | 0xD4)) { 6 } else { 2 }
}

/// Recognise an SLMP / MC protocol binary frame by content and read its length.
pub fn slmp_len(b: &[u8]) -> SlmpLen {
    let is = |at: usize, value: u8| b.get(at).is_none_or(|x| *x == value);
    let route = slmp_route(b);
    let fixed = b.first().is_none_or(|x| matches!(x, 0x50 | 0x54 | 0xD0 | 0xD4)) && is(1, 0)
        && (route == 2 || (is(4, 0) && is(5, 0)))
        && is(route + 1, 0xFF) && is(route + 2, 0xFF) && is(route + 3, 0x03);
    match le16(b, route + 5) {
        _ if !fixed => SlmpLen::NotSlmp,
        Some(len) if len >= 2 => SlmpLen::Known(route + 7 + len as usize),
        Some(_) => SlmpLen::NotSlmp,
        None => SlmpLen::Short,
    }
}

/// SLMP / MC protocol 3E and 4E binary frames, detected by content on any port.
pub fn slmp(payload: &[u8], _to_server: bool, out: &mut Vec<Finding>) -> bool {
    let mut rest = payload;
    while let SlmpLen::Known(total) = slmp_len(rest) {
        if total > rest.len() {
            break;
        }
        let (frame, next) = rest.split_at(total);
        rest = next;
        out.push(slmp_frame(frame, slmp_route(frame)));
    }
    rest.len() < payload.len()
}

fn slmp_frame(frame: &[u8], route: usize) -> Finding {
    // `payload` as in a 3E frame: the 4E serial number is skipped.
    let payload = &frame[route - 2..];
    let is_request = frame[0] & 0x80 == 0;
    let mut f = Finding::new("Mitsubishi SLMP/MC")
        .req(Some(is_request))
        .roles(is_request, "SLMP client", "SLMP server (MELSEC)")
        .hint("PLC (Mitsubishi MELSEC)", 0.85);
    f.identity_of_dst = is_request;
    f.identity.vendor = Some("Mitsubishi Electric".into());
    if is_request && payload.len() >= 15 {
        let command = le16(payload, 11).unwrap_or(0);
        let sub = le16(payload, 13).unwrap_or(0);
        let (name, category): (Str, &str) = match slmp_command(command) {
            Some((n, c)) => (n.into(), c),
            None => (format!("Command 0x{command:04X}").into(), MONITOR),
        };
        f.function_code = Some(command as u32);
        f.detail("subcommand", Detail::Hex(sub as u32, 4));
        let severity = match command {
            0x1001 | 0x1002 | 0x1003 | 0x1005 | 0x1006 => Some("critical"),
            0x1630 => Some("medium"),
            _ => None,
        };
        if let Some(severity) = severity {
            f.alert = Some((severity, format!("MELSEC PLC {name} Command").into()));
        }
        f.operation = name;
        f.category = category;
    } else {
        let end_code = le16(payload, 9).unwrap_or(0);
        f.operation = if end_code == 0 { "Response".into() } else { format!("Error Response 0x{end_code:04X}").into() };
        f.category = MONITOR;
        let body = payload.get(11..).unwrap_or(&[]);
        if end_code == 0 && body.len() == 18 {
            let head = &body[..16];
            let trimmed_len = head.iter().rposition(|b| *b != b' ' && *b != 0).map_or(0, |p| p + 1);
            if head[..trimmed_len].iter().all(|b| (32..127).contains(b)) {
                let model = strip_chars(&latin1(head), &[' ', '\0']).to_string();
                if !model.is_empty() {
                    f.identity.model = Some(model.into());
                    f.operation = "Read CPU Model (Response)".into();
                }
            }
        }
    }
    f
}

pub fn opcua(payload: &[u8], to_server: bool, out: &mut Vec<Finding>) -> bool {
    if payload.len() < 8 || !matches!(payload[3], b'F' | b'C' | b'A') {
        return false;
    }
    let name = match &payload[0..3] {
        b"HEL" => "Hello",
        b"ACK" => "Acknowledge",
        b"OPN" => "Open Secure Channel",
        b"MSG" => "Message",
        b"CLO" => "Close Secure Channel",
        b"ERR" => "Error",
        _ => return false,
    };
    let mut f = Finding::new("OPC UA")
        .op(name, if &payload[0..3] == b"MSG" { MONITOR } else { SESSION })
        .req(Some(to_server))
        .roles(to_server, "OPC UA client", "OPC UA server")
        .hint("OT server/gateway (OPC UA)", 0.7);
    if &payload[0..3] == b"OPN" && payload.len() > 16 {
        let uri_len = i32::from_le_bytes([payload[12], payload[13], payload[14], payload[15]]);
        if uri_len > 0 && uri_len < 200 {
            let policy = latin1(&payload[16..(16 + uri_len as usize).min(payload.len())]);
            f.detail("security_policy", Detail::Str(policy.rsplit('#').next().unwrap_or("").to_string()));
            if policy.ends_with("#None") {
                f.alert = Some(("low", "OPC UA SecurityPolicy#None (unencrypted)".into()));
            }
        }
    }
    out.push(f);
    true
}

/// (is_tcp, port) -> (protocol, device hint, confidence) for port-only detection.
pub fn port_signature(is_tcp: bool, port: u16) -> Option<(&'static str, &'static str, f32)> {
    Some(match (is_tcp, port) {
        (false, 61450 | 61451) => ("CC-Link IE Field Basic", "CC-Link IE Field Basic station", 0.7),
        (_, 9600) => ("Omron FINS", "PLC (Omron)", 0.7),
        (_, 5094) => ("HART-IP", "HART-IP gateway", 0.65),
        (true, 1217 | 2455) => ("CODESYS", "PLC (CODESYS runtime)", 0.6),
        (true, 18245) => ("GE SRTP", "PLC (GE)", 0.65),
        (true, 1962) => ("PCWorx", "PLC (Phoenix Contact)", 0.65),
        (true, 20547) => ("ProConOS", "PLC (ProConOS)", 0.6),
        (false, 34964) => ("PROFINET CM", "PROFINET device", 0.6),
        (true, 1911) => ("Niagara Fox", "Building automation controller", 0.6),
        (true, 4911) => ("Niagara Fox (TLS)", "Building automation controller", 0.6),
        _ => return None,
    })
}

/// Port-only signatures that fall in operating-system ephemeral ranges (Linux 32768+, Windows
/// 49152+) also match the random source port of ordinary client traffic: a PC sending DNS or QUIC
/// from port 61450 is not a CC-Link station. Such a match is ignored when the other side is a
/// common internet or LAN service.
pub fn ephemeral_clash(is_tcp: bool, port: u16, other: u16) -> bool {
    let transport = if is_tcp { crate::decode::Transport::Tcp } else { crate::decode::Transport::Udp };
    port >= 32768 && (crate::intel::internet_service(transport, other).is_some()
        || matches!(other, 67 | 68 | 137 | 138 | 5353 | 5355))
}

pub fn port_only(sig: (&'static str, &'static str, f32), to_server: bool, out: &mut Vec<Finding>) {
    let (protocol, hint, confidence) = sig;
    out.push(Finding::new(protocol).op(protocol, MONITOR).req(Some(to_server)).hint(hint, confidence));
}
