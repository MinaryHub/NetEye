//! Omron FINS over UDP and TCP (port 9600).

use super::base::*;
use crate::decode::{be16, be32};

pub const PORT: u16 = 9600;

fn command(code: u16) -> Option<(&'static str, &'static str)> {
    Some(match code {
        0x0101 => ("Memory Area Read", READ), 0x0102 => ("Memory Area Write", WRITE),
        0x0103 => ("Memory Area Fill", WRITE), 0x0104 => ("Multiple Memory Area Read", READ),
        0x0105 => ("Memory Area Transfer", WRITE),
        0x0201 => ("Parameter Area Read", READ), 0x0202 => ("Parameter Area Write", CONFIG),
        0x0203 => ("Parameter Area Clear", CONFIG), 0x0220 => ("Data Link Table Read", READ),
        0x0221 => ("Data Link Table Write", CONFIG),
        0x0304 => ("Program Area Protect", CONFIG), 0x0305 => ("Program Area Protect Clear", CONFIG),
        0x0306 => ("Program Area Read", PROGRAM), 0x0307 => ("Program Area Write", PROGRAM),
        0x0308 => ("Program Area Clear", PROGRAM),
        0x0401 => ("RUN", CONTROL), 0x0402 => ("STOP", CONTROL), 0x0403 => ("RESET", CONTROL),
        0x0501 => ("Controller Data Read", DISCOVERY), 0x0502 => ("Connection Data Read", DISCOVERY),
        0x0601 => ("Controller Status Read", DIAGNOSTIC), 0x0602 => ("Network Status Read", DIAGNOSTIC),
        0x0603 => ("Data Link Status Read", DIAGNOSTIC), 0x0620 => ("Cycle Time Read", DIAGNOSTIC),
        0x0701 => ("Clock Read", READ), 0x0702 => ("Clock Write", CONFIG),
        0x0801 => ("Loopback Test", DIAGNOSTIC), 0x0802 => ("Broadcast Test Results Read", DIAGNOSTIC),
        0x0803 => ("Broadcast Test Data Send", DIAGNOSTIC), 0x0920 => ("Message Read/Clear", MONITOR),
        0x0C01 => ("Access Right Acquire", SESSION), 0x0C02 => ("Access Right Forced Acquire", SESSION),
        0x0C03 => ("Access Right Release", SESSION),
        0x2101 => ("Error Clear", CONFIG), 0x2102 => ("Error Log Read", DIAGNOSTIC),
        0x2103 => ("Error Log Clear", CONFIG),
        0x2201 => ("File Name Read", READ), 0x2202 => ("File Read", PROGRAM), 0x2203 => ("File Write", PROGRAM),
        0x2204 => ("Memory Card Format", PROGRAM), 0x2205 => ("File Delete", PROGRAM),
        0x2206 => ("Volume Label Create/Delete", PROGRAM), 0x2207 => ("File Copy", PROGRAM),
        0x2208 => ("File Name Change", PROGRAM), 0x2209 => ("File Data Check", DIAGNOSTIC),
        0x220A => ("Memory Area File Transfer", PROGRAM), 0x220B => ("Parameter Area File Transfer", PROGRAM),
        0x220C => ("Program Area File Transfer", PROGRAM), 0x220F => ("File Memory Index Read", READ),
        0x2210 => ("File Memory Read", READ), 0x2211 => ("File Memory Write", PROGRAM),
        0x2301 => ("Forced Set/Reset", COMMAND), 0x2302 => ("Forced Set/Reset Cancel", COMMAND),
        0x230A => ("Multiple Forced Status Read", READ),
        0x2601 => ("Name Set", CONFIG), 0x2602 => ("Name Delete", CONFIG), 0x2603 => ("Name Read", READ),
        _ => return None,
    })
}

fn alert(code: u16, name: &str) -> Option<(&'static str, Str)> {
    Some(match code {
        0x0401..=0x0403 => ("critical", format!("Omron PLC {name} Command").into()),
        0x0307 | 0x0308 | 0x220C => ("critical", format!("Omron PLC Program Download: {name}").into()),
        0x0306 => ("high", format!("Omron PLC Program Upload: {name}").into()),
        0x0202 | 0x0203 | 0x0221 | 0x0304 | 0x0305 | 0x220B => ("high", format!("Omron PLC Configuration Change: {name}").into()),
        0x2301 | 0x2302 => ("high", format!("Omron PLC {name} Command").into()),
        0x2203..=0x2205 | 0x2208 | 0x2211 => ("high", format!("Omron PLC File Change: {name}").into()),
        0x0702 | 0x2103 | 0x0C02 => ("medium", format!("Omron PLC {name}").into()),
        _ => return None,
    })
}

/// Area prefix and whether the code addresses single bits. The areas written in practice.
fn memory_area(code: u8) -> Option<(&'static str, bool)> {
    Some(match code {
        0x82 => ("D", false), 0x02 => ("D", true),
        0x80 | 0xB0 => ("CIO", false), 0x00 | 0x30 => ("CIO", true),
        0xB1 => ("W", false), 0x31 => ("W", true),
        0xB2 => ("H", false), 0x32 => ("H", true),
        0xB3 => ("A", false), 0x33 => ("A", true),
        _ => return None,
    })
}

/// Memory Area Write: area, word address, bit, item count, then the items.
fn write_values(body: &[u8], f: &mut Finding) {
    let (Some(area), Some(address), Some(bit), Some(count)) =
        (body.first().and_then(|a| memory_area(*a)), be16(body, 1), body.get(3), be16(body, 4)) else { return };
    let (prefix, bits) = area;
    f.detail("address", Detail::Str(if bits { format!("{prefix}{address}.{bit:02}") } else { format!("{prefix}{address}") }));
    f.detail("count", Detail::Int(count as i64));
    for i in 0..count.min(MAX_VALUES_PER_PDU as u16) {
        if bits {
            let Some(v) = body.get(6 + i as usize) else { return };
            let at = *bit as u32 + i as u32;
            let point = PointId::Tag(format!("{prefix}{}.{:02}", address as u32 + at / 16, at % 16));
            f.value(point, (v & 1) as f64, true);
        } else {
            let Some(v) = be16(body, 6 + i as usize * 2) else { return };
            f.value(PointId::Tag(format!("{prefix}{}", address as u32 + i as u32)), v as f64, false);
        }
    }
}

fn text(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    let bytes = &bytes[..end];
    let s = latin1(bytes).trim().to_string();
    (!s.is_empty() && bytes.iter().all(|b| (32..127).contains(b))).then_some(s)
}

/// One FINS frame: 10-byte routing header, command code, then parameters or an end code.
fn frame(b: &[u8], out: &mut Vec<Finding>) -> bool {
    // ICF: gateway bit, response bit and no-response bit only; RSV is always zero.
    if b.len() < 12 || b[0] & 0x3E != 0 || b[1] != 0 || b[2] > 7 {
        return false;
    }
    let is_request = b[0] & 0x40 == 0;
    let code = be16(b, 10).unwrap_or(0);
    let known = command(code);
    if known.is_none() && b[0] & 0x80 == 0 {
        return false; // neither the usual header nor a command: some other protocol
    }
    let (name, category): (Str, &str) = match known {
        Some((n, c)) => (n.into(), c),
        None => (format!("Command 0x{code:04X}").into(), DIAGNOSTIC),
    };
    let mut f = Finding::new("Omron FINS")
        .req(Some(is_request))
        .roles(is_request, "FINS client", "FINS server")
        .hint("PLC (Omron)", 0.85);
    f.function_code = Some(code as u32);
    f.identity_of_dst = is_request;
    f.identity.vendor = Some("Omron".into());
    f.detail("fins_dst", Detail::Str(format!("{}.{}.{}", b[3], b[4], b[5])));
    f.detail("fins_src", Detail::Str(format!("{}.{}.{}", b[6], b[7], b[8])));
    let body = &b[12..];
    if is_request {
        if code == 0x0102 {
            write_values(body, &mut f);
        }
        f.alert = alert(code, &name);
        f.operation = name;
        f.category = category;
    } else {
        // Bit 7 and 6 of the second byte flag CPU errors, not a refused command.
        let end_code = be16(body, 0).unwrap_or(0) & 0x7F3F;
        f.category = MONITOR;
        if end_code != 0 {
            f.operation = format!("{name} (Error 0x{end_code:04X})").into();
        } else {
            f.operation = format!("{name} (Response)").into();
            if code == 0x0501 && body.len() >= 42 {
                f.identity.model = text(&body[2..22]).map(Into::into);
                f.identity.firmware = text(&body[22..42]).map(Into::into);
            }
        }
    }
    out.push(f);
    true
}

/// Returns false when the payload is not FINS (the port alone is then all there is to go by).
pub fn dissect(payload: &[u8], is_tcp: bool, to_server: bool, out: &mut Vec<Finding>) -> bool {
    if !is_tcp {
        return frame(payload, out);
    }
    let before = out.len();
    let mut rest = payload;
    while rest.len() >= 16 && rest.starts_with(b"FINS") {
        let len = be32(rest, 4).unwrap_or(0) as usize;
        if len < 8 {
            break;
        }
        let (unit, next) = rest.split_at((8 + len).min(rest.len()));
        rest = next;
        match be32(unit, 8) {
            Some(2) => {
                frame(&unit[16..], out);
            }
            Some(kind) => {
                let name = match kind {
                    0 => "Node Address Request", 1 => "Node Address Response",
                    3 => "Send Error Notification", 6 => "Connection Confirmation",
                    _ => "FINS/TCP Session",
                };
                out.push(Finding::new("Omron FINS").op(name, SESSION).req(Some(to_server))
                    .roles(to_server, "FINS client", "FINS server").hint("PLC (Omron)", 0.8));
            }
            None => break,
        }
    }
    out.len() > before
}
