//! Live passive capture through libpcap (Linux) / Npcap (Windows), loaded at runtime so building
//! needs no SDK and a sensor without a capture driver still runs (PCAP import only).

use libloading::{Library, Symbol};
use std::ffi::{c_char, c_int, c_long, c_uint, CStr, CString};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[repr(C)]
struct TimeVal {
    tv_sec: c_long,
    #[cfg(target_os = "macos")]
    tv_usec: c_int,
    #[cfg(not(target_os = "macos"))]
    tv_usec: c_long,
}

#[repr(C)]
struct PktHdr {
    ts: TimeVal,
    caplen: c_uint,
    len: c_uint,
}

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut std::ffi::c_void,
    flags: c_uint,
}

/// `struct pcap_stat`; Windows appends fields, so there is room for them.
#[repr(C)]
#[derive(Default)]
struct PcapStat {
    received: c_uint,
    dropped: c_uint,
    reserved: [c_uint; 14],
}

type Pcap = std::ffi::c_void;
const ERRBUF: usize = 256;

fn library() -> Result<Library, String> {
    let candidates: &[&str] = if cfg!(windows) {
        &["C:\\Windows\\System32\\Npcap\\wpcap.dll", "wpcap.dll"]
    } else if cfg!(target_os = "macos") {
        &["libpcap.dylib", "libpcap.A.dylib"]
    } else {
        &["libpcap.so.1", "libpcap.so", "libpcap.so.0.8"]
    };
    let mut last = String::new();
    for name in candidates {
        // SAFETY: loading the system packet-capture library; its initializers are trusted.
        match unsafe { Library::new(*name) } {
            Ok(lib) => return Ok(lib),
            Err(e) => last = e.to_string(),
        }
    }
    Err(if cfg!(windows) {
        format!("Npcap is not installed (https://npcap.com): {last}")
    } else if cfg!(target_os = "android") {
        "Live raw packet capture is unavailable on non-root Android (use Scan LAN or Analyze PCAP)".to_string()
    } else {
        format!("libpcap not found (install libpcap package, or use Scan LAN / Analyze PCAP): {last}")
    })
}

pub struct Device {
    pub name: String,
    pub description: String,
}

pub fn list_devices() -> Result<Vec<Device>, String> {
    let lib = library()?;
    // SAFETY: symbol signatures follow the documented libpcap C API.
    unsafe {
        let findall: Symbol<unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int> =
            lib.get(b"pcap_findalldevs\0").map_err(|e| e.to_string())?;
        let freeall: Symbol<unsafe extern "C" fn(*mut PcapIf)> = lib.get(b"pcap_freealldevs\0").map_err(|e| e.to_string())?;
        let mut errbuf = [0 as c_char; ERRBUF];
        let mut head: *mut PcapIf = std::ptr::null_mut();
        if findall(&mut head, errbuf.as_mut_ptr()) != 0 {
            return Err(CStr::from_ptr(errbuf.as_ptr()).to_string_lossy().into_owned());
        }
        let mut out = Vec::new();
        let mut cur = head;
        while !cur.is_null() {
            let d = &*cur;
            let text = |p: *mut c_char| if p.is_null() { String::new() } else { CStr::from_ptr(p).to_string_lossy().into_owned() };
            out.push(Device { name: text(d.name), description: text(d.description) });
            cur = d.next;
        }
        freeall(head);
        Ok(out)
    }
}

#[derive(Debug)]
pub struct CaptureError {
    pub message: String,
    /// Trying again may help (interface down, not there yet); false: the driver is missing.
    pub retry: bool,
}

/// What a running capture reports, all from the capture thread.
pub trait Sink {
    fn started(&mut self);
    /// One Ethernet frame (other link types are converted) and its time.
    fn packet(&mut self, data: &[u8], ts_ms: i64);
    /// Called at least every 100 ms or so when there are no packets.
    fn idle(&mut self);
    /// Packets received, and packets lost because the sensor did not keep up, since the start.
    fn counters(&mut self, received: u32, dropped: u32);
}

/// Captures on `interface` until `stop` is set (`Ok`) or the capture fails.
pub fn capture(interface: &str, stop: &AtomicBool, sink: &mut impl Sink) -> Result<(), CaptureError> {
    let lib = library().map_err(|message| CaptureError { message, retry: false })?;
    let failed = |message: String| CaptureError { message, retry: true };
    // SAFETY: libpcap C API; the packet pointer is only used before the next pcap_next_ex call.
    unsafe {
        macro_rules! sym {
            ($name:literal, $t:ty) => {
                lib.get::<$t>(concat!($name, "\0").as_bytes())
                    .map_err(|e| CaptureError { message: e.to_string(), retry: false })?
            };
        }
        let create = sym!("pcap_create", unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut Pcap);
        let set_snaplen = sym!("pcap_set_snaplen", unsafe extern "C" fn(*mut Pcap, c_int) -> c_int);
        let set_promisc = sym!("pcap_set_promisc", unsafe extern "C" fn(*mut Pcap, c_int) -> c_int);
        let set_timeout = sym!("pcap_set_timeout", unsafe extern "C" fn(*mut Pcap, c_int) -> c_int);
        let set_buffer = sym!("pcap_set_buffer_size", unsafe extern "C" fn(*mut Pcap, c_int) -> c_int);
        let activate = sym!("pcap_activate", unsafe extern "C" fn(*mut Pcap) -> c_int);
        let datalink = sym!("pcap_datalink", unsafe extern "C" fn(*mut Pcap) -> c_int);
        let stats = sym!("pcap_stats", unsafe extern "C" fn(*mut Pcap, *mut PcapStat) -> c_int);
        let geterr = sym!("pcap_geterr", unsafe extern "C" fn(*mut Pcap) -> *const c_char);
        let next_ex = sym!("pcap_next_ex", unsafe extern "C" fn(*mut Pcap, *mut *mut PktHdr, *mut *const u8) -> c_int);
        let close = sym!("pcap_close", unsafe extern "C" fn(*mut Pcap));

        let device = CString::new(interface)
            .map_err(|_| CaptureError { message: "invalid interface name".into(), retry: false })?;
        let mut errbuf = [0 as c_char; ERRBUF];
        let handle = create(device.as_ptr(), errbuf.as_mut_ptr());
        if handle.is_null() {
            return Err(failed(CStr::from_ptr(errbuf.as_ptr()).to_string_lossy().into_owned()));
        }
        let last_error = || CStr::from_ptr(geterr(handle)).to_string_lossy().into_owned();
        set_snaplen(handle, 65535);
        set_promisc(handle, 1);
        set_timeout(handle, 100);
        set_buffer(handle, 64 * 1024 * 1024); // large kernel ring: absorbs bursts without drops
        if activate(handle) < 0 {
            let message = last_error();
            close(handle);
            return Err(failed(if message.is_empty() { format!("cannot open {interface}") } else { message }));
        }
        // On Linux a blocking read returns only once packets arrive, whatever the timeout says: the
        // last packets of a burst and a stop request would wait for the next one.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let descriptor = {
            let set_nonblock = sym!("pcap_setnonblock", unsafe extern "C" fn(*mut Pcap, c_int, *mut c_char) -> c_int);
            let selectable = sym!("pcap_get_selectable_fd", unsafe extern "C" fn(*mut Pcap) -> c_int);
            if set_nonblock(handle, 1, errbuf.as_mut_ptr()) == 0 { Some(selectable(handle)) } else { None }
        };
        let link = datalink(handle) as u32;
        if !crate::pcap::supported(link) {
            close(handle);
            return Err(CaptureError {
                message: format!("{interface} does not deliver Ethernet or IP packets (link type {link})"), retry: false });
        }
        sink.started();
        let mut scratch = Vec::new();
        let mut next_counters = Instant::now();
        let mut packets = 0u32;
        let mut outcome = Ok(());
        while !stop.load(Ordering::Relaxed) {
            let mut hdr: *mut PktHdr = std::ptr::null_mut();
            let mut data: *const u8 = std::ptr::null();
            let mut quiet = false;
            packets = packets.wrapping_add(1);
            match next_ex(handle, &mut hdr, &mut data) {
                1 => {
                    let h = &*hdr;
                    let packet = std::slice::from_raw_parts(data, h.caplen as usize);
                    let ms = h.ts.tv_sec as i64 * 1000 + h.ts.tv_usec as i64 / 1000;
                    if let Some(frame) = crate::pcap::to_ethernet(link, packet, &mut scratch) {
                        sink.packet(frame, ms);
                    }
                }
                0 => {
                    quiet = true;
                    sink.idle();
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if let Some(descriptor) = descriptor {
                        wait_readable(descriptor);
                    }
                }
                _ => {
                    outcome = Err(failed(last_error()));
                    break;
                }
            }
            if (quiet || packets.is_multiple_of(64)) && next_counters <= Instant::now() {
                next_counters = Instant::now() + Duration::from_secs(1);
                let mut s = PcapStat::default();
                if stats(handle, &mut s) == 0 {
                    sink.counters(s.received, s.dropped);
                }
            }
        }
        close(handle);
        outcome
    }
}

/// Waits up to 100 ms for packets.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn wait_readable(descriptor: c_int) {
    let pause = Duration::from_millis(100);
    if descriptor < 0 {
        return std::thread::sleep(pause / 10); // this kind of device cannot be waited for
    }
    let mut poll = libc::pollfd { fd: descriptor, events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid pollfd; the descriptor belongs to the open capture handle.
    unsafe { libc::poll(&mut poll, 1, pause.as_millis() as c_int) };
    if poll.revents & !libc::POLLIN != 0 {
        std::thread::sleep(pause); // link down or gone: the next read tells which
    }
}

/// The interface is switched off or has no cable. False when the system does not say.
pub fn link_down(interface: &str) -> bool {
    cfg!(any(target_os = "linux", target_os = "android")) && !interface.contains(['/', '.'])
        && std::fs::read_to_string(format!("/sys/class/net/{interface}/operstate")).is_ok_and(|s| s.trim() == "down")
}
