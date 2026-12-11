//! Standalone desktop app launcher for NetEye.
//!
//! Launches NetEye in a dedicated frameless app window (no address bar, no browser tabs,
//! dedicated window icon and taskbar identity) using the system Chromium engine
//! (Microsoft Edge on Windows 10/11, Chrome/Edge/Brave/Chromium on macOS/Linux),
//! with an automatic fallback to the default browser if none is installed.
//!
//! Built with `windows_subsystem = "windows"` on Windows so double-clicking Desktop or
//! Start Menu shortcuts never flashes a black console window.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let subcmd = std::env::args().nth(1);
    let result = match subcmd.as_deref() {
        None | Some("open") => cmd_open(),
        Some("open-password") => cmd_open_password(),
        Some("open-config") => cmd_open_config(),
        Some(_) => cmd_open(),
    };
    if let Err(err) = result {
        eprintln!("neteye-app: {err}");
        std::process::exit(1);
    }
}

fn default_port() -> u16 {
    std::env::var("NETEYE_PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(8000)
}

fn active_url_path() -> PathBuf {
    if let Ok(p) = std::env::var("NETEYE_URL_FILE") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(windows)]
    {
        if let Some(pd) = std::env::var_os("ProgramData") {
            return PathBuf::from(pd).join("NetEye").join("public").join("active-url.txt");
        }
        PathBuf::from(r"C:\ProgramData\NetEye\public\active-url.txt")
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/NetEye/active-url.txt")
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        PathBuf::from("/var/lib/neteye/active-url.txt")
    }
}

fn read_active_url(path: &Path, fallback_port: u16) -> String {
    if let Ok(text) = std::fs::read_to_string(path) {
        let trimmed = text.lines().next().unwrap_or("").trim();
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            return trimmed.to_string();
        }
    }
    format!("http://127.0.0.1:{fallback_port}/")
}

fn app_profile_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LocalAppData") {
            return PathBuf::from(local).join("NetEye").join("AppWindow");
        }
        std::env::temp_dir().join("NetEye-AppWindow")
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("NetEye")
                .join("AppWindow");
        }
        std::env::temp_dir().join("NetEye-AppWindow")
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join("neteye").join("app-window");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home).join(".local").join("share").join("neteye").join("app-window");
        }
        std::env::temp_dir().join("neteye-app-window")
    }
}

fn app_window_args(url: &str, profile_dir: &Path) -> Vec<OsString> {
    let mut app_arg = OsString::from("--app=");
    app_arg.push(url);
    let mut data_arg = OsString::from("--user-data-dir=");
    data_arg.push(profile_dir.as_os_str());
    vec![
        app_arg,
        data_arg,
        OsString::from("--no-first-run"),
        OsString::from("--no-default-browser-check"),
        OsString::from("--disable-features=msEdgeFRE,msImplicitSignIn"),
        OsString::from("--window-size=1440,900"),
        OsString::from("--class=NetEye"),
    ]
}

fn find_app_browser() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let roots: Vec<PathBuf> = ["ProgramFiles(x86)", "ProgramFiles", "LocalAppData"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(PathBuf::from)
            .collect();
        let candidates = [
            r"Microsoft\Edge\Application\msedge.exe",
            r"Google\Chrome\Application\chrome.exe",
            r"BraveSoftware\Brave-Browser\Application\brave.exe",
        ];
        for rel in candidates {
            for root in &roots {
                let p = root.join(rel);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let mut bases = vec![PathBuf::from("/Applications")];
        if let Some(home) = std::env::var_os("HOME") {
            bases.push(PathBuf::from(home).join("Applications"));
        }
        let candidates = [
            "Google Chrome.app/Contents/MacOS/Google Chrome",
            "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "Brave Browser.app/Contents/MacOS/Brave Browser",
            "Chromium.app/Contents/MacOS/Chromium",
        ];
        for rel in candidates {
            for base in &bases {
                let p = base.join(rel);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        None
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let path_var = std::env::var_os("PATH")?;
        let names = [
            "microsoft-edge",
            "microsoft-edge-stable",
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "brave-browser",
        ];
        for name in names {
            for dir in std::env::split_paths(&path_var) {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        None
    }
}

#[cfg(windows)]
fn url_reachable(url: &str) -> bool {
    let rest = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://")).unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or("");
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;
    authority
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next())
        .is_some_and(|addr| TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok())
}

#[cfg(windows)]
const SW_HIDE: i32 = 0;
#[cfg(windows)]
const SW_SHOWNORMAL: i32 = 1;

#[cfg(windows)]
fn shell_execute(verb: &str, file: &str, params: Option<&str>, show_cmd: i32) -> Result<(), String> {
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: *mut std::ffi::c_void,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show_cmd: i32,
        ) -> isize;
    }
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let v = wide(verb);
    let f = wide(file);
    let p = params.map(wide);
    let p_ptr = p.as_ref().map_or(std::ptr::null(), |w| w.as_ptr());
    // SAFETY: NUL-terminated UTF-16 slices live across the FFI call.
    let rc = unsafe { ShellExecuteW(std::ptr::null_mut(), v.as_ptr(), f.as_ptr(), p_ptr, std::ptr::null(), show_cmd) };
    if rc > 32 {
        Ok(())
    } else {
        Err(format!("ShellExecuteW({verb}, {file}) failed with code {rc}"))
    }
}

fn open_fallback(url: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        shell_execute("open", url, None, SW_SHOWNORMAL)
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open").arg(url).spawn().map(|_| ()).map_err(|e| e.to_string())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Command::new("xdg-open").arg(url).spawn().map(|_| ()).map_err(|e| e.to_string())
    }
}

fn launch_app_window(url: &str) -> Result<(), String> {
    if let Some(browser) = find_app_browser() {
        let profile = app_profile_dir();
        let _ = std::fs::create_dir_all(&profile);
        let args = app_window_args(url, &profile);
        if Command::new(&browser).args(&args).spawn().is_ok() {
            return Ok(());
        }
    }
    open_fallback(url)
}

fn cmd_open() -> Result<(), String> {
    let port = default_port();
    let url_file = active_url_path();
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut url = read_active_url(&url_file, port);

    #[cfg(windows)]
    if !url_reachable(&url) {
        // Ask Windows Service Control Manager to start the NetEye service silently if stopped.
        let _ = shell_execute("runas", "sc.exe", Some("start NetEye"), SW_HIDE);
        for _ in 0..32 {
            std::thread::sleep(std::time::Duration::from_millis(250));
            url = read_active_url(&url_file, port);
            if url_reachable(&url) {
                break;
            }
        }
    }

    launch_app_window(&url)
}

fn cmd_open_password() -> Result<(), String> {
    #[cfg(windows)]
    {
        let path = std::env::var_os("ProgramData")
            .map(|pd| PathBuf::from(pd).join("NetEye").join("initial-admin-password.txt"))
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\NetEye\initial-admin-password.txt"));
        let arg = format!("\"{}\"", path.display());
        shell_execute("runas", "notepad.exe", Some(&arg), SW_SHOWNORMAL)
    }
    #[cfg(target_os = "macos")]
    {
        let path = "/Library/Application Support/NetEye/initial-admin-password.txt";
        Command::new("open").args(["-a", "TextEdit", path]).spawn().map(|_| ()).map_err(|e| e.to_string())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let path = "/var/lib/neteye/initial-admin-password.txt";
        Command::new("xdg-open").arg(path).spawn().map(|_| ()).map_err(|e| e.to_string())
    }
}

fn cmd_open_config() -> Result<(), String> {
    #[cfg(windows)]
    {
        let path = std::env::var_os("ProgramData")
            .map(|pd| PathBuf::from(pd).join("NetEye").join("neteye.conf"))
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\NetEye\neteye.conf"));
        let arg = format!("\"{}\"", path.display());
        shell_execute("runas", "notepad.exe", Some(&arg), SW_SHOWNORMAL)
    }
    #[cfg(target_os = "macos")]
    {
        let path = "/Library/Application Support/NetEye/neteye.conf";
        Command::new("open").args(["-a", "TextEdit", path]).spawn().map(|_| ()).map_err(|e| e.to_string())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let path = "/etc/neteye/neteye.conf";
        Command::new("xdg-open").arg(path).spawn().map(|_| ()).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_active_url_validates_scheme() {
        let tmp = std::env::temp_dir().join(format!("neteye-app-url-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(read_active_url(&tmp, 8000), "http://127.0.0.1:8000/");
        std::fs::write(&tmp, "http://127.0.0.1:8002/\n").unwrap();
        assert_eq!(read_active_url(&tmp, 8000), "http://127.0.0.1:8002/");
        std::fs::write(&tmp, "file:///etc/passwd\n").unwrap();
        assert_eq!(read_active_url(&tmp, 8000), "http://127.0.0.1:8000/");
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn app_window_args_formats_app_and_profile() {
        let args = app_window_args("http://127.0.0.1:8000/", Path::new("/tmp/neteye-profile"));
        assert_eq!(args[0], OsString::from("--app=http://127.0.0.1:8000/"));
        assert_eq!(args[1], OsString::from("--user-data-dir=/tmp/neteye-profile"));
        assert!(args.contains(&OsString::from("--no-first-run")));
        assert!(args.contains(&OsString::from("--window-size=1440,900")));
    }
}
