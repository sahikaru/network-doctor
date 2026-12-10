use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::process::Command;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::Local;

use crate::model::{
    AiDiagReport, AiEndpointProbe, DomainProbeRecord, DomainTarget, PlainDiagnosis, ProbeMode,
    ProxyAudit, Severity,
};

#[cfg(target_os = "macos")]
static ICMP_SEQ: AtomicU16 = AtomicU16::new(1);

/// Compute RFC 1071 16-bit one's complement Internet checksum.
#[allow(dead_code)]
pub(crate) fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn resolve_ipv4(host: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    (host, 0u16)
        .to_socket_addrs()
        .ok()?
        .find_map(|sa| match sa.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
}

/// Unprivileged native ICMP echo on macOS via `SOCK_DGRAM` + `IPPROTO_ICMP`.
/// Eliminates per-second `fork/exec` of `/sbin/ping` (>100x lower CPU overhead).
#[cfg(target_os = "macos")]
fn native_icmp_ping(host: &str, timeout_ms: u64) -> Option<f64> {
    const AF_INET: i32 = 2;
    const SOCK_DGRAM: i32 = 2;
    const IPPROTO_ICMP: i32 = 1;
    const SOL_SOCKET: i32 = 0xffff;
    const SO_SNDTIMEO: i32 = 0x1005;
    const SO_RCVTIMEO: i32 = 0x1006;

    #[repr(C)]
    struct SockAddrIn {
        sin_len: u8,
        sin_family: u8,
        sin_port: u16,
        sin_addr: u32,
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct TimeVal {
        tv_sec: i64,
        tv_usec: i32,
        _pad: i32,
    }

    unsafe extern "C" {
        fn socket(domain: i32, sock_type: i32, protocol: i32) -> i32;
        fn setsockopt(
            fd: i32,
            level: i32,
            option_name: i32,
            option_value: *const core::ffi::c_void,
            option_len: u32,
        ) -> i32;
        fn sendto(
            fd: i32,
            buf: *const core::ffi::c_void,
            len: usize,
            flags: i32,
            addr: *const SockAddrIn,
            addrlen: u32,
        ) -> isize;
        fn recvfrom(
            fd: i32,
            buf: *mut core::ffi::c_void,
            len: usize,
            flags: i32,
            addr: *mut SockAddrIn,
            addrlen: *mut u32,
        ) -> isize;
        fn close(fd: i32) -> i32;
    }

    struct FdGuard(i32);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = close(self.0);
            }
        }
    }

    let ip = resolve_ipv4(host)?;
    let fd = unsafe { socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP) };
    if fd < 0 {
        return None;
    }
    let _guard = FdGuard(fd);

    let tv = TimeVal {
        tv_sec: (timeout_ms / 1000) as i64,
        tv_usec: ((timeout_ms % 1000) * 1000) as i32,
        _pad: 0,
    };
    unsafe {
        let tv_ptr = (&tv as *const TimeVal).cast::<core::ffi::c_void>();
        let tv_len = core::mem::size_of::<TimeVal>() as u32;
        let _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, tv_ptr, tv_len);
        let _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, tv_ptr, tv_len);
    }

    let seq = ICMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let id = (std::process::id() & 0xFFFF) as u16;
    let mut pkt = [0u8; 16];
    pkt[0] = 8; // ICMP Echo Request
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(b"NETDOC01");
    let csum = icmp_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());

    let dest = SockAddrIn {
        sin_len: core::mem::size_of::<SockAddrIn>() as u8,
        sin_family: AF_INET as u8,
        sin_port: 0,
        sin_addr: u32::from_ne_bytes(ip.octets()),
        sin_zero: [0; 8],
    };

    let start = Instant::now();
    let sent = unsafe {
        sendto(
            fd,
            pkt.as_ptr().cast::<core::ffi::c_void>(),
            pkt.len(),
            0,
            &dest,
            core::mem::size_of::<SockAddrIn>() as u32,
        )
    };
    if sent < 0 {
        return None;
    }

    let deadline = Duration::from_millis(timeout_ms);
    let mut buf = [0u8; 256];
    while start.elapsed() < deadline {
        let mut from = SockAddrIn {
            sin_len: 0,
            sin_family: 0,
            sin_port: 0,
            sin_addr: 0,
            sin_zero: [0; 8],
        };
        let mut from_len = core::mem::size_of::<SockAddrIn>() as u32;
        let n = unsafe {
            recvfrom(
                fd,
                buf.as_mut_ptr().cast::<core::ffi::c_void>(),
                buf.len(),
                0,
                &mut from,
                &mut from_len,
            )
        };
        if n <= 0 {
            return None;
        }
        let n = n as usize;
        // macOS SOCK_DGRAM ICMP replies include the leading IPv4 header.
        let offset = if n >= 20 && (buf[0] >> 4) == 4 {
            ((buf[0] & 0x0F) as usize) * 4
        } else {
            0
        };
        if n >= offset + 8 {
            let icmp = &buf[offset..n];
            let reply_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
            if icmp[0] == 0 && icmp[1] == 0 && reply_seq == seq {
                return Some(start.elapsed().as_secs_f64() * 1000.0);
            }
        }
    }
    None
}

/// Unprivileged native ICMP echo on Windows via `iphlpapi.dll` (`IcmpSendEcho`).
#[cfg(target_os = "windows")]
fn native_icmp_ping(host: &str, timeout_ms: u64) -> Option<f64> {
    #[repr(C)]
    struct IcmpEchoReply {
        address: u32,
        status: u32,
        round_trip_time: u32,
        data_size: u16,
        reserved: u16,
        data: *mut core::ffi::c_void,
        options_ttl: u8,
        options_tos: u8,
        options_flags: u8,
        options_size: u8,
        #[cfg(target_pointer_width = "64")]
        _options_pad: u32,
        options_data: *mut u8,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn IcmpCreateFile() -> isize;
        fn IcmpCloseHandle(icmp_handle: isize) -> i32;
        fn IcmpSendEcho(
            icmp_handle: isize,
            destination_address: u32,
            request_data: *const core::ffi::c_void,
            request_size: u16,
            request_options: *const core::ffi::c_void,
            reply_buffer: *mut core::ffi::c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }

    struct IcmpHandleGuard(isize);
    impl Drop for IcmpHandleGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = IcmpCloseHandle(self.0);
            }
        }
    }

    let ip = resolve_ipv4(host)?;
    let handle = unsafe { IcmpCreateFile() };
    if handle == -1 || handle == 0 {
        return None;
    }
    let _guard = IcmpHandleGuard(handle);

    let payload = b"NETDOC-ICMP-PING";
    // 8-byte aligned 256-byte buffer matching IcmpEchoReply alignment requirements.
    let mut reply_buf = [0u64; 32];
    let reply_bytes = core::mem::size_of_val(&reply_buf) as u32;
    let dest_addr = u32::from_ne_bytes(ip.octets());
    let start = Instant::now();
    let count = unsafe {
        IcmpSendEcho(
            handle,
            dest_addr,
            payload.as_ptr().cast::<core::ffi::c_void>(),
            payload.len() as u16,
            core::ptr::null(),
            reply_buf.as_mut_ptr().cast::<core::ffi::c_void>(),
            reply_bytes,
            timeout_ms as u32,
        )
    };
    if count > 0 {
        let reply = unsafe { core::ptr::read(reply_buf.as_ptr().cast::<IcmpEchoReply>()) };
        if reply.status == 0 {
            return Some(start.elapsed().as_secs_f64() * 1000.0);
        }
    }
    None
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn native_icmp_ping(_host: &str, _timeout_ms: u64) -> Option<f64> {
    None
}

pub fn ping_once(host: &str) -> Option<f64> {
    // Fast path: native unprivileged ICMP (zero subprocess spawning).
    if let Some(ms) = native_icmp_ping(host, 900) {
        return Some(ms);
    }

    #[cfg(target_os = "macos")]
    let args = ["-n", "-c", "1", "-W", "900", host];
    #[cfg(target_os = "windows")]
    let args = ["-n", "1", "-w", "900", host];
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let args = ["-n", "-c", "1", "-W", "1", host];

    let mut cmd = Command::new("ping");
    cmd.args(args);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }

    if let Ok(out) = cmd.output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(ms) = parse_ping_rtt_ms(line) {
                return Some(ms);
            }
        }
    }

    // Pure-Rust TCP connect fallback (port 80/443/53)
    for port in [53u16, 80, 443] {
        if let Ok(mut addrs) = (host, port).to_socket_addrs()
            && let Some(addr) = addrs.next()
            && let Some(ms) = tcp_connect_ms(addr, Duration::from_millis(800))
        {
            return Some(ms);
        }
    }
    None
}

pub(crate) fn parse_ping_rtt_ms(line: &str) -> Option<f64> {
    for token in ["time=", "time<", "时间=", "时间<"] {
        if let Some(pos) = line.find(token) {
            let after = &line[pos + token.len()..];
            let num_str: String = after
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if let Ok(ms) = num_str.parse::<f64>() {
                return Some(if token.ends_with('<') {
                    ms.min(0.5)
                } else {
                    ms
                });
            }
        }
    }
    None
}

fn tcp_connect_ms(addr: SocketAddr, timeout: Duration) -> Option<f64> {
    let start = Instant::now();
    if TcpStream::connect_timeout(&addr, timeout).is_ok() {
        Some(start.elapsed().as_secs_f64() * 1000.0)
    } else {
        None
    }
}

pub(crate) fn build_agent(proxy_url: Option<&str>, timeout_secs: u64) -> ureq::Agent {
    static POOL: OnceLock<Mutex<HashMap<(Option<String>, u64), ureq::Agent>>> = OnceLock::new();
    let pool = POOL.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (proxy_url.map(str::to_string), timeout_secs);

    if let Ok(guard) = pool.lock()
        && let Some(cached) = guard.get(&key)
    {
        return cached.clone();
    }

    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(timeout_secs.min(5)))
        .timeout_read(Duration::from_secs(timeout_secs))
        .timeout(Duration::from_secs(timeout_secs))
        .redirects(2);

    if let Some(url) = proxy_url
        && let Ok(proxy) = ureq::Proxy::new(url)
    {
        builder = builder.proxy(proxy);
    }
    let agent = builder.build();

    if let Ok(mut guard) = pool.lock() {
        if guard.len() >= 16 {
            guard.clear();
        }
        guard.insert(key, agent.clone());
    }
    agent
}

pub fn active_proxy_url(audit: &ProxyAudit) -> Option<String> {
    audit
        .https_proxy
        .clone()
        .or_else(|| audit.http_proxy.clone())
        .or_else(|| {
            audit
                .env_proxy
                .as_deref()
                .and_then(|s| s.split_once('=').map(|(_, v)| v.to_string()))
        })
}

pub(crate) fn extract_cdn_pop(resp: &ureq::Response) -> Option<String> {
    if let Some(ray) = resp.header("cf-ray")
        && let Some((_, pop)) = ray.rsplit_once('-')
        && !pop.is_empty()
    {
        return Some(format!("CF-{}", pop.to_ascii_uppercase()));
    }
    if let Some(pop) = resp.header("x-amz-cf-pop")
        && !pop.is_empty()
    {
        let code: String = pop.chars().take(6).collect();
        return Some(format!("AWS-{}", code.to_ascii_uppercase()));
    }
    if let Some(served) = resp.header("x-served-by")
        && let Some(last) = served.rsplit('-').next()
        && !last.is_empty()
    {
        let code: String = last.chars().take(6).collect();
        return Some(format!("FASTLY-{}", code.to_ascii_uppercase()));
    }
    if let Some(server) = resp.header("server") {
        let lower = server.to_ascii_lowercase();
        if lower.contains("cloudflare") {
            return Some("Cloudflare".into());
        } else if lower.contains("gws") || lower.contains("esf") || lower.contains("sffe") {
            return Some("Google Edge".into());
        } else if lower.contains("github") {
            return Some("GitHub".into());
        }
    }
    None
}

pub fn probe_domain(target: &DomainTarget, proxy: &ProxyAudit) -> DomainProbeRecord {
    let proxy_url = match target.mode {
        ProbeMode::AutoProxy => active_proxy_url(proxy),
        ProbeMode::Direct => None,
    };
    let agent = build_agent(proxy_url.as_deref(), 6);
    let start = Instant::now();
    let res = agent
        .get(&target.url)
        .set("User-Agent", "NetworkDoctor-CPUI/0.1")
        .call();
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    match res {
        Ok(resp) => {
            let status = resp.status();
            let cdn_pop = extract_cdn_pop(&resp);
            DomainProbeRecord {
                timestamp: Local::now(),
                ok: status < 500,
                status_code: Some(status),
                latency_ms: Some(elapsed_ms),
                cdn_pop,
                error: None,
            }
        }
        Err(ureq::Error::Status(code, resp)) => {
            // Many API endpoints return 401/403/404 without API key — reachable at HTTP/TLS layer!
            let cdn_pop = extract_cdn_pop(&resp);
            let reachable = matches!(code, 400 | 401 | 403 | 404 | 405);
            DomainProbeRecord {
                timestamp: Local::now(),
                ok: reachable,
                status_code: Some(code),
                latency_ms: Some(elapsed_ms),
                cdn_pop,
                error: if reachable {
                    None
                } else {
                    Some(format!("HTTP {code}"))
                },
            }
        }
        Err(ureq::Error::Transport(t)) => DomainProbeRecord {
            timestamp: Local::now(),
            ok: false,
            status_code: None,
            latency_ms: None,
            cdn_pop: None,
            error: Some(short_transport_error(&t.to_string())),
        },
    }
}

pub(crate) fn short_transport_error(msg: &str) -> String {
    if msg.contains("dns") || msg.contains("resolve") || msg.contains("lookup") {
        "DNS 解析失败".into()
    } else if msg.contains("timed out") || msg.contains("Timeout") {
        "连接超时".into()
    } else if msg.contains("tls") || msg.contains("certificate") || msg.contains("Handshake") {
        "TLS 握手失败".into()
    } else if msg.contains("refused") {
        "连接被拒绝".into()
    } else {
        msg.chars().take(42).collect()
    }
}

fn fetch_egress_info(
    proxy_url: Option<&str>,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let agent = build_agent(proxy_url, 5);
    if let Ok(resp) = agent.get("https://ipinfo.io/json").call()
        && let Ok(raw) = resp.into_string()
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        let ip = val.get("ip").and_then(|v| v.as_str()).map(str::to_string);
        let org = val.get("org").and_then(|v| v.as_str()).map(str::to_string);
        let country = val
            .get("country")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let city = val.get("city").and_then(|v| v.as_str()).map(str::to_string);
        return (ip, org, country, city);
    }

    if let Ok(resp) = agent.get("https://www.cloudflare.com/cdn-cgi/trace").call()
        && let Ok(text) = resp.into_string()
    {
        let mut ip = None;
        let mut loc = None;
        let mut colo = None;
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("ip=") {
                ip = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("loc=") {
                loc = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("colo=") {
                colo = Some(format!("CF-{v}"));
            }
        }
        return (ip, colo, loc, None);
    }

    (None, None, None, None)
}

/// Detects Google `/sorry/` IP-abuse challenge redirects regardless of letter casing.
pub(crate) fn is_google_sorry_location(url: &str) -> bool {
    url.to_ascii_lowercase().contains("/sorry/")
}

/// Detects Gemini / Antigravity `FAILED_PRECONDITION (400): User location is not supported` responses.
pub(crate) fn is_location_not_supported_error(status: u16, body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    (status == 400 || status == 403)
        && (lower.contains("user location is not supported")
            || (lower.contains("failed_precondition") && lower.contains("location")))
}

/// Countries/regions known to be unsupported by Gemini API / Google Antigravity.
pub(crate) fn is_antigravity_restricted_country(code: &str) -> bool {
    matches!(
        code.trim().to_ascii_uppercase().as_str(),
        "CN" | "HK" | "MO" | "RU" | "BY" | "KP" | "IR" | "SY" | "CU"
    )
}

pub(crate) fn country_label_zh(code: &str) -> String {
    let upper = code.trim().to_ascii_uppercase();
    let name = match upper.as_str() {
        "CN" => "中国大陆",
        "HK" => "中国香港",
        "MO" => "中国澳门",
        "TW" => "中国台湾",
        "US" => "美国",
        "JP" => "日本",
        "SG" => "新加坡",
        "KR" => "韩国",
        "GB" => "英国",
        "DE" => "德国",
        "FR" => "法国",
        "NL" => "荷兰",
        "CA" => "加拿大",
        "AU" => "澳大利亚",
        "RU" => "俄罗斯",
        "BY" => "白俄罗斯",
        "IR" => "伊朗",
        "KP" => "朝鲜",
        "SY" => "叙利亚",
        "CU" => "古巴",
        _ => return upper,
    };
    format!("{upper} ({name})")
}

/// Extract Google's internal GeoIP 2-letter `GL` country code from YouTube / Google HTML/JSON.
pub(crate) fn extract_google_gl_country(body: &str) -> Option<String> {
    for pattern in [
        "\"GL\":\"",
        "\"gl\":\"",
        "\"countryCode\":\"",
        "\"COUNTRY_CODE\":\"",
        "\"INNERTUBE_CONTEXT_GL\":\"",
    ] {
        if let Some(pos) = body.find(pattern) {
            let rest = &body[pos + pattern.len()..];
            let code: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphabetic())
                .collect();
            if code.len() == 2 {
                return Some(code.to_ascii_uppercase());
            }
        }
    }
    None
}

pub(crate) fn read_body_prefix(resp: ureq::Response, max_bytes: usize) -> String {
    let mut buf = Vec::with_capacity(max_bytes.min(16 * 1024));
    let _ = resp
        .into_reader()
        .take(max_bytes as u64)
        .read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

/// Probe Google's internal GeoIP view (`GL` country code) via YouTube & Google homepages.
pub(crate) fn probe_google_geo_location(
    proxy_url: Option<&str>,
) -> (Option<String>, Option<String>, bool) {
    let agent = build_agent(proxy_url, 6);
    for (source, url) in [
        ("YouTube/Google GL", "https://www.youtube.com/?hl=en"),
        ("Google Search GL", "https://www.google.com/?hl=en"),
    ] {
        match agent
            .get(url)
            .set(
                "User-Agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            )
            .call()
        {
            Ok(resp) => {
                let final_url = resp.get_url().to_string();
                if is_google_sorry_location(&final_url) {
                    return (None, Some(format!("{source} (/sorry 拦截)")), true);
                }
                let body = read_body_prefix(resp, 160 * 1024);
                if let Some(gl) = extract_google_gl_country(&body) {
                    return (Some(gl), Some(source.to_string()), false);
                }
            }
            Err(ureq::Error::Status(_, resp)) => {
                let final_url = resp.get_url().to_string();
                let sorry = is_google_sorry_location(&final_url)
                    || resp
                        .header("location")
                        .is_some_and(is_google_sorry_location);
                if sorry {
                    return (None, Some(format!("{source} (/sorry 拦截)")), true);
                }
            }
            Err(_) => {}
        }
    }
    (None, None, false)
}

/// Directly probe the Gemini / Antigravity API location precondition gate.
fn probe_antigravity_api_location(proxy_url: Option<&str>) -> (Option<bool>, Option<String>) {
    let agent = build_agent(proxy_url, 6);
    let url = "https://generativelanguage.googleapis.com/v1beta/models";
    match agent
        .get(url)
        .set("User-Agent", "NetworkDoctor-AntigravityDiag/0.2")
        .call()
    {
        Ok(resp) => {
            let status = resp.status();
            let body = read_body_prefix(resp, 8 * 1024);
            if is_location_not_supported_error(status, &body) {
                (
                    Some(false),
                    Some(
                        "FAILED_PRECONDITION (code 400): User location is not supported for the API use."
                            .to_string(),
                    ),
                )
            } else {
                (Some(true), None)
            }
        }
        Err(ureq::Error::Status(code, resp)) => {
            let body = read_body_prefix(resp, 8 * 1024);
            if is_location_not_supported_error(code, &body) {
                (
                    Some(false),
                    Some(format!(
                        "FAILED_PRECONDITION (code {code}): User location is not supported for the API use."
                    )),
                )
            } else if matches!(code, 401 | 403) {
                (Some(true), None)
            } else {
                (None, Some(format!("HTTP {code}")))
            }
        }
        Err(_) => (None, None),
    }
}

/// Synthesize where Antigravity thinks the user is located and why `User location is not supported` occurs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn explain_antigravity_location(
    egress_country: Option<&str>,
    google_gl: Option<&str>,
    api_supported: Option<bool>,
    direct_api_blocked: bool,
    google_sorry: bool,
    tun_active: bool,
    ipv6_leak: bool,
) -> (Option<bool>, String) {
    let gl_restricted = google_gl.is_some_and(is_antigravity_restricted_country);
    let ip_restricted = egress_country.is_some_and(is_antigravity_restricted_country);

    let perceived_loc = google_gl
        .map(country_label_zh)
        .or_else(|| egress_country.map(country_label_zh))
        .unwrap_or_else(|| "未知地区".to_string());

    if api_supported == Some(false) || gl_restricted || ip_restricted {
        let mut reasons = Vec::new();
        if let (Some(ext), Some(gl)) = (egress_country, google_gl)
            && !is_antigravity_restricted_country(ext)
            && is_antigravity_restricted_country(gl)
        {
            reasons.push(format!(
                "典型「IP 送中」：外部 IP 库显示 {}，但 Google 内部 GeoIP 将该 IP 判定为受限地区 {}",
                country_label_zh(ext),
                country_label_zh(gl)
            ));
        } else if gl_restricted {
            reasons.push(format!(
                "Google 内部 GeoIP 将当前出口判定为不支持地区 {}（Antigravity / Gemini API 屏蔽 CN/HK/MO/RU/BY 等地区）",
                perceived_loc
            ));
        } else if ip_restricted {
            reasons.push(format!(
                "当前出口 IP 归属 {}，属于 Google Antigravity / Gemini API 明确屏蔽的受限地区",
                perceived_loc
            ));
        } else if api_supported == Some(false) {
            reasons.push(format!(
                "Gemini API 直测直接返回 FAILED_PRECONDITION (code 400)：Google 服务端判定当前出口 ({}) 不在 API 支持白名单内（常见于共享机房 IP 被送中或受限地区）",
                perceived_loc
            ));
        }
        if ipv6_leak {
            reasons.push("本机存在公网 IPv6，Google 优先走 IPv6 容易暴露国内真实地址".into());
        }
        if !tun_active {
            reasons.push("未开启 TUN 模式，Antigravity 原生进程可能绕过系统 HTTP 代理直连".into());
        }
        return (
            Some(false),
            format!(
                "Antigravity 视角位置：{}（不支持）—— {}",
                perceived_loc,
                reasons.join("；")
            ),
        );
    }

    if api_supported == Some(true) && ((direct_api_blocked && !tun_active) || ipv6_leak) {
        let mut hints = Vec::new();
        if direct_api_blocked && !tun_active {
            hints.push("代理通道已通过地区校验，但本机直连直接触发 FAILED_PRECONDITION (400) 且未开 TUN：Antigravity 客户端/CLI 的 gRPC 流量大概率绕过了系统 HTTP 代理直连本地宽带");
        }
        if ipv6_leak {
            hints.push(
                "本机存在公网 IPv6，Google 双栈优先走 IPv6 会绕过 IPv4 代理导致地区判定回退到国内",
            );
        }
        return (
            Some(true),
            format!(
                "Antigravity 代理视角：{}（代理本身支持，但存在直连/IPv6 泄露）—— {}",
                perceived_loc,
                hints.join("；")
            ),
        );
    }

    if api_supported == Some(true) {
        let sorry_note = if google_sorry {
            "（注意：当前出口命中了 Google /sorry IP 滥用风控）"
        } else {
            ""
        };
        return (
            Some(true),
            format!(
                "Antigravity 网络视角：{}（API 地区校验已通过）{}。若 Antigravity 仍报 FAILED_PRECONDITION (400)，通常是【Google 账号关联国家/地区】仍绑定在受限区（如 CN/HK），需更换美/日区账号或在 policies.google.com/country-association-form 提交账号地区变更。",
                perceived_loc, sorry_note
            ),
        );
    }

    (
        None,
        format!(
            "Antigravity 视角位置：{}（未能完成 API 地区直测，请检查代理连通性与 TUN 接管）",
            perceived_loc
        ),
    )
}

fn probe_ai_matrix(
    endpoints: &[(&str, &str, &str)],
    proxy_url: Option<&str>,
) -> Vec<AiEndpointProbe> {
    let handles: Vec<_> = endpoints
        .iter()
        .map(|&(host, role, url)| {
            let host = host.to_string();
            let role = role.to_string();
            let url = url.to_string();
            let p = proxy_url.map(str::to_string);
            std::thread::spawn(move || probe_ai_host(&host, &role, &url, p.as_deref()))
        })
        .collect();
    handles.into_iter().filter_map(|h| h.join().ok()).collect()
}

fn probe_ai_host(host: &str, role: &str, url: &str, proxy_url: Option<&str>) -> AiEndpointProbe {
    let agent = build_agent(proxy_url, 6);
    let start = Instant::now();
    let res = agent
        .get(url)
        .set("User-Agent", "Mozilla/5.0 NetworkDoctor-CPUI/0.1")
        .call();
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    match res {
        Ok(resp) => {
            let status = resp.status();
            let cdn_pop = extract_cdn_pop(&resp);
            let google_sorry = is_google_sorry_location(resp.get_url());
            AiEndpointProbe {
                host: host.to_string(),
                role: role.to_string(),
                ok: status < 500 && !google_sorry,
                status_code: Some(status),
                latency_ms: Some(elapsed_ms),
                cdn_pop,
                cf_blocked: google_sorry,
                note: if google_sorry {
                    "触发 Google /sorry IP 滥用风控页".to_string()
                } else {
                    format!("HTTP {status} · 正常连通")
                },
            }
        }
        Err(ureq::Error::Status(code, resp)) => {
            let cdn_pop = extract_cdn_pop(&resp);
            let is_cf = resp.header("cf-ray").is_some();
            let google_sorry = is_google_sorry_location(resp.get_url())
                || resp
                    .header("location")
                    .is_some_and(is_google_sorry_location);
            let body_prefix = if matches!(code, 400 | 403) && host.contains("google") {
                read_body_prefix(resp, 4 * 1024)
            } else {
                String::new()
            };
            let loc_blocked = is_location_not_supported_error(code, &body_prefix);
            let cf_blocked =
                google_sorry || loc_blocked || (code == 403 && is_cf && !host.starts_with("api."));
            let ok = !google_sorry
                && !loc_blocked
                && (matches!(code, 400 | 401 | 404 | 405) || (code == 403 && !cf_blocked));
            let note = if loc_blocked {
                format!("FAILED_PRECONDITION ({code}): User location is not supported")
            } else if google_sorry {
                "触发 Google /sorry IP 滥用风控页".to_string()
            } else if cf_blocked {
                "命中 Cloudflare 403 风控盾".to_string()
            } else if matches!(code, 401 | 404 | 405) {
                format!("HTTP {code} · 端点可达 (需鉴权)")
            } else {
                format!("HTTP {code}")
            };
            AiEndpointProbe {
                host: host.to_string(),
                role: role.to_string(),
                ok,
                status_code: Some(code),
                latency_ms: Some(elapsed_ms),
                cdn_pop,
                cf_blocked,
                note,
            }
        }
        Err(ureq::Error::Transport(t)) => AiEndpointProbe {
            host: host.to_string(),
            role: role.to_string(),
            ok: false,
            status_code: None,
            latency_ms: None,
            cdn_pop: None,
            cf_blocked: false,
            note: short_transport_error(&t.to_string()),
        },
    }
}

pub fn run_claude_diagnostics(proxy: &ProxyAudit) -> AiDiagReport {
    let proxy_url = active_proxy_url(proxy);
    let (egress_ip, egress_org, egress_country, egress_city) =
        fetch_egress_info(proxy_url.as_deref());

    let endpoints = [
        (
            "api.anthropic.com",
            "核心模型 API",
            "https://api.anthropic.com/",
        ),
        ("claude.ai", "Web / OAuth 主站", "https://claude.ai/"),
        (
            "platform.claude.com",
            "Claude 平台登录",
            "https://platform.claude.com/",
        ),
        ("claude.com", "官网与重定向", "https://claude.com/"),
        (
            "console.anthropic.com",
            "API 控制台",
            "https://console.anthropic.com/",
        ),
        (
            "downloads.claude.ai",
            "CLI 更新下载",
            "https://downloads.claude.ai/",
        ),
        (
            "storage.googleapis.com",
            "静态分发存储",
            "https://storage.googleapis.com/",
        ),
        (
            "statsig.anthropic.com",
            "特性灰度开关",
            "https://statsig.anthropic.com/",
        ),
        (
            "o1158394.ingest.us.sentry.io",
            "错误上报通道",
            "https://o1158394.ingest.us.sentry.io/",
        ),
        (
            "http-intake.logs.us5.datadoghq.com",
            "遥测日志",
            "https://http-intake.logs.us5.datadoghq.com/",
        ),
    ];

    let probes = probe_ai_matrix(&endpoints, proxy_url.as_deref());

    let blocked_count = probes.iter().filter(|p| p.cf_blocked).count();
    let failed_count = probes.iter().filter(|p| !p.ok).count();
    let ipv6_leak = !proxy.ipv6_addresses.is_empty();
    let tun_active = !proxy.tun_interfaces.is_empty();

    let unsupported_region = matches!(
        egress_country.as_deref(),
        Some("CN" | "HK" | "MO" | "RU" | "BY" | "KP" | "IR")
    );

    let mut findings = Vec::new();
    if unsupported_region {
        findings.push(PlainDiagnosis {
            title: format!(
                "出口地区不受支持 ({})",
                egress_country.as_deref().unwrap_or("未知")
            ),
            detail: "Anthropic 禁止来自 CN/HK/MO 等受限地区的请求，容易触发账号风控或 403。".into(),
            action: "请将代理节点切换至美国 / 日本 / 新加坡等受支持地区的纯净线路。".into(),
            severity: Severity::Critical,
        });
    }
    if blocked_count > 0 {
        findings.push(PlainDiagnosis {
            title: format!("{blocked_count} 个端点命中 Cloudflare 403 盾"),
            detail: "当前出口 IP 可能属于高风险机房段或多人共享机场 IP，触发了 Cloudflare 拦截。"
                .into(),
            action: "建议更换低风控住宅/原生节点，并避免频繁切换出口地区。".into(),
            severity: Severity::Critical,
        });
    }
    if ipv6_leak {
        findings.push(PlainDiagnosis {
            title: "检测到公网 IPv6 地址，存在分流泄露风险".into(),
            detail: format!(
                "本机存在 {} 个全局 IPv6 地址，部分请求可能绕过 IPv4 代理直连。",
                proxy.ipv6_addresses.len()
            ),
            action:
                "在路由器或 macOS 网络设置中将 IPv6 设为「仅本地链路」，或开启 Node IPv4 优先。"
                    .into(),
            severity: Severity::Warning,
        });
    }
    if failed_count == 0 && !unsupported_region && blocked_count == 0 {
        findings.push(PlainDiagnosis {
            title: "Claude Code 10 大核心端点全线健康".into(),
            detail: format!(
                "当前出口 {} ({}) 连通性良好，未触发 Cloudflare 拦截。",
                egress_ip.as_deref().unwrap_or("未知"),
                egress_country.as_deref().unwrap_or("--")
            ),
            action: "保持当前代理节点稳定即可，避免在会话中途切换地区。".into(),
            severity: Severity::Good,
        });
    }

    let risk_level = if unsupported_region || blocked_count > 0 || failed_count >= 3 {
        "高风险".to_string()
    } else if failed_count > 0 || ipv6_leak {
        "中风险".to_string()
    } else {
        "低风险 · 优良".to_string()
    };

    let proxy_export = proxy_url
        .as_deref()
        .map(|p| format!("export HTTPS_PROXY=\"{p}\" HTTP_PROXY=\"{p}\"\n"))
        .unwrap_or_default();
    let fix_command = format!(
        "{proxy_export}export NODE_OPTIONS=\"--dns-result-order=ipv4first\"\nexport CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"
    );

    AiDiagReport {
        running: false,
        last_run: Some(Local::now()),
        egress_ip,
        egress_org,
        egress_country,
        egress_city,
        risk_level,
        ipv6_leak,
        tun_active,
        probes,
        findings,
        fix_command,
        ..AiDiagReport::default()
    }
}

pub fn run_gemini_diagnostics(proxy: &ProxyAudit) -> AiDiagReport {
    let proxy_url = active_proxy_url(proxy);

    let endpoints = [
        (
            "antigravity.google",
            "Antigravity 主站",
            "https://antigravity.google/",
        ),
        (
            "antigravity-unleash.goog",
            "Antigravity 特性开关",
            "https://antigravity-unleash.goog/",
        ),
        (
            "cloudcode-pa.googleapis.com",
            "CloudCode 生产接口",
            "https://cloudcode-pa.googleapis.com/",
        ),
        (
            "daily-cloudcode-pa.googleapis.com",
            "CloudCode Daily 接口",
            "https://daily-cloudcode-pa.googleapis.com/",
        ),
        (
            "generativelanguage.googleapis.com",
            "Gemini API 地区前置校验",
            "https://generativelanguage.googleapis.com/v1beta/models",
        ),
        (
            "oauth2.googleapis.com",
            "Google OAuth 鉴权",
            "https://oauth2.googleapis.com/",
        ),
        (
            "gemini.google.com",
            "Gemini Web 入口",
            "https://gemini.google.com/",
        ),
        (
            "aistudio.google.com",
            "Google AI Studio",
            "https://aistudio.google.com/",
        ),
        (
            "play.googleapis.com",
            "Google Play 遥测",
            "https://play.googleapis.com/",
        ),
        (
            "mtalk.google.com",
            "Google 长连接通道",
            "https://mtalk.google.com/",
        ),
        ("dl.google.com", "Google 下载分发", "https://dl.google.com/"),
        (
            "safebrowsing-cache.google.com",
            "SafeBrowsing 防泄露",
            "https://safebrowsing-cache.google.com/",
        ),
    ];

    // Run egress lookup, Google internal GL check, Antigravity API geo-gate check,
    // optional direct-leak check, and 12-endpoint matrix concurrently.
    let (
        (egress_ip, egress_org, egress_country, egress_city),
        (google_geo_country, google_geo_source, google_sorry),
        (api_supported, api_error_code),
        direct_api_blocked,
        probes,
    ) = std::thread::scope(|s| {
        let p_ref = proxy_url.as_deref();
        let h_egress = s.spawn(move || fetch_egress_info(p_ref));
        let h_gl = s.spawn(move || probe_google_geo_location(p_ref));
        let h_api = s.spawn(move || probe_antigravity_api_location(p_ref));
        let h_direct = s.spawn(move || {
            if p_ref.is_some() {
                probe_antigravity_api_location(None).0 == Some(false)
            } else {
                false
            }
        });
        let h_matrix = s.spawn(move || probe_ai_matrix(&endpoints, p_ref));

        (
            h_egress.join().unwrap_or((None, None, None, None)),
            h_gl.join().unwrap_or((None, None, false)),
            h_api.join().unwrap_or((None, None)),
            h_direct.join().unwrap_or(false),
            h_matrix.join().unwrap_or_default(),
        )
    });

    let failed_count = probes.iter().filter(|p| !p.ok).count();
    let any_loc_blocked_probe = probes
        .iter()
        .any(|p| p.note.contains("FAILED_PRECONDITION"));
    let effective_api_supported = if any_loc_blocked_probe {
        Some(false)
    } else {
        api_supported
    };
    let ipv6_leak = !proxy.ipv6_addresses.is_empty();
    let tun_active = !proxy.tun_interfaces.is_empty();

    let (location_supported, location_verdict) = explain_antigravity_location(
        egress_country.as_deref(),
        google_geo_country.as_deref(),
        effective_api_supported,
        direct_api_blocked,
        google_sorry,
        tun_active,
        ipv6_leak,
    );

    let location_error_code = if location_supported == Some(false) {
        api_error_code.or_else(|| {
            Some(
                "FAILED_PRECONDITION (code 400): User location is not supported for the API use."
                    .to_string(),
            )
        })
    } else {
        None
    };

    let restricted = location_supported == Some(false)
        || egress_country
            .as_deref()
            .is_some_and(is_antigravity_restricted_country)
        || google_geo_country
            .as_deref()
            .is_some_and(is_antigravity_restricted_country);

    let mut findings = Vec::new();
    if restricted {
        let perceived = google_geo_country
            .as_deref()
            .or(egress_country.as_deref())
            .map(country_label_zh)
            .unwrap_or_else(|| "未知受限地区".to_string());
        findings.push(PlainDiagnosis {
            title: format!("Antigravity 地区不支持 · FAILED_PRECONDITION (400) · 判定位置 {perceived}"),
            detail: location_verdict.clone(),
            action: "立即切换至美国/日本/新加坡原生住宅节点（避开香港与被送中的共享机房 IP），开启 TUN 模式并关闭公网 IPv6 后重新检测。".into(),
            severity: Severity::Critical,
        });
    } else if direct_api_blocked && !tun_active {
        findings.push(PlainDiagnosis {
            title: "代理节点支持，但本地直连会触发 FAILED_PRECONDITION (400)".into(),
            detail: location_verdict.clone(),
            action: "在代理客户端开启 TUN 虚拟网卡接管，确保 Antigravity 客户端 / CLI / gRPC 流量全部走代理而非直连。".into(),
            severity: Severity::Warning,
        });
    }

    if google_sorry {
        findings.push(PlainDiagnosis {
            title: "出口 IP 命中 Google /sorry 滥用风控页".into(),
            detail: "当前共享代理节点 IP 信誉过低，Google 要求人机验证或直接降权拒绝 API 请求。"
                .into(),
            action: "更换低负载独享/原生住宅出口节点。".into(),
            severity: Severity::Critical,
        });
    }

    if !tun_active {
        findings.push(PlainDiagnosis {
            title: "未检测到 TUN 虚拟网卡接管".into(),
            detail: "仅配置 HTTP 系统代理时，gRPC / CLI / 原生客户端的 Google 流量可能绕过代理直连导致地区漂移。".into(),
            action: "建议在代理客户端开启 TUN 模式，并将 googleapis.cn / mtalk.google.com 强制走代理。".into(),
            severity: Severity::Warning,
        });
    }
    if ipv6_leak {
        findings.push(PlainDiagnosis {
            title: "存在公网 IPv6，可能导致 Google GeoIP 判定泄露".into(),
            detail: "Google 优先通过 IPv6 识别客户端真实位置，直连 IPv6 会直接触发送中。".into(),
            action: "关闭网络接口 IPv6 或在代理规则中禁用 IPv6 直连。".into(),
            severity: Severity::Warning,
        });
    }
    if failed_count == 0 && !restricted && !google_sorry && tun_active {
        findings.push(PlainDiagnosis {
            title: "Gemini / Antigravity 地区前置校验与 12 端点全线正常".into(),
            detail: location_verdict.clone(),
            action: "若网络全绿但 Antigravity 仍报 FAILED_PRECONDITION (400)，请检查 Google 账号关联国家/地区（policies.google.com/country-association-form）。".into(),
            severity: Severity::Good,
        });
    }

    let risk_level = if restricted || google_sorry || failed_count >= 4 {
        "高风险 · 地区不支持 (400)".to_string()
    } else if !tun_active || ipv6_leak || failed_count > 0 || direct_api_blocked {
        "中风险 · 存在泄露风险".to_string()
    } else {
        "低风险 · 地区支持".to_string()
    };

    let proxy_export = proxy_url
        .as_deref()
        .map(|p| format!("export HTTPS_PROXY=\"{p}\" HTTP_PROXY=\"{p}\" ALL_PROXY=\"{p}\"\n"))
        .unwrap_or_default();
    let fix_command = format!(
        "{proxy_export}export NODE_OPTIONS=\"--dns-result-order=ipv4first\"\n# Clash 规则建议将 DOMAIN-SUFFIX,googleapis.com、DOMAIN-SUFFIX,google.com、DOMAIN-SUFFIX,antigravity.google 统一指向美/日/新节点，开启 TUN 并屏蔽 UDP 443"
    );

    AiDiagReport {
        running: false,
        last_run: Some(Local::now()),
        egress_ip,
        egress_org,
        egress_country,
        egress_city,
        google_geo_country,
        google_geo_source,
        location_supported,
        location_error_code,
        location_verdict: Some(location_verdict),
        risk_level,
        ipv6_leak,
        tun_active,
        probes,
        findings,
        fix_command,
    }
}
