use std::net::{IpAddr, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};

use sysinfo::Networks;

use crate::model::{DnsBenchmark, InterfaceStats, ProxyAudit, RouterInfo};

pub(crate) fn is_tun_interface(name: &str, ips: &[String]) -> bool {
    let lower = name.to_ascii_lowercase();
    let by_name = lower.starts_with("utun")
        || lower.starts_with("tun")
        || lower.starts_with("wg")
        || lower.starts_with("ppp")
        || lower.contains("clash")
        || lower.contains("mihomo")
        || lower.contains("wintun")
        || lower.contains("sing-box")
        || lower.contains("surge")
        || lower.contains("tailscale")
        || lower == "meta";
    let by_fake_ip = ips.iter().any(|ip| ip.starts_with("198.18."));
    by_name || by_fake_ip
}

/// Parse macOS `ifconfig` and `netstat -rn -f inet` outputs to identify active IPv4 TUN
/// interfaces (e.g., Clash Verge / Mihomo `utun0` with `198.18.0.1` + global split routes)
/// while filtering out idle macOS system `utun` interfaces that carry no IPv4 traffic.
#[allow(dead_code)]
pub(crate) fn parse_macos_tun_interfaces(ifconfig_out: &str, route_out: &str) -> Vec<String> {
    let mut routed_tuns: Vec<String> = Vec::new();
    for line in route_out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            let dest = cols[0];
            let netif = cols[3];
            if (netif.starts_with("utun") || netif.starts_with("tun") || netif.starts_with("ppp"))
                && matches!(
                    dest,
                    "default"
                        | "0/1"
                        | "128.0/1"
                        | "1"
                        | "2/7"
                        | "4/6"
                        | "8/5"
                        | "16/4"
                        | "32/3"
                        | "64/2"
                        | "128/1"
                        | "198.18"
                )
                && !routed_tuns.iter().any(|x| x == netif)
            {
                routed_tuns.push(netif.to_string());
            }
        }
    }

    let mut current_iface: Option<String> = None;
    let mut current_up = false;
    let mut results: Vec<String> = Vec::new();

    for line in ifconfig_out.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') {
            if let Some((name, rest)) = line.split_once(':') {
                let name = name.trim();
                current_up = rest.contains("UP") && rest.contains("RUNNING");
                if name.starts_with("utun") || name.starts_with("tun") || name.starts_with("ppp") {
                    current_iface = Some(name.to_string());
                } else {
                    current_iface = None;
                }
            }
            continue;
        }

        if let Some(ref iface) = current_iface
            && current_up
        {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("inet ")
                && let Some(ip) = rest.split_whitespace().next()
                && ip.parse::<IpAddr>().is_ok()
            {
                let is_fake_ip = ip.starts_with("198.18.");
                let is_routed = routed_tuns.iter().any(|r| r == iface);
                if is_fake_ip || is_routed {
                    let label = if is_fake_ip {
                        format!("{iface} ({ip} · Proxy TUN)")
                    } else {
                        format!("{iface} ({ip})")
                    };
                    if !results.iter().any(|r| r.starts_with(&format!("{iface} "))) {
                        results.push(label);
                    }
                }
            }
        }
    }

    for r in routed_tuns {
        if !results
            .iter()
            .any(|x| x == &r || x.starts_with(&format!("{r} ")))
        {
            results.push(r);
        }
    }
    // Prioritize 198.18.x.x Proxy TUN first for clear UI display
    results.sort_by_key(|s| if s.contains("198.18.") { 0 } else { 1 });
    results
}

#[cfg(target_os = "macos")]
fn detect_macos_active_tuns() -> Vec<String> {
    let ifconfig_out = Command::new("ifconfig")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let route_out = Command::new("netstat")
        .args(["-rn", "-f", "inet"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    parse_macos_tun_interfaces(&ifconfig_out, &route_out)
}

pub struct InterfaceCollector {
    networks: Networks,
    last_refresh: Instant,
}

impl InterfaceCollector {
    pub fn new() -> Self {
        let mut networks = Networks::new_with_refreshed_list();
        networks.refresh(true);
        Self {
            networks,
            last_refresh: Instant::now(),
        }
    }

    pub fn poll(&mut self) -> (Vec<InterfaceStats>, u64, u64) {
        let now = Instant::now();
        let dt = now.duration_since(self.last_refresh).as_secs_f64().max(0.2);
        self.last_refresh = now;
        self.networks.refresh(true);

        let mut list = Vec::new();
        let mut total_rx = 0u64;
        let mut total_tx = 0u64;

        for (name, data) in &self.networks {
            let rx_delta = data.received();
            let tx_delta = data.transmitted();
            let rx_bps = (rx_delta as f64 / dt) as u64;
            let tx_bps = (tx_delta as f64 / dt) as u64;

            let ips: Vec<String> = data
                .ip_networks()
                .iter()
                .map(|net| format!("{}/{}", net.addr, net.prefix))
                .collect();

            let is_tun = is_tun_interface(name, &ips);
            let is_loopback = name.starts_with("lo");
            let is_active = !is_loopback
                && (!ips.is_empty() || rx_bps > 0 || tx_bps > 0 || data.total_received() > 0);

            if !is_loopback && !is_tun {
                total_rx = total_rx.saturating_add(rx_bps);
                total_tx = total_tx.saturating_add(tx_bps);
            }

            if is_active {
                list.push(InterfaceStats {
                    name: name.clone(),
                    mac: data.mac_address().to_string(),
                    ips,
                    rx_bytes_per_sec: rx_bps,
                    tx_bytes_per_sec: tx_bps,
                    total_rx_bytes: data.total_received(),
                    total_tx_bytes: data.total_transmitted(),
                    rx_errors: data.total_errors_on_received(),
                    tx_errors: data.total_errors_on_transmitted(),
                    is_active,
                    is_tun,
                });
            }
        }

        // If all traffic goes through utun (e.g. Clash TUN mode) and physical counters didn't capture it, keep physical or max.
        if total_rx == 0 && total_tx == 0 {
            for iface in &list {
                if iface.is_tun {
                    total_rx = total_rx.max(iface.rx_bytes_per_sec);
                    total_tx = total_tx.max(iface.tx_bytes_per_sec);
                }
            }
        }

        list.sort_by(|a, b| {
            let score = |x: &InterfaceStats| {
                let prio = if x.name == "en0" {
                    3
                } else if x.name.starts_with("en") {
                    2
                } else if x.is_tun {
                    1
                } else {
                    0
                };
                (
                    prio,
                    x.rx_bytes_per_sec + x.tx_bytes_per_sec,
                    x.total_rx_bytes,
                )
            };
            score(b).cmp(&score(a))
        });

        (list, total_rx, total_tx)
    }
}

fn hidden_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

pub fn detect_default_gateway() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(rest) = line.trim().strip_prefix("gateway:") {
                    let gw = rest.trim();
                    if gw.parse::<IpAddr>().is_ok() {
                        return Some(gw.to_string());
                    }
                }
            }
        }
        if let Ok(out) = Command::new("netstat").args(["-rn", "-f", "inet"]).output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 2 && cols[0] == "default" && cols[1].parse::<IpAddr>().is_ok() {
                    return Some(cols[1].to_string());
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("ip")
            .args(["route", "show", "default"])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if let Some(pos) = cols.iter().position(|&c| c == "via")
                    && let Some(gw) = cols.get(pos + 1)
                    && gw.parse::<IpAddr>().is_ok()
                {
                    return Some((*gw).to_string());
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = hidden_command("route").args(["print", "0.0.0.0"]).output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 3
                    && cols[0] == "0.0.0.0"
                    && cols[1] == "0.0.0.0"
                    && cols[2].parse::<IpAddr>().is_ok()
                {
                    return Some(cols[2].to_string());
                }
            }
        }
    }

    None
}

pub(crate) fn normalize_mac(raw: &str) -> String {
    raw.split([':', '-'])
        .map(|part| {
            if part.len() == 1 {
                format!("0{}", part.to_ascii_uppercase())
            } else {
                part.to_ascii_uppercase()
            }
        })
        .collect::<Vec<_>>()
        .join(":")
}

fn identify_oui_brand(mac: &str) -> (&'static str, &'static str) {
    let prefix = mac.get(0..8).unwrap_or("");
    match prefix {
        "00:E0:FC" | "04:F9:38" | "08:19:A6" | "0C:37:DC" | "10:1B:54" | "14:A0:F8"
        | "20:08:ED" | "24:09:95" | "28:31:52" | "34:6B:D3" | "48:46:FB" | "54:25:EA"
        | "60:DE:44" | "70:72:3C" | "80:B6:86" | "88:28:B3" | "94:04:9C" | "A4:99:47"
        | "AC:E2:15" | "B4:15:13" | "C8:D1:5E" | "DC:D9:16" | "E0:24:7F" | "F4:C7:14" => {
            ("华为 / 华为 FTTR", "http://192.168.3.1")
        }
        "04:CF:8C" | "14:F6:5A" | "28:6C:07" | "34:CE:00" | "3C:BD:3E" | "50:64:2B"
        | "58:44:98" | "64:09:80" | "64:CC:2E" | "74:23:44" | "78:11:DC" | "8C:BE:BE"
        | "9C:99:A0" | "B0:E2:35" | "C4:0B:CB" | "D4:97:0B" | "F0:B4:29" | "F8:A4:5F" => {
            ("小米 / Redmi", "http://192.168.31.1")
        }
        "00:0A:EB" | "14:CC:20" | "1C:3B:F3" | "30:B5:C2" | "50:C7:BF" | "54:AF:97"
        | "60:E3:27" | "74:DA:88" | "84:16:F9" | "98:DA:C4" | "A4:2B:B0" | "B0:4E:26"
        | "C0:25:E9" | "D8:07:B6" | "E8:94:F6" | "F4:F2:6D" => {
            ("TP-Link / 水星", "http://tplogin.cn")
        }
        "04:92:26" | "08:60:6E" | "10:7B:44" | "1C:87:2C" | "2C:56:DC" | "30:5A:3A"
        | "38:D5:47" | "40:B0:76" | "50:46:5D" | "60:45:CB" | "70:8B:CD" | "AC:22:0B"
        | "B0:6E:BF" | "BC:EE:7B" | "D4:5D:64" | "F0:2F:74" => {
            ("华硕 ASUS", "http://router.asus.com")
        }
        "00:19:C6" | "08:18:1A" | "14:60:80" | "20:89:86" | "34:E0:CF" | "4C:AC:0A"
        | "68:1A:B2" | "78:96:82" | "98:F5:37" | "CC:7B:35" | "E4:77:23" => {
            ("中兴 ZTE", "http://192.168.5.1")
        }
        "00:27:22" | "04:18:D6" | "18:E8:29" | "24:A4:3C" | "44:D9:E7" | "68:72:51"
        | "74:83:C2" | "78:8A:20" | "80:2A:A8" | "B4:FB:E4" | "DC:9F:DB" | "E0:63:DA"
        | "F0:9F:C2" | "FC:EC:DA" => ("Ubiquiti UniFi", "https://unifi.ui.com"),
        "00:1E:58" | "1C:7E:E5" | "28:10:7B" | "78:54:2E" | "C8:BE:19" => {
            ("D-Link", "http://192.168.0.1")
        }
        "00:14:6C" | "08:BD:43" | "20:4E:7F" | "44:94:FC" | "6C:B0:CE" | "84:1B:5E"
        | "A0:21:B7" | "C0:3F:0E" | "E0:46:9A" => ("Netgear 网件", "http://routerlogin.net"),
        "00:23:89" | "38:91:D5" | "58:66:BA" | "74:25:8A" | "C4:CA:D9" => {
            ("H3C 新华三", "http://192.168.124.1")
        }
        "00:1A:A9" | "58:69:6C" | "80:05:88" | "B0:DF:3A" => {
            ("锐捷 Ruijie", "http://192.168.110.1")
        }
        _ => ("通用路由器", ""),
    }
}

pub fn audit_router(gateway_ip: Option<&str>) -> RouterInfo {
    let mut gateway_mac = None;
    let mut mesh_nodes = Vec::new();
    let mut gw_prefix = String::new();

    #[cfg(target_os = "windows")]
    let arp_args = ["-a"];
    #[cfg(not(target_os = "windows"))]
    let arp_args = ["-an"];

    if let Ok(out) = hidden_command("arp").args(arp_args).output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            #[cfg(target_os = "windows")]
            let (ip, mac) = {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 2
                    && cols[0].parse::<IpAddr>().is_ok()
                    && cols[1].contains('-')
                    && cols[1].len() == 17
                {
                    (Some(cols[0]), Some(normalize_mac(cols[1])))
                } else {
                    (None, None)
                }
            };

            #[cfg(not(target_os = "windows"))]
            let (ip, mac) = {
                // Format on macOS/Unix: ? (192.168.31.1) at aa:bb:cc:dd:ee:ff on en0 ...
                let ip = line
                    .split('(')
                    .nth(1)
                    .and_then(|s| s.split(')').next())
                    .map(str::trim);
                let mac = line
                    .split(" at ")
                    .nth(1)
                    .and_then(|s| s.split_whitespace().next())
                    .filter(|m| *m != "(incomplete)" && m.contains(':'))
                    .map(normalize_mac);
                (ip, mac)
            };

            if let (Some(ip), Some(mac)) = (ip, mac) {
                if gateway_ip == Some(ip) {
                    gw_prefix = mac.get(0..8).unwrap_or("").to_string();
                    gateway_mac = Some(mac);
                } else if !gw_prefix.is_empty() && mac.starts_with(&gw_prefix) {
                    mesh_nodes.push(format!("{ip} ({mac})"));
                }
            }
        }
    }

    let (brand, default_admin) = gateway_mac
        .as_deref()
        .map(identify_oui_brand)
        .unwrap_or(("未知路由器", ""));

    let admin_url = if !default_admin.is_empty() {
        default_admin.to_string()
    } else if let Some(gw) = gateway_ip {
        format!("http://{gw}")
    } else {
        "http://192.168.1.1".to_string()
    };

    let steps = match brand {
        "华为 / 华为 FTTR" => vec![
            format!("打开路由器后台 {admin_url} 或「华为智慧生活」App，进入 Wi-Fi 管理"),
            "关闭「双频优选/合一」，将 5GHz 信道从自动改为推荐信道（推荐 149 · 80MHz）".into(),
            "保存重启射频后等待 10 秒重连，点击顶部「30包复测」验收抖动与峰值改善".into(),
        ],
        "小米 / Redmi" => vec![
            format!("登录 {admin_url} 或「米家」App，进入 常用设置 → Wi-Fi 设置"),
            "关闭「双频合一」，将 5G Wi-Fi 信道手动固定为推荐信道（149）与 80MHz 频宽".into(),
            "保存生效后点击顶部「30包复测」，对比优化前/后的延迟曲线与毛刺降幅".into(),
        ],
        "华硕 ASUS" => vec![
            format!("登录 {admin_url}，左侧进入 无线网络 → 一般设置，频段选择 5 GHz"),
            "取消勾选「自动选择信道包含 DFS」，频道带宽选 80 MHz，控制频道固定为推荐信道".into(),
            "点击应用本页面设置，重连后点击「30包复测」检查 AWDL 跳频毛刺是否消除".into(),
        ],
        _ => vec![
            format!("浏览器打开路由器管理页 {admin_url}，登录并找到 无线设置 / 5GHz Wi-Fi"),
            "将 5GHz 信道从「自动」改为下方推荐的空旷非 DFS 信道（优先 149 · 80MHz）".into(),
            "应用设置并等待 Mac 重连后，点击「30包复测」查看前后延迟与抖动对比".into(),
        ],
    };

    RouterInfo {
        gateway_ip: gateway_ip.map(str::to_string),
        gateway_mac,
        brand: brand.to_string(),
        admin_url,
        mesh_nodes,
        recommended_5g_channel: 149,
        recommended_width_mhz: 80,
        channel_reason: "优先选择非 DFS 且对齐 Apple AWDL（隔空投送）的 149 信道 · 80MHz".into(),
        steps,
    }
}

pub fn audit_proxy_and_system(interfaces: &[InterfaceStats]) -> ProxyAudit {
    let mut audit = ProxyAudit::default();

    #[cfg(target_os = "macos")]
    {
        // Query live kernel ifconfig + routing table so Clash Verge / Mihomo / Surge TUN
        // is detected accurately even before sysinfo refreshes or when idle Apple utuns exist.
        audit.tun_interfaces = detect_macos_active_tuns();
    }

    for iface in interfaces {
        #[cfg(not(target_os = "macos"))]
        if iface.is_tun && !audit.tun_interfaces.contains(&iface.name) {
            audit.tun_interfaces.push(iface.name.clone());
        }
        #[cfg(target_os = "macos")]
        if iface.is_tun
            && iface.ips.iter().any(|ip| ip.starts_with("198.18."))
            && !audit
                .tun_interfaces
                .iter()
                .any(|t| t == &iface.name || t.starts_with(&format!("{} ", iface.name)))
        {
            audit.tun_interfaces.push(iface.name.clone());
        }
        for ip in &iface.ips {
            if ip.contains(':') && !ip.starts_with("fe80:") && !ip.starts_with("::1") {
                audit.ipv6_addresses.push(format!("{}: {}", iface.name, ip));
            }
        }
    }

    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(key)
            && !val.trim().is_empty()
        {
            audit.env_proxy = Some(format!("{key}={val}"));
            break;
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("scutil").arg("--proxy").output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut http_en = false;
            let mut http_host = String::new();
            let mut http_port = String::new();
            let mut https_en = false;
            let mut https_host = String::new();
            let mut https_port = String::new();
            let mut socks_en = false;
            let mut socks_host = String::new();
            let mut socks_port = String::new();

            for line in text.lines() {
                let Some((k, v)) = line.split_once(':') else {
                    continue;
                };
                let (k, v) = (k.trim(), v.trim());
                match k {
                    "HTTPEnable" => http_en = v == "1",
                    "HTTPProxy" => http_host = v.to_string(),
                    "HTTPPort" => http_port = v.to_string(),
                    "HTTPSEnable" => https_en = v == "1",
                    "HTTPSProxy" => https_host = v.to_string(),
                    "HTTPSPort" => https_port = v.to_string(),
                    "SOCKSEnable" => socks_en = v == "1",
                    "SOCKSProxy" => socks_host = v.to_string(),
                    "SOCKSPort" => socks_port = v.to_string(),
                    _ => {}
                }
            }
            if http_en && !http_host.is_empty() {
                audit.http_proxy = Some(format!("http://{http_host}:{http_port}"));
            }
            if https_en && !https_host.is_empty() {
                audit.https_proxy = Some(format!("http://{https_host}:{https_port}"));
            }
            if socks_en && !socks_host.is_empty() {
                audit.socks_proxy = Some(format!("socks5://{socks_host}:{socks_port}"));
            }
        }

        if let Ok(out) = Command::new("scutil").arg("--dns").output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("nameserver[")
                    && let Some((_, addr)) = rest.split_once(':')
                {
                    let ip = addr.trim().to_string();
                    if !ip.is_empty()
                        && !audit.system_dns.contains(&ip)
                        && audit.system_dns.len() < 6
                    {
                        audit.system_dns.push(ip);
                    }
                }
            }
        }

        if let Ok(out) = Command::new("networksetup")
            .args(["-listpreferredwirelessnetworks", "en0"])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines().skip(1).take(6) {
                let name = line.trim();
                if !name.is_empty() {
                    audit.preferred_wifi_order.push(name.to_string());
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = hidden_command("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            ])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            parse_windows_proxy_reg(&text, &mut audit);
        }

        if let Ok(out) = hidden_command("netsh")
            .args(["interface", "ipv4", "show", "dnsservers"])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for ip in parse_windows_dns_servers(&text) {
                if !audit.system_dns.contains(&ip) && audit.system_dns.len() < 6 {
                    audit.system_dns.push(ip);
                }
            }
        }
    }

    audit
}

#[allow(dead_code)]
pub(crate) fn parse_windows_proxy_reg(text: &str, audit: &mut ProxyAudit) {
    let mut enabled = false;
    let mut server = String::new();

    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        match cols[0] {
            "ProxyEnable" => {
                let v = cols[2].trim().to_ascii_lowercase();
                enabled = v == "0x1" || v == "1";
            }
            "ProxyServer" => {
                server = cols[2..].join(" ").trim().to_string();
            }
            _ => {}
        }
    }

    if !enabled || server.is_empty() {
        return;
    }

    if server.contains('=') {
        for part in server.split(';') {
            if let Some((proto, addr)) = part.trim().split_once('=') {
                let addr = addr.trim();
                if addr.is_empty() {
                    continue;
                }
                match proto.trim().to_ascii_lowercase().as_str() {
                    "http" => audit.http_proxy = Some(format!("http://{addr}")),
                    "https" => audit.https_proxy = Some(format!("http://{addr}")),
                    "socks" => audit.socks_proxy = Some(format!("socks5://{addr}")),
                    _ => {}
                }
            }
        }
    } else {
        let url = if server.contains("://") {
            server
        } else {
            format!("http://{server}")
        };
        audit.http_proxy = Some(url.clone());
        audit.https_proxy = Some(url);
    }
}

#[allow(dead_code)]
pub(crate) fn parse_windows_dns_servers(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        for token in line.split_whitespace() {
            let cleaned = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
            if let Ok(IpAddr::V4(v4)) = cleaned.parse::<IpAddr>()
                && !v4.is_loopback()
                && !v4.is_unspecified()
            {
                let ip = v4.to_string();
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

fn build_dns_query(domain: &str, tx_id: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in domain.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    pkt
}

pub fn probe_udp_dns(server: &str) -> Option<f64> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(1200)))
        .ok()?;
    sock.set_write_timeout(Some(Duration::from_millis(1200)))
        .ok()?;
    let tx_id: u16 = 0x4E44;
    let pkt = build_dns_query("apple.com", tx_id);
    let start = Instant::now();
    sock.send_to(&pkt, format!("{server}:53")).ok()?;
    let mut buf = [0u8; 512];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    if n >= 12 && u16::from_be_bytes([buf[0], buf[1]]) == tx_id {
        Some(start.elapsed().as_secs_f64() * 1000.0)
    } else {
        None
    }
}

pub fn run_dns_benchmarks(system_dns: &[String]) -> Vec<DnsBenchmark> {
    let candidates = [
        ("阿里公共 DNS", "223.5.5.5"),
        ("腾讯 DNSPod", "119.29.29.29"),
        ("114 DNS", "114.114.114.114"),
        ("Cloudflare", "1.1.1.1"),
        ("Google DNS", "8.8.8.8"),
    ];

    let mut handles = Vec::new();
    for (name, server) in candidates {
        let name = name.to_string();
        let server = server.to_string();
        let is_system = system_dns.iter().any(|s| s == &server);
        handles.push(std::thread::spawn(move || {
            let mut best: Option<f64> = None;
            for _ in 0..2 {
                if let Some(ms) = probe_udp_dns(&server) {
                    best = Some(best.map_or(ms, |b| b.min(ms)));
                }
            }
            DnsBenchmark {
                name,
                server,
                rtt_ms: best,
                ok: best.is_some(),
                is_system,
            }
        }));
    }

    let mut results: Vec<DnsBenchmark> =
        handles.into_iter().filter_map(|h| h.join().ok()).collect();

    results.sort_by(|a, b| match (a.rtt_ms, b.rtt_ms) {
        (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_windows_proxy_single_and_multi_protocol() {
        let single = r#"
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings
    ProxyEnable    REG_DWORD    0x1
    ProxyServer    REG_SZ       127.0.0.1:7890
"#;
        let mut audit = ProxyAudit::default();
        parse_windows_proxy_reg(single, &mut audit);
        assert_eq!(audit.http_proxy.as_deref(), Some("http://127.0.0.1:7890"));
        assert_eq!(audit.https_proxy.as_deref(), Some("http://127.0.0.1:7890"));

        let multi = r#"
    ProxyEnable    REG_DWORD    0x1
    ProxyServer    REG_SZ       http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891
"#;
        let mut audit2 = ProxyAudit::default();
        parse_windows_proxy_reg(multi, &mut audit2);
        assert_eq!(audit2.http_proxy.as_deref(), Some("http://127.0.0.1:7890"));
        assert_eq!(
            audit2.socks_proxy.as_deref(),
            Some("socks5://127.0.0.1:7891")
        );
    }

    #[test]
    fn parse_windows_dns_servers_extracts_ipv4() {
        let sample = r#"
Configuration for interface "Wi-Fi"
    DNS servers configured through DHCP:  223.5.5.5
                                          119.29.29.29
    Register with which suffix:           Primary only
"#;
        let dns = parse_windows_dns_servers(sample);
        assert_eq!(dns, vec!["223.5.5.5", "119.29.29.29"]);
    }
}
