use crate::model::{NearbyAp, WifiBand, WifiStatus};

#[cfg(target_os = "macos")]
mod macos {
    use std::process::Command;

    use objc2_core_wlan::{
        CWChannel, CWChannelBand, CWChannelWidth, CWInterface, CWPHYMode, CWSecurity, CWWiFiClient,
    };

    use super::*;

    fn map_band(band: CWChannelBand, ch: i32) -> WifiBand {
        if band == CWChannelBand::Band2GHz {
            WifiBand::Band2GHz
        } else if band == CWChannelBand::Band5GHz {
            WifiBand::Band5GHz
        } else if band == CWChannelBand::Band6GHz {
            WifiBand::Band6GHz
        } else if (1..=14).contains(&ch) {
            WifiBand::Band2GHz
        } else if (32..=177).contains(&ch) {
            WifiBand::Band5GHz
        } else {
            WifiBand::Unknown
        }
    }

    fn map_width(width: CWChannelWidth) -> u32 {
        if width == CWChannelWidth::Width20MHz {
            20
        } else if width == CWChannelWidth::Width40MHz {
            40
        } else if width == CWChannelWidth::Width80MHz {
            80
        } else if width == CWChannelWidth::Width160MHz {
            160
        } else {
            20
        }
    }

    fn map_phy(phy: CWPHYMode) -> &'static str {
        if phy == CWPHYMode::Mode11ax {
            "Wi-Fi 6 (802.11ax)"
        } else if phy == CWPHYMode::Mode11ac {
            "Wi-Fi 5 (802.11ac)"
        } else if phy == CWPHYMode::Mode11n {
            "Wi-Fi 4 (802.11n)"
        } else if phy == CWPHYMode::Mode11a {
            "802.11a"
        } else if phy == CWPHYMode::Mode11g {
            "802.11g"
        } else if phy == CWPHYMode::Mode11b {
            "802.11b"
        } else {
            "Unknown"
        }
    }

    fn map_security(sec: CWSecurity) -> &'static str {
        match sec.0 {
            0 => "Open",
            1 => "WEP",
            2 => "WPA Personal",
            3 => "WPA/WPA2 Personal",
            4 => "WPA2 Personal",
            5 => "Personal",
            6 => "Dynamic WEP",
            7 => "WPA Enterprise",
            8 => "WPA/WPA2 Enterprise",
            9 => "WPA2 Enterprise",
            10 => "Enterprise",
            11 => "WPA3 Personal",
            12 => "WPA3 Enterprise",
            13 => "WPA3 Transition",
            _ => "Protected",
        }
    }

    fn extract_channel(ch: Option<objc2::rc::Retained<CWChannel>>) -> (i32, u32, WifiBand) {
        if let Some(c) = ch {
            unsafe {
                let num = c.channelNumber() as i32;
                let width = map_width(c.channelWidth());
                let band = map_band(c.channelBand(), num);
                (num, width, band)
            }
        } else {
            (0, 0, WifiBand::Unknown)
        }
    }

    fn fallback_ssid_from_ipconfig(iface: &str) -> Option<String> {
        let out = Command::new("ipconfig")
            .args(["getsummary", iface])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("SSID :") {
                let v = rest.trim();
                if !v.is_empty() && v != "<redacted>" {
                    return Some(v.to_string());
                }
            }
        }
        None
    }

    fn read_interface(iface: &CWInterface) -> WifiStatus {
        unsafe {
            let interface_name = iface
                .interfaceName()
                .map(|s| s.to_string())
                .unwrap_or_else(|| "en0".to_string());
            let power_on = iface.powerOn();
            let rssi_dbm = iface.rssiValue() as i32;
            let noise_dbm = iface.noiseMeasurement() as i32;
            let tx_rate_mbps = iface.transmitRate();
            let (channel, width_mhz, band) = extract_channel(iface.wlanChannel());
            let phy_mode = map_phy(iface.activePHYMode()).to_string();
            let security = map_security(iface.security()).to_string();
            let country_code = iface
                .countryCode()
                .map(|s| s.to_string())
                .unwrap_or_default();
            let mac_address = iface
                .hardwareAddress()
                .map(|s| s.to_string())
                .unwrap_or_default();
            let bssid = iface.bssid().map(|s| s.to_string()).unwrap_or_default();
            let raw_ssid = iface.ssid().map(|s| s.to_string()).unwrap_or_default();

            let connected = power_on && (channel > 0 || rssi_dbm < 0 || tx_rate_mbps > 0.0);
            let mut note = None;
            let ssid = if !raw_ssid.is_empty() {
                raw_ssid
            } else if connected {
                if let Some(s) = fallback_ssid_from_ipconfig(&interface_name) {
                    s
                } else {
                    note = Some(
                        "macOS 14+ 定位隐私限制导致未签名二进制无法读取明文 SSID，但 RSSI/信道/速率均正常"
                            .to_string(),
                    );
                    format!("Wi-Fi ({interface_name})")
                }
            } else {
                String::new()
            };

            let snr_db = if connected && rssi_dbm < 0 && noise_dbm < 0 {
                (rssi_dbm - noise_dbm).max(0)
            } else {
                0
            };

            WifiStatus {
                connected,
                power_on,
                interface_name,
                ssid,
                bssid,
                rssi_dbm,
                noise_dbm,
                snr_db,
                channel,
                width_mhz,
                band: if connected { Some(band) } else { None },
                tx_rate_mbps,
                phy_mode,
                country_code,
                security,
                mac_address,
                note,
            }
        }
    }

    pub fn collect_wifi_status() -> WifiStatus {
        // Pure Rust worker threads have no Cocoa NSRunLoop; drain every CoreWLAN/XPC
        // autoreleased object on every tick to prevent unbounded memory growth.
        objc2::rc::autoreleasepool(|_| unsafe {
            let client = CWWiFiClient::sharedWiFiClient();
            if let Some(iface) = client.interface() {
                read_interface(&iface)
            } else {
                WifiStatus {
                    note: Some("未检测到 macOS CoreWLAN 无线网卡接口".into()),
                    ..WifiStatus::default()
                }
            }
        })
    }

    pub fn scan_nearby_aps(current_bssid: &str, current_channel: i32) -> Vec<NearbyAp> {
        objc2::rc::autoreleasepool(|_| unsafe {
            let client = CWWiFiClient::sharedWiFiClient();
            let Some(iface) = client.interface() else {
                return Vec::new();
            };

            let networks_set = iface
                .scanForNetworksWithSSID_error(None)
                .ok()
                .or_else(|| iface.cachedScanResults());

            let Some(set) = networks_set else {
                return Vec::new();
            };

            let mut list = Vec::new();
            let arr = set.allObjects();
            for net in arr.iter() {
                let (channel, width_mhz, band) = extract_channel(net.wlanChannel());
                if channel <= 0 {
                    continue;
                }
                let ssid = net
                    .ssid()
                    .map(|s| s.to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("AP-Ch{channel}"));
                let bssid = net.bssid().map(|s| s.to_string()).unwrap_or_default();
                let rssi_dbm = net.rssiValue() as i32;
                let noise_dbm = net.noiseMeasurement() as i32;
                let is_current = (!current_bssid.is_empty() && bssid == current_bssid)
                    || (current_bssid.is_empty() && channel == current_channel && rssi_dbm > -55);
                list.push(NearbyAp {
                    ssid,
                    bssid,
                    channel,
                    width_mhz: width_mhz.max(20),
                    band,
                    rssi_dbm,
                    noise_dbm,
                    is_current,
                });
            }

            list.sort_by(|a, b| b.rssi_dbm.cmp(&a.rssi_dbm));
            list
        })
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    use super::*;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn run_netsh_utf8(netsh_cmd: &str) -> Option<String> {
        let out = Command::new("cmd")
            .args(["/C", &format!("chcp 65001 >nul && {netsh_cmd}")])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn collect_wifi_status() -> WifiStatus {
        let Some(text) = run_netsh_utf8("netsh wlan show interfaces") else {
            return WifiStatus {
                note: Some("Unable to query Windows WLAN interface via netsh".into()),
                ..WifiStatus::default()
            };
        };
        parse_netsh_interfaces(&text)
    }

    pub fn scan_nearby_aps(current_bssid: &str, current_channel: i32) -> Vec<NearbyAp> {
        let Some(text) = run_netsh_utf8("netsh wlan show networks mode=bssid") else {
            return Vec::new();
        };
        parse_netsh_networks(&text, current_bssid, current_channel)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod fallback {
    use super::*;

    pub fn collect_wifi_status() -> WifiStatus {
        WifiStatus {
            note: Some(
                "Wi-Fi radio diagnostics are currently supported on macOS and Windows".into(),
            ),
            ..WifiStatus::default()
        }
    }

    pub fn scan_nearby_aps(_current_bssid: &str, _current_channel: i32) -> Vec<NearbyAp> {
        Vec::new()
    }
}

pub fn collect_wifi_status() -> WifiStatus {
    #[cfg(target_os = "macos")]
    {
        macos::collect_wifi_status()
    }
    #[cfg(target_os = "windows")]
    {
        windows::collect_wifi_status()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        fallback::collect_wifi_status()
    }
}

pub fn scan_nearby_aps(current_bssid: &str, current_channel: i32) -> Vec<NearbyAp> {
    #[cfg(target_os = "macos")]
    {
        macos::scan_nearby_aps(current_bssid, current_channel)
    }
    #[cfg(target_os = "windows")]
    {
        windows::scan_nearby_aps(current_bssid, current_channel)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        fallback::scan_nearby_aps(current_bssid, current_channel)
    }
}

/// Convert Windows WLAN signal quality percentage (0..=100) to estimated RSSI in dBm.
/// Follows Microsoft's standard linear mapping: quality = 2 * (dBm + 100).
#[allow(dead_code)]
pub(crate) fn signal_pct_to_rssi_dbm(pct: i32) -> i32 {
    let clamped = pct.clamp(0, 100);
    (clamped / 2) - 100
}

#[allow(dead_code)]
fn parse_first_i32(raw: &str) -> Option<i32> {
    let digits: String = raw
        .chars()
        .skip_while(|c| !c.is_ascii_digit() && *c != '-')
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    digits.parse::<i32>().ok()
}

#[allow(dead_code)]
fn parse_first_f64(raw: &str) -> Option<f64> {
    let num: String = raw
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    num.parse::<f64>().ok()
}

#[allow(dead_code)]
fn infer_band_from_text_or_channel(band_raw: &str, channel: i32) -> WifiBand {
    let lower = band_raw.to_ascii_lowercase();
    if lower.contains("6 ghz") || lower.contains("6ghz") {
        WifiBand::Band6GHz
    } else if lower.contains("5 ghz") || lower.contains("5ghz") {
        WifiBand::Band5GHz
    } else if lower.contains("2.4") {
        WifiBand::Band2GHz
    } else if (1..=14).contains(&channel) {
        WifiBand::Band2GHz
    } else if (32..=177).contains(&channel) {
        WifiBand::Band5GHz
    } else if channel > 177 {
        WifiBand::Band6GHz
    } else {
        WifiBand::Unknown
    }
}

#[allow(dead_code)]
fn format_windows_phy(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("802.11be") {
        "Wi-Fi 7 (802.11be)".into()
    } else if lower.contains("802.11ax") {
        "Wi-Fi 6 (802.11ax)".into()
    } else if lower.contains("802.11ac") {
        "Wi-Fi 5 (802.11ac)".into()
    } else if lower.contains("802.11n") {
        "Wi-Fi 4 (802.11n)".into()
    } else if raw.trim().is_empty() {
        "Unknown".into()
    } else {
        raw.trim().to_string()
    }
}

#[allow(dead_code)]
fn estimate_channel_width_mhz(band: WifiBand, phy_mode: &str, tx_rate_mbps: f64) -> u32 {
    match band {
        WifiBand::Band2GHz => {
            if tx_rate_mbps > 200.0 {
                40
            } else {
                20
            }
        }
        WifiBand::Band5GHz | WifiBand::Band6GHz => {
            let lower = phy_mode.to_ascii_lowercase();
            if tx_rate_mbps > 1250.0 && (lower.contains("ax") || lower.contains("be")) {
                160
            } else if lower.contains("ax") || lower.contains("ac") || lower.contains("be") {
                80
            } else if lower.contains("11n") {
                40
            } else {
                20
            }
        }
        WifiBand::Unknown => 20,
    }
}

#[allow(dead_code)]
fn split_netsh_kv(line: &str) -> Option<(&str, &str)> {
    let (k, v) = line.split_once(':')?;
    Some((k.trim(), v.trim()))
}

#[allow(dead_code)]
fn normalize_windows_bssid(raw: &str) -> String {
    raw.trim().replace('-', ":").to_ascii_lowercase()
}

/// Parse `netsh wlan show interfaces` output (English and Simplified Chinese).
#[allow(dead_code)]
pub(crate) fn parse_netsh_interfaces(text: &str) -> WifiStatus {
    let mut status = WifiStatus::default();
    let mut band_raw = String::new();
    let mut signal_pct: Option<i32> = None;
    let mut rx_rate_mbps = 0.0f64;
    let mut saw_interface = false;

    for line in text.lines() {
        let Some((key, val)) = split_netsh_kv(line) else {
            continue;
        };
        let key_lower = key.to_ascii_lowercase();

        // Stop after the first populated interface block if multiple interfaces exist
        // and we already captured a connected interface.
        if (key_lower == "name" || key == "名称") && saw_interface && status.connected {
            break;
        }

        match key_lower.as_str() {
            "name" => {
                saw_interface = true;
                status.interface_name = val.to_string();
            }
            "physical address" => {
                status.mac_address = val.to_string();
            }
            "state" => {
                let v = val.to_ascii_lowercase();
                status.connected = v == "connected" || v.contains("已连接");
                if status.connected {
                    status.power_on = true;
                }
            }
            "ssid" => {
                status.ssid = val.to_string();
            }
            "bssid" | "ap bssid" => {
                status.bssid = normalize_windows_bssid(val);
            }
            "radio type" => {
                status.phy_mode = format_windows_phy(val);
            }
            "authentication" => {
                status.security = val.to_string();
            }
            "band" => {
                band_raw = val.to_string();
            }
            "channel" => {
                if let Some(ch) = parse_first_i32(val) {
                    status.channel = ch;
                }
            }
            "receive rate (mbps)" => {
                if let Some(r) = parse_first_f64(val) {
                    rx_rate_mbps = r;
                }
            }
            "transmit rate (mbps)" => {
                if let Some(r) = parse_first_f64(val) {
                    status.tx_rate_mbps = r;
                }
            }
            "signal" => {
                signal_pct = parse_first_i32(val);
            }
            _ => match key {
                "名称" => {
                    saw_interface = true;
                    status.interface_name = val.to_string();
                }
                "物理地址" => {
                    status.mac_address = val.to_string();
                }
                "状态" => {
                    status.connected = val.contains("已连接");
                    if status.connected {
                        status.power_on = true;
                    }
                }
                "无线电类型" => {
                    status.phy_mode = format_windows_phy(val);
                }
                "身份验证" => {
                    status.security = val.to_string();
                }
                "波段" | "频带" => {
                    band_raw = val.to_string();
                }
                "信道" => {
                    if let Some(ch) = parse_first_i32(val) {
                        status.channel = ch;
                    }
                }
                "接收速率(Mbps)" | "接收速率 (Mbps)" => {
                    if let Some(r) = parse_first_f64(val) {
                        rx_rate_mbps = r;
                    }
                }
                "传输速率(Mbps)" | "传输速率 (Mbps)" => {
                    if let Some(r) = parse_first_f64(val) {
                        status.tx_rate_mbps = r;
                    }
                }
                "信号" => {
                    signal_pct = parse_first_i32(val);
                }
                _ => {
                    if key_lower.contains("radio status") || key.contains("无线电状态") {
                        let v = val.to_ascii_lowercase();
                        if v.contains("on") || val.contains("打开") {
                            status.power_on = true;
                        }
                    }
                }
            },
        }
    }

    if status.tx_rate_mbps <= 0.0 && rx_rate_mbps > 0.0 {
        status.tx_rate_mbps = rx_rate_mbps;
    }

    if let Some(pct) = signal_pct {
        status.rssi_dbm = signal_pct_to_rssi_dbm(pct);
        // Windows netsh does not expose raw noise floor; use a typical indoor -95 dBm baseline
        // so SNR and health-score calculations remain consistent with macOS.
        status.noise_dbm = -95;
        status.snr_db = (status.rssi_dbm - status.noise_dbm).max(0);
    }

    let band = infer_band_from_text_or_channel(&band_raw, status.channel);
    if status.connected {
        status.power_on = true;
        status.band = Some(band);
        status.width_mhz = estimate_channel_width_mhz(band, &status.phy_mode, status.tx_rate_mbps);
        if status.phy_mode.is_empty() {
            status.phy_mode = "Unknown".into();
        }
    } else if !saw_interface {
        status.note = Some("No active Windows WLAN adapter detected".into());
    }

    status
}

/// Parse `netsh wlan show networks mode=bssid` output (English and Simplified Chinese).
#[allow(dead_code)]
pub(crate) fn parse_netsh_networks(
    text: &str,
    current_bssid: &str,
    current_channel: i32,
) -> Vec<NearbyAp> {
    #[derive(Default)]
    struct PendingBssid {
        ssid: String,
        bssid: String,
        signal_pct: Option<i32>,
        phy_mode: String,
        band_raw: String,
        channel: i32,
    }

    let cur_bssid_norm = normalize_windows_bssid(current_bssid);
    let mut list = Vec::new();
    let mut current_ssid = String::new();
    let mut pending: Option<PendingBssid> = None;

    let flush = |pending: &mut Option<PendingBssid>, out: &mut Vec<NearbyAp>| {
        let Some(p) = pending.take() else {
            return;
        };
        if p.channel <= 0 {
            return;
        }
        let band = infer_band_from_text_or_channel(&p.band_raw, p.channel);
        let rssi_dbm = p.signal_pct.map(signal_pct_to_rssi_dbm).unwrap_or(-85);
        let width_mhz = estimate_channel_width_mhz(band, &p.phy_mode, 0.0);
        let ssid = if p.ssid.trim().is_empty() {
            format!("AP-Ch{}", p.channel)
        } else {
            p.ssid
        };
        let is_current = (!cur_bssid_norm.is_empty() && p.bssid == cur_bssid_norm)
            || (cur_bssid_norm.is_empty() && p.channel == current_channel && rssi_dbm > -55);
        out.push(NearbyAp {
            ssid,
            bssid: p.bssid,
            channel: p.channel,
            width_mhz: width_mhz.max(20),
            band,
            rssi_dbm,
            noise_dbm: -95,
            is_current,
        });
    };

    for line in text.lines() {
        let Some((key, val)) = split_netsh_kv(line) else {
            continue;
        };
        let key_lower = key.to_ascii_lowercase();

        if key_lower.starts_with("ssid ") {
            flush(&mut pending, &mut list);
            current_ssid = val.to_string();
            continue;
        }

        if key_lower.starts_with("bssid ") {
            flush(&mut pending, &mut list);
            pending = Some(PendingBssid {
                ssid: current_ssid.clone(),
                bssid: normalize_windows_bssid(val),
                ..PendingBssid::default()
            });
            continue;
        }

        if let Some(ref mut p) = pending {
            match key_lower.as_str() {
                "signal" => p.signal_pct = parse_first_i32(val),
                "radio type" => p.phy_mode = format_windows_phy(val),
                "band" => p.band_raw = val.to_string(),
                "channel" => {
                    if let Some(ch) = parse_first_i32(val) {
                        p.channel = ch;
                    }
                }
                _ => match key {
                    "信号" => p.signal_pct = parse_first_i32(val),
                    "无线电类型" => p.phy_mode = format_windows_phy(val),
                    "波段" | "频带" => p.band_raw = val.to_string(),
                    "信道" => {
                        if let Some(ch) = parse_first_i32(val) {
                            p.channel = ch;
                        }
                    }
                    _ => {}
                },
            }
        }
    }

    flush(&mut pending, &mut list);
    list.sort_by(|a, b| b.rssi_dbm.cmp(&a.rssi_dbm));
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_windows_interfaces_english() {
        let sample = r#"
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6E AX211 160MHz
    Physical address       : aa:bb:cc:dd:ee:ff
    State                  : connected
    SSID                   : Home-5G
    AP BSSID               : 11:22:33:44:55:66
    Radio type             : 802.11ax
    Authentication         : WPA2-Personal
    Band                   : 5 GHz
    Channel                : 149
    Receive rate (Mbps)    : 1201
    Transmit rate (Mbps)   : 1201
    Signal                 : 86%
"#;
        let st = parse_netsh_interfaces(sample);
        assert!(st.connected);
        assert!(st.power_on);
        assert_eq!(st.interface_name, "Wi-Fi");
        assert_eq!(st.ssid, "Home-5G");
        assert_eq!(st.bssid, "11:22:33:44:55:66");
        assert_eq!(st.channel, 149);
        assert_eq!(st.band, Some(WifiBand::Band5GHz));
        assert_eq!(st.width_mhz, 80);
        assert_eq!(st.rssi_dbm, -57);
        assert_eq!(st.snr_db, 38);
        assert_eq!(st.tx_rate_mbps, 1201.0);
        assert_eq!(st.phy_mode, "Wi-Fi 6 (802.11ax)");
    }

    #[test]
    fn parse_windows_interfaces_chinese() {
        let sample = r#"
系统上有 1 个接口:

    名称                   : WLAN
    物理地址               : aa:bb:cc:dd:ee:ff
    状态                   : 已连接
    SSID                   : Xiaomi_5G
    AP BSSID               : 28:6c:07:11:22:33
    无线电类型             : 802.11ac
    身份验证               : WPA2-个人
    波段                   : 5 GHz
    信道                   : 36
    接收速率(Mbps)         : 866.7
    传输速率(Mbps)         : 866.7
    信号                   : 74%
"#;
        let st = parse_netsh_interfaces(sample);
        assert!(st.connected);
        assert_eq!(st.interface_name, "WLAN");
        assert_eq!(st.ssid, "Xiaomi_5G");
        assert_eq!(st.channel, 36);
        assert_eq!(st.band, Some(WifiBand::Band5GHz));
        assert_eq!(st.rssi_dbm, -63);
        assert_eq!(st.phy_mode, "Wi-Fi 5 (802.11ac)");
    }

    #[test]
    fn parse_windows_nearby_networks_bilingual() {
        let sample = r#"
Interface name : WLAN
There are 2 networks currently visible.

SSID 1 : Home-5G
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    BSSID 1                 : 11:22:33:44:55:66
         Signal             : 88%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 149
    BSSID 2                 : 11:22:33:44:55:67
         信号               : 52%
         无线电类型         : 802.11ax
         波段               : 5 GHz
         信道               : 36

SSID 2 :
    BSSID 1                 : aa:bb:cc:11:22:33
         信号               : 64%
         无线电类型         : 802.11n
         信道               : 6
"#;
        let aps = parse_netsh_networks(sample, "11:22:33:44:55:66", 149);
        assert_eq!(aps.len(), 3);
        assert_eq!(aps[0].ssid, "Home-5G");
        assert!(aps[0].is_current);
        assert_eq!(aps[0].channel, 149);
        assert_eq!(aps[0].rssi_dbm, -56);
        assert_eq!(aps[1].ssid, "AP-Ch6");
        assert_eq!(aps[1].band, WifiBand::Band2GHz);
        assert_eq!(aps[2].channel, 36);
        assert!(!aps[2].is_current);
    }
}
