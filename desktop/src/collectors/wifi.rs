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
        unsafe {
            let client = CWWiFiClient::sharedWiFiClient();
            if let Some(iface) = client.interface() {
                read_interface(&iface)
            } else {
                WifiStatus {
                    note: Some("未检测到 macOS CoreWLAN 无线网卡接口".into()),
                    ..WifiStatus::default()
                }
            }
        }
    }

    pub fn scan_nearby_aps(current_bssid: &str, current_channel: i32) -> Vec<NearbyAp> {
        unsafe {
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
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod fallback {
    use super::*;

    pub fn collect_wifi_status() -> WifiStatus {
        WifiStatus {
            note: Some("当前平台非 macOS，仅展示系统网卡与链路探测数据".into()),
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
    #[cfg(not(target_os = "macos"))]
    {
        fallback::collect_wifi_status()
    }
}

pub fn scan_nearby_aps(current_bssid: &str, current_channel: i32) -> Vec<NearbyAp> {
    #[cfg(target_os = "macos")]
    {
        macos::scan_nearby_aps(current_bssid, current_channel)
    }
    #[cfg(not(target_os = "macos"))]
    {
        fallback::scan_nearby_aps(current_bssid, current_channel)
    }
}
