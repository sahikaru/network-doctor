//! End-to-end route topology collector for AI services and custom domains.
//!
//! Features:
//! - Built-in pure-Rust unprivileged concurrent MTR engine (zero external binaries,
//!   zero Homebrew, zero sudo/root popups):
//!   - macOS: `SOCK_DGRAM + IPPROTO_ICMP + IP_TTL + IP_BOUND_IF` (bypasses Clash/Mihomo `utun`)
//!   - Windows: `iphlpapi.dll` `IcmpSendEcho` with `IP_OPTION_INFORMATION.ttl`
//!   - Computes full MTR metrics (`Loss%`, `Snt`, `Last`, `Avg`, `Best`, `Wrst`, `StDev`) across
//!     up to 28 hops concurrently in ~1.5–2.2 seconds.
//! - Domestic China direct GeoIP (`myip.ipip.net/json`) so local city & ISP resolve accurately
//!   even when Clash Verge TUN mode routes overseas GeoIP services through a proxy node.
//! - Real UDP DNS A-record lookup fallback when Fake-IP (`198.18.0.0/15`) masks a target's real IP.
//! - Chinese international backbone fingerprinting (CN2 GIA / 9929 / 163 / 169 / CMI) and
//!   global CDN POP IATA + origin cluster coordinate mapping.

use std::collections::{HashMap, HashSet};
#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs, UdpSocket};
use std::process::Command;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use chrono::Local;

#[cfg(target_os = "macos")]
use crate::collectors::probe::icmp_checksum;
use crate::collectors::probe::{
    active_proxy_url, build_agent, country_label_zh, extract_cdn_pop,
    is_antigravity_restricted_country, is_google_sorry_location, is_location_not_supported_error,
    probe_google_geo_location, read_body_prefix, short_transport_error,
};
use crate::model::{
    BgpHopNode, BgpRouteHint, GeoPoint, ProxyAudit, RouteHop, RouteTarget, RouteTopologyReport,
    ServiceRouteSummary, Severity,
};

#[cfg(target_os = "macos")]
static MTR_SEQ: AtomicU16 = AtomicU16::new(1000);

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Classify an IPv4 address into `(is_private, is_fake_ip, carrier_or_role_tag)`.
pub(crate) fn classify_hop_ip(ip_str: &str) -> (bool, bool, Option<&'static str>) {
    let Ok(ip) = ip_str.trim().parse::<Ipv4Addr>() else {
        return (false, false, None);
    };
    let [a, b, _, _] = ip.octets();

    // RFC 2544 benchmark range widely used by Clash / Mihomo / Surge TUN Fake-IP
    if a == 198 && (b == 18 || b == 19) {
        return (false, true, Some("TUN Fake-IP"));
    }
    // RFC 1918 LAN
    if a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) {
        return (true, false, Some("局域网"));
    }
    // RFC 6598 CGNAT / Tailscale
    if a == 100 && (64..=127).contains(&b) {
        return (true, false, Some("CGNAT / Tailscale"));
    }
    // Well-known Chinese international backbone prefixes
    if a == 59 && b == 43 {
        return (false, false, Some("CN2 GIA/GT"));
    }
    if a == 202 && b == 97 {
        return (false, false, Some("电信 163"));
    }
    if (a == 218 && b == 105) || (a == 210 && b == 51) {
        return (false, false, Some("联通 9929"));
    }
    if a == 219 && b == 158 {
        return (false, false, Some("联通 169"));
    }
    if (a == 223 && (b == 120 || b == 118)) || (a == 221 && b == 183) {
        return (false, false, Some("移动 CMI"));
    }

    (false, false, None)
}

/// Extract a 3-letter IATA airport code from CDN POP strings like `"CF-SJC"` or `"AWS-NRT57"`.
pub(crate) fn extract_iata_from_pop(pop: &str) -> Option<String> {
    let trimmed = pop.trim().to_ascii_uppercase();
    let tail = trimmed.rsplit('-').next().unwrap_or(&trimmed);
    let letters: String = tail
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    if letters.len() == 3 {
        Some(letters)
    } else {
        None
    }
}

/// Lookup `(city_label, country_code, lat, lon)` for major global CDN / cloud IATA POP codes.
pub(crate) fn iata_pop_geo(code: &str) -> Option<(&'static str, &'static str, f64, f64)> {
    match code.trim().to_ascii_uppercase().as_str() {
        "HKG" => Some(("香港", "HK", 22.31, 114.17)),
        "TPE" | "KHH" => Some(("台北", "TW", 25.03, 121.56)),
        "NRT" | "HND" => Some(("东京", "JP", 35.68, 139.77)),
        "KIX" | "OSA" => Some(("大阪", "JP", 34.69, 135.50)),
        "SIN" => Some(("新加坡", "SG", 1.35, 103.82)),
        "ICN" => Some(("首尔", "KR", 37.57, 126.98)),
        "SJC" => Some(("圣何塞", "US", 37.34, -121.89)),
        "SFO" => Some(("旧金山", "US", 37.77, -122.42)),
        "LAX" => Some(("洛杉矶", "US", 34.05, -118.24)),
        "SEA" => Some(("西雅图", "US", 47.61, -122.33)),
        "DFW" => Some(("达拉斯", "US", 32.78, -96.80)),
        "ORD" => Some(("芝加哥", "US", 41.88, -87.63)),
        "IAD" => Some(("阿什本", "US", 39.04, -77.49)),
        "EWR" | "JFK" => Some(("纽约", "US", 40.71, -74.01)),
        "MIA" => Some(("迈阿密", "US", 25.76, -80.19)),
        "ATL" => Some(("亚特兰大", "US", 33.75, -84.39)),
        "DEN" => Some(("丹佛", "US", 39.74, -104.99)),
        "PHX" => Some(("凤凰城", "US", 33.45, -112.07)),
        "BOS" => Some(("波士顿", "US", 42.36, -71.06)),
        "YVR" => Some(("温哥华", "CA", 49.28, -123.12)),
        "YYZ" => Some(("多伦多", "CA", 43.65, -79.38)),
        "LHR" => Some(("伦敦", "GB", 51.51, -0.13)),
        "FRA" => Some(("法兰克福", "DE", 50.11, 8.68)),
        "AMS" => Some(("阿姆斯特丹", "NL", 52.37, 4.90)),
        "CDG" => Some(("巴黎", "FR", 48.86, 2.35)),
        "ZRH" => Some(("苏黎世", "CH", 47.37, 8.54)),
        "MAD" => Some(("马德里", "ES", 40.42, -3.70)),
        "ARN" => Some(("斯德哥尔摩", "SE", 59.33, 18.07)),
        "SYD" => Some(("悉尼", "AU", -33.87, 151.21)),
        "MEL" => Some(("墨尔本", "AU", -37.81, 144.96)),
        "AKL" => Some(("奥克兰", "NZ", -36.85, 174.76)),
        "BKK" => Some(("曼谷", "TH", 13.76, 100.50)),
        "KUL" => Some(("吉隆坡", "MY", 3.139, 101.69)),
        "MNL" => Some(("马尼拉", "PH", 14.60, 120.98)),
        "BOM" => Some(("孟买", "IN", 19.08, 72.88)),
        "DEL" => Some(("新德里", "IN", 28.61, 77.21)),
        "DXB" => Some(("迪拜", "AE", 25.20, 55.27)),
        "GRU" => Some(("圣保罗", "BR", -23.55, -46.63)),
        "PVG" | "SHA" => Some(("上海", "CN", 31.23, 121.47)),
        "PEK" => Some(("北京", "CN", 39.90, 116.41)),
        "CAN" => Some(("广州", "CN", 23.13, 113.26)),
        "SZX" => Some(("深圳", "CN", 22.54, 114.06)),
        "CTU" => Some(("成都", "CN", 30.57, 104.07)),
        _ => None,
    }
}

/// Lookup `(lat, lon)` for major Chinese cities returned by domestic GeoIP APIs.
pub(crate) fn cn_city_coords(city: &str) -> Option<(f64, f64)> {
    let trimmed = city.trim().trim_end_matches('市').trim_end_matches('省');
    match trimmed {
        "北京" | "Beijing" => Some((39.90, 116.41)),
        "上海" | "Shanghai" => Some((31.23, 121.47)),
        "深圳" | "Shenzhen" => Some((22.54, 114.06)),
        "广州" | "Guangzhou" => Some((23.13, 113.26)),
        "杭州" | "Hangzhou" => Some((30.27, 120.15)),
        "成都" | "Chengdu" => Some((30.57, 104.07)),
        "武汉" | "Wuhan" => Some((30.59, 114.31)),
        "南京" | "Nanjing" => Some((32.06, 118.80)),
        "西安" | "Xi'an" | "Xian" => Some((34.34, 108.94)),
        "重庆" | "Chongqing" => Some((29.56, 106.55)),
        "天津" | "Tianjin" => Some((39.08, 117.20)),
        "苏州" | "Suzhou" => Some((31.30, 120.59)),
        "厦门" | "Xiamen" => Some((24.48, 118.09)),
        "长沙" | "Changsha" => Some((28.23, 112.94)),
        "郑州" | "Zhengzhou" => Some((34.75, 113.62)),
        "青岛" | "Qingdao" => Some((36.07, 120.38)),
        "大连" | "Dalian" => Some((38.91, 121.61)),
        "沈阳" | "Shenyang" => Some((41.80, 123.43)),
        "哈尔滨" | "Harbin" => Some((45.80, 126.53)),
        "济南" | "Jinan" => Some((36.65, 117.12)),
        "福州" | "Fuzhou" => Some((26.07, 119.30)),
        "合肥" | "Hefei" => Some((31.82, 117.23)),
        "昆明" | "Kunming" => Some((25.04, 102.71)),
        "贵阳" | "Guiyang" => Some((26.65, 106.63)),
        "南宁" | "Nanning" => Some((22.82, 108.37)),
        "海口" | "Haikou" => Some((20.04, 110.20)),
        "兰州" | "Lanzhou" => Some((36.06, 103.83)),
        "乌鲁木齐" | "Urumqi" => Some((43.82, 87.62)),
        "太原" | "Taiyuan" => Some((37.87, 112.55)),
        "石家庄" | "Shijiazhuang" => Some((38.04, 114.51)),
        "长春" | "Changchun" => Some((43.82, 125.32)),
        "南昌" | "Nanchang" => Some((28.68, 115.86)),
        "珠海" | "Zhuhai" => Some((22.27, 113.58)),
        "东莞" | "Dongguan" => Some((23.02, 113.75)),
        "佛山" | "Foshan" => Some((23.02, 113.12)),
        "无锡" | "Wuxi" => Some((31.49, 120.31)),
        "宁波" | "Ningbo" => Some((29.87, 121.54)),
        _ => None,
    }
}

/// Fallback geographic centroid when only a 2-letter ISO country code is available.
pub(crate) fn country_centroid(code: &str) -> Option<(&'static str, f64, f64)> {
    match code.trim().to_ascii_uppercase().as_str() {
        "CN" => Some(("中国大陆", 31.23, 121.47)),
        "HK" => Some(("香港", 22.31, 114.17)),
        "MO" => Some(("澳门", 22.20, 113.54)),
        "TW" => Some(("台湾", 25.03, 121.56)),
        "JP" => Some(("东京", 35.68, 139.77)),
        "SG" => Some(("新加坡", 1.35, 103.82)),
        "KR" => Some(("首尔", 37.57, 126.98)),
        "US" => Some(("美西 (圣何塞)", 37.34, -121.89)),
        "CA" => Some(("温哥华", 49.28, -123.12)),
        "GB" => Some(("伦敦", 51.51, -0.13)),
        "DE" => Some(("法兰克福", 50.11, 8.68)),
        "NL" => Some(("阿姆斯特丹", 52.37, 4.90)),
        "FR" => Some(("巴黎", 48.86, 2.35)),
        "AU" => Some(("悉尼", -33.87, 151.21)),
        "IN" => Some(("孟买", 19.08, 72.88)),
        "BR" => Some(("圣保罗", -23.55, -46.63)),
        "TH" => Some(("曼谷", 13.76, 100.50)),
        "MY" => Some(("吉隆坡", 3.139, 101.69)),
        _ => None,
    }
}

/// Parse `https://myip.ipip.net/json` response into a real local `GeoPoint`.
/// Example: `{"ret":"ok","data":{"ip":"103.37.140.45","location":["中国","北京","北京","meituan.com","联通/电信"]}}`
pub(crate) fn parse_ipip_local_geo(raw: &str) -> Option<GeoPoint> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    if val.get("ret").and_then(|v| v.as_str()) != Some("ok") {
        return None;
    }
    let data = val.get("data")?;
    let ip = data.get("ip").and_then(|v| v.as_str()).map(str::to_string);
    let locs: Vec<&str> = data
        .get("location")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();

    let country_raw = locs.first().copied().unwrap_or("");
    let province = locs.get(1).copied().unwrap_or("").trim();
    let city_raw = locs.get(2).copied().unwrap_or("").trim();
    let org_raw = locs.get(3).copied().unwrap_or("").trim();
    let isp_raw = locs.get(4).copied().unwrap_or("").trim();

    let city_name = if !city_raw.is_empty() {
        city_raw
    } else if !province.is_empty() {
        province
    } else {
        country_raw
    };
    let country_code = if country_raw.contains("中国") || country_raw.eq_ignore_ascii_case("CN") {
        if province.contains("香港") {
            "HK"
        } else if province.contains("台湾") {
            "TW"
        } else if province.contains("澳门") {
            "MO"
        } else {
            "CN"
        }
    } else {
        "CN"
    };

    let (lat, lon) = cn_city_coords(city_name)
        .or_else(|| cn_city_coords(province))
        .or_else(|| country_centroid(country_code).map(|(_, la, lo)| (la, lo)))
        .map(|(la, lo)| (Some(la), Some(lo)))
        .unwrap_or((None, None));

    let isp_combined = match (isp_raw.is_empty(), org_raw.is_empty()) {
        (false, false) => Some(format!("{isp_raw} · {org_raw}")),
        (false, true) => Some(isp_raw.to_string()),
        (true, false) => Some(org_raw.to_string()),
        (true, true) => None,
    };

    Some(GeoPoint {
        ip,
        country: Some(country_code.to_string()),
        city: (!city_name.is_empty()).then(|| city_name.to_string()),
        isp: isp_combined,
        asn: None,
        lat,
        lon,
    })
}

/// Parse `mtr -r -n -w` report lines into MTR-grade `RouteHop` entries.
/// Example line: `  3.|-- 59.43.187.22    0.0%     4   18.4  18.9  18.1  19.8   0.6`
#[allow(dead_code)]
pub(crate) fn parse_mtr_report(raw: &str) -> Vec<RouteHop> {
    let mut hops = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some((left, right)) = trimmed.split_once("|--") else {
            continue;
        };
        let hop_str = left.trim().trim_end_matches('.');
        let Ok(hop_num) = hop_str.parse::<u8>() else {
            continue;
        };
        if hop_num == 0 || hop_num > 64 {
            continue;
        }
        let cols: Vec<&str> = right.split_whitespace().collect();
        if cols.len() < 7 {
            continue;
        }
        let host_tok = cols[0];
        let ip = if host_tok.parse::<Ipv4Addr>().is_ok() {
            Some(host_tok.to_string())
        } else {
            None
        };
        let loss_pct = cols[1]
            .trim_end_matches('%')
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && (0.0..=100.0).contains(v));
        let sent = cols[2].parse::<u8>().unwrap_or(0);
        // Columns: [0]=Host [1]=Loss% [2]=Snt [3]=Last [4]=Avg [5]=Best [6]=Wrst [7]=StDev
        let last_ms = if ip.is_some() {
            parse_positive_ms(cols[3])
        } else {
            None
        };
        let avg_ms = if ip.is_some() {
            parse_positive_ms(cols[4])
        } else {
            None
        };
        let best_ms = if ip.is_some() {
            parse_positive_ms(cols[5])
        } else {
            None
        };
        let worst_ms = if ip.is_some() {
            parse_positive_ms(cols[6])
        } else {
            None
        };
        let stdev_ms = if ip.is_some() {
            cols.get(7).and_then(|s| parse_positive_ms(s))
        } else {
            None
        };

        let (is_private, is_fake_ip, carrier_tag) = ip
            .as_deref()
            .map(classify_hop_ip)
            .unwrap_or((false, false, None));

        hops.push(RouteHop {
            hop: hop_num,
            ip,
            rtt_ms: avg_ms,
            loss_pct,
            sent,
            last_ms,
            best_ms,
            worst_ms,
            stdev_ms,
            city: None,
            country: None,
            lat: None,
            lon: None,
            asn: None,
            carrier_tag: carrier_tag.map(str::to_string),
            is_private,
            is_fake_ip,
        });
    }
    trim_trailing_timeouts(hops)
}

/// Parse an ICMP reply received on an unprivileged `SOCK_DGRAM + IPPROTO_ICMP` socket.
/// Returns:
/// - `Some(true)` if an ICMP Echo Reply (`type=0, code=0`) matched `expected_seq` (destination reached)
/// - `Some(false)` if an ICMP Time Exceeded (`type=11`) quoted our Echo Request with `expected_seq`
/// - `None` if malformed or belonging to another probe/session.
pub(crate) fn parse_icmp_mtr_reply(buf: &[u8], expected_seq: u16) -> Option<bool> {
    let outer_ihl = if buf.len() >= 20 && (buf[0] >> 4) == 4 {
        let ihl = ((buf[0] & 0x0F) as usize) * 4;
        if ihl < 20 || buf.len() < ihl + 8 {
            return None;
        }
        ihl
    } else {
        0
    };
    if buf.len() < outer_ihl + 8 {
        return None;
    }
    let icmp = &buf[outer_ihl..];
    match icmp[0] {
        // ICMP Echo Reply -> reached destination!
        0 if icmp[1] == 0 => {
            let reply_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
            (reply_seq == expected_seq).then_some(true)
        }
        // ICMP Time Exceeded -> intermediate router hop; verify quoted original ICMP Echo Request seq
        11 => {
            let inner = icmp.get(8..)?;
            if inner.len() < 20 || (inner[0] >> 4) != 4 {
                return None;
            }
            let inner_ihl = ((inner[0] & 0x0F) as usize) * 4;
            if inner_ihl < 20 || inner.len() < inner_ihl + 8 {
                return None;
            }
            let orig_icmp = &inner[inner_ihl..];
            if orig_icmp[0] != 8 {
                return None;
            }
            let orig_seq = u16::from_be_bytes([orig_icmp[6], orig_icmp[7]]);
            (orig_seq == expected_seq).then_some(false)
        }
        _ => None,
    }
}

/// Compute MTR-standard hop statistics `(loss_pct, last_ms, avg_ms, best_ms, worst_ms, stdev_ms)`.
#[allow(clippy::type_complexity)]
pub(crate) fn compute_mtr_hop_stats(
    rtts: &[f64],
    sent: u8,
) -> (
    Option<f64>,
    Option<f64>,
    Option<f64>,
    Option<f64>,
    Option<f64>,
    Option<f64>,
) {
    let sent_clamped = sent.max(1);
    let recv = rtts.len().min(sent_clamped as usize);
    let loss_pct = if recv == 0 {
        Some(100.0)
    } else {
        Some((((sent_clamped as usize - recv) as f64) / (sent_clamped as f64)) * 100.0)
    };
    if rtts.is_empty() {
        return (loss_pct, None, None, None, None, None);
    }
    let last = *rtts.last().unwrap();
    let avg = rtts.iter().sum::<f64>() / (rtts.len() as f64);
    let best = rtts.iter().copied().fold(f64::INFINITY, f64::min);
    let worst = rtts.iter().copied().fold(0.0f64, f64::max);
    let variance = rtts.iter().map(|&x| (x - avg).powi(2)).sum::<f64>() / (rtts.len() as f64);
    let stdev = variance.max(0.0).sqrt();
    (
        loss_pct,
        Some(last),
        Some(avg),
        Some(best),
        Some(worst),
        Some(stdev),
    )
}

/// Parse macOS `traceroute -I -n -q 3` and Windows `tracert -d` output into MTR-grade hops
/// (computing real `Loss%`, `Sent`, `Avg`, `Best`, and `Worst` across all probes on each line).
pub(crate) fn parse_traceroute_output(raw: &str) -> Vec<RouteHop> {
    let mut hops = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        let Ok(hop_num) = first.parse::<u8>() else {
            continue;
        };
        if hop_num == 0 || hop_num > 64 {
            continue;
        }

        let rest: Vec<&str> = tokens.collect();
        if rest.is_empty() {
            continue;
        }

        // Find first valid IPv4 token on the line (strip trailing punctuation or parens)
        let mut found_ip: Option<String> = None;
        for &tok in &rest {
            let cleaned = tok.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
            if cleaned.parse::<Ipv4Addr>().is_ok() {
                found_ip = Some(cleaned.to_string());
                break;
            }
        }

        // Collect ALL RTT samples + '*' probe losses on this hop line
        let mut rtts: Vec<f64> = Vec::new();
        let mut star_count: u8 = 0;
        for (i, &tok) in rest.iter().enumerate() {
            if tok == "*" {
                star_count = star_count.saturating_add(1);
                continue;
            }
            let next_is_ms = rest
                .get(i + 1)
                .is_some_and(|n| n.eq_ignore_ascii_case("ms"));
            let parsed = if tok == "<1" && next_is_ms {
                Some(0.5)
            } else if let Some(num) = tok.strip_suffix("ms") {
                parse_positive_ms(num)
            } else if next_is_ms {
                parse_positive_ms(tok)
            } else {
                None
            };
            if let Some(v) = parsed {
                rtts.push(v);
            }
        }

        let recv_count = rtts.len().min(u8::MAX as usize) as u8;
        let sent = recv_count.saturating_add(star_count).max(1);
        let (loss_pct, last_ms, avg_ms, best_ms, worst_ms, stdev_ms) =
            compute_mtr_hop_stats(&rtts, sent);

        let (is_private, is_fake_ip, carrier_tag) = found_ip
            .as_deref()
            .map(classify_hop_ip)
            .unwrap_or((false, false, None));

        hops.push(RouteHop {
            hop: hop_num,
            ip: found_ip,
            rtt_ms: avg_ms,
            loss_pct,
            sent,
            last_ms,
            best_ms,
            worst_ms,
            stdev_ms,
            city: None,
            country: None,
            lat: None,
            lon: None,
            asn: None,
            carrier_tag: carrier_tag.map(str::to_string),
            is_private,
            is_fake_ip,
        });
    }
    trim_trailing_timeouts(hops)
}

fn trim_trailing_timeouts(mut hops: Vec<RouteHop>) -> Vec<RouteHop> {
    if let Some(last_live) = hops.iter().rposition(|h| h.ip.is_some()) {
        // Keep at most 1 trailing timeout row after the last responsive hop so tables stay concise
        let keep = (last_live + 2).min(hops.len());
        hops.truncate(keep);
    }
    hops
}

fn parse_positive_ms(tok: &str) -> Option<f64> {
    let cleaned = tok.trim_start_matches('<');
    let v = cleaned.parse::<f64>().ok()?;
    if v.is_finite() && (0.0..=60_000.0).contains(&v) {
        Some(if tok.starts_with('<') { 0.5 } else { v })
    } else {
        None
    }
}

/// Summarize the dominant international backbone tag from observed traceroute hops.
pub(crate) fn summarize_backbone_tag(
    hops: &[RouteHop],
    tun_active: bool,
    proxy_active: bool,
) -> String {
    for priority in [
        "CN2 GIA/GT",
        "联通 9929",
        "移动 CMI",
        "联通 169",
        "电信 163",
    ] {
        if hops
            .iter()
            .any(|h| h.carrier_tag.as_deref() == Some(priority))
        {
            return priority.to_string();
        }
    }
    if hops.iter().any(|h| h.is_fake_ip) || tun_active {
        "TUN 隧道接管".to_string()
    } else if proxy_active {
        "系统代理中继".to_string()
    } else {
        "公网直连路由".to_string()
    }
}

#[cfg(target_os = "macos")]
fn native_mtr_probe_ttl(
    target_ip: Ipv4Addr,
    ttl: u8,
    rounds: u8,
    bypass_ifindex: Option<u32>,
) -> (Option<String>, Vec<f64>, bool) {
    const AF_INET: i32 = 2;
    const SOCK_DGRAM: i32 = 2;
    const IPPROTO_IP: i32 = 0;
    const IPPROTO_ICMP: i32 = 1;
    const IP_TTL: i32 = 4;
    const IP_BOUND_IF: i32 = 25;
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

    let fd = unsafe { socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP) };
    if fd < 0 {
        return (None, Vec::new(), false);
    }
    let _guard = FdGuard(fd);

    let ttl_val = ttl as i32;
    let tv_rcv = TimeVal {
        tv_sec: 0,
        tv_usec: 550_000,
        _pad: 0,
    };
    let tv_snd = TimeVal {
        tv_sec: 0,
        tv_usec: 400_000,
        _pad: 0,
    };
    unsafe {
        let _ = setsockopt(
            fd,
            IPPROTO_IP,
            IP_TTL,
            (&ttl_val as *const i32).cast::<core::ffi::c_void>(),
            core::mem::size_of::<i32>() as u32,
        );
        if let Some(ifidx) = bypass_ifindex {
            let _ = setsockopt(
                fd,
                IPPROTO_IP,
                IP_BOUND_IF,
                (&ifidx as *const u32).cast::<core::ffi::c_void>(),
                core::mem::size_of::<u32>() as u32,
            );
        }
        let _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&tv_rcv as *const TimeVal).cast::<core::ffi::c_void>(),
            core::mem::size_of::<TimeVal>() as u32,
        );
        let _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            (&tv_snd as *const TimeVal).cast::<core::ffi::c_void>(),
            core::mem::size_of::<TimeVal>() as u32,
        );
    }

    let dst = SockAddrIn {
        sin_len: core::mem::size_of::<SockAddrIn>() as u8,
        sin_family: AF_INET as u8,
        sin_port: 0,
        sin_addr: u32::from_ne_bytes(target_ip.octets()),
        sin_zero: [0; 8],
    };

    let mut hop_ip: Option<String> = None;
    let mut rtts: Vec<f64> = Vec::with_capacity(rounds as usize);
    let mut reached = false;
    let mut buf = [0u8; 512];

    // Stagger probe launch slightly by TTL to avoid tripping router ICMP Control Plane Policing (CoPP)
    let stagger_ms = u64::from(ttl.saturating_sub(1)) * 18;
    if stagger_ms > 0 {
        std::thread::sleep(Duration::from_millis(stagger_ms));
    }

    for round in 0..rounds {
        let seq = MTR_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut pkt = [0u8; 16];
        pkt[0] = 8; // ICMP Echo Request
        pkt[1] = 0;
        pkt[6..8].copy_from_slice(&seq.to_be_bytes());
        pkt[8..13].copy_from_slice(b"NDMTR");
        pkt[13] = ttl;
        pkt[14] = round;
        let csum = icmp_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());

        let start = Instant::now();
        let sent = unsafe {
            sendto(
                fd,
                pkt.as_ptr().cast::<core::ffi::c_void>(),
                pkt.len(),
                0,
                &dst,
                core::mem::size_of::<SockAddrIn>() as u32,
            )
        };
        if sent < 0 {
            continue;
        }

        while start.elapsed() < Duration::from_millis(550) {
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
                break;
            }
            if let Some(is_dst) = parse_icmp_mtr_reply(&buf[..n as usize], seq) {
                let elapsed = start.elapsed().as_secs_f64() * 1000.0;
                let src_ip = Ipv4Addr::from(from.sin_addr.to_ne_bytes()).to_string();
                if hop_ip.is_none() {
                    hop_ip = Some(src_ip);
                }
                rtts.push(elapsed);
                if is_dst {
                    reached = true;
                }
                break;
            }
        }
        if round + 1 < rounds {
            std::thread::sleep(Duration::from_millis(95));
        }
    }

    (hop_ip, rtts, reached)
}

#[cfg(target_os = "macos")]
fn resolve_ifindex(name: &str) -> Option<u32> {
    unsafe extern "C" {
        fn if_nametoindex(ifname: *const core::ffi::c_char) -> u32;
    }
    let cstr = CString::new(name).ok()?;
    let idx = unsafe { if_nametoindex(cstr.as_ptr()) };
    (idx > 0).then_some(idx)
}

#[cfg(target_os = "windows")]
fn native_mtr_probe_ttl(
    target_ip: Ipv4Addr,
    ttl: u8,
    rounds: u8,
) -> (Option<String>, Vec<f64>, bool) {
    #[repr(C)]
    struct IpOptionInformation {
        ttl: u8,
        tos: u8,
        flags: u8,
        options_size: u8,
        #[cfg(target_pointer_width = "64")]
        _pad: u32,
        options_data: *mut u8,
    }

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

    let handle = unsafe { IcmpCreateFile() };
    if handle == 0 || handle == -1 {
        return (None, Vec::new(), false);
    }
    let _guard = IcmpHandleGuard(handle);

    let opts = IpOptionInformation {
        ttl,
        tos: 0,
        flags: 0,
        options_size: 0,
        #[cfg(target_pointer_width = "64")]
        _pad: 0,
        options_data: core::ptr::null_mut(),
    };
    let payload = *b"NDMTR001";
    let dest = u32::from_ne_bytes(target_ip.octets());
    let mut hop_ip: Option<String> = None;
    let mut rtts: Vec<f64> = Vec::with_capacity(rounds as usize);
    let mut reached = false;

    let stagger_ms = u64::from(ttl.saturating_sub(1)) * 18;
    if stagger_ms > 0 {
        std::thread::sleep(Duration::from_millis(stagger_ms));
    }

    for round in 0..rounds {
        let mut reply_buf = [0u64; 32];
        let start = Instant::now();
        let count = unsafe {
            IcmpSendEcho(
                handle,
                dest,
                payload.as_ptr().cast::<core::ffi::c_void>(),
                payload.len() as u16,
                (&opts as *const IpOptionInformation).cast::<core::ffi::c_void>(),
                reply_buf.as_mut_ptr().cast::<core::ffi::c_void>(),
                core::mem::size_of_val(&reply_buf) as u32,
                600,
            )
        };
        let elapsed = start.elapsed().as_secs_f64() * 1000.0;
        if count > 0 {
            let reply = unsafe { core::ptr::read(reply_buf.as_ptr().cast::<IcmpEchoReply>()) };
            // 0 = IP_SUCCESS (destination), 11013 = IP_TTL_EXPIRED_TRANSIT, 11014 = IP_TTL_EXPIRED_REASSEM
            if reply.status == 0 || reply.status == 11013 || reply.status == 11014 {
                let addr = Ipv4Addr::from(reply.address.to_ne_bytes()).to_string();
                if hop_ip.is_none() {
                    hop_ip = Some(addr);
                }
                let ms = if reply.round_trip_time > 0 {
                    reply.round_trip_time as f64
                } else {
                    elapsed
                };
                rtts.push(ms);
                if reply.status == 0 {
                    reached = true;
                }
            }
        }
        if round + 1 < rounds {
            std::thread::sleep(Duration::from_millis(95));
        }
    }

    (hop_ip, rtts, reached)
}

/// Pure-Rust concurrent unprivileged MTR engine (TTL 1..=28 × 4 rounds in parallel, ~1.5–2.2s).
/// Works with zero external tools and zero root/admin prompts on macOS and Windows.
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn run_native_mtr(target: &str, bypass_iface: Option<&str>) -> Option<(Vec<RouteHop>, String)> {
    const MAX_HOPS: u8 = 28;
    const ROUNDS: u8 = 4;

    let target_ip: Ipv4Addr = resolve_first_ipv4(target)?.parse().ok()?;

    #[cfg(target_os = "macos")]
    let (bypass_ifindex, engine_label) =
        match bypass_iface.and_then(|n| resolve_ifindex(n).map(|i| (n, i))) {
            Some((name, idx)) => (Some(idx), format!("物理网卡直连 ({name})")),
            None => (None, "物理网卡直连".to_string()),
        };

    #[cfg(target_os = "windows")]
    let engine_label = {
        let _ = bypass_iface;
        "物理网卡直连".to_string()
    };

    let raw_results: Vec<(u8, Option<String>, Vec<f64>, bool)> = std::thread::scope(|s| {
        let handles: Vec<_> = (1..=MAX_HOPS)
            .map(|ttl| {
                s.spawn(move || {
                    #[cfg(target_os = "macos")]
                    let (ip, rtts, reached) =
                        native_mtr_probe_ttl(target_ip, ttl, ROUNDS, bypass_ifindex);
                    #[cfg(target_os = "windows")]
                    let (ip, rtts, reached) = native_mtr_probe_ttl(target_ip, ttl, ROUNDS);
                    (ttl, ip, rtts, reached)
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    if raw_results.iter().all(|(_, ip, _, _)| ip.is_none()) {
        return None;
    }

    let first_reached = raw_results
        .iter()
        .find(|(_, _, _, reached)| *reached)
        .map(|(ttl, _, _, _)| *ttl);

    let mut hops = Vec::new();
    for (ttl, ip, rtts, _) in raw_results {
        if let Some(end_ttl) = first_reached
            && ttl > end_ttl
        {
            break;
        }
        let (loss_pct, last_ms, avg_ms, best_ms, worst_ms, stdev_ms) =
            compute_mtr_hop_stats(&rtts, ROUNDS);
        let (is_private, is_fake_ip, carrier_tag) = ip
            .as_deref()
            .map(classify_hop_ip)
            .unwrap_or((false, false, None));
        hops.push(RouteHop {
            hop: ttl,
            ip,
            rtt_ms: avg_ms,
            loss_pct,
            sent: ROUNDS,
            last_ms,
            best_ms,
            worst_ms,
            stdev_ms,
            city: None,
            country: None,
            lat: None,
            lon: None,
            asn: None,
            carrier_tag: carrier_tag.map(str::to_string),
            is_private,
            is_fake_ip,
        });
    }

    Some((trim_trailing_timeouts(hops), engine_label))
}

/// Run pure-Rust unprivileged concurrent MTR first, falling back to OS traceroute only if needed.
fn run_mtr_or_trace(target: &str, bypass_iface: Option<&str>) -> (Vec<RouteHop>, String) {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    if let Some(res) = run_native_mtr(target, bypass_iface) {
        return res;
    }

    // Fallback: OS traceroute / tracert
    #[cfg(target_os = "macos")]
    {
        let mut args = vec!["-I", "-n", "-q", "3", "-w", "1", "-m", "24"];
        let engine_label = if let Some(iface) = bypass_iface {
            args.push("-i");
            args.push(iface);
            format!("ICMP 回退 ({iface} · ×3 探针 · 24 跳)")
        } else {
            "ICMP 回退 (×3 探针 · 24 跳)".to_string()
        };
        args.push(target);

        if let Ok(out) = Command::new("/usr/sbin/traceroute").args(&args).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            let hops = parse_traceroute_output(&text);
            if !hops.is_empty() {
                return (hops, engine_label);
            }
        }
        (Vec::new(), engine_label)
    }

    #[cfg(target_os = "windows")]
    {
        let _ = bypass_iface;
        let engine_label = "Windows tracert 回退 (ICMP ×3 · 24 跳)".to_string();
        if let Ok(out) = Command::new("tracert")
            .args(["-d", "-h", "24", "-w", "700", target])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let hops = parse_traceroute_output(&text);
            return (hops, engine_label);
        }
        (Vec::new(), engine_label)
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = bypass_iface;
        let engine_label = "traceroute (×3 探针 · 24 跳)".to_string();
        if let Ok(out) = Command::new("traceroute")
            .args(["-n", "-q", "3", "-w", "1", "-m", "24", target])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let hops = parse_traceroute_output(&text);
            return (hops, engine_label);
        }
        (Vec::new(), engine_label)
    }
}

fn resolve_first_ipv4(host: &str) -> Option<String> {
    if host.parse::<Ipv4Addr>().is_ok() {
        return Some(host.to_string());
    }
    (host, 443u16)
        .to_socket_addrs()
        .ok()?
        .find_map(|sa| match sa.ip() {
            IpAddr::V4(v4) => Some(v4.to_string()),
            IpAddr::V6(_) => None,
        })
}

/// Minimal zero-dependency UDP DNS A-record query to discover a host's real public IPv4
/// even when Clash/Mihomo TUN Fake-IP returns `198.18.x.x` from system DNS.
fn resolve_real_ipv4_via_udp(host: &str, dns_server: &str) -> Option<String> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[
        0x4e, 0x44, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(1200)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(800)));
    sock.send_to(&pkt, format!("{dns_server}:53")).ok()?;

    let mut resp = [0u8; 512];
    let n = sock.recv(&mut resp).ok()?;
    if n < 12 {
        return None;
    }
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if ancount == 0 {
        return None;
    }

    // Skip question section
    let mut pos = 12usize;
    while pos < n && resp[pos] != 0 {
        let len = resp[pos] as usize;
        pos = pos.saturating_add(len + 1);
    }
    pos = pos.saturating_add(5); // null + qtype(2) + qclass(2)

    for _ in 0..ancount {
        if pos >= n {
            break;
        }
        // Name (either pointer 0xC0xx or labels)
        if (resp[pos] & 0xC0) == 0xC0 {
            pos = pos.saturating_add(2);
        } else {
            while pos < n && resp[pos] != 0 {
                pos = pos.saturating_add(resp[pos] as usize + 1);
            }
            pos = pos.saturating_add(1);
        }
        if pos + 10 > n {
            break;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > n {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]);
            let s = ip.to_string();
            if !classify_hop_ip(&s).1 {
                return Some(s);
            }
        }
        pos += rdlen;
    }
    None
}

/// Fetch real domestic Chinese local GeoIP (routed DIRECT even when Clash Verge TUN is active).
fn fetch_domestic_local_geo() -> Option<GeoPoint> {
    let agent = build_agent(None, 4);
    if let Ok(resp) = agent
        .get("https://myip.ipip.net/json")
        .set("User-Agent", "NetworkDoctor-GeoProbe/0.3")
        .call()
        && let Ok(raw) = resp.into_string()
        && let Some(geo) = parse_ipip_local_geo(&raw)
    {
        return Some(geo);
    }
    None
}

fn fetch_geo_point(proxy_url: Option<&str>) -> GeoPoint {
    let agent = build_agent(proxy_url, 5);
    if let Ok(resp) = agent.get("https://ipinfo.io/json").call()
        && let Ok(raw) = resp.into_string()
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        let ip = val.get("ip").and_then(|v| v.as_str()).map(str::to_string);
        let country = val
            .get("country")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let city = val.get("city").and_then(|v| v.as_str()).map(str::to_string);
        let org = val.get("org").and_then(|v| v.as_str()).map(str::to_string);
        let (lat, lon) = val
            .get("loc")
            .and_then(|v| v.as_str())
            .and_then(|s| s.split_once(','))
            .and_then(|(a, b)| Some((a.trim().parse::<f64>().ok()?, b.trim().parse::<f64>().ok()?)))
            .unzip();

        let (asn, isp) = match org {
            Some(ref s) if s.starts_with("AS") => {
                if let Some((a, rest)) = s.split_once(' ') {
                    (Some(a.to_string()), Some(rest.to_string()))
                } else {
                    (Some(s.clone()), None)
                }
            }
            other => (None, other),
        };

        let (lat, lon) = match (lat, lon) {
            (Some(la), Some(lo)) => (Some(la), Some(lo)),
            _ => country
                .as_deref()
                .and_then(country_centroid)
                .map(|(_, la, lo)| (Some(la), Some(lo)))
                .unwrap_or((None, None)),
        };

        return GeoPoint {
            ip,
            country,
            city,
            isp,
            asn,
            lat,
            lon,
        };
    }

    // Fallback: Cloudflare trace (returns IP, country loc, and colo IATA code)
    if let Ok(resp) = agent.get("https://www.cloudflare.com/cdn-cgi/trace").call()
        && let Ok(text) = resp.into_string()
    {
        let mut ip = None;
        let mut country = None;
        let mut colo = None;
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("ip=") {
                ip = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("loc=") {
                country = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("colo=") {
                colo = Some(v.to_string());
            }
        }
        let (city, lat, lon) = colo
            .as_deref()
            .and_then(iata_pop_geo)
            .map(|(c, _, la, lo)| (Some(c.to_string()), Some(la), Some(lo)))
            .or_else(|| {
                country
                    .as_deref()
                    .and_then(country_centroid)
                    .map(|(c, la, lo)| (Some(c.to_string()), Some(la), Some(lo)))
            })
            .unwrap_or((None, None, None));

        return GeoPoint {
            ip,
            country,
            city,
            isp: colo.map(|c| format!("CF-{c}")),
            asn: None,
            lat,
            lon,
        };
    }

    GeoPoint::default()
}

/// Batch-enrich up to 96 unique public IPs in a single fast request (ip-api batch limit is 100).
fn batch_enrich_geo(ips: &[String], proxy_url: Option<&str>) -> HashMap<String, GeoPoint> {
    let mut unique = Vec::new();
    let mut seen = HashSet::new();
    for ip in ips {
        let (is_priv, is_fake, _) = classify_hop_ip(ip);
        if !is_priv && !is_fake && seen.insert(ip.clone()) {
            unique.push(ip.clone());
            if unique.len() >= 96 {
                break;
            }
        }
    }
    if unique.is_empty() {
        return HashMap::new();
    }

    let agent = build_agent(proxy_url, 4);
    let body = serde_json::json!(unique).to_string();
    let mut out = HashMap::new();
    if let Ok(resp) = agent
        .post("http://ip-api.com/batch?fields=status,query,countryCode,city,isp,as,lat,lon")
        .set("Content-Type", "application/json")
        .send_string(&body)
        && let Ok(raw) = resp.into_string()
        && let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&raw)
    {
        for item in arr {
            if item.get("status").and_then(|v| v.as_str()) != Some("success") {
                continue;
            }
            let Some(query) = item.get("query").and_then(|v| v.as_str()) else {
                continue;
            };
            let country = item
                .get("countryCode")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let city = item
                .get("city")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let isp = item
                .get("isp")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let asn = item
                .get("as")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let lat = item.get("lat").and_then(|v| v.as_f64());
            let lon = item.get("lon").and_then(|v| v.as_f64());

            out.insert(
                query.to_string(),
                GeoPoint {
                    ip: Some(query.to_string()),
                    country,
                    city,
                    isp,
                    asn,
                    lat,
                    lon,
                },
            );
        }
    }
    out
}

/// Great-circle distance in kilometers between two `(lat, lon)` points.
pub(crate) fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    const R: f64 = 6371.0;
    let d_lat = (lat2 - lat1).to_radians();
    let d_lon = (lon2 - lon1).to_radians();
    let a = (d_lat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (d_lon / 2.0).sin().powi(2);
    2.0 * R * a.sqrt().min(1.0).asin()
}

fn is_same_slash16(a: &str, b: &str) -> bool {
    let (Ok(va), Ok(vb)) = (a.parse::<Ipv4Addr>(), b.parse::<Ipv4Addr>()) else {
        return false;
    };
    let oa = va.octets();
    let ob = vb.octets();
    oa[0] == ob[0] && oa[1] == ob[1]
}

/// Speed-of-light physical sanity guard: rejects impossible GeoIP coordinates
/// such as corporate-borrowed public ranges (`11.x.x.x` -> Columbus US in 4 ms)
/// or ISP headquarters centroid misattribution (`111.13.x.x` -> Guangzhou in 14 ms from Beijing).
pub(crate) fn is_hop_physically_bogus(hop: &RouteHop, local_latlon: (f64, f64)) -> bool {
    if hop.is_private || hop.is_fake_ip || hop.hop == 1 {
        return true;
    }
    let (Some(la), Some(lo)) = (hop.lat, hop.lon) else {
        return false;
    };
    if !la.is_finite() || !lo.is_finite() {
        return true;
    }
    let dist = haversine_km(local_latlon.0, local_latlon.1, la, lo);
    if let Some(rtt) = hop.best_ms.or(hop.rtt_ms) {
        // Fiber round-trip physical lower bound is ~10 ms per 1,000 km (~200 km/ms one-way)
        if dist > 2500.0 && rtt < 38.0 {
            return true;
        }
        if dist > 1200.0 && rtt < 20.0 {
            return true;
        }
    }
    false
}

/// Detect whether loss on hop `idx` is caused by intermediate router ICMP Control Plane
/// Policing (rate-limiting) rather than real packet loss (downstream hops recover to <=5% loss).
pub(crate) fn is_hop_rate_limited(hops: &[RouteHop], idx: usize) -> bool {
    let Some(cur) = hops.get(idx) else {
        return false;
    };
    let loss = cur
        .loss_pct
        .unwrap_or(if cur.ip.is_some() { 0.0 } else { 100.0 });
    if loss <= 0.0 {
        return false;
    }
    hops.iter()
        .skip(idx + 1)
        .any(|h| h.ip.is_some() && h.loss_pct.is_some_and(|l| l <= 5.0))
}

fn enrich_hops(
    hops: &mut [RouteHop],
    geo_map: &HashMap<String, GeoPoint>,
    gateway_ip: Option<&str>,
    local_latlon: (f64, f64),
) {
    for h in hops.iter_mut() {
        let matches_gw = gateway_ip.is_some_and(|gw| {
            h.ip.as_deref()
                .is_some_and(|ip| ip == gw || is_same_slash16(ip, gw))
        });

        // Hop #1 and gateway-subnet hops are always local/corporate LAN (never US DoD Columbus!)
        if h.hop == 1 || matches_gw {
            if h.ip.is_some() && !h.is_fake_ip {
                h.is_private = true;
                h.city = None;
                h.country = None;
                h.lat = None;
                h.lon = None;
                h.asn = Some("本机网关 / 企业内网".to_string());
                if h.carrier_tag.is_none() || h.carrier_tag.as_deref() == Some("局域网") {
                    h.carrier_tag = Some("企业内网".to_string());
                }
            }
            continue;
        }

        if h.is_private || h.is_fake_ip {
            continue;
        }

        if let Some(ref ip) = h.ip
            && let Some(g) = geo_map.get(ip)
        {
            h.city = g.city.clone();
            h.country = g.country.clone();
            h.lat = g.lat;
            h.lon = g.lon;
            h.asn = g.asn.clone().or_else(|| g.isp.clone());

            // Apply physical speed-of-light sanity check against bogus GeoIP
            if is_hop_physically_bogus(h, local_latlon) {
                let dist = h
                    .lat
                    .zip(h.lon)
                    .map(|(la, lo)| haversine_km(local_latlon.0, local_latlon.1, la, lo))
                    .unwrap_or(0.0);
                let rtt = h.best_ms.or(h.rtt_ms).unwrap_or(999.0);
                if dist > 2500.0 && rtt < 38.0 {
                    // Corporate-borrowed public IP space (e.g. 11.x / 30.x)
                    h.is_private = true;
                    h.city = None;
                    h.country = None;
                    h.lat = None;
                    h.lon = None;
                    h.asn = Some("企业内网 / 私有借用段".to_string());
                    h.carrier_tag = Some("企业内网".to_string());
                } else {
                    // ISP headquarters centroid misattribution (e.g. 14ms Beijing mobile tagged as Guangzhou)
                    h.city = Some("运营商骨干 (本地汇聚)".to_string());
                    h.lat = None;
                    h.lon = None;
                }
            }
        }
    }
}

pub(crate) const BGP_DISCLAIMER: &str = "基于公开 BGP 路由表推演，仅反映运营商层级互联关系，可能与代理服务器实际出站路由不同，仅供参考。";

pub(crate) fn extract_asn_number(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("AS")
        .or_else(|| trimmed.strip_prefix("as"))
        .unwrap_or(trimmed);
    let digits: String = stripped
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        Some(digits)
    }
}

pub(crate) fn asn_friendly_name(asn_num: &str) -> Option<&'static str> {
    match asn_num {
        "3462" => Some("中华电信 HiNet"),
        "4766" => Some("韩国电信 KT"),
        "9318" => Some("韩国 SK Broadband"),
        "3786" => Some("韩国 LG U+"),
        "2516" => Some("日本 KDDI"),
        "2497" => Some("日本 IIJ"),
        "4713" => Some("日本 NTT OCN"),
        "18106" => Some("新加坡 ViewQwest"),
        "7473" => Some("新加坡 Singtel"),
        "4515" => Some("香港 HKT / PCCW"),
        "9304" => Some("香港 HGC"),
        "20473" => Some("Vultr (Constant Co.)"),
        "14061" => Some("DigitalOcean"),
        "24940" => Some("Hetzner Online"),
        "2914" => Some("NTT Communications"),
        "3356" => Some("Lumen / Level3"),
        "1299" => Some("Arelion / Telia"),
        "174" => Some("Cogent Communications"),
        "6939" => Some("Hurricane Electric"),
        "3491" => Some("PCCW Global"),
        "6453" => Some("TATA Communications"),
        "3257" => Some("GTT Communications"),
        "6762" => Some("Telecom Italia Sparkle"),
        "13335" => Some("Cloudflare"),
        "15169" => Some("Google LLC"),
        "8075" => Some("Microsoft / GitHub"),
        "399358" => Some("Anthropic PBC"),
        "16509" => Some("Amazon AWS"),
        "54113" => Some("Fastly"),
        "20940" => Some("Akamai"),
        "4134" => Some("中国电信 163"),
        "4809" => Some("中国电信 CN2"),
        "4837" => Some("中国联通 169"),
        "9929" => Some("中国联通 A网 9929"),
        "9808" => Some("中国移动骨干"),
        "58453" => Some("中国移动国际 CMI"),
        _ => None,
    }
}

/// Parse RIPEstat `asn-neighbours` JSON into `(asn_digits, relation_type)` pairs.
pub(crate) fn parse_ripestat_neighbours(raw: &str) -> Vec<(String, String)> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(arr) = val
        .get("data")
        .and_then(|d| d.get("neighbours"))
        .and_then(|v| v.as_array())
    else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len().min(1024));
    for item in arr {
        let asn_opt = item
            .get("asn")
            .and_then(|v| v.as_u64())
            .map(|n| n.to_string())
            .or_else(|| {
                item.get("asn")
                    .and_then(|v| v.as_str())
                    .and_then(extract_asn_number)
            });
        let rel = item
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("uncertain")
            .to_string();
        if let Some(a) = asn_opt {
            out.push((a, rel));
        }
    }
    out
}

type BgpLgPath = (String, Vec<String>);

/// Parse RIPEstat `looking-glass` JSON into `(rrc_location, deduplicated_as_path)` entries.
pub(crate) fn parse_ripestat_looking_glass(raw: &str) -> Vec<BgpLgPath> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(rrcs) = val
        .get("data")
        .and_then(|d| d.get("rrcs"))
        .and_then(|v| v.as_array())
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for rrc in rrcs {
        let loc = rrc
            .get("location")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let Some(peers) = rrc.get("peers").and_then(|v| v.as_array()) else {
            continue;
        };
        for p in peers {
            let Some(path_str) = p.get("as_path").and_then(|v| v.as_str()) else {
                continue;
            };
            let mut dedup: Vec<String> = Vec::new();
            for tok in path_str.split_whitespace() {
                if let Some(num) = extract_asn_number(tok)
                    && dedup.last().map(String::as_str) != Some(num.as_str())
                {
                    dedup.push(num);
                }
            }
            if !dedup.is_empty() {
                out.push((loc.clone(), dedup));
            }
        }
    }
    out
}

fn fetch_ripestat_neighbours(asn_num: &str, proxy_url: Option<&str>) -> Vec<(String, String)> {
    let agent = build_agent(proxy_url, 4);
    let url = format!("https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS{asn_num}");
    if let Ok(resp) = agent
        .get(&url)
        .set("User-Agent", "NetworkDoctor-BgpProbe/0.3")
        .call()
        && let Ok(raw) = resp.into_string()
    {
        return parse_ripestat_neighbours(&raw);
    }
    Vec::new()
}

fn fetch_ripestat_looking_glass(target_ip: &str, proxy_url: Option<&str>) -> Vec<BgpLgPath> {
    let agent = build_agent(proxy_url, 4);
    let url = format!("https://stat.ripe.net/data/looking-glass/data.json?resource={target_ip}");
    if let Ok(resp) = agent
        .get(&url)
        .set("User-Agent", "NetworkDoctor-BgpProbe/0.3")
        .call()
        && let Ok(raw) = resp.into_string()
    {
        return parse_ripestat_looking_glass(&raw);
    }
    Vec::new()
}

fn known_target_asn(id: &str, host: &str) -> Option<&'static str> {
    let h = host.to_ascii_lowercase();
    if id == "antigravity" || h.contains("google") {
        Some("15169")
    } else if id == "claude" || h.contains("anthropic") {
        Some("399358")
    } else if id == "codex" || h.contains("openai") || h.contains("cloudflare") {
        Some("13335")
    } else if h.contains("github") {
        Some("8075")
    } else {
        None
    }
}

fn rrc_matches_egress_region(rrc_loc: &str, egress_cc: Option<&str>) -> bool {
    let l = rrc_loc.to_ascii_lowercase();
    match egress_cc.unwrap_or("").to_ascii_uppercase().as_str() {
        "TW" | "HK" | "MO" | "SG" | "JP" | "KR" | "CN" | "MY" | "TH" | "AU" => {
            l.contains("singapore")
                || l.contains("tokyo")
                || l.contains("hong kong")
                || l.contains("sydney")
        }
        "US" | "CA" => {
            l.contains("palo alto")
                || l.contains("san jose")
                || l.contains("new york")
                || l.contains("miami")
                || l.contains("seattle")
        }
        "GB" | "DE" | "NL" | "FR" | "CH" | "SE" => {
            l.contains("frankfurt")
                || l.contains("london")
                || l.contains("amsterdam")
                || l.contains("zurich")
        }
        _ => true,
    }
}

/// Infer an operator-level public BGP AS-Path from the user's dynamic egress node (any country/ASN)
/// to a target service. Explicitly tagged with a disclaimer because actual proxy outbound routing may differ.
pub(crate) fn infer_bgp_route_hint(
    egress_geo: &GeoPoint,
    svc: &ServiceRouteSummary,
    egress_nbrs: &[(String, String)],
    lg_paths: &[(String, Vec<String>)],
    target_asn_hint: Option<&str>,
) -> Option<BgpRouteHint> {
    let src_asn_num = egress_geo.asn.as_deref().and_then(extract_asn_number)?;
    let src_asn = format!("AS{src_asn_num}");
    let src_name = asn_friendly_name(&src_asn_num)
        .map(str::to_string)
        .or_else(|| egress_geo.isp.clone())
        .unwrap_or_else(|| src_asn.clone());
    let src_city_label = match (&egress_geo.city, &egress_geo.country) {
        (Some(c), Some(cc)) => format!("{c} ({cc})"),
        (None, Some(cc)) => cc.clone(),
        (Some(c), None) => c.clone(),
        _ => "当前落地".to_string(),
    };
    let source_label = format!("{src_city_label} ({src_asn})");

    // Determine target origin ASN (prefer live Looking Glass origin, fallback to GeoIP ASN or well-known service ASN)
    let origin_from_lg = lg_paths.first().and_then(|(_, p)| p.last()).cloned();
    let dst_asn_num = origin_from_lg
        .or_else(|| target_asn_hint.and_then(extract_asn_number))
        .or_else(|| known_target_asn(&svc.id, &svc.host).map(str::to_string))?;
    let dst_asn = format!("AS{dst_asn_num}");
    let dst_name = asn_friendly_name(&dst_asn_num)
        .map(str::to_string)
        .unwrap_or_else(|| svc.name.clone());

    let nbr_set: HashSet<&str> = egress_nbrs.iter().map(|(a, _)| a.as_str()).collect();
    let uses_cf_edge = svc
        .cdn_pop
        .as_deref()
        .is_some_and(|p| p.to_ascii_uppercase().starts_with("CF-"))
        || lg_paths
            .iter()
            .take(12)
            .any(|(_, p)| p.iter().any(|a| a == "13335"));

    let mut hops = vec![BgpHopNode {
        asn: src_asn.clone(),
        name: src_name,
        role: "当前落地".to_string(),
        city: Some(src_city_label),
    }];

    // Strategy 1: Exact hit in RIPEstat Looking Glass containing egress ASN
    if let Some((rrc_loc, path)) = lg_paths
        .iter()
        .find(|(_, p)| p.iter().any(|a| a == &src_asn_num))
        && let Some(pos) = path.iter().position(|a| a == &src_asn_num)
    {
        for asn_n in path.iter().skip(pos + 1).take(4) {
            let is_last = asn_n == path.last().unwrap_or(asn_n);
            let role = if is_last {
                "目标源站"
            } else if asn_n == "13335" {
                "边缘 CDN"
            } else {
                "国际骨干 (公开表)"
            };
            hops.push(BgpHopNode {
                asn: format!("AS{asn_n}"),
                name: asn_friendly_name(asn_n)
                    .unwrap_or("国际转接网络")
                    .to_string(),
                role: role.to_string(),
                city: if is_last { svc.edge_city.clone() } else { None },
            });
        }
        return Some(BgpRouteHint {
            source_asn: src_asn,
            source_label,
            target_asn: dst_asn,
            match_type: "公开 BGP 路由表精确命中".to_string(),
            rrc_location: if rrc_loc.is_empty() {
                "RIPEstat Looking Glass".to_string()
            } else {
                format!("RIPEstat · {rrc_loc}")
            },
            disclaimer: BGP_DISCLAIMER.to_string(),
            hops,
        });
    }

    // Strategy 2: Direct public peering between egress ASN and target (or Cloudflare edge)
    if src_asn_num == dst_asn_num {
        return None;
    }
    if nbr_set.contains(dst_asn_num.as_str()) {
        hops.push(BgpHopNode {
            asn: dst_asn.clone(),
            name: dst_name,
            role: "目标源站 (公开直连对等)".to_string(),
            city: svc.edge_city.clone().or_else(|| svc.cdn_pop.clone()),
        });
        return Some(BgpRouteHint {
            source_asn: src_asn.clone(),
            source_label,
            target_asn: dst_asn,
            match_type: "公开直连对等 (Peering)".to_string(),
            rrc_location: format!("RIPEstat · {src_asn} 公开邻接表"),
            disclaimer: BGP_DISCLAIMER.to_string(),
            hops,
        });
    }
    if uses_cf_edge && nbr_set.contains("13335") {
        hops.push(BgpHopNode {
            asn: "AS13335".to_string(),
            name: "Cloudflare".to_string(),
            role: "边缘 CDN (公开直连)".to_string(),
            city: svc.cdn_pop.clone(),
        });
        if dst_asn_num != "13335" {
            hops.push(BgpHopNode {
                asn: dst_asn.clone(),
                name: dst_name,
                role: "目标源站".to_string(),
                city: svc.edge_city.clone(),
            });
        }
        return Some(BgpRouteHint {
            source_asn: src_asn.clone(),
            source_label,
            target_asn: dst_asn,
            match_type: "公开直连对等 (Peering)".to_string(),
            rrc_location: format!("RIPEstat · {src_asn} 邻接表 (直连 AS13335)"),
            disclaimer: BGP_DISCLAIMER.to_string(),
            hops,
        });
    }

    // Strategy 3: Intersect egress ASN's known Tier-1 transit upstreams with regional Looking Glass paths
    const TIER1_UPSTREAMS: [&str; 8] = [
        "2914", "3356", "1299", "174", "6939", "3491", "6453", "3257",
    ];
    let regional_lg: Vec<&(String, Vec<String>)> = lg_paths
        .iter()
        .filter(|(loc, _)| rrc_matches_egress_region(loc, egress_geo.country.as_deref()))
        .collect();
    let shared_transit = TIER1_UPSTREAMS.iter().copied().find(|&t1| {
        nbr_set.contains(t1) && regional_lg.iter().any(|(_, p)| p.iter().any(|a| a == t1))
    });
    let fallback_transit = shared_transit.or_else(|| {
        TIER1_UPSTREAMS
            .iter()
            .copied()
            .find(|&t1| nbr_set.contains(t1))
    });

    if let Some(t1) = fallback_transit {
        hops.push(BgpHopNode {
            asn: format!("AS{t1}"),
            name: asn_friendly_name(t1)
                .unwrap_or("国际 Tier-1 骨干")
                .to_string(),
            role: "国际骨干转接 (估算)".to_string(),
            city: Some("跨国/跨洋骨干".to_string()),
        });
    }
    if uses_cf_edge && dst_asn_num != "13335" {
        hops.push(BgpHopNode {
            asn: "AS13335".to_string(),
            name: "Cloudflare".to_string(),
            role: "边缘 CDN".to_string(),
            city: svc.cdn_pop.clone(),
        });
    }
    hops.push(BgpHopNode {
        asn: dst_asn.clone(),
        name: dst_name,
        role: "目标源站".to_string(),
        city: svc.edge_city.clone().or_else(|| svc.cdn_pop.clone()),
    });

    let (match_type, rrc_location) = if shared_transit.is_some() {
        let rrc_loc = regional_lg
            .first()
            .map(|(l, _)| l.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("区域 RRC");
        (
            "公开 BGP 骨干推演".to_string(),
            format!("RIPEstat · {src_asn} 邻接表 + {rrc_loc}"),
        )
    } else if !egress_nbrs.is_empty() {
        (
            "公开上游骨干推演".to_string(),
            format!("RIPEstat · {src_asn} 公开邻接表"),
        )
    } else {
        (
            "公开互联参考（路由表暂不可达）".to_string(),
            "本地 ASN 基础映射".to_string(),
        )
    };

    Some(BgpRouteHint {
        source_asn: src_asn,
        source_label,
        target_asn: dst_asn,
        match_type,
        rrc_location,
        disclaimer: BGP_DISCLAIMER.to_string(),
        hops,
    })
}

fn extract_proxy_port(proxy_url: Option<&str>) -> Option<u16> {
    let raw = proxy_url?;
    let trimmed = raw
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_start_matches("socks5://")
        .trim_start_matches("socks5h://");
    let host_port = trimmed.split('/').next()?;
    let (_, port_str) = host_port.rsplit_once(':')?;
    port_str.parse::<u16>().ok()
}

fn is_public_routable_v4(ip_str: &str) -> bool {
    let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
        return false;
    };
    let (is_priv, is_fake, _) = classify_hop_ip(ip_str);
    !is_priv && !is_fake && !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified()
}

/// Parse macOS `netstat -anv -p tcp` output to discover the active proxy client's primary
/// outbound relay/entry server IPv4 (100% unprivileged, zero sudo, zero config file parsing).
#[allow(dead_code)]
pub(crate) fn parse_macos_netstat_proxy_entry(
    netstat_tcp: &str,
    proxy_port: Option<u16>,
) -> Option<String> {
    let mut watch_ports: HashSet<u16> = [
        7890, 7891, 7897, 7898, 6152, 6153, 1080, 1087, 2080, 10808, 10809,
    ]
    .into_iter()
    .collect();
    if let Some(p) = proxy_port {
        watch_ports.insert(p);
    }

    // Pass 1: find PIDs owning proxy LISTEN sockets
    let mut proxy_pids: HashSet<&str> = HashSet::new();
    for line in netstat_tcp.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 11
            && matches!(cols[0], "tcp4" | "tcp46" | "tcp6")
            && cols[5] == "LISTEN"
            && let Some(port_s) = cols[3].rsplit('.').next()
            && let Ok(port) = port_s.parse::<u16>()
            && watch_ports.contains(&port)
        {
            proxy_pids.insert(cols[10]);
        }
    }
    if proxy_pids.is_empty() {
        return None;
    }

    // Pass 2: rank ESTABLISHED public remote IPv4s owned by the proxy core by traffic + tunnel port weight
    let mut scores: HashMap<String, u64> = HashMap::new();
    for line in netstat_tcp.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 11
            && cols[0] == "tcp4"
            && cols[5] == "ESTABLISHED"
            && proxy_pids.contains(cols[10])
        {
            let parts: Vec<&str> = cols[4].split('.').collect();
            if parts.len() != 5 {
                continue;
            }
            let ip_s = format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3]);
            let port = parts[4].parse::<u16>().unwrap_or(0);
            if port == 53 || port == 80 || !is_public_routable_v4(&ip_s) {
                continue;
            }
            let rx = cols[6].parse::<u64>().unwrap_or(0);
            let tx = cols[7].parse::<u64>().unwrap_or(0);
            let base = rx.saturating_add(tx).saturating_add(4096);
            // Non-443 custom relay ports are very likely the encrypted proxy tunnel endpoint
            let weighted = if port != 443 {
                base.saturating_mul(3)
            } else {
                base
            };
            *scores.entry(ip_s).or_insert(0) += weighted;
        }
    }

    scores
        .into_iter()
        .max_by_key(|(_, score)| *score)
        .map(|(ip, _)| ip)
}

/// Parse Windows `netstat -ano` + `tasklist /FO CSV /NH` to discover active proxy entry server IPv4.
#[allow(dead_code)]
pub(crate) fn parse_windows_netstat_proxy_entry(
    netstat_raw: &str,
    tasklist_raw: &str,
    proxy_port: Option<u16>,
) -> Option<String> {
    let mut proxy_pids: HashSet<String> = HashSet::new();
    for line in tasklist_raw.lines() {
        let fields: Vec<&str> = line
            .split(',')
            .map(|f| f.trim().trim_matches('"'))
            .collect();
        if fields.len() >= 2 {
            let name_lower = fields[0].to_ascii_lowercase();
            if name_lower.contains("mihomo")
                || name_lower.contains("clash")
                || name_lower.contains("sing-box")
                || name_lower.contains("xray")
                || name_lower.contains("v2ray")
                || name_lower.contains("flclash")
            {
                proxy_pids.insert(fields[1].to_string());
            }
        }
    }

    let mut watch_ports: HashSet<u16> =
        [7890, 7897, 7898, 1080, 10808, 10809].into_iter().collect();
    if let Some(p) = proxy_port {
        watch_ports.insert(p);
    }
    for line in netstat_raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5
            && cols[0].eq_ignore_ascii_case("TCP")
            && cols[3].eq_ignore_ascii_case("LISTENING")
            && let Some((_, port_s)) = cols[1].rsplit_once(':')
            && let Ok(port) = port_s.parse::<u16>()
            && watch_ports.contains(&port)
        {
            proxy_pids.insert(cols[4].to_string());
        }
    }
    if proxy_pids.is_empty() {
        return None;
    }

    let mut scores: HashMap<String, u64> = HashMap::new();
    for line in netstat_raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5
            && cols[0].eq_ignore_ascii_case("TCP")
            && cols[3].eq_ignore_ascii_case("ESTABLISHED")
            && proxy_pids.contains(cols[4])
            && let Some((ip_s, port_s)) = cols[2].rsplit_once(':')
        {
            let port = port_s.parse::<u16>().unwrap_or(0);
            if port == 53 || port == 80 || !is_public_routable_v4(ip_s) {
                continue;
            }
            let weight = if port != 443 { 3u64 } else { 1u64 };
            *scores.entry(ip_s.to_string()).or_insert(0) += weight;
        }
    }

    scores
        .into_iter()
        .max_by_key(|(_, score)| *score)
        .map(|(ip, _)| ip)
}

fn detect_proxy_entry_ip(proxy_url: Option<&str>) -> Option<String> {
    let port = extract_proxy_port(proxy_url);

    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/usr/sbin/netstat")
            .args(["-anv", "-p", "tcp"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        parse_macos_netstat_proxy_entry(&text, port)
    }

    #[cfg(target_os = "windows")]
    {
        let ns = Command::new("netstat")
            .args(["-ano"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        let tl = Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        parse_windows_netstat_proxy_entry(
            &String::from_utf8_lossy(&ns.stdout),
            &String::from_utf8_lossy(&tl.stdout),
            port,
        )
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = port;
        None
    }
}

fn is_colocated(la1: f64, lo1: f64, la2: f64, lo2: f64) -> bool {
    (la1 - la2).abs() < 3.5 && (lo1 - lo2).abs() < 3.5
}

/// Default origin cluster coordinates for well-known services when Anycast CDN POP
/// terminates in the exact same city as the user's proxy egress (preventing zero-length arcs).
fn known_origin_cluster(id: &str, host: &str) -> (&'static str, &'static str, f64, f64) {
    let h = host.to_ascii_lowercase();
    if id == "antigravity" || h.contains("google") || h.contains("antigravity") {
        ("美西 · 圣何塞 Google", "US", 37.39, -122.08)
    } else if id == "claude" || h.contains("anthropic") || h.contains("claude") {
        ("美西 · 旧金山 Anthropic", "US", 37.77, -122.42)
    } else if id == "codex" || h.contains("openai") || h.contains("chatgpt") {
        ("美中 · 达拉斯 OpenAI", "US", 32.78, -96.80)
    } else if h.contains("github") {
        ("美东 · 阿什本 GitHub", "US", 39.04, -77.49)
    } else if h.contains("cursor") {
        ("美西 · 西雅图 Cursor", "US", 47.61, -122.33)
    } else if h.contains("cloudflare") {
        ("美西 · 洛杉矶 Cloudflare", "US", 34.05, -118.24)
    } else {
        ("美西 · 圣何塞源站", "US", 37.34, -121.89)
    }
}

#[allow(clippy::too_many_arguments)]
fn probe_single_target(
    target: &RouteTarget,
    proxy_url: Option<&str>,
    tun_iface: Option<&str>,
    phys_iface: Option<&str>,
    google_gl: Option<&str>,
    egress_geo: &GeoPoint,
) -> (ServiceRouteSummary, Option<String>) {
    let host = target.host.as_str();
    let url = target.url.as_str();
    let is_antigravity = target.id == "antigravity";

    let sys_resolved = resolve_first_ipv4(host);
    let is_fake_ip = sys_resolved
        .as_deref()
        .is_some_and(|ip| classify_hop_ip(ip).1);

    // If system DNS returned Clash Fake-IP (198.18.x.x), also look up the real public IPv4 via UDP DNS
    // so we can run a real multi-hop physical MTR trace and enrich the actual target IP GeoIP!
    let real_ip = if is_fake_ip {
        resolve_real_ipv4_via_udp(host, "223.5.5.5")
            .or_else(|| resolve_real_ipv4_via_udp(host, "8.8.8.8"))
    } else {
        sys_resolved.clone()
    };

    let via_mode = if is_fake_ip {
        if let Some(tun) = tun_iface {
            format!("TUN Fake-IP ({tun})")
        } else {
            "TUN Fake-IP 接管".to_string()
        }
    } else if let Some(tun) = tun_iface {
        format!("TUN 接管 ({tun})")
    } else if let Some(p) = proxy_url {
        let short = p
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        format!("系统代理 ({short})")
    } else {
        "本地直连".to_string()
    };

    // Measure HTTP/TLS round-trip through effective proxy/TUN
    let agent = build_agent(proxy_url, 6);
    let start = Instant::now();
    let res = agent
        .get(url)
        .set("User-Agent", "NetworkDoctor-RouteProbe/0.3")
        .call();
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    let (ok, status_code, total_ms, cdn_pop, loc_blocked, cf_blocked, err_note) = match res {
        Ok(resp) => {
            let status = resp.status();
            let pop = extract_cdn_pop(&resp);
            let sorry = is_google_sorry_location(resp.get_url());
            let body = if is_antigravity && status == 400 {
                read_body_prefix(resp, 4 * 1024)
            } else {
                String::new()
            };
            let loc_err = is_location_not_supported_error(status, &body);
            (
                status < 500 && !sorry && !loc_err,
                Some(status),
                Some(elapsed_ms),
                pop,
                loc_err,
                sorry,
                None,
            )
        }
        Err(ureq::Error::Status(code, resp)) => {
            let pop = extract_cdn_pop(&resp);
            let is_cf = resp.header("cf-ray").is_some();
            let sorry = is_google_sorry_location(resp.get_url())
                || resp
                    .header("location")
                    .is_some_and(is_google_sorry_location);
            let body = if matches!(code, 400 | 403) && is_antigravity {
                read_body_prefix(resp, 4 * 1024)
            } else {
                String::new()
            };
            let loc_err = is_location_not_supported_error(code, &body);
            let cf_403 = code == 403 && is_cf && !host.starts_with("api.");
            let reachable =
                !sorry && !loc_err && !cf_403 && matches!(code, 400 | 401 | 403 | 404 | 405);
            (
                reachable,
                Some(code),
                Some(elapsed_ms),
                pop,
                loc_err,
                sorry || cf_403,
                None,
            )
        }
        Err(ureq::Error::Transport(t)) => (
            false,
            None,
            None,
            None,
            false,
            false,
            Some(short_transport_error(&t.to_string())),
        ),
    };

    // Optional direct timing comparison if HTTP proxy is configured (without TUN)
    let direct_ms = if proxy_url.is_some() && tun_iface.is_none() && !is_fake_ip {
        let direct_agent = build_agent(None, 4);
        let t0 = Instant::now();
        match direct_agent.get(url).call() {
            Ok(_) | Err(ureq::Error::Status(_, _)) => Some(t0.elapsed().as_secs_f64() * 1000.0),
            Err(_) => None,
        }
    } else {
        None
    };

    // Run MTR-grade multi-probe hop trace for this target!
    // If Fake-IP is active and we resolved a real IP, trace the real IP over `phys_iface` (bypassing `utun`)
    // so the user sees actual 10–24 hop ISP + backbone routing instead of a single Fake-IP stub!
    let trace_target = real_ip.as_deref().unwrap_or(host);
    let bypass = if tun_iface.is_some() || is_fake_ip {
        phys_iface
    } else {
        None
    };
    let (hops, trace_engine) = if is_fake_ip && real_ip.is_none() {
        (
            vec![RouteHop {
                hop: 1,
                ip: sys_resolved.clone(),
                rtt_ms: Some(0.5),
                loss_pct: Some(0.0),
                sent: 4,
                last_ms: Some(0.5),
                best_ms: Some(0.5),
                worst_ms: Some(0.5),
                stdev_ms: Some(0.0),
                city: Some("本机虚拟网卡".to_string()),
                country: None,
                lat: None,
                lon: None,
                asn: Some(
                    tun_iface
                        .map(|t| format!("Clash/Mihomo TUN ({t})"))
                        .unwrap_or_else(|| "TUN Fake-IP 引擎".to_string()),
                ),
                carrier_tag: Some("TUN Fake-IP".to_string()),
                is_private: false,
                is_fake_ip: true,
            }],
            "TUN Fake-IP 拦截".to_string(),
        )
    } else {
        run_mtr_or_trace(trace_target, bypass)
    };

    // Compute map destination coordinates:
    // 1. Prefer CDN POP IATA if it is geographically distinct from the egress hub (real cross-region hop)
    // 2. If Anycast CDN POP terminates in the exact same city as the egress hub (e.g. TW egress + CF-TPE),
    //    show the real origin cluster so the global map illustrates the complete trans-Pacific backhaul!
    let pop_geo = cdn_pop
        .as_deref()
        .and_then(extract_iata_from_pop)
        .and_then(|iata| iata_pop_geo(&iata));

    let (edge_city, edge_country, edge_lat, edge_lon) = match pop_geo {
        Some((city, cc, la, lo)) => {
            let same_as_egress = egress_geo
                .lat
                .zip(egress_geo.lon)
                .is_some_and(|(ela, elo)| is_colocated(la, lo, ela, elo));
            if same_as_egress {
                let (orig_city, orig_cc, ola, olo) = known_origin_cluster(&target.id, host);
                (
                    Some(format!("{orig_city} (经 {city} 边缘)")),
                    Some(orig_cc.to_string()),
                    Some(ola),
                    Some(olo),
                )
            } else {
                (
                    Some(city.to_string()),
                    Some(cc.to_string()),
                    Some(la),
                    Some(lo),
                )
            }
        }
        None => {
            let (orig_city, orig_cc, ola, olo) = known_origin_cluster(&target.id, host);
            (
                Some(orig_city.to_string()),
                Some(orig_cc.to_string()),
                Some(ola),
                Some(olo),
            )
        }
    };

    let restricted_egress = (is_antigravity || target.id == "claude" || target.id == "codex")
        && egress_geo
            .country
            .as_deref()
            .is_some_and(is_antigravity_restricted_country);

    let (severity, verdict) = if loc_blocked {
        (
            Severity::Critical,
            format!(
                "FAILED_PRECONDITION (400) · Google 视角 {} 不支持",
                google_gl
                    .or(egress_geo.country.as_deref())
                    .map(country_label_zh)
                    .unwrap_or_else(|| "受限区".to_string())
            ),
        )
    } else if cf_blocked {
        (
            Severity::Critical,
            "命中风控拦截 (Cloudflare 403 / Google /sorry)".to_string(),
        )
    } else if !ok {
        (
            Severity::Critical,
            format!(
                "不可达 · {}",
                err_note.unwrap_or_else(|| "探测超时".to_string())
            ),
        )
    } else if restricted_egress {
        (
            Severity::Warning,
            format!(
                "连通但出口地区受限 ({})",
                egress_geo
                    .country
                    .as_deref()
                    .map(country_label_zh)
                    .unwrap_or_default()
            ),
        )
    } else if let Some(ms) = total_ms
        && ms >= 900.0
    {
        (Severity::Warning, format!("可达但延迟偏高 ({ms:.0} ms)"))
    } else {
        (
            Severity::Good,
            format!(
                "线路畅通 · {}",
                cdn_pop.as_deref().unwrap_or("边缘直连可达")
            ),
        )
    };

    let display_ip = match (&sys_resolved, &real_ip) {
        (Some(fake), Some(real)) if is_fake_ip && fake != real => Some(format!("{fake} → {real}")),
        (Some(ip), _) => Some(ip.clone()),
        (None, Some(real)) => Some(real.clone()),
        (None, None) => None,
    };

    // If physical direct hop trace reached the real target IP (or final hop), capture direct RTT for smart optimization tips
    let direct_ms = direct_ms.or_else(|| {
        let target_ip = real_ip.as_deref()?;
        hops.iter()
            .rev()
            .find(|h| h.ip.as_deref() == Some(target_ip))
            .and_then(|h| h.best_ms.or(h.rtt_ms))
    });

    (
        ServiceRouteSummary {
            id: target.id.clone(),
            builtin: target.builtin,
            name: target.name.clone(),
            host: target.host.clone(),
            resolved_ip: display_ip,
            is_fake_ip,
            via_mode,
            ok,
            status_code,
            total_ms,
            direct_ms,
            cdn_pop,
            edge_city,
            edge_country,
            edge_lat,
            edge_lon,
            google_gl: if is_antigravity {
                google_gl.map(str::to_string)
            } else {
                None
            },
            verdict,
            severity,
            trace_engine,
            hops,
            bgp_as_path: None,
        },
        real_ip,
    )
}

/// Collect end-to-end route topology across built-in AI services and user-added custom domains.
pub fn collect_route_topology(
    proxy: &ProxyAudit,
    gateway_ip: Option<&str>,
    phys_iface: Option<&str>,
    targets: &[RouteTarget],
) -> RouteTopologyReport {
    let proxy_url = active_proxy_url(proxy);
    let tun_iface = proxy.tun_interfaces.first().map(String::as_str);

    // Detect active proxy entry/relay server IP locally (100% unprivileged, zero sudo)
    let proxy_entry_ip = if tun_iface.is_some() || proxy_url.is_some() {
        detect_proxy_entry_ip(proxy_url.as_deref())
    } else {
        None
    };

    // Phase 1: Parallel egress GeoIP, domestic local direct GeoIP, Google GL, and physical hop trace
    let (egress_geo, domestic_geo, direct_geo, google_gl, (mut underlay_hops, trace_engine)) =
        std::thread::scope(|s| {
            let p_ref = proxy_url.as_deref();
            let entry_ref = proxy_entry_ip.as_deref();
            let h_egress = s.spawn(move || fetch_geo_point(p_ref));
            let h_domestic = s.spawn(fetch_domestic_local_geo);
            let h_direct = s.spawn(move || {
                if p_ref.is_some() {
                    fetch_geo_point(None)
                } else {
                    GeoPoint::default()
                }
            });
            let h_gl = s.spawn(move || probe_google_geo_location(p_ref).0);
            let bypass = if tun_iface.is_some() {
                phys_iface
            } else {
                None
            };
            let trace_dest = entry_ref.unwrap_or("1.1.1.1");
            let h_trace = s.spawn(move || run_mtr_or_trace(trace_dest, bypass));

            (
                h_egress.join().unwrap_or_default(),
                h_domestic.join().ok().flatten(),
                h_direct.join().unwrap_or_default(),
                h_gl.join().ok().flatten(),
                h_trace
                    .join()
                    .unwrap_or_else(|_| (Vec::new(), "物理网卡直连".to_string())),
            )
        });

    // Derive real local_geo: prefer domestic direct GeoIP (accurate even under Clash TUN!),
    // then direct overseas GeoIP if distinct from proxy egress, then graceful fallback.
    let local_geo = if let Some(dom) = domestic_geo {
        dom
    } else if direct_geo.ip.is_some() && direct_geo.ip != egress_geo.ip {
        direct_geo
    } else if egress_geo.country.as_deref() == Some("CN") {
        egress_geo.clone()
    } else {
        GeoPoint {
            ip: direct_geo.ip,
            country: Some("CN".to_string()),
            city: Some("本地网络".to_string()),
            isp: Some(if tun_iface.is_some() {
                "TUN 全局接管".to_string()
            } else {
                "本地宽带".to_string()
            }),
            asn: None,
            lat: Some(31.23),
            lon: Some(121.47),
        }
    };
    let local_latlon = (
        local_geo.lat.unwrap_or(31.23),
        local_geo.lon.unwrap_or(121.47),
    );

    // Phase 2: Probe targets in paced batches of 2 so concurrent ICMP probes do not trigger firewall CoPP
    let mut target_results: Vec<(ServiceRouteSummary, Option<String>)> =
        Vec::with_capacity(targets.len());
    for chunk in targets.chunks(2) {
        let batch: Vec<(ServiceRouteSummary, Option<String>)> = std::thread::scope(|s| {
            let p_ref = proxy_url.as_deref();
            let gl_ref = google_gl.as_deref();
            let eg_ref = &egress_geo;
            let handles: Vec<_> = chunk
                .iter()
                .map(|t| {
                    s.spawn(move || {
                        probe_single_target(t, p_ref, tun_iface, phys_iface, gl_ref, eg_ref)
                    })
                })
                .collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        target_results.extend(batch);
    }

    let mut services: Vec<ServiceRouteSummary> = Vec::with_capacity(target_results.len());
    let mut service_real_ips: Vec<Option<String>> = Vec::with_capacity(target_results.len());
    for (svc, rip) in target_results {
        services.push(svc);
        service_real_ips.push(rip);
    }

    // Phase 3: Batch-enrich proxy entry IP + all public hop IPs (skipping hop #1 and gateway subnet) + real target IPs
    let mut hop_ips = Vec::new();
    if let Some(ref eip) = proxy_entry_ip {
        hop_ips.push(eip.clone());
    }
    let skip_lan_hop = |h: &RouteHop| -> bool {
        h.hop == 1
            || gateway_ip.is_some_and(|gw| {
                h.ip.as_deref()
                    .is_some_and(|ip| ip == gw || is_same_slash16(ip, gw))
            })
    };
    for h in &underlay_hops {
        if !skip_lan_hop(h)
            && let Some(ref ip) = h.ip
        {
            hop_ips.push(ip.clone());
        }
    }
    for (svc, rip) in services.iter().zip(service_real_ips.iter()) {
        if let Some(ip) = rip {
            hop_ips.push(ip.clone());
        }
        for h in &svc.hops {
            if !skip_lan_hop(h)
                && let Some(ref ip) = h.ip
            {
                hop_ips.push(ip.clone());
            }
        }
    }
    let geo_map = batch_enrich_geo(&hop_ips, proxy_url.as_deref());
    enrich_hops(&mut underlay_hops, &geo_map, gateway_ip, local_latlon);
    for (svc, rip) in services.iter_mut().zip(service_real_ips.iter()) {
        enrich_hops(&mut svc.hops, &geo_map, gateway_ip, local_latlon);
        // For custom targets without an IATA POP, refine destination coords from real IP GeoIP (if not colocated with egress)
        if !svc.builtin
            && svc
                .cdn_pop
                .as_deref()
                .and_then(extract_iata_from_pop)
                .is_none()
            && let Some(ip) = rip
            && let Some(g) = geo_map.get(ip)
            && let (Some(la), Some(lo)) = (g.lat, g.lon)
        {
            let same_as_egress = egress_geo
                .lat
                .zip(egress_geo.lon)
                .is_some_and(|(ela, elo)| is_colocated(la, lo, ela, elo));
            if !same_as_egress {
                if let Some(ref c) = g.city {
                    svc.edge_city = Some(c.clone());
                }
                if let Some(ref cc) = g.country {
                    svc.edge_country = Some(cc.clone());
                }
                svc.edge_lat = Some(la);
                svc.edge_lon = Some(lo);
            }
        }
    }

    // Phase 4: Dynamic public BGP AS-Path inference from the user's current egress ASN (any country: TW/KR/US/JP/EU...)
    if let Some(egress_asn_num) = egress_geo.asn.as_deref().and_then(extract_asn_number) {
        let p_ref = proxy_url.as_deref();
        let (egress_nbrs, lg_per_svc): (Vec<(String, String)>, Vec<Vec<BgpLgPath>>) =
            std::thread::scope(|s| {
                let asn_ref = egress_asn_num.as_str();
                let h_nbrs = s.spawn(move || fetch_ripestat_neighbours(asn_ref, p_ref));
                let lg_handles: Vec<_> = service_real_ips
                    .iter()
                    .map(|rip| {
                        let ip_opt = rip.clone();
                        s.spawn(move || {
                            ip_opt
                                .as_deref()
                                .map(|ip| fetch_ripestat_looking_glass(ip, p_ref))
                                .unwrap_or_default()
                        })
                    })
                    .collect();
                let nbrs = h_nbrs.join().unwrap_or_default();
                let lgs = lg_handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or_default())
                    .collect();
                (nbrs, lgs)
            });

        for ((svc, rip), lg_paths) in services
            .iter_mut()
            .zip(service_real_ips.iter())
            .zip(lg_per_svc.iter())
        {
            let target_asn_hint = rip
                .as_deref()
                .and_then(|ip| geo_map.get(ip))
                .and_then(|g| g.asn.as_deref());
            svc.bgp_as_path =
                infer_bgp_route_hint(&egress_geo, svc, &egress_nbrs, lg_paths, target_asn_hint);
        }
    }

    let proxy_mode = if let Some(tun) = tun_iface {
        format!("TUN 接管 ({tun})")
    } else if let Some(ref p) = proxy_url {
        format!(
            "系统代理 ({})",
            p.trim_start_matches("http://")
                .trim_start_matches("https://")
        )
    } else {
        "本地直连".to_string()
    };

    let mut all_hops_for_tag = underlay_hops.clone();
    for svc in &services {
        all_hops_for_tag.extend(svc.hops.iter().cloned());
    }
    let backbone_tag =
        summarize_backbone_tag(&all_hops_for_tag, tun_iface.is_some(), proxy_url.is_some());

    // Build proxy_entry_geo & transit_mode (distinguishing domestic/transit relay vs direct overseas node)
    let proxy_entry_geo = proxy_entry_ip.as_ref().map(|eip| {
        if let Some(g) = geo_map.get(eip) {
            g.clone()
        } else {
            GeoPoint {
                ip: Some(eip.clone()),
                ..GeoPoint::default()
            }
        }
    });

    let proxy_entry_rtt_ms = proxy_entry_ip.as_deref().and_then(|eip| {
        underlay_hops
            .iter()
            .rev()
            .find(|h| h.ip.as_deref() == Some(eip))
            .and_then(|h| h.rtt_ms)
            .or_else(|| {
                underlay_hops
                    .iter()
                    .rev()
                    .find_map(|h| if h.ip.is_some() { h.rtt_ms } else { None })
            })
    });

    let transit_mode = match (&proxy_entry_geo, &egress_geo.ip) {
        (Some(entry), Some(eg_ip)) if entry.ip.as_deref() != Some(eg_ip.as_str()) => {
            let e_city = entry
                .city
                .as_deref()
                .or(entry.country.as_deref())
                .unwrap_or("中转入口");
            let g_city = egress_geo
                .city
                .as_deref()
                .or(egress_geo.country.as_deref())
                .unwrap_or("海外落地");
            format!("中转专线 ({e_city} → {g_city})")
        }
        (Some(_), _) => {
            let g_city = egress_geo
                .city
                .as_deref()
                .or(egress_geo.country.as_deref())
                .unwrap_or("海外节点");
            format!("直连海外节点 ({g_city})")
        }
        (None, _) if tun_iface.is_some() || proxy_url.is_some() => "代理隧道模式".to_string(),
        (None, _) => "公网直连".to_string(),
    };

    RouteTopologyReport {
        running: false,
        last_run: Some(Local::now()),
        local_geo,
        proxy_entry_geo,
        proxy_entry_rtt_ms,
        transit_mode,
        egress_geo,
        proxy_mode,
        backbone_tag,
        trace_engine,
        underlay_hops,
        services,
    }
}
