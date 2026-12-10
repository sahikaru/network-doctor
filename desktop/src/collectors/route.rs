//! End-to-end route topology collector for AI services (Antigravity, Claude, Codex).
//!
//! Combines real DNS resolution (detecting Clash/Mihomo Fake-IP `198.18.0.0/15`),
//! OS native hop-by-hop traceroute, Chinese ISP backbone fingerprinting (CN2 GIA /
//! 9929 / 163 / 169 / CMI), GeoIP enrichment, and CDN POP IATA coordinate mapping.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::process::Command;
use std::time::Instant;

use chrono::Local;

use crate::collectors::probe::{
    active_proxy_url, build_agent, country_label_zh, extract_cdn_pop,
    is_antigravity_restricted_country, is_google_sorry_location, is_location_not_supported_error,
    probe_google_geo_location, read_body_prefix, short_transport_error,
};
use crate::model::{
    GeoPoint, ProxyAudit, RouteHop, RouteServiceId, RouteTopologyReport, ServiceRouteSummary,
    Severity,
};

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

/// Parse macOS `traceroute -n` and Windows `tracert -d` output into structured hops.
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

        // Parse first RTT value in milliseconds (supports `12.3 ms`, `<1 ms`, `12ms`)
        let mut rtt_ms: Option<f64> = None;
        let mut i = 0usize;
        while i < rest.len() {
            let tok = rest[i];
            if tok == "<1"
                && rest
                    .get(i + 1)
                    .is_some_and(|n| n.eq_ignore_ascii_case("ms"))
            {
                rtt_ms = Some(0.5);
                break;
            }
            if let Some(num) = tok.strip_suffix("ms")
                && let Some(v) = parse_positive_ms(num)
            {
                rtt_ms = Some(v);
                break;
            } else if rest
                .get(i + 1)
                .is_some_and(|n| n.eq_ignore_ascii_case("ms"))
                && let Some(v) = parse_positive_ms(tok)
            {
                rtt_ms = Some(v);
                break;
            }
            i += 1;
        }

        let (is_private, is_fake_ip, carrier_tag) = found_ip
            .as_deref()
            .map(classify_hop_ip)
            .unwrap_or((false, false, None));

        hops.push(RouteHop {
            hop: hop_num,
            ip: found_ip,
            rtt_ms,
            city: None,
            country: None,
            asn: None,
            carrier_tag: carrier_tag.map(str::to_string),
            is_private,
            is_fake_ip,
        });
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

fn run_traceroute(target: &str) -> Vec<RouteHop> {
    #[cfg(target_os = "macos")]
    let output = Command::new("/usr/sbin/traceroute")
        .args(["-n", "-q", "1", "-w", "1", "-m", "14", target])
        .output();

    #[cfg(target_os = "windows")]
    let output = Command::new("tracert")
        .args(["-d", "-h", "14", "-w", "600", target])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let output = Command::new("traceroute")
        .args(["-n", "-q", "1", "-w", "1", "-m", "14", target])
        .output();

    match output {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            parse_traceroute_output(&text)
        }
        Err(_) => Vec::new(),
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

/// Batch-enrich up to 32 unique public IPs in a single fast request.
fn batch_enrich_geo(ips: &[String], proxy_url: Option<&str>) -> HashMap<String, GeoPoint> {
    let mut unique = Vec::new();
    let mut seen = HashSet::new();
    for ip in ips {
        let (is_priv, is_fake, _) = classify_hop_ip(ip);
        if !is_priv && !is_fake && seen.insert(ip.clone()) {
            unique.push(ip.clone());
            if unique.len() >= 32 {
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

fn enrich_hops(hops: &mut [RouteHop], geo_map: &HashMap<String, GeoPoint>) {
    for h in hops.iter_mut() {
        if let Some(ref ip) = h.ip
            && let Some(g) = geo_map.get(ip)
        {
            h.city = g.city.clone();
            h.country = g.country.clone();
            h.asn = g.asn.clone().or_else(|| g.isp.clone());
        }
    }
}

fn probe_single_service(
    id: RouteServiceId,
    proxy_url: Option<&str>,
    tun_iface: Option<&str>,
    google_gl: Option<&str>,
    egress_geo: &GeoPoint,
) -> ServiceRouteSummary {
    let host = id.primary_host();
    let url = id.probe_url();
    let resolved_ip = resolve_first_ipv4(host);
    let is_fake_ip = resolved_ip
        .as_deref()
        .is_some_and(|ip| classify_hop_ip(ip).1);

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
        .set("User-Agent", "NetworkDoctor-RouteProbe/0.2")
        .call();
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    let (ok, status_code, total_ms, cdn_pop, loc_blocked, cf_blocked, err_note) = match res {
        Ok(resp) => {
            let status = resp.status();
            let pop = extract_cdn_pop(&resp);
            let sorry = is_google_sorry_location(resp.get_url());
            let body = if id == RouteServiceId::Antigravity && status == 400 {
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
            let body = if matches!(code, 400 | 403) && id == RouteServiceId::Antigravity {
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

    // Run hop-by-hop trace for this service (if Fake-IP, record explicit TUN capture hop instead of pointless 14-hop timeout)
    let hops = if is_fake_ip {
        vec![RouteHop {
            hop: 1,
            ip: resolved_ip.clone(),
            rtt_ms: Some(0.5),
            city: Some("本机虚拟网卡".to_string()),
            country: None,
            asn: Some(
                tun_iface
                    .map(|t| format!("Clash/Mihomo TUN ({t})"))
                    .unwrap_or_else(|| "TUN Fake-IP 引擎".to_string()),
            ),
            carrier_tag: Some("TUN Fake-IP".to_string()),
            is_private: false,
            is_fake_ip: true,
        }]
    } else {
        run_traceroute(host)
    };

    // Resolve edge POP geographic coordinates (IATA POP > egress city > service primary US West POP)
    let (edge_city, edge_country, edge_lat, edge_lon) = cdn_pop
        .as_deref()
        .and_then(extract_iata_from_pop)
        .and_then(|iata| iata_pop_geo(&iata))
        .map(|(city, cc, la, lo)| {
            (
                Some(city.to_string()),
                Some(cc.to_string()),
                Some(la),
                Some(lo),
            )
        })
        .unwrap_or_else(|| match id {
            RouteServiceId::Antigravity => {
                // Google CloudCode / Gemini API Anycast terminates near egress region or US West (Mountain View/SJC)
                if let (Some(c), Some(cc), Some(la), Some(lo)) = (
                    egress_geo.city.clone(),
                    egress_geo.country.clone(),
                    egress_geo.lat,
                    egress_geo.lon,
                ) && !is_antigravity_restricted_country(&cc)
                {
                    (
                        Some(format!("{c} Google Edge")),
                        Some(cc),
                        Some(la),
                        Some(lo),
                    )
                } else {
                    (
                        Some("圣何塞 Google Edge".to_string()),
                        Some("US".to_string()),
                        Some(37.39),
                        Some(-122.08),
                    )
                }
            }
            RouteServiceId::Claude => (
                Some("美西 Anthropic Edge".to_string()),
                Some("US".to_string()),
                Some(37.77),
                Some(-122.42),
            ),
            RouteServiceId::Codex => (
                Some("美西 OpenAI Edge".to_string()),
                Some("US".to_string()),
                Some(37.77),
                Some(-122.42),
            ),
        });

    let restricted_egress = egress_geo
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

    ServiceRouteSummary {
        id,
        name: id.label().to_string(),
        host: host.to_string(),
        resolved_ip,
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
        google_gl: if id == RouteServiceId::Antigravity {
            google_gl.map(str::to_string)
        } else {
            None
        },
        verdict,
        severity,
        hops,
    }
}

/// Collect end-to-end route topology across Antigravity, Claude, and Codex concurrently.
pub fn collect_route_topology(
    proxy: &ProxyAudit,
    _gateway_ip: Option<&str>,
) -> RouteTopologyReport {
    let proxy_url = active_proxy_url(proxy);
    let tun_iface = proxy.tun_interfaces.first().map(String::as_str);

    // Phase 1: Parallel egress GeoIP, direct GeoIP, Google GL, and physical underlay traceroute
    let (egress_geo, direct_geo, google_gl, mut underlay_hops) = std::thread::scope(|s| {
        let p_ref = proxy_url.as_deref();
        let h_egress = s.spawn(move || fetch_geo_point(p_ref));
        let h_direct = s.spawn(move || {
            if p_ref.is_some() {
                fetch_geo_point(None)
            } else {
                GeoPoint::default()
            }
        });
        let h_gl = s.spawn(move || probe_google_geo_location(p_ref).0);
        // Trace to a reliable domestic DNS (223.5.5.5) when TUN is on to reveal local ISP underlay,
        // or 1.1.1.1 when direct/HTTP-proxy to reveal international border carrier (CN2 GIA / 9929 / 163 / CMI).
        let underlay_target = if tun_iface.is_some() {
            "223.5.5.5"
        } else {
            "1.1.1.1"
        };
        let h_trace = s.spawn(move || run_traceroute(underlay_target));

        (
            h_egress.join().unwrap_or_default(),
            h_direct.join().unwrap_or_default(),
            h_gl.join().ok().flatten(),
            h_trace.join().unwrap_or_default(),
        )
    });

    // Derive local_geo (if direct_geo differs from egress, use it; otherwise default to China local origin label)
    let local_geo = if direct_geo.ip.is_some() && direct_geo.ip != egress_geo.ip {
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

    // Phase 2: Probe Antigravity, Claude, and Codex concurrently
    let mut services: Vec<ServiceRouteSummary> = std::thread::scope(|s| {
        let p_ref = proxy_url.as_deref();
        let gl_ref = google_gl.as_deref();
        let eg_ref = &egress_geo;
        let handles: Vec<_> = RouteServiceId::all()
            .into_iter()
            .map(|id| s.spawn(move || probe_single_service(id, p_ref, tun_iface, gl_ref, eg_ref)))
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    // Phase 3: Batch-enrich all discovered public hop IPs in one fast request
    let mut hop_ips = Vec::new();
    for h in &underlay_hops {
        if let Some(ref ip) = h.ip {
            hop_ips.push(ip.clone());
        }
    }
    for svc in &services {
        for h in &svc.hops {
            if let Some(ref ip) = h.ip {
                hop_ips.push(ip.clone());
            }
        }
    }
    let geo_map = batch_enrich_geo(&hop_ips, proxy_url.as_deref());
    enrich_hops(&mut underlay_hops, &geo_map);
    for svc in &mut services {
        enrich_hops(&mut svc.hops, &geo_map);
        // If service resolved to a real public IP and GeoIP gave exact coords without an IATA POP, refine edge coords
        if svc
            .cdn_pop
            .as_deref()
            .and_then(extract_iata_from_pop)
            .is_none()
            && let Some(ref ip) = svc.resolved_ip
            && let Some(g) = geo_map.get(ip)
            && let (Some(la), Some(lo)) = (g.lat, g.lon)
        {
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

    RouteTopologyReport {
        running: false,
        last_run: Some(Local::now()),
        local_geo,
        egress_geo,
        proxy_mode,
        backbone_tag,
        underlay_hops,
        services,
    }
}
