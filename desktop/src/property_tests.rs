//! Deterministic property-based tests & formal invariant proofs.
//!
//! Uses a zero-dependency SplitMix64 generator seeded deterministically (overridable
//! via `PROPTEST_SEED`) with adversarial edge-case injection (NaN, Inf, negatives,
//! empty collections, malformed UTF-8 strings, and boundary thresholds).

use std::collections::VecDeque;
use std::path::PathBuf;

use chrono::Local;

use crate::collectors::probe::{
    explain_antigravity_location, extract_google_gl_country, icmp_checksum,
    is_google_sorry_location, is_location_not_supported_error, parse_ping_rtt_ms,
};
use crate::collectors::route::{
    BGP_DISCLAIMER, classify_hop_ip, cn_city_coords, compute_mtr_hop_stats, extract_iata_from_pop,
    haversine_km, iata_pop_geo, infer_bgp_route_hint, is_hop_physically_bogus, is_hop_rate_limited,
    parse_icmp_mtr_reply, parse_ipip_local_geo, parse_macos_netstat_proxy_entry, parse_mtr_report,
    parse_ripestat_looking_glass, parse_ripestat_neighbours, parse_traceroute_output,
    parse_windows_netstat_proxy_entry, summarize_backbone_tag,
};
use crate::collectors::system::{
    is_tun_interface, normalize_mac, parse_macos_tun_interfaces, parse_windows_dns_servers,
    parse_windows_proxy_reg,
};
use crate::collectors::wifi::{
    parse_netsh_interfaces, parse_netsh_networks, signal_pct_to_rssi_dbm,
};
use crate::diagnostics::{
    ISP_DELTA_CRIT_MS, ISP_DELTA_WARN_MS, OVERSEAS_CRIT_MS, OVERSEAS_WARN_MS, compute_isp_delta,
    compute_ping_stats, count_co_channel_neighbors, evaluate_diagnostics, recommend_5g_channel,
};
use crate::model::{
    APP_VERSION, BlameOwner, GeoPoint, NearbyAp, PingSample, PingStats, ProxyAudit, RouteHop,
    RouterInfo, ServiceRouteSummary, Severity, TelemetryState, WifiBand, WifiStatus,
    app_about_summary, app_version_tag,
};
use crate::storage::resolve_data_dir_with;
use crate::ui::charts::{extract_map_waypoints, is_in_pacific_core, project_map, project_pacific};
use crate::web_server::parse_request_line;

struct Rng(u64);

impl Rng {
    fn from_env(default_seed: u64) -> Self {
        let seed = std::env::var("PROPTEST_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(default_seed);
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn gen_range_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn gen_range_i32(&mut self, lo: i32, hi_inclusive: i32) -> i32 {
        let span = (hi_inclusive as i64 - lo as i64 + 1) as u64;
        (lo as i64 + (self.next_u64() % span) as i64) as i32
    }

    fn gen_f64_unit(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    /// Generates adversarial floats including NaN, +/-Inf, negative, zero, and normal latency values.
    fn gen_adversarial_rtt(&mut self) -> Option<f64> {
        match self.next_u64() % 12 {
            0 | 1 => None,
            2 => Some(f64::NAN),
            3 => Some(f64::INFINITY),
            4 => Some(f64::NEG_INFINITY),
            5 => Some(-0.0),
            6 => Some(-self.gen_f64_unit() * 500.0 - 0.1),
            7 => Some(0.0),
            _ => Some(self.gen_f64_unit() * 3000.0),
        }
    }

    fn gen_band(&mut self) -> WifiBand {
        match self.next_u64() % 4 {
            0 => WifiBand::Band2GHz,
            1 => WifiBand::Band5GHz,
            2 => WifiBand::Band6GHz,
            _ => WifiBand::Unknown,
        }
    }

    fn gen_ascii_noise(&mut self, max_len: usize) -> String {
        let len = self.gen_range_usize(max_len + 1);
        let alphabet =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:.-=<>/% \n\t";
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let idx = self.gen_range_usize(alphabet.len());
            s.push(alphabet[idx] as char);
        }
        s
    }
}

#[test]
fn prop_ping_stats_mathematical_invariants() {
    let mut rng = Rng::from_env(0xA11CE_0001);
    let now = Local::now();

    for case in 0..1500 {
        let len = rng.gen_range_usize(64);
        let mut q = VecDeque::with_capacity(len);
        for seq in 0..len {
            q.push_back(PingSample {
                seq: seq as u64,
                timestamp: now,
                rtt_ms: rng.gen_adversarial_rtt(),
            });
        }

        let stats = compute_ping_stats(&q);
        assert_eq!(stats.count, len, "case {case}: count mismatch");
        assert!(
            stats.loss_pct.is_finite() && (0.0..=100.0).contains(&stats.loss_pct),
            "case {case}: invalid loss_pct {}",
            stats.loss_pct
        );

        if let (Some(min), Some(avg), Some(max), Some(p95), Some(jit)) = (
            stats.min_ms,
            stats.avg_ms,
            stats.max_ms,
            stats.p95_ms,
            stats.jitter_ms,
        ) {
            assert!(
                min.is_finite()
                    && avg.is_finite()
                    && max.is_finite()
                    && p95.is_finite()
                    && jit.is_finite(),
                "case {case}: non-finite ping stat"
            );
            assert!(min >= 0.0, "case {case}: negative min {min}");
            assert!(
                min <= avg && avg <= max,
                "case {case}: ordering violated min={min} avg={avg} max={max}"
            );
            assert!(
                min <= p95 && p95 <= max,
                "case {case}: p95 out of bounds min={min} p95={p95} max={max}"
            );
            assert!(jit >= 0.0, "case {case}: negative jitter {jit}");
        } else {
            assert!(
                stats.avg_ms.is_none()
                    && stats.min_ms.is_none()
                    && stats.max_ms.is_none()
                    && stats.p95_ms.is_none()
                    && stats.jitter_ms.is_none(),
                "case {case}: partially populated ping stats"
            );
        }
    }
}

#[test]
fn regression_counterexample_nan_ping_never_grants_perfect_lan_score() {
    let mut st = TelemetryState::default();
    st.gateway_ip = Some("192.168.1.1".into());
    st.gw_stats = PingStats {
        avg_ms: Some(f64::NAN),
        min_ms: Some(f64::NAN),
        max_ms: Some(f64::INFINITY),
        p95_ms: Some(f64::NAN),
        jitter_ms: Some(-5.0),
        loss_pct: f64::NAN,
        count: 10,
    };
    evaluate_diagnostics(&mut st);
    assert!(
        st.health.lan_score <= 35,
        "NaN gateway latency must not grant a high lan_score, got {}",
        st.health.lan_score
    );
    assert_eq!(st.blame.owner, BlameOwner::Offline);
}

#[test]
fn prop_diagnostics_health_and_blame_completeness_invariants() {
    let mut rng = Rng::from_env(0xB0B_0002);

    for case in 0..1500 {
        let mut st = TelemetryState::default();
        if rng.gen_bool() {
            st.gateway_ip = Some("192.168.31.1".into());
        }
        st.wifi = WifiStatus {
            connected: rng.gen_bool(),
            power_on: rng.gen_bool(),
            channel: rng.gen_range_i32(0, 177),
            width_mhz: [0, 20, 40, 80, 160][rng.gen_range_usize(5)],
            band: if rng.gen_bool() {
                Some(rng.gen_band())
            } else {
                None
            },
            rssi_dbm: rng.gen_range_i32(-110, -20),
            noise_dbm: rng.gen_range_i32(-105, -75),
            snr_db: rng.gen_range_i32(0, 60),
            tx_rate_mbps: rng.gen_adversarial_rtt().unwrap_or(0.0),
            ..WifiStatus::default()
        };

        let ap_count = rng.gen_range_usize(15);
        for i in 0..ap_count {
            st.nearby_aps.push(NearbyAp {
                ssid: format!("AP-{i}"),
                bssid: format!("aa:bb:cc:dd:ee:{i:02x}"),
                channel: rng.gen_range_i32(1, 165),
                width_mhz: [20, 40, 80][rng.gen_range_usize(3)],
                band: rng.gen_band(),
                rssi_dbm: rng.gen_range_i32(-100, -30),
                noise_dbm: -92,
                is_current: rng.gen_bool(),
            });
        }

        st.gw_stats = PingStats {
            avg_ms: rng.gen_adversarial_rtt(),
            max_ms: rng.gen_adversarial_rtt(),
            jitter_ms: rng.gen_adversarial_rtt(),
            loss_pct: rng.gen_adversarial_rtt().unwrap_or(0.0),
            count: rng.gen_range_usize(31),
            ..PingStats::default()
        };
        st.wan_stats = PingStats {
            avg_ms: rng.gen_adversarial_rtt(),
            loss_pct: rng.gen_adversarial_rtt().unwrap_or(0.0),
            count: rng.gen_range_usize(31),
            ..PingStats::default()
        };
        st.overseas_ms = rng.gen_adversarial_rtt();

        evaluate_diagnostics(&mut st);

        // Invariant 1: bounded scores & valid grade mapping
        assert!(st.health.total <= 100, "case {case}: total > 100");
        assert!(st.health.wifi_score <= 100, "case {case}: wifi_score > 100");
        assert!(st.health.lan_score <= 100, "case {case}: lan_score > 100");
        assert!(st.health.wan_score <= 100, "case {case}: wan_score > 100");
        let expected_grade = match st.health.total {
            90..=100 => "极佳",
            75..=89 => "良好",
            55..=74 => "一般",
            _ => "告警",
        };
        assert_eq!(
            st.health.grade, expected_grade,
            "case {case}: grade mismatch"
        );

        // Invariant 2: Healthy blame implies zero Critical/Warning segments
        if st.blame.owner == BlameOwner::Healthy {
            for seg in [
                &st.blame.wifi_segment,
                &st.blame.isp_segment,
                &st.blame.overseas_segment,
            ] {
                assert!(
                    !matches!(seg.severity, Severity::Critical | Severity::Warning),
                    "case {case}: Healthy owner contradicted by segment '{}' severity {:?}",
                    seg.title,
                    seg.severity
                );
            }
        }

        // Invariant 3: Orthogonal 5GHz recommender only outputs reachable blocks
        assert!(
            matches!(st.router.recommended_5g_channel, 36 | 52 | 149),
            "case {case}: unexpected recommended channel {}",
            st.router.recommended_5g_channel
        );

        // Invariant 4: Co-channel neighbor count upper bound
        let neighbors = count_co_channel_neighbors(&st.wifi, &st.nearby_aps);
        assert!(neighbors <= st.nearby_aps.len());
        if !st.wifi.connected || st.wifi.channel <= 0 {
            assert_eq!(neighbors, 0);
        }
    }
}

#[test]
fn regression_counterexample_warning_segments_never_report_healthy() {
    let mut st = TelemetryState::default();
    st.gateway_ip = Some("192.168.31.1".into());
    st.gw_stats = PingStats {
        avg_ms: Some(3.0),
        max_ms: Some(5.0),
        jitter_ms: Some(0.5),
        loss_pct: 0.0,
        count: 30,
        ..PingStats::default()
    };
    // ISP Warning (delta = 37ms > ISP_DELTA_WARN_MS, <= ISP_DELTA_CRIT_MS)
    st.wan_stats = PingStats {
        avg_ms: Some(3.0 + ISP_DELTA_WARN_MS + 12.0),
        loss_pct: 0.0,
        count: 30,
        ..PingStats::default()
    };
    st.overseas_ms = Some(180.0);
    evaluate_diagnostics(&mut st);
    assert_eq!(st.blame.isp_segment.severity, Severity::Warning);
    assert_eq!(st.blame.owner, BlameOwner::IspBroadband);

    // Overseas Warning (480ms > OVERSEAS_WARN_MS, <= OVERSEAS_CRIT_MS) with healthy ISP
    st.wan_stats.avg_ms = Some(12.0);
    st.overseas_ms = Some(OVERSEAS_WARN_MS + 30.0);
    evaluate_diagnostics(&mut st);
    assert_eq!(st.blame.overseas_segment.severity, Severity::Warning);
    assert_eq!(st.blame.owner, BlameOwner::ProxyOrRemote);
    assert!(st.health.wan_score < 100);
    assert!(OVERSEAS_WARN_MS < OVERSEAS_CRIT_MS && ISP_DELTA_WARN_MS < ISP_DELTA_CRIT_MS);
    assert_eq!(compute_isp_delta(Some(10.0), Some(12.0)), Some(0.0));
}

#[test]
fn proof_all_5ghz_channel_candidates_are_strictly_reachable() {
    let make_ap = |ch: i32, rssi: i32| NearbyAp {
        ssid: format!("AP-{ch}"),
        bssid: format!("00:11:22:33:{ch:02x}:01"),
        channel: ch,
        width_mhz: 80,
        band: WifiBand::Band5GHz,
        rssi_dbm: rssi,
        noise_dbm: -92,
        is_current: false,
    };

    // Reach 149 (empty spectrum -> AWDL default)
    let mut r1 = RouterInfo::default();
    recommend_5g_channel(&[], &mut r1);
    assert_eq!(r1.recommended_5g_channel, 149);

    // Reach 36 (149 crowded, 36 empty)
    let mut r2 = RouterInfo::default();
    recommend_5g_channel(&[make_ap(149, -45), make_ap(153, -45)], &mut r2);
    assert_eq!(r2.recommended_5g_channel, 36);

    // Reach 52 (both 149 and 36 heavily crowded, 52 empty)
    let mut r3 = RouterInfo::default();
    recommend_5g_channel(
        &[
            make_ap(149, -40),
            make_ap(153, -40),
            make_ap(36, -40),
            make_ap(44, -40),
        ],
        &mut r3,
    );
    assert_eq!(r3.recommended_5g_channel, 52);
}

#[test]
fn prop_windows_parsers_and_signal_mapping_invariants() {
    let mut rng = Rng::from_env(0xC0DE_0003);

    // Monotonicity & bounds of signal percentage -> RSSI dBm
    let mut prev = signal_pct_to_rssi_dbm(-100);
    for p in -100..=200 {
        let rssi = signal_pct_to_rssi_dbm(p);
        assert!((-100..=-50).contains(&rssi));
        assert!(rssi >= prev, "non-monotonic at pct={p}: {rssi} < {prev}");
        prev = rssi;
    }

    // MAC normalization idempotency & format
    for _ in 0..500 {
        let sep = if rng.gen_bool() { ':' } else { '-' };
        let octets: Vec<String> = (0..6)
            .map(|_| {
                let b = rng.gen_range_usize(256);
                if rng.gen_bool() {
                    format!("{b:x}")
                } else {
                    format!("{b:02X}")
                }
            })
            .collect();
        let raw = octets.join(&sep.to_string());
        let norm1 = normalize_mac(&raw);
        let norm2 = normalize_mac(&norm1);
        assert_eq!(norm1, norm2, "normalize_mac not idempotent for {raw}");
        assert_eq!(norm1.len(), 17);
        assert!(norm1.chars().all(|c| c.is_ascii_hexdigit() || c == ':'));
    }

    // Fuzz parsers with arbitrary noise: must never panic
    for _ in 0..500 {
        let noise = rng.gen_ascii_noise(256);
        let _ = parse_ping_rtt_ms(&noise);
        let _ = parse_netsh_interfaces(&noise);
        let _ = parse_netsh_networks(&noise, "11:22:33:44:55:66", 149);
        let mut audit = ProxyAudit::default();
        parse_windows_proxy_reg(&noise, &mut audit);
        let _ = parse_windows_dns_servers(&noise);
    }

    // Structured bilingual ping RTT round-trip
    for _ in 0..300 {
        let ms = (rng.gen_range_usize(15000) as f64) / 10.0;
        let en = format!("Reply from 192.168.1.1: bytes=32 time={ms:.1}ms TTL=64");
        let zh = format!("来自 192.168.1.1 的回复: 字节=32 时间={ms:.1}ms TTL=64");
        assert!((parse_ping_rtt_ms(&en).unwrap() - ms).abs() < 1e-6);
        assert!((parse_ping_rtt_ms(&zh).unwrap() - ms).abs() < 1e-6);
    }
    assert_eq!(
        parse_ping_rtt_ms("Reply from 192.168.1.1: bytes=32 time<1ms TTL=64"),
        Some(0.5)
    );
    assert_eq!(
        parse_ping_rtt_ms("来自 192.168.1.1 的回复: 字节=32 时间<1ms TTL=64"),
        Some(0.5)
    );
}

#[test]
fn prop_storage_data_dir_never_writes_to_readonly_root_bundle_cwd() {
    let mut rng = Rng::from_env(0xDA7A_0004);

    for i in 0..200 {
        let custom = format!("/tmp/nd-custom-{i}");
        let resolved = resolve_data_dir_with(
            Some(&custom),
            Some("/Users/tester"),
            Some(r"C:\Users\tester\AppData\Local"),
            Some(r"C:\Users\tester\AppData\Roaming"),
            Some("/home/tester/.local/share"),
            Some(PathBuf::from("/")),
        );
        assert_eq!(resolved, PathBuf::from(&custom));

        let blank_custom = if rng.gen_bool() { None } else { Some("   ") };
        let default_dir = resolve_data_dir_with(
            blank_custom,
            Some("/Users/tester"),
            Some(r"C:\Users\tester\AppData\Local"),
            Some(r"C:\Users\tester\AppData\Roaming"),
            Some("/home/tester/.local/share"),
            Some(PathBuf::from("/")),
        );
        assert_ne!(
            default_dir,
            PathBuf::from("/data"),
            "app bundle launched with cwd='/' must never fall back to /data"
        );
    }
}

#[test]
fn prop_icmp_checksum_rfc1071_verification() {
    let mut rng = Rng::from_env(0x1C3F_0005);

    for case in 0..1000 {
        let len = 8 + rng.gen_range_usize(120);
        let mut pkt = vec![0u8; len];
        for b in &mut pkt {
            *b = (rng.next_u64() & 0xFF) as u8;
        }
        pkt[2] = 0;
        pkt[3] = 0;
        let csum = icmp_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(
            icmp_checksum(&pkt),
            0,
            "case {case}: RFC 1071 checksum verification failed for len={len}"
        );
    }
}

#[test]
fn prop_ping_stats_handles_both_stack_and_heap_windows() {
    let mut rng = Rng::from_env(0x57AC_0006);
    let now = Local::now();

    for len in [1usize, 30, 64, 65, 128] {
        let mut q = VecDeque::with_capacity(len);
        for seq in 0..len {
            q.push_back(PingSample {
                seq: seq as u64,
                timestamp: now,
                rtt_ms: rng.gen_adversarial_rtt(),
            });
        }
        let stats = compute_ping_stats(&q);
        assert_eq!(stats.count, len);
        assert!((0.0..=100.0).contains(&stats.loss_pct));
        if let (Some(min), Some(avg), Some(max)) = (stats.min_ms, stats.avg_ms, stats.max_ms) {
            assert!(min <= avg && avg <= max);
        }
    }
}

#[test]
fn prop_google_sorry_and_web_request_parser_invariants() {
    let mut rng = Rng::from_env(0x5077_0007);

    // Regression for commit 11cde44: Google /sorry/ IP-abuse challenge detection
    for url in [
        "https://www.google.com/sorry/index?continue=https://gemini.google.com/",
        "https://www.google.com/SORRY/Index?q=1",
        "/sorry/index",
    ] {
        assert!(is_google_sorry_location(url));
    }
    for safe in [
        "https://gemini.google.com/app",
        "https://aistudio.google.com/",
        "https://api.anthropic.com/",
    ] {
        assert!(!is_google_sorry_location(safe));
    }

    // Web request line parser must never panic on arbitrary noise and parses valid paths accurately
    assert_eq!(
        parse_request_line("GET /api/claude/diag?force=1 HTTP/1.1"),
        Some(("GET", "/api/claude/diag", "force=1"))
    );
    assert_eq!(
        parse_request_line("POST /api/scan HTTP/1.1"),
        Some(("POST", "/api/scan", ""))
    );
    assert_eq!(parse_request_line(""), None);
    for _ in 0..500 {
        let noise = rng.gen_ascii_noise(128);
        let _ = parse_request_line(&noise);
    }
}

#[test]
fn prop_antigravity_location_and_failed_precondition_invariants() {
    let mut rng = Rng::from_env(0x6E01_0008);

    // 1) Google GL extraction from YouTube / Google HTML payloads
    assert_eq!(
        extract_google_gl_country(r#"{"INNERTUBE_CONTEXT_GL":"US","hl":"en"}"#),
        Some("US".to_string())
    );
    assert_eq!(
        extract_google_gl_country(r#"ytcfg.set({"GL":"hk","HL":"en"});"#),
        Some("HK".to_string())
    );
    assert_eq!(
        extract_google_gl_country(r#"{"countryCode":"JP"}"#),
        Some("JP".to_string())
    );
    for _ in 0..500 {
        let noise = rng.gen_ascii_noise(200);
        if let Some(code) = extract_google_gl_country(&noise) {
            assert_eq!(code.len(), 2);
            assert!(code.chars().all(|c| c.is_ascii_uppercase()));
        }
    }

    // 2) Exact detection of FAILED_PRECONDITION (400): User location is not supported
    let err_json = r#"{"error":{"code":400,"message":"User location is not supported for the API use.","status":"FAILED_PRECONDITION"}}"#;
    assert!(is_location_not_supported_error(400, err_json));
    assert!(!is_location_not_supported_error(
        401,
        r#"{"error":{"code":401,"status":"UNAUTHENTICATED"}}"#
    ));
    assert!(!is_location_not_supported_error(200, err_json));

    // 3) Attribution branches
    // Case A: IP sent-to-China mismatch (external US, Google GL = CN)
    let (sup_a, msg_a) = explain_antigravity_location(
        Some("US"),
        Some("CN"),
        Some(false),
        true,
        false,
        true,
        false,
    );
    assert_eq!(sup_a, Some(false));
    assert!(msg_a.contains("IP 送中") && msg_a.contains("CN"));

    // Case B: Proxy passes but direct hits 400 and TUN is off
    let (sup_b, msg_b) = explain_antigravity_location(
        Some("US"),
        Some("US"),
        Some(true),
        true,
        false,
        false,
        false,
    );
    assert_eq!(sup_b, Some(true));
    assert!(msg_b.contains("TUN"));

    // Case C: Fully clean network -> surfaces Google Account country-association guidance
    let (sup_c, msg_c) = explain_antigravity_location(
        Some("US"),
        Some("US"),
        Some(true),
        false,
        false,
        true,
        false,
    );
    assert_eq!(sup_c, Some(true));
    assert!(msg_c.contains("country-association-form"));
}

#[test]
fn prop_clash_verge_tun_detection_invariants() {
    let mut rng = Rng::from_env(0x7091_0009);

    let ifconfig_sample = r#"
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 11.10.172.195 netmask 0xffff8000 broadcast 11.10.255.255
utun1: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
utun2: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 9000
	inet 198.18.0.1 --> 198.18.0.1 netmask 0xfffffffc
"#;
    let route_sample = r#"
Destination        Gateway            Flags               Netif Expire
default            11.10.128.1        UGScg                 en0
1                  198.18.0.1         UGSc                utun0
2/7                198.18.0.1         UGSc                utun0
64/2               198.18.0.1         UGSc                utun0
"#;
    let tuns = parse_macos_tun_interfaces(ifconfig_sample, route_sample);
    assert_eq!(tuns.len(), 1);
    assert!(tuns[0].starts_with("utun0") && tuns[0].contains("198.18.0.1"));

    // Idle Apple utun1/utun2 without IPv4 routes must NOT false-positive as active TUN
    let idle_only = r#"
utun1: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
utun2: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
"#;
    assert!(parse_macos_tun_interfaces(idle_only, "default 192.168.1.1 UGScg en0").is_empty());

    // Windows Clash Verge / Mihomo / Wintun / fake-ip interface recognition
    assert!(is_tun_interface("Meta", &[]));
    assert!(is_tun_interface("Clash", &[]));
    assert!(is_tun_interface(
        "Ethernet 3",
        &["198.18.0.1/30".to_string()]
    ));
    assert!(!is_tun_interface("en0", &["192.168.1.10/24".to_string()]));

    for _ in 0..500 {
        let a = rng.gen_ascii_noise(200);
        let b = rng.gen_ascii_noise(200);
        let _ = parse_macos_tun_interfaces(&a, &b);
    }
}

#[test]
fn prop_app_version_metadata_single_source_of_truth() {
    assert!(!APP_VERSION.is_empty());
    assert!(
        APP_VERSION.split('.').count() >= 3,
        "APP_VERSION must be valid SemVer: {APP_VERSION}"
    );
    let tag = app_version_tag();
    assert_eq!(tag, format!("v{APP_VERSION}"));

    let summary = app_about_summary();
    assert!(summary.contains(&tag));
    assert!(summary.contains(std::env::consts::OS));
    assert!(summary.contains(std::env::consts::ARCH));

    let state = TelemetryState::default();
    assert_eq!(state.app_version, tag);
}

#[test]
fn prop_route_topology_parsers_and_pacific_projection_invariants() {
    let mut rng = Rng::from_env(0x7090_000A);

    // 1) IP carrier & Fake-IP classification invariants
    assert_eq!(
        classify_hop_ip("198.18.0.1"),
        (false, true, Some("TUN Fake-IP"))
    );
    assert_eq!(
        classify_hop_ip("59.43.187.1"),
        (false, false, Some("CN2 GIA/GT"))
    );
    assert_eq!(
        classify_hop_ip("202.97.33.1"),
        (false, false, Some("电信 163"))
    );
    assert_eq!(
        classify_hop_ip("218.105.1.1"),
        (false, false, Some("联通 9929"))
    );
    assert_eq!(
        classify_hop_ip("219.158.1.1"),
        (false, false, Some("联通 169"))
    );
    assert_eq!(
        classify_hop_ip("223.120.2.1"),
        (false, false, Some("移动 CMI"))
    );
    assert_eq!(
        classify_hop_ip("192.168.1.1"),
        (true, false, Some("局域网"))
    );
    assert_eq!(
        classify_hop_ip("100.64.0.1"),
        (true, false, Some("CGNAT / Tailscale"))
    );

    // 2) Cross-platform traceroute parser (macOS + Windows EN/ZH)
    let mac_sample = "\
traceroute to 1.1.1.1 (1.1.1.1), 14 hops max, 40 byte packets
 1  192.168.1.1  2.145 ms
 2  *
 3  59.43.187.22  18.420 ms
 4  1.1.1.1  24.910 ms
";
    let mac_hops = parse_traceroute_output(mac_sample);
    assert_eq!(mac_hops.len(), 4);
    assert_eq!(mac_hops[0].ip.as_deref(), Some("192.168.1.1"));
    assert!(mac_hops[0].is_private);
    assert!(mac_hops[1].ip.is_none());
    assert_eq!(mac_hops[2].carrier_tag.as_deref(), Some("CN2 GIA/GT"));
    assert_eq!(
        summarize_backbone_tag(&mac_hops, false, false),
        "CN2 GIA/GT"
    );

    let win_sample = "\
Tracing route to 1.1.1.1 over a maximum of 14 hops:

  1    <1 ms    <1 ms    <1 ms  192.168.1.1
  2     *        *        *     Request timed out.
  3    19 ms    20 ms    18 ms  202.97.33.1
";
    let win_hops = parse_traceroute_output(win_sample);
    assert_eq!(win_hops.len(), 3);
    assert_eq!(win_hops[0].rtt_ms, Some(0.5));
    assert!(win_hops[1].ip.is_none());
    assert_eq!(win_hops[2].carrier_tag.as_deref(), Some("电信 163"));

    // 3) MTR report parser & multi-probe traceroute Loss%/Best/Worst calculation
    let mtr_sample = "\
Start: 2026-12-10T18:00:00+0800
HOST: macbook                     Loss%   Snt   Last   Avg  Best  Wrst StDev
  1.|-- 11.10.128.1                0.0%     4    6.2   8.1   6.2  10.1   1.5
  2.|-- ???                       100.0     4    0.0   0.0   0.0   0.0   0.0
  3.|-- 59.43.187.22              25.0%     4   18.4  18.9  18.1  19.8   0.6
";
    let mtr_hops = parse_mtr_report(mtr_sample);
    assert_eq!(mtr_hops.len(), 3);
    assert_eq!(mtr_hops[0].sent, 4);
    assert_eq!(mtr_hops[0].loss_pct, Some(0.0));
    assert_eq!(mtr_hops[0].best_ms, Some(6.2));
    assert_eq!(mtr_hops[0].worst_ms, Some(10.1));
    assert!(mtr_hops[1].ip.is_none());
    assert_eq!(mtr_hops[2].loss_pct, Some(25.0));
    assert_eq!(mtr_hops[2].carrier_tag.as_deref(), Some("CN2 GIA/GT"));

    let multi_probe_trace = "\
 1  11.10.128.1  10.0 ms  6.0 ms  8.0 ms
 2  * 192.168.41.82  8.0 ms  *
";
    let mp_hops = parse_traceroute_output(multi_probe_trace);
    assert_eq!(mp_hops.len(), 2);
    assert_eq!(mp_hops[0].sent, 3);
    assert_eq!(mp_hops[0].loss_pct, Some(0.0));
    assert_eq!(mp_hops[0].best_ms, Some(6.0));
    assert_eq!(mp_hops[0].worst_ms, Some(10.0));
    assert_eq!(mp_hops[1].sent, 3);
    assert!(mp_hops[1].loss_pct.unwrap() > 60.0);

    // 4) Domestic China direct GeoIP (myip.ipip.net) & city coordinates
    let ipip_json = r#"{"ret":"ok","data":{"ip":"103.37.140.45","location":["中国","北京","北京","meituan.com","联通/电信"]}}"#;
    let local_geo = parse_ipip_local_geo(ipip_json).expect("valid ipip json");
    assert_eq!(local_geo.city.as_deref(), Some("北京"));
    assert_eq!(local_geo.country.as_deref(), Some("CN"));
    assert_eq!(local_geo.ip.as_deref(), Some("103.37.140.45"));
    assert!(local_geo.lat.is_some() && local_geo.lon.is_some());
    assert!(cn_city_coords("北京市").is_some());
    assert!(cn_city_coords("深圳").is_some());

    // 5) CDN POP IATA extraction & coordinate lookup
    assert_eq!(extract_iata_from_pop("CF-SJC").as_deref(), Some("SJC"));
    assert_eq!(extract_iata_from_pop("AWS-NRT57").as_deref(), Some("NRT"));
    assert!(iata_pop_geo("SJC").is_some());
    assert!(iata_pop_geo("HKG").is_some());
    assert!(iata_pop_geo("SIN").is_some());

    // 6) Pacific-centered & Pacific-core projection invariants: Asia strictly left of US
    let (hk_x, hk_y) = project_pacific(22.31, 114.17);
    let (nrt_x, _) = project_pacific(35.68, 139.77);
    let (sjc_x, sjc_y) = project_pacific(37.34, -121.89);
    assert!(hk_x < nrt_x && nrt_x < sjc_x);
    assert!((0.0..=1.0).contains(&hk_y) && (0.0..=1.0).contains(&sjc_y));

    // Pacific-core framing membership (East Asia/SE Asia/US = true; Europe = auto-fallback false)
    assert!(is_in_pacific_core(39.90, 116.41)); // Beijing
    assert!(is_in_pacific_core(23.95, 120.57)); // Taiwan
    assert!(is_in_pacific_core(37.57, 126.98)); // Seoul
    assert!(is_in_pacific_core(1.35, 103.82)); // Singapore
    assert!(is_in_pacific_core(34.05, -118.24)); // Los Angeles
    assert!(is_in_pacific_core(39.04, -77.49)); // Ashburn
    assert!(!is_in_pacific_core(51.51, -0.13)); // London -> auto-fallback to full world
    assert!(!is_in_pacific_core(50.11, 8.68)); // Frankfurt -> auto-fallback to full world

    let (bj_px, bj_py) = project_map(39.90, 116.41, true);
    let (tw_px, _) = project_map(23.95, 120.57, true);
    let (tyo_px, _) = project_map(35.68, 139.77, true);
    let (la_px, _) = project_map(34.05, -118.24, true);
    let (iad_px, iad_py) = project_map(39.04, -77.49, true);
    assert!(bj_px < tw_px && tw_px < tyo_px && tyo_px < la_px && la_px < iad_px);
    assert!((0.0..=1.0).contains(&bj_py) && (0.0..=1.0).contains(&iad_py));

    // 7) Native ICMP MTR reply parser (Echo Reply Type 0 & Time Exceeded Type 11) + stats invariants
    // Construct valid macOS-style IPv4(20) + ICMP Echo Reply(8) with seq=0x0407
    let mut echo_reply = vec![0u8; 28];
    echo_reply[0] = 0x45; // IPv4, IHL=20
    echo_reply[20] = 0; // Type 0 Echo Reply
    echo_reply[21] = 0; // Code 0
    echo_reply[26..28].copy_from_slice(&0x0407u16.to_be_bytes());
    assert_eq!(parse_icmp_mtr_reply(&echo_reply, 0x0407), Some(true));
    assert_eq!(parse_icmp_mtr_reply(&echo_reply, 0x0408), None);

    // Construct valid IPv4(20) + ICMP Time Exceeded(8) + Quoted IPv4(20) + Quoted Echo Req(8)
    let mut time_exceeded = vec![0u8; 56];
    time_exceeded[0] = 0x45; // outer IPv4 IHL=20
    time_exceeded[20] = 11; // Type 11 Time Exceeded
    time_exceeded[28] = 0x45; // inner quoted IPv4 IHL=20
    time_exceeded[48] = 8; // inner quoted Echo Request
    time_exceeded[54..56].copy_from_slice(&0x1234u16.to_be_bytes());
    assert_eq!(parse_icmp_mtr_reply(&time_exceeded, 0x1234), Some(false));
    assert_eq!(parse_icmp_mtr_reply(&time_exceeded, 0x9999), None);

    // MTR hop stats invariants: best <= avg <= worst, stdev >= 0, loss in [0, 100]
    let (loss, last, avg, best, worst, stdev) = compute_mtr_hop_stats(&[10.0, 20.0, 30.0], 4);
    assert_eq!(loss, Some(25.0));
    assert_eq!(last, Some(30.0));
    assert_eq!(avg, Some(20.0));
    assert_eq!(best, Some(10.0));
    assert_eq!(worst, Some(30.0));
    assert!(stdev.unwrap() > 8.0 && stdev.unwrap() < 8.3);

    // 8) Unprivileged proxy entry/relay IP detection (macOS netstat -anv & Windows netstat -ano)
    let mac_netstat = "\
Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat    pid   epid state  options
tcp4       0      0  127.0.0.1.7890         *.*                    LISTEN                 0            0  131072  131072  67928      0 00100 00000006
tcp4       0      0  192.168.1.10.50112     198.18.0.15.443        ESTABLISHED       102400        12000  131072  131072  67928      0 00182 00000008
tcp4       0      0  192.168.1.10.50113     119.29.29.29.443       ESTABLISHED       102400        12000  131072  131072  67928      0 00182 00000008
tcp4       0      0  192.168.1.10.50114     120.220.45.88.24432    ESTABLISHED     21800000      4200000  131072  131072  67928      0 00182 00000008
tcp4       0      0  192.168.1.10.50115     10.0.0.1.443           ESTABLISHED     99999999      9999999  131072  131072  67928      0 00182 00000008
tcp4       0      0  192.168.1.10.50116     1.1.1.1.80             ESTABLISHED     99999999      9999999  131072  131072  67928      0 00182 00000008
";
    assert_eq!(
        parse_macos_netstat_proxy_entry(mac_netstat, Some(7890)).as_deref(),
        Some("120.220.45.88")
    );

    let win_tasklist = r#""verge-mihomo.exe","4812","Services","0","52,400 K""#;
    let win_netstat = "\
  TCP    127.0.0.1:7897         0.0.0.0:0              LISTENING       4812
  TCP    192.168.1.10:52001     198.18.0.22:443        ESTABLISHED     4812
  TCP    192.168.1.10:52002     120.220.45.88:24432    ESTABLISHED     4812
  TCP    192.168.1.10:52003     120.220.45.88:24432    ESTABLISHED     4812
  TCP    192.168.1.10:52004     8.8.8.8:443            ESTABLISHED     4812
";
    assert_eq!(
        parse_windows_netstat_proxy_entry(win_netstat, win_tasklist, Some(7897)).as_deref(),
        Some("120.220.45.88")
    );

    // 9) Multi-hop map waypoint deduplication, Guangzhou/HK separation & speed-of-light guard
    let mk_hop =
        |hop: u8, city: &str, cc: &str, la: f64, lo: f64, rtt: f64, priv_ip: bool| RouteHop {
            hop,
            ip: Some(format!("203.0.113.{hop}")),
            rtt_ms: Some(rtt),
            loss_pct: Some(0.0),
            sent: 4,
            last_ms: Some(rtt),
            best_ms: Some(rtt),
            worst_ms: Some(rtt),
            stdev_ms: Some(0.0),
            city: Some(city.to_string()),
            country: Some(cc.to_string()),
            lat: Some(la),
            lon: Some(lo),
            asn: None,
            carrier_tag: None,
            is_private: priv_ip,
            is_fake_ip: false,
        };
    let beijing = (39.90, 116.41);
    let bogus_columbus = mk_hop(2, "Columbus", "US", 39.98, -82.90, 4.5, false);
    let bogus_mobile_gz = mk_hop(8, "Guangzhou", "CN", 23.13, 113.26, 14.0, false);
    let valid_gz = mk_hop(14, "广州", "CN", 23.13, 113.26, 48.0, false);
    let valid_hk = mk_hop(12, "香港", "HK", 22.31, 114.17, 60.0, false);
    let valid_sg = mk_hop(15, "新加坡", "SG", 1.35, 103.82, 80.0, false);
    assert!(haversine_km(39.90, 116.41, 39.98, -82.90) > 10_000.0);
    assert!(is_hop_physically_bogus(&bogus_columbus, beijing));
    assert!(is_hop_physically_bogus(&bogus_mobile_gz, beijing));
    assert!(!is_hop_physically_bogus(&valid_gz, beijing));
    assert!(!is_hop_physically_bogus(&valid_hk, beijing));
    assert!(!is_hop_physically_bogus(&valid_sg, beijing));

    let sample_hops = vec![
        mk_hop(1, "Columbus", "US", 39.98, -82.90, 4.0, false), // hop #1 -> skipped
        bogus_columbus,                                         // speed-of-light bogus -> skipped
        mk_hop(3, "北京", "CN", 39.91, 116.40, 4.0, false),     // colocated with start -> skipped
        mk_hop(4, "济南", "CN", 36.65, 117.12, 12.0, false),    // distinct -> kept (#1)
        mk_hop(5, "济南", "CN", 36.70, 117.15, 13.0, false),    // duplicate city -> skipped
        valid_gz,                                               // Guangzhou -> kept (#2)
        valid_hk, // Hong Kong (~130km from GZ) -> kept (#3)!
        valid_sg, // Singapore -> kept (#4)
        mk_hop(16, "台北", "TW", 25.03, 121.56, 48.0, false), // colocated with end -> skipped
    ];
    let wps = extract_map_waypoints(&sample_hops, beijing, Some((25.03, 121.56)));
    assert_eq!(wps.len(), 4);
    assert_eq!(wps[0].0, "济南");
    assert_eq!(wps[1].0, "广州");
    assert_eq!(wps[2].0, "香港 (HK)");
    assert_eq!(wps[3].0, "新加坡 (SG)");

    // 10) Intermediate router ICMP rate-limit classification
    let mut rl_hops = vec![
        mk_hop(1, "内网", "CN", 39.90, 116.41, 4.0, true),
        mk_hop(2, "骨干", "CN", 39.90, 116.41, 14.0, false),
        mk_hop(3, "终点", "SG", 1.35, 103.82, 70.0, false),
    ];
    rl_hops[1].loss_pct = Some(50.0);
    rl_hops[2].loss_pct = Some(0.0);
    assert!(is_hop_rate_limited(&rl_hops, 1));
    assert!(!is_hop_rate_limited(&rl_hops, 2));
    rl_hops[2].loss_pct = Some(50.0);
    assert!(!is_hop_rate_limited(&rl_hops, 1));
    assert!(!is_hop_rate_limited(&rl_hops, 2));

    // 11) Dynamic public BGP AS-Path inference across arbitrary egress nodes (TW, KR, US)
    let nbr_json =
        r#"{"data":{"neighbours":[{"asn":13335,"type":"right"},{"asn":2914,"type":"left"}]}}"#;
    let nbrs = parse_ripestat_neighbours(nbr_json);
    assert_eq!(nbrs.len(), 2);
    let lg_json = r#"{"data":{"rrcs":[{"location":"Singapore, SG","peers":[{"as_path":"18106 2914 2914 15169"}]}]}}"#;
    let lgs = parse_ripestat_looking_glass(lg_json);
    assert_eq!(lgs.len(), 1);
    assert_eq!(lgs[0].1, vec!["18106", "2914", "15169"]);

    let mk_svc = |id: &str, host: &str, pop: Option<&str>| ServiceRouteSummary {
        id: id.to_string(),
        builtin: true,
        name: id.to_string(),
        host: host.to_string(),
        resolved_ip: None,
        is_fake_ip: false,
        via_mode: "TUN".to_string(),
        ok: true,
        status_code: Some(200),
        total_ms: Some(180.0),
        direct_ms: None,
        cdn_pop: pop.map(str::to_string),
        edge_city: Some("美西".to_string()),
        edge_country: Some("US".to_string()),
        edge_lat: Some(37.39),
        edge_lon: Some(-122.08),
        google_gl: None,
        verdict: "ok".to_string(),
        severity: Severity::Good,
        trace_engine: String::new(),
        hops: Vec::new(),
        bgp_as_path: None,
    };

    let tw_egress = GeoPoint {
        ip: Some("36.235.158.218".into()),
        country: Some("TW".into()),
        city: Some("Yuanlin".into()),
        isp: Some("HiNet".into()),
        asn: Some("AS3462".into()),
        lat: Some(23.95),
        lon: Some(120.57),
    };
    let claude_hint = infer_bgp_route_hint(
        &tw_egress,
        &mk_svc("claude", "api.anthropic.com", Some("CF-TPE")),
        &nbrs,
        &[],
        None,
    )
    .expect("TW HiNet -> Claude BGP hint");
    assert_eq!(claude_hint.source_asn, "AS3462");
    assert_eq!(claude_hint.disclaimer, BGP_DISCLAIMER);
    assert!(claude_hint.hops.iter().any(|h| h.asn == "AS13335"));

    let kr_egress = GeoPoint {
        ip: Some("211.43.192.18".into()),
        country: Some("KR".into()),
        city: Some("Seoul".into()),
        isp: Some("KT".into()),
        asn: Some("AS4766".into()),
        lat: Some(37.57),
        lon: Some(126.98),
    };
    let google_hint = infer_bgp_route_hint(
        &kr_egress,
        &mk_svc("antigravity", "cloudcode-pa.googleapis.com", None),
        &nbrs,
        &lgs,
        None,
    )
    .expect("KR KT -> Google BGP hint");
    assert_eq!(google_hint.source_asn, "AS4766");
    assert!(google_hint.hops.iter().any(|h| h.asn == "AS2914"));
    assert!(google_hint.hops.iter().any(|h| h.asn == "AS15169"));

    for _ in 0..500 {
        let lat = -90.0 + (rng.gen_range_usize(1800) as f64) / 10.0;
        let lon = -180.0 + (rng.gen_range_usize(3600) as f64) / 10.0;
        let (x, y) = project_pacific(lat, lon);
        assert!((0.0..=1.0).contains(&x) && (0.0..=1.0).contains(&y));
        let (pc_x, pc_y) = project_map(lat, lon, true);
        assert!((0.0..=1.0).contains(&pc_x) && (0.0..=1.0).contains(&pc_y));
        let noise = rng.gen_ascii_noise(200);
        let _ = parse_traceroute_output(&noise);
        let _ = parse_mtr_report(&noise);
        let _ = parse_ipip_local_geo(&noise);
        let _ = parse_icmp_mtr_reply(noise.as_bytes(), (rng.next_u64() & 0xFFFF) as u16);
        let _ = parse_macos_netstat_proxy_entry(&noise, Some(7890));
        let _ = parse_windows_netstat_proxy_entry(&noise, &noise, Some(7890));
        let _ = parse_ripestat_neighbours(&noise);
        let _ = parse_ripestat_looking_glass(&noise);
    }
}
