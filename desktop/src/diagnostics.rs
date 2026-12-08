use std::collections::VecDeque;

use crate::model::{
    BlameOwner, HealthScore, LatencyBlame, NearbyAp, PingSample, PingStats, PlainDiagnosis,
    RouterInfo, SegmentStatus, Severity, TelemetryState, WifiBand, WifiStatus,
};

// Single source of truth for latency scoring & blame thresholds.
pub(crate) const ISP_DELTA_WARN_MS: f64 = 25.0;
pub(crate) const ISP_DELTA_CRIT_MS: f64 = 50.0;
pub(crate) const OVERSEAS_WARN_MS: f64 = 450.0;
pub(crate) const OVERSEAS_CRIT_MS: f64 = 1200.0;

#[inline]
fn sanitize_ms(v: Option<f64>) -> Option<f64> {
    v.filter(|x| x.is_finite() && *x >= 0.0)
}

#[inline]
fn sanitize_loss_pct(loss_pct: f64) -> f64 {
    if loss_pct.is_finite() {
        loss_pct.clamp(0.0, 100.0)
    } else {
        100.0
    }
}

#[inline]
pub(crate) fn compute_isp_delta(wan_avg: Option<f64>, gw_avg: Option<f64>) -> Option<f64> {
    match (sanitize_ms(wan_avg), sanitize_ms(gw_avg)) {
        (Some(w), Some(g)) => Some((w - g).max(0.0)),
        (Some(w), None) => Some(w),
        _ => None,
    }
}

fn finalize_ping_stats(ok: &mut [f64], total: usize) -> PingStats {
    let loss_pct = ((total - ok.len()) as f64 / total as f64) * 100.0;
    if ok.is_empty() {
        return PingStats {
            loss_pct,
            count: total,
            ..PingStats::default()
        };
    }

    let sum: f64 = ok.iter().sum();
    let avg = sum / ok.len() as f64;
    let jitter = if ok.len() >= 2 {
        let diffs: f64 = ok.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        diffs / (ok.len() - 1) as f64
    } else {
        0.0
    };

    // Total order over finite non-negative f64 values prevents NaN comparator UB.
    ok.sort_by(f64::total_cmp);
    let min = ok[0];
    let max = ok[ok.len() - 1];
    let p95_idx = ((ok.len() as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(ok.len() - 1);
    let p95 = ok[p95_idx];

    PingStats {
        avg_ms: Some(avg.clamp(min, max)),
        min_ms: Some(min),
        max_ms: Some(max),
        p95_ms: Some(p95),
        jitter_ms: Some(jitter),
        loss_pct,
        count: total,
    }
}

pub fn compute_ping_stats(samples: &VecDeque<PingSample>) -> PingStats {
    const STACK_CAP: usize = 64;
    if samples.is_empty() {
        return PingStats::default();
    }
    let total = samples.len();

    // Zero-allocation stack path for normal 30-sample realtime windows.
    if total <= STACK_CAP {
        let mut stack_buf = [0.0f64; STACK_CAP];
        let mut len = 0usize;
        for s in samples {
            if let Some(ms) = sanitize_ms(s.rtt_ms) {
                stack_buf[len] = ms;
                len += 1;
            }
        }
        return finalize_ping_stats(&mut stack_buf[..len], total);
    }

    let mut ok: Vec<f64> = samples
        .iter()
        .filter_map(|s| sanitize_ms(s.rtt_ms))
        .collect();
    finalize_ping_stats(&mut ok, total)
}

pub fn recommend_5g_channel(aps: &[NearbyAp], router: &mut RouterInfo) {
    // Orthogonal 80MHz 5GHz primary blocks in CN/US: [36..=48], [52..=64 (DFS)], [149..=161].
    // Every candidate block is strictly reachable depending on neighbor distribution.
    let candidates = [
        (149, 149..=161, false, true),
        (36, 36..=48, false, false),
        (52, 52..=64, true, false),
    ];

    let mut best_ch = 149;
    let mut best_penalty = i32::MAX;
    let mut best_neighbors = 0usize;

    for (ch, range, is_dfs, is_awdl_aligned) in candidates {
        let mut penalty = 0i32;
        let mut neighbors = 0usize;
        for ap in aps {
            if ap.band != WifiBand::Band5GHz || ap.is_current {
                continue;
            }
            if range.contains(&ap.channel) {
                neighbors += 1;
                let strength_weight = (ap.rssi_dbm + 100).clamp(5, 65);
                penalty += strength_weight;
            }
        }
        if is_dfs {
            penalty += 35; // DFS radar risk
        }
        if is_awdl_aligned {
            penalty -= 18; // Apple AirDrop/AWDL uses Ch 149 in CN/US
        }
        if penalty < best_penalty {
            best_penalty = penalty;
            best_ch = ch;
            best_neighbors = neighbors;
        }
    }

    router.recommended_5g_channel = best_ch;
    router.recommended_width_mhz = 80;
    router.channel_reason = if best_ch == 149 {
        format!(
            "推荐 5GHz 信道 149 · 80MHz（同频邻网仅 {best_neighbors} 个，无 DFS 雷达且对齐 Apple AWDL 隔空投送）"
        )
    } else {
        format!(
            "推荐 5GHz 信道 {best_ch} · 80MHz（同频邻网仅 {best_neighbors} 个，相比其他信道更空旷）"
        )
    };
}

pub fn count_co_channel_neighbors(wifi: &WifiStatus, aps: &[NearbyAp]) -> usize {
    if !wifi.connected || wifi.channel <= 0 {
        return 0;
    }
    let span = match wifi.width_mhz {
        160 => 28,
        80 => 12,
        40 => 4,
        _ => 2,
    };
    aps.iter()
        .filter(|ap| {
            !ap.is_current
                && Some(ap.band) == wifi.band
                && (ap.channel - wifi.channel).abs() <= span
        })
        .count()
}

pub fn evaluate_diagnostics(state: &mut TelemetryState) {
    recommend_5g_channel(&state.nearby_aps, &mut state.router);

    let wifi = &state.wifi;
    let gw = &state.gw_stats;
    let wan = &state.wan_stats;
    let co_neighbors = count_co_channel_neighbors(wifi, &state.nearby_aps);

    let gw_avg = sanitize_ms(gw.avg_ms);
    let gw_jitter = sanitize_ms(gw.jitter_ms);
    let gw_peak = sanitize_ms(gw.max_ms);
    let gw_loss = sanitize_loss_pct(gw.loss_pct);
    let wan_avg = sanitize_ms(wan.avg_ms);
    let wan_loss = sanitize_loss_pct(wan.loss_pct);
    let overseas_ms = sanitize_ms(state.overseas_ms);
    let isp_delta = compute_isp_delta(wan_avg, gw_avg);

    // 1) Wi-Fi dimension (0..=100)
    let wifi_score: i32 = if !wifi.connected {
        // Wired Ethernet check: if we have gateway ping, give neutral-good score
        if gw_avg.is_some() { 90 } else { 15 }
    } else {
        let mut s = 100i32;
        if wifi.band == Some(WifiBand::Band2GHz) {
            s -= 30;
        }
        if wifi.rssi_dbm < -75 {
            s -= 30;
        } else if wifi.rssi_dbm < -67 {
            s -= 15;
        } else if wifi.rssi_dbm < -60 {
            s -= 5;
        }
        if wifi.snr_db > 0 && wifi.snr_db < 20 {
            s -= 15;
        }
        if (52..=144).contains(&wifi.channel) {
            s -= 8; // DFS
        }
        s -= (co_neighbors as i32 * 6).min(24);
        if wifi.tx_rate_mbps.is_finite() && wifi.tx_rate_mbps > 0.0 && wifi.tx_rate_mbps < 150.0 {
            s -= 12;
        }
        s.clamp(10, 100)
    };

    // 2) LAN / Gateway stability dimension (0..=100)
    let lan_score: i32 = match gw_avg {
        None => {
            if state.gateway_ip.is_none() {
                20
            } else {
                35
            }
        }
        Some(avg) => {
            let mut s = 100i32;
            if avg > 30.0 {
                s -= 40;
            } else if avg > 15.0 {
                s -= 22;
            } else if avg > 8.0 {
                s -= 10;
            }
            if let Some(jit) = gw_jitter {
                if jit > 15.0 {
                    s -= 25;
                } else if jit > 6.0 {
                    s -= 12;
                }
            }
            if let Some(peak) = gw_peak
                && peak >= 25.0
            {
                s -= 12;
            }
            s -= (gw_loss * 3.0) as i32;
            s.clamp(5, 100)
        }
    };

    // 3) Broadband & Overseas/AI dimension (0..=100)
    let wan_score: i32 = match wan_avg {
        None => {
            if overseas_ms.is_some() {
                65
            } else {
                20
            }
        }
        Some(_) => {
            let mut s = 100i32;
            let delta = isp_delta.unwrap_or(0.0);
            if delta > ISP_DELTA_CRIT_MS {
                s -= 30;
            } else if delta > ISP_DELTA_WARN_MS {
                s -= 15;
            }
            s -= (wan_loss * 2.5) as i32;
            if let Some(ov) = overseas_ms {
                if ov > OVERSEAS_CRIT_MS {
                    s -= 25;
                } else if ov > OVERSEAS_WARN_MS {
                    s -= 10;
                }
            } else if !state.domains.is_empty() {
                let reachable = state
                    .domains
                    .iter()
                    .filter(|d| d.last_ok == Some(true))
                    .count();
                if reachable == 0 {
                    s -= 35;
                }
            }
            s.clamp(5, 100)
        }
    };

    let total = ((wifi_score as f64 * 0.35) + (lan_score as f64 * 0.35) + (wan_score as f64 * 0.30))
        .round()
        .clamp(0.0, 100.0) as u8;

    let (grade, summary) = match total {
        90..=100 => ("极佳", "无线信号、内网稳定度与外网出口表现都很出色"),
        75..=89 => ("良好", "整体流畅，存在轻微信道拥堵或波动可进一步调优"),
        55..=74 => (
            "一般",
            "存在明显 Wi-Fi 衰减、延迟毛刺或外网变慢，建议查看定责",
        ),
        _ => (
            "告警",
            "当前网络存在严重拥堵、丢包或断联，请优先排查红色链路",
        ),
    };

    state.health = HealthScore {
        total,
        wifi_score: wifi_score as u8,
        lan_score: lan_score as u8,
        wan_score: wan_score as u8,
        grade: grade.to_string(),
        summary: summary.to_string(),
    };

    // Three-segment latency blame
    let wifi_seg = match gw_avg {
        Some(avg) => {
            let jit = gw_jitter.unwrap_or(0.0);
            let peak = gw_peak.unwrap_or(avg);
            let sev = if avg > 20.0 || gw_loss > 2.0 || peak >= 40.0 {
                Severity::Critical
            } else if avg > 8.0 || jit > 5.0 || peak >= 25.0 {
                Severity::Warning
            } else {
                Severity::Good
            };
            SegmentStatus {
                title: "本机 → 家庭路由器".into(),
                subtitle: "室内 Wi-Fi / 局域网段".into(),
                latency_ms: Some(avg),
                severity: sev,
                detail: format!("均值 {avg:.1}ms · 抖动 {jit:.1}ms · 峰值 {peak:.1}ms"),
            }
        }
        None => SegmentStatus {
            title: "本机 → 家庭路由器".into(),
            subtitle: "室内 Wi-Fi / 局域网段".into(),
            latency_ms: None,
            severity: Severity::Critical,
            detail: "网关不可达或等待采样".into(),
        },
    };

    let isp_seg = match isp_delta {
        Some(delta) => {
            let sev = if delta > ISP_DELTA_CRIT_MS || wan_loss > 3.0 {
                Severity::Critical
            } else if delta > ISP_DELTA_WARN_MS {
                Severity::Warning
            } else {
                Severity::Good
            };
            SegmentStatus {
                title: "路由器 → 223.5.5.5".into(),
                subtitle: "国内宽带增量".into(),
                latency_ms: Some(delta),
                severity: sev,
                detail: format!("宽带净增量 +{delta:.1}ms · 丢包 {wan_loss:.1}%"),
            }
        }
        None => SegmentStatus {
            title: "路由器 → 223.5.5.5".into(),
            subtitle: "国内宽带增量".into(),
            latency_ms: None,
            severity: Severity::Warning,
            detail: "223.5.5.5 暂无响应或采集中".into(),
        },
    };

    let overseas_seg = match overseas_ms {
        Some(ms) => {
            let sev = if ms > OVERSEAS_CRIT_MS {
                Severity::Critical
            } else if ms > OVERSEAS_WARN_MS {
                Severity::Warning
            } else {
                Severity::Good
            };
            SegmentStatus {
                title: "国内 → 海外 / AI 服务".into(),
                subtitle: "跨境 / 代理链路".into(),
                latency_ms: Some(ms),
                severity: sev,
                detail: format!("HTTPS 实测 {ms:.0}ms"),
            }
        }
        None => SegmentStatus {
            title: "国内 → 海外 / AI 服务".into(),
            subtitle: "跨境 / 代理链路".into(),
            latency_ms: None,
            severity: Severity::Info,
            detail: "等待 24h 域名探测或未配置代理".into(),
        },
    };

    let (owner, verdict) = if gw_avg.is_none() && wan_avg.is_none() {
        (
            BlameOwner::Offline,
            "当前无法连通网关与公网，请检查 Wi-Fi 开关或网线连接。".to_string(),
        )
    } else if wifi_seg.severity == Severity::Critical {
        (
            BlameOwner::WifiLocal,
            "定责：问题在【家里 Wi-Fi / 室内段】！网关延迟偏高或出现毛刺，建议切 5GHz 或更换空旷信道。".to_string(),
        )
    } else if isp_seg.severity == Severity::Critical {
        (
            BlameOwner::IspBroadband,
            "定责：室内 Wi-Fi 正常，问题在【运营商宽带段】！国内公网增量偏高，可尝试重启光猫或排查宽带上传占满。".to_string(),
        )
    } else if overseas_seg.severity == Severity::Critical {
        (
            BlameOwner::ProxyOrRemote,
            "定责：本地 Wi-Fi 与国内宽带均正常，卡顿源于【跨境代理节点或海外服务本身】，建议切换低延迟节点。".to_string(),
        )
    } else if wifi_seg.severity == Severity::Warning {
        (
            BlameOwner::WifiLocal,
            "室内 Wi-Fi 存在轻微抖动或毛刺（建议固定 5GHz 信道 149 · 80MHz 消除跳频）。"
                .to_string(),
        )
    } else if isp_seg.severity == Severity::Warning {
        (
            BlameOwner::IspBroadband,
            "室内 Wi-Fi 正常，国内宽带段存在轻微波动或暂未响应，建议观察宽带出口负载。".to_string(),
        )
    } else if overseas_seg.severity == Severity::Warning {
        (
            BlameOwner::ProxyOrRemote,
            "本地 Wi-Fi 与国内宽带健康，跨境代理或海外服务延迟偏高，可切换更近节点。".to_string(),
        )
    } else {
        (
            BlameOwner::Healthy,
            "全链路状态健康：室内 Wi-Fi、国内宽带与海外出口均在理想区间。".to_string(),
        )
    };

    state.blame = LatencyBlame {
        owner,
        verdict,
        wifi_segment: wifi_seg,
        isp_segment: isp_seg,
        overseas_segment: overseas_seg,
    };

    // Plain-Chinese medical report cards ("大白话体检病历")
    let mut cards = Vec::new();
    if wifi.connected {
        if wifi.band == Some(WifiBand::Band2GHz) {
            cards.push(PlainDiagnosis {
                title: "当前连在慢速 2.4GHz Wi-Fi".into(),
                detail: format!(
                    "2.4GHz 频段干扰严重且带宽受限（当前协商速率 {:.0} Mbps），切换至 5GHz 预计可提速 5–10 倍。",
                    wifi.tx_rate_mbps
                ),
                action: "请改连家里的 5G Wi-Fi，并在 macOS 系统设置中关闭 2.4G 的「自动加入」。".into(),
                severity: Severity::Critical,
            });
        }
        if wifi.rssi_dbm < -70 {
            cards.push(PlainDiagnosis {
                title: format!("Wi-Fi 信号偏弱 ({} dBm)", wifi.rssi_dbm),
                detail: format!(
                    "当前信号 {} dBm、底噪 {} dBm（信噪比 SNR {} dB），穿墙损耗较大容易掉速。",
                    wifi.rssi_dbm, wifi.noise_dbm, wifi.snr_db
                ),
                action:
                    "建议将路由器挪至开阔处、避开金属遮挡，或在弱信号房间增加有线回程 Mesh 子节点。"
                        .into(),
                severity: Severity::Warning,
            });
        }
        if wifi.band == Some(WifiBand::Band5GHz) && co_neighbors >= 2 {
            cards.push(PlainDiagnosis {
                title: format!(
                    "5GHz 信道 {} 与 {} 个邻居重叠拥堵",
                    wifi.channel, co_neighbors
                ),
                detail: format!(
                    "同频竞争会导致空口排队和周期性卡顿，系统已根据周边扫描算出更空旷的信道 {}。",
                    state.router.recommended_5g_channel
                ),
                action: format!(
                    "进入路由器后台 ({}) 将 5G 信道固定为 {} · 80MHz。",
                    state.router.admin_url, state.router.recommended_5g_channel
                ),
                severity: Severity::Warning,
            });
        }
        if wifi.band == Some(WifiBand::Band5GHz)
            && wifi.channel != 149
            && wifi.channel > 0
            && (wifi.country_code.is_empty()
                || wifi.country_code == "CN"
                || wifi.country_code == "US")
        {
            cards.push(PlainDiagnosis {
                title: format!("存在 Apple AWDL（隔空投送）跳频风险（当前 Ch {}）", wifi.channel),
                detail: "macOS 在中国区/美区固定使用 5GHz 149 信道与周边苹果设备进行隔空投送与接力握手；若路由器不在 149 信道，网卡会周期性切离当前信道引发 20–80ms 延迟毛刺。".into(),
                action: "若 149 信道周边较空旷，强烈建议将路由器 5G 信道设为 149（80MHz）以对齐 AWDL。".into(),
                severity: Severity::Info,
            });
        }
        if (52..=144).contains(&wifi.channel) {
            cards.push(PlainDiagnosis {
                title: format!("当前处于 DFS 雷达信道 (Ch {})", wifi.channel),
                detail:
                    "DFS 信道遇到气象/航空雷达信号会被强制退避断连 1 分钟，影响会议与游戏稳定性。"
                        .into(),
                action: "建议切换至非 DFS 的 36–48 或 149–161 信道。".into(),
                severity: Severity::Warning,
            });
        }
    } else if state.gateway_ip.is_some() {
        cards.push(PlainDiagnosis {
            title: "当前使用有线网络或非 Wi-Fi 接口".into(),
            detail: "有线以太网免受无线空口干扰，内网延迟通常稳定在 1ms 以内。".into(),
            action: "如需诊断家庭 Wi-Fi 频谱，请开启 Mac Wi-Fi 并连接路由器。".into(),
            severity: Severity::Good,
        });
    }

    if let Some(fastest) = state.dns_benchmarks.first()
        && let Some(ms) = fastest.rtt_ms
        && !fastest.is_system
    {
        cards.push(PlainDiagnosis {
            title: format!("发现更快的 DNS：{} ({:.1} ms)", fastest.name, ms),
            detail: format!(
                "当前系统 DNS 为 {}，实测 {} ({}) 解析响应最快。",
                if state.proxy.system_dns.is_empty() {
                    "默认 DHCP".to_string()
                } else {
                    state.proxy.system_dns.join(", ")
                },
                fastest.name,
                fastest.server
            ),
            action: format!(
                "可在「本机体检」页一键复制 networksetup 命令切换至 {}。",
                fastest.server
            ),
            severity: Severity::Info,
        });
    }

    if cards.is_empty() {
        cards.push(PlainDiagnosis {
            title: "无线与链路体检未见异常".into(),
            detail: format!(
                "当前综合健康分 {}/100，信号、信道与延迟均保持在健康阈值内。",
                state.health.total
            ),
            action: "可保持托盘常驻，自动记录 24h 延迟趋势与偶发毛刺事件。".into(),
            severity: Severity::Good,
        });
    }

    state.diagnoses = cards;
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Local;

    fn sample(seq: u64, rtt: Option<f64>) -> PingSample {
        PingSample {
            seq,
            timestamp: Local::now(),
            rtt_ms: rtt,
        }
    }

    #[test]
    fn ping_stats_computes_avg_jitter_loss() {
        let mut q = VecDeque::new();
        q.push_back(sample(1, Some(2.0)));
        q.push_back(sample(2, Some(6.0)));
        q.push_back(sample(3, Some(4.0)));
        q.push_back(sample(4, None));

        let stats = compute_ping_stats(&q);
        assert_eq!(stats.count, 4);
        assert!((stats.avg_ms.unwrap() - 4.0).abs() < 1e-6);
        assert!((stats.max_ms.unwrap() - 6.0).abs() < 1e-6);
        assert!((stats.jitter_ms.unwrap() - 3.0).abs() < 1e-6);
        assert!((stats.loss_pct - 25.0).abs() < 1e-6);
    }

    #[test]
    fn channel_recommender_prefers_clear_149_over_crowded_36() {
        let aps = vec![
            NearbyAp {
                ssid: "Neighbor1".into(),
                bssid: "00:11:22:33:44:01".into(),
                channel: 36,
                width_mhz: 80,
                band: WifiBand::Band5GHz,
                rssi_dbm: -52,
                noise_dbm: -92,
                is_current: false,
            },
            NearbyAp {
                ssid: "Neighbor2".into(),
                bssid: "00:11:22:33:44:02".into(),
                channel: 44,
                width_mhz: 80,
                band: WifiBand::Band5GHz,
                rssi_dbm: -58,
                noise_dbm: -92,
                is_current: false,
            },
        ];
        let mut router = RouterInfo::default();
        recommend_5g_channel(&aps, &mut router);
        assert_eq!(router.recommended_5g_channel, 149);
        assert_eq!(router.recommended_width_mhz, 80);
    }

    #[test]
    fn blame_identifies_wifi_vs_isp_vs_proxy() {
        let mut st = TelemetryState::default();
        st.gateway_ip = Some("192.168.31.1".into());
        st.wifi.connected = true;
        st.wifi.band = Some(WifiBand::Band5GHz);
        st.wifi.channel = 149;
        st.wifi.width_mhz = 80;
        st.wifi.rssi_dbm = -52;
        st.wifi.noise_dbm = -92;
        st.wifi.snr_db = 40;
        st.wifi.tx_rate_mbps = 866.0;

        // Case 1: High gateway latency -> WifiLocal
        st.gw_stats = PingStats {
            avg_ms: Some(35.0),
            max_ms: Some(62.0),
            jitter_ms: Some(12.0),
            loss_pct: 5.0,
            count: 30,
            ..PingStats::default()
        };
        st.wan_stats = PingStats {
            avg_ms: Some(45.0),
            count: 30,
            ..PingStats::default()
        };
        evaluate_diagnostics(&mut st);
        assert_eq!(st.blame.owner, BlameOwner::WifiLocal);

        // Case 2: Good Wi-Fi, bad ISP -> IspBroadband
        st.gw_stats = PingStats {
            avg_ms: Some(2.5),
            max_ms: Some(4.0),
            jitter_ms: Some(0.6),
            loss_pct: 0.0,
            count: 30,
            ..PingStats::default()
        };
        st.wan_stats = PingStats {
            avg_ms: Some(85.0),
            loss_pct: 0.0,
            count: 30,
            ..PingStats::default()
        };
        evaluate_diagnostics(&mut st);
        assert_eq!(st.blame.owner, BlameOwner::IspBroadband);

        // Case 3: Good Wi-Fi & ISP, slow overseas -> ProxyOrRemote
        st.wan_stats.avg_ms = Some(14.0);
        st.overseas_ms = Some(1650.0);
        evaluate_diagnostics(&mut st);
        assert_eq!(st.blame.owner, BlameOwner::ProxyOrRemote);

        // Case 4: Everything fast -> Healthy
        st.overseas_ms = Some(180.0);
        evaluate_diagnostics(&mut st);
        assert_eq!(st.blame.owner, BlameOwner::Healthy);
        assert!(st.health.total >= 90);
    }
}
