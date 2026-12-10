use std::collections::VecDeque;

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Good,
    Warning,
    Critical,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WifiBand {
    Band2GHz,
    Band5GHz,
    Band6GHz,
    Unknown,
}

impl WifiBand {
    pub fn label(self) -> &'static str {
        match self {
            WifiBand::Band2GHz => "2.4 GHz",
            WifiBand::Band5GHz => "5 GHz",
            WifiBand::Band6GHz => "6 GHz",
            WifiBand::Unknown => "未知频段",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WifiStatus {
    pub connected: bool,
    pub power_on: bool,
    pub interface_name: String,
    pub ssid: String,
    pub bssid: String,
    pub rssi_dbm: i32,
    pub noise_dbm: i32,
    pub snr_db: i32,
    pub channel: i32,
    pub width_mhz: u32,
    pub band: Option<WifiBand>,
    pub tx_rate_mbps: f64,
    pub phy_mode: String,
    pub country_code: String,
    pub security: String,
    pub mac_address: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NearbyAp {
    pub ssid: String,
    pub bssid: String,
    pub channel: i32,
    pub width_mhz: u32,
    pub band: WifiBand,
    pub rssi_dbm: i32,
    pub noise_dbm: i32,
    pub is_current: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceStats {
    pub name: String,
    pub mac: String,
    pub ips: Vec<String>,
    pub rx_bytes_per_sec: u64,
    pub tx_bytes_per_sec: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub is_active: bool,
    pub is_tun: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingSample {
    pub seq: u64,
    pub timestamp: DateTime<Local>,
    pub rtt_ms: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PingStats {
    pub avg_ms: Option<f64>,
    pub min_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: f64,
    pub count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlameOwner {
    Healthy,
    WifiLocal,
    IspBroadband,
    ProxyOrRemote,
    Offline,
}

impl BlameOwner {
    pub fn label(self) -> &'static str {
        match self {
            BlameOwner::Healthy => "全链路通畅",
            BlameOwner::WifiLocal => "室内 Wi-Fi / 局域网段异常",
            BlameOwner::IspBroadband => "国内宽带 / 运营商段偏慢",
            BlameOwner::ProxyOrRemote => "跨境 / 代理或目标服务偏慢",
            BlameOwner::Offline => "网络未连接",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentStatus {
    pub title: String,
    pub subtitle: String,
    pub latency_ms: Option<f64>,
    pub severity: Severity,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyBlame {
    pub owner: BlameOwner,
    pub verdict: String,
    pub wifi_segment: SegmentStatus,
    pub isp_segment: SegmentStatus,
    pub overseas_segment: SegmentStatus,
}

impl Default for LatencyBlame {
    fn default() -> Self {
        let pending = |title: &str, subtitle: &str| SegmentStatus {
            title: title.to_string(),
            subtitle: subtitle.to_string(),
            latency_ms: None,
            severity: Severity::Info,
            detail: "采集中…".to_string(),
        };
        Self {
            owner: BlameOwner::Healthy,
            verdict: "正在采集三段链路延迟，请稍候…".to_string(),
            wifi_segment: pending("本机 → 路由器", "室内 Wi-Fi 延迟与抖动"),
            isp_segment: pending("路由器 → 223.5.5.5", "国内宽带增量"),
            overseas_segment: pending("国内 → 海外 / AI", "跨境或代理延迟"),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HealthScore {
    pub total: u8,
    pub wifi_score: u8,
    pub lan_score: u8,
    pub wan_score: u8,
    pub grade: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlainDiagnosis {
    pub title: String,
    pub detail: String,
    pub action: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeMode {
    AutoProxy,
    Direct,
}

impl ProbeMode {
    pub fn label(self) -> &'static str {
        match self {
            ProbeMode::AutoProxy => "跟随代理",
            ProbeMode::Direct => "强制直连",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainTarget {
    pub id: String,
    pub name: String,
    pub url: String,
    pub mode: ProbeMode,
    pub builtin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainProbeRecord {
    pub timestamp: DateTime<Local>,
    pub ok: bool,
    pub status_code: Option<u16>,
    pub latency_ms: Option<f64>,
    pub cdn_pop: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainStatus {
    pub target: DomainTarget,
    pub last_latency_ms: Option<f64>,
    pub last_ok: Option<bool>,
    pub last_status_code: Option<u16>,
    pub last_cdn_pop: Option<String>,
    pub last_error: Option<String>,
    pub uptime_pct: f64,
    pub avg_ms: Option<f64>,
    pub peak_ms: Option<f64>,
    pub samples: VecDeque<DomainProbeRecord>,
}

impl DomainStatus {
    pub fn new(target: DomainTarget) -> Self {
        Self {
            target,
            last_latency_ms: None,
            last_ok: None,
            last_status_code: None,
            last_cdn_pop: None,
            last_error: None,
            uptime_pct: 100.0,
            avg_ms: None,
            peak_ms: None,
            samples: VecDeque::with_capacity(2880),
        }
    }

    pub fn push_record(&mut self, rec: DomainProbeRecord) {
        self.last_ok = Some(rec.ok);
        self.last_latency_ms = rec.latency_ms;
        self.last_status_code = rec.status_code;
        if rec.cdn_pop.is_some() {
            self.last_cdn_pop = rec.cdn_pop.clone();
        }
        self.last_error = rec.error.clone();
        self.samples.push_back(rec);
        while self.samples.len() > 2880 {
            self.samples.pop_front();
        }
        self.recompute_stats();
    }

    pub fn recompute_stats(&mut self) {
        if self.samples.is_empty() {
            return;
        }
        let ok_count = self.samples.iter().filter(|s| s.ok).count();
        self.uptime_pct = (ok_count as f64 / self.samples.len() as f64) * 100.0;
        let lats: Vec<f64> = self.samples.iter().filter_map(|s| s.latency_ms).collect();
        if !lats.is_empty() {
            let sum: f64 = lats.iter().sum();
            self.avg_ms = Some(sum / lats.len() as f64);
            self.peak_ms = lats.iter().copied().reduce(f64::max);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryPoint {
    pub timestamp: DateTime<Local>,
    pub gw_avg_ms: Option<f64>,
    pub gw_peak_ms: Option<f64>,
    pub wan_ms: Option<f64>,
    pub health_score: u8,
    pub rx_kbps: f64,
    pub tx_kbps: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyEvent {
    pub timestamp: DateTime<Local>,
    pub category: String,
    pub severity: Severity,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsBenchmark {
    pub name: String,
    pub server: String,
    pub rtt_ms: Option<f64>,
    pub ok: bool,
    pub is_system: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProxyAudit {
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    pub socks_proxy: Option<String>,
    pub env_proxy: Option<String>,
    pub tun_interfaces: Vec<String>,
    pub system_dns: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub preferred_wifi_order: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouterInfo {
    pub gateway_ip: Option<String>,
    pub gateway_mac: Option<String>,
    pub brand: String,
    pub admin_url: String,
    pub mesh_nodes: Vec<String>,
    pub recommended_5g_channel: i32,
    pub recommended_width_mhz: u32,
    pub channel_reason: String,
    pub steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineSnapshot {
    pub label: String,
    pub captured_at: DateTime<Local>,
    pub ssid: String,
    pub band: String,
    pub channel: i32,
    pub width_mhz: u32,
    pub rssi_dbm: i32,
    pub noise_dbm: i32,
    pub tx_rate_mbps: f64,
    pub health_score: u8,
    pub ping_stats: PingStats,
    pub ping_series: Vec<Option<f64>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SnapshotStore {
    pub baseline: Option<BaselineSnapshot>,
    pub after: Option<BaselineSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiEndpointProbe {
    pub host: String,
    pub role: String,
    pub ok: bool,
    pub status_code: Option<u16>,
    pub latency_ms: Option<f64>,
    pub cdn_pop: Option<String>,
    pub cf_blocked: bool,
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AiDiagReport {
    pub running: bool,
    pub last_run: Option<DateTime<Local>>,
    pub egress_ip: Option<String>,
    pub egress_org: Option<String>,
    pub egress_country: Option<String>,
    pub egress_city: Option<String>,
    #[serde(default)]
    pub google_geo_country: Option<String>,
    #[serde(default)]
    pub google_geo_source: Option<String>,
    #[serde(default)]
    pub location_supported: Option<bool>,
    #[serde(default)]
    pub location_error_code: Option<String>,
    #[serde(default)]
    pub location_verdict: Option<String>,
    pub risk_level: String,
    pub ipv6_leak: bool,
    pub tun_active: bool,
    pub probes: Vec<AiEndpointProbe>,
    pub findings: Vec<PlainDiagnosis>,
    pub fix_command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTarget {
    pub id: String,
    pub name: String,
    pub host: String,
    pub url: String,
    pub builtin: bool,
}

pub fn default_route_targets() -> Vec<RouteTarget> {
    vec![
        RouteTarget {
            id: "antigravity".into(),
            name: "Google Antigravity".into(),
            host: "cloudcode-pa.googleapis.com".into(),
            url: "https://generativelanguage.googleapis.com/v1beta/models".into(),
            builtin: true,
        },
        RouteTarget {
            id: "claude".into(),
            name: "Claude (Anthropic)".into(),
            host: "api.anthropic.com".into(),
            url: "https://api.anthropic.com/".into(),
            builtin: true,
        },
        RouteTarget {
            id: "codex".into(),
            name: "Codex (OpenAI)".into(),
            host: "api.openai.com".into(),
            url: "https://api.openai.com/v1/models".into(),
            builtin: true,
        },
    ]
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GeoPoint {
    pub ip: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub isp: Option<String>,
    pub asn: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteHop {
    pub hop: u8,
    pub ip: Option<String>,
    pub rtt_ms: Option<f64>,
    #[serde(default)]
    pub loss_pct: Option<f64>,
    #[serde(default)]
    pub sent: u8,
    #[serde(default)]
    pub last_ms: Option<f64>,
    #[serde(default)]
    pub best_ms: Option<f64>,
    #[serde(default)]
    pub worst_ms: Option<f64>,
    #[serde(default)]
    pub stdev_ms: Option<f64>,
    pub city: Option<String>,
    pub country: Option<String>,
    #[serde(default)]
    pub lat: Option<f64>,
    #[serde(default)]
    pub lon: Option<f64>,
    pub asn: Option<String>,
    pub carrier_tag: Option<String>,
    pub is_private: bool,
    pub is_fake_ip: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BgpHopNode {
    pub asn: String,
    pub name: String,
    pub role: String,
    #[serde(default)]
    pub city: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BgpRouteHint {
    pub source_asn: String,
    pub source_label: String,
    pub target_asn: String,
    pub match_type: String,
    pub rrc_location: String,
    pub disclaimer: String,
    pub hops: Vec<BgpHopNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRouteSummary {
    pub id: String,
    #[serde(default)]
    pub builtin: bool,
    pub name: String,
    pub host: String,
    pub resolved_ip: Option<String>,
    pub is_fake_ip: bool,
    pub via_mode: String,
    pub ok: bool,
    pub status_code: Option<u16>,
    pub total_ms: Option<f64>,
    pub direct_ms: Option<f64>,
    pub cdn_pop: Option<String>,
    pub edge_city: Option<String>,
    pub edge_country: Option<String>,
    pub edge_lat: Option<f64>,
    pub edge_lon: Option<f64>,
    pub google_gl: Option<String>,
    pub verdict: String,
    pub severity: Severity,
    #[serde(default)]
    pub trace_engine: String,
    pub hops: Vec<RouteHop>,
    #[serde(default)]
    pub bgp_as_path: Option<BgpRouteHint>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteTopologyReport {
    pub running: bool,
    pub last_run: Option<DateTime<Local>>,
    pub local_geo: GeoPoint,
    #[serde(default)]
    pub proxy_entry_geo: Option<GeoPoint>,
    #[serde(default)]
    pub proxy_entry_rtt_ms: Option<f64>,
    #[serde(default)]
    pub transit_mode: String,
    pub egress_geo: GeoPoint,
    pub proxy_mode: String,
    pub backbone_tag: String,
    #[serde(default)]
    pub trace_engine: String,
    pub underlay_hops: Vec<RouteHop>,
    pub services: Vec<ServiceRouteSummary>,
}

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn app_version_tag() -> String {
    format!("v{APP_VERSION}")
}

pub fn app_about_summary() -> String {
    format!(
        "Network Doctor v{APP_VERSION} · {} ({}) · Rust Single-Core",
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryState {
    pub app_version: String,
    pub revision: u64,
    pub updated_at: DateTime<Local>,
    pub paused: bool,
    pub scanning_wifi: bool,
    pub burst_running: bool,
    pub dns_running: bool,
    pub wifi: WifiStatus,
    pub nearby_aps: Vec<NearbyAp>,
    pub interfaces: Vec<InterfaceStats>,
    pub total_rx_bps: u64,
    pub total_tx_bps: u64,
    pub gateway_ip: Option<String>,
    pub gw_samples: VecDeque<PingSample>,
    pub gw_stats: PingStats,
    pub wan_samples: VecDeque<PingSample>,
    pub wan_stats: PingStats,
    pub overseas_ms: Option<f64>,
    pub health: HealthScore,
    pub blame: LatencyBlame,
    pub diagnoses: Vec<PlainDiagnosis>,
    pub router: RouterInfo,
    pub proxy: ProxyAudit,
    pub dns_benchmarks: Vec<DnsBenchmark>,
    pub domains: Vec<DomainStatus>,
    pub history: VecDeque<HistoryPoint>,
    pub events: VecDeque<AnomalyEvent>,
    pub snapshots: SnapshotStore,
    pub claude_diag: AiDiagReport,
    pub gemini_diag: AiDiagReport,
    pub route_targets: Vec<RouteTarget>,
    pub route_topology: RouteTopologyReport,
    pub status_banner: Option<String>,
}

impl Default for TelemetryState {
    fn default() -> Self {
        Self {
            app_version: app_version_tag(),
            revision: 1,
            updated_at: Local::now(),
            paused: false,
            scanning_wifi: false,
            burst_running: false,
            dns_running: false,
            wifi: WifiStatus::default(),
            nearby_aps: Vec::new(),
            interfaces: Vec::new(),
            total_rx_bps: 0,
            total_tx_bps: 0,
            gateway_ip: None,
            gw_samples: VecDeque::with_capacity(60),
            gw_stats: PingStats::default(),
            wan_samples: VecDeque::with_capacity(60),
            wan_stats: PingStats::default(),
            overseas_ms: None,
            health: HealthScore {
                total: 0,
                wifi_score: 0,
                lan_score: 0,
                wan_score: 0,
                grade: "初始化".to_string(),
                summary: "正在采集本机网络与 Wi-Fi 状态…".to_string(),
            },
            blame: LatencyBlame::default(),
            diagnoses: Vec::new(),
            router: RouterInfo::default(),
            proxy: ProxyAudit::default(),
            dns_benchmarks: Vec::new(),
            domains: Vec::new(),
            history: VecDeque::with_capacity(2880),
            events: VecDeque::with_capacity(200),
            snapshots: SnapshotStore::default(),
            claude_diag: AiDiagReport::default(),
            gemini_diag: AiDiagReport::default(),
            route_targets: default_route_targets(),
            route_topology: RouteTopologyReport::default(),
            status_banner: None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum WorkerCommand {
    RefreshAll,
    ScanWifiSpectrum,
    RunBurst30,
    RunDnsBenchmark,
    RunSystemAudit,
    ProbeAllDomains,
    AddDomain {
        name: String,
        url: String,
        mode: ProbeMode,
    },
    RemoveDomain(String),
    SaveBaseline,
    RunClaudeDiag,
    RunGeminiDiag,
    RunRouteTrace,
    AddRouteTarget {
        name: String,
        host_or_url: String,
    },
    RemoveRouteTarget(String),
    TogglePause,
    ShowAboutVersion,
}

pub fn default_domains() -> Vec<DomainTarget> {
    vec![
        DomainTarget {
            id: "google".into(),
            name: "Google".into(),
            url: "https://www.google.com/generate_204".into(),
            mode: ProbeMode::AutoProxy,
            builtin: true,
        },
        DomainTarget {
            id: "openai".into(),
            name: "OpenAI API".into(),
            url: "https://api.openai.com/v1/models".into(),
            mode: ProbeMode::AutoProxy,
            builtin: true,
        },
        DomainTarget {
            id: "claude".into(),
            name: "Claude (Anthropic)".into(),
            url: "https://api.anthropic.com/".into(),
            mode: ProbeMode::AutoProxy,
            builtin: true,
        },
        DomainTarget {
            id: "github".into(),
            name: "GitHub".into(),
            url: "https://api.github.com/".into(),
            mode: ProbeMode::AutoProxy,
            builtin: true,
        },
        DomainTarget {
            id: "cloudflare".into(),
            name: "Cloudflare".into(),
            url: "https://www.cloudflare.com/cdn-cgi/trace".into(),
            mode: ProbeMode::AutoProxy,
            builtin: true,
        },
        DomainTarget {
            id: "alidns".into(),
            name: "阿里公共 DNS (国内直连)".into(),
            url: "https://dns.alidns.com/resolve?name=example.com&type=A".into(),
            mode: ProbeMode::Direct,
            builtin: true,
        },
    ]
}

pub fn format_bytes_per_sec(bps: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bps as f64;
    if b >= GB {
        format!("{:.2} GB/s", b / GB)
    } else if b >= MB {
        format!("{:.2} MB/s", b / MB)
    } else if b >= KB {
        format!("{:.1} KB/s", b / KB)
    } else {
        format!("{bps} B/s")
    }
}

pub fn format_bytes_total(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}
