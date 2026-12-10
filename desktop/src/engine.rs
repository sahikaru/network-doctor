use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use chrono::Local;

use crate::collectors::{probe, route, system, wifi};
use crate::diagnostics::{compute_ping_stats, evaluate_diagnostics};
use crate::model::{
    AnomalyEvent, BaselineSnapshot, DomainStatus, DomainTarget, HistoryPoint, PingSample,
    RouteTarget, Severity, TelemetryState, WorkerCommand,
};
use crate::storage::Storage;

pub type WakeFn = Arc<dyn Fn() + Send + Sync>;

pub struct EngineHandle {
    pub state: Arc<Mutex<TelemetryState>>,
    pub cmd_tx: mpsc::Sender<WorkerCommand>,
    pub waker: Arc<Mutex<Option<WakeFn>>>,
}

impl EngineHandle {
    pub fn start() -> Self {
        let storage = Arc::new(Storage::open());
        let mut init = TelemetryState::default();
        let domain_targets = storage.load_domains();
        init.domains = domain_targets.into_iter().map(DomainStatus::new).collect();
        init.route_targets = storage.load_route_targets();
        init.snapshots = storage.load_snapshots();
        init.history = storage.load_history_24h();
        init.events = storage.load_events_24h();

        let state = Arc::new(Mutex::new(init));
        let waker: Arc<Mutex<Option<WakeFn>>> = Arc::new(Mutex::new(None));
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
        let rf_scan_guard = Arc::new(AtomicBool::new(false));

        // 1) Command processor thread
        {
            let state = Arc::clone(&state);
            let waker = Arc::clone(&waker);
            let storage = Arc::clone(&storage);
            let rf_guard = Arc::clone(&rf_scan_guard);
            thread::Builder::new()
                .name("nd-cmd".into())
                .spawn(move || {
                    command_loop(cmd_rx, state, waker, storage, rf_guard);
                })
                .expect("spawn command thread");
        }

        // 2) Fast 1s real-time collector thread
        {
            let state = Arc::clone(&state);
            let waker = Arc::clone(&waker);
            let storage = Arc::clone(&storage);
            let rf_guard = Arc::clone(&rf_scan_guard);
            let boot_tx = cmd_tx.clone();
            thread::Builder::new()
                .name("nd-realtime".into())
                .spawn(move || {
                    // Populate interfaces once before firing initial system audit to avoid empty-interface boot race.
                    let mut if_collector = system::InterfaceCollector::new();
                    let (interfaces, total_rx, total_tx) = if_collector.poll();
                    {
                        let mut st = state.lock().unwrap();
                        st.interfaces = interfaces;
                        st.total_rx_bps = total_rx;
                        st.total_tx_bps = total_tx;
                    }
                    let _ = boot_tx.send(WorkerCommand::RunSystemAudit);
                    let _ = boot_tx.send(WorkerCommand::RunDnsBenchmark);
                    let _ = boot_tx.send(WorkerCommand::ScanWifiSpectrum);
                    let _ = boot_tx.send(WorkerCommand::ProbeAllDomains);
                    realtime_loop(state, waker, storage, rf_guard, if_collector);
                })
                .expect("spawn realtime thread");
        }

        // 3) 30s 24h Watch & history archive thread
        {
            let state = Arc::clone(&state);
            let waker = Arc::clone(&waker);
            let storage = Arc::clone(&storage);
            thread::Builder::new()
                .name("nd-watch24".into())
                .spawn(move || {
                    watch24_loop(state, waker, storage);
                })
                .expect("spawn watch24 thread");
        }

        Self {
            state,
            cmd_tx,
            waker,
        }
    }

    pub fn set_waker(&self, w: WakeFn) {
        let mut slot = self.waker.lock().unwrap();
        *slot = Some(w);
    }

    pub fn send(&self, cmd: WorkerCommand) {
        let _ = self.cmd_tx.send(cmd);
    }
}

fn notify_ui(waker: &Arc<Mutex<Option<WakeFn>>>) {
    if let Some(w) = waker.lock().unwrap().as_ref() {
        (w)();
    }
}

fn push_event(
    state: &mut TelemetryState,
    storage: &Storage,
    category: &str,
    severity: Severity,
    message: String,
) {
    let ev = AnomalyEvent {
        timestamp: Local::now(),
        category: category.to_string(),
        severity,
        message,
    };
    storage.append_event(&ev);
    state.events.push_front(ev);
    while state.events.len() > 200 {
        state.events.pop_back();
    }
}

fn realtime_loop(
    state: Arc<Mutex<TelemetryState>>,
    waker: Arc<Mutex<Option<WakeFn>>>,
    storage: Arc<Storage>,
    rf_guard: Arc<AtomicBool>,
    mut if_collector: system::InterfaceCollector,
) {
    let mut seq = 0u64;
    let mut last_channel = 0i32;
    let mut last_gw_refresh = Instant::now() - Duration::from_secs(60);
    let mut cached_gw: Option<String> = None;

    loop {
        let tick_start = Instant::now();
        seq += 1;

        let paused = state.lock().unwrap().paused;
        let (interfaces, total_rx, total_tx) = if_collector.poll();
        let wifi_status = wifi::collect_wifi_status();

        if last_gw_refresh.elapsed() >= Duration::from_secs(10) || cached_gw.is_none() {
            cached_gw = system::detect_default_gateway();
            last_gw_refresh = Instant::now();
        }

        let skip_ping = paused || rf_guard.load(Ordering::Relaxed);
        let (gw_rtt, wan_rtt) = if skip_ping {
            (None, None)
        } else {
            // Run WAN ping on a helper thread while probing gateway on the current thread
            // to halve per-second OS thread spawning overhead.
            let wan_handle = thread::spawn(|| probe::ping_once("223.5.5.5"));
            let gw_rtt = cached_gw.as_deref().and_then(probe::ping_once);
            (gw_rtt, wan_handle.join().ok().flatten())
        };

        {
            let mut st = state.lock().unwrap();
            if last_channel > 0
                && wifi_status.connected
                && wifi_status.channel > 0
                && wifi_status.channel != last_channel
            {
                push_event(
                    &mut st,
                    &storage,
                    "Wi-Fi 切换",
                    Severity::Warning,
                    format!(
                        "无线信道由 Ch {} 切换至 Ch {} ({})",
                        last_channel,
                        wifi_status.channel,
                        wifi_status.band.map(|b| b.label()).unwrap_or("--")
                    ),
                );
            }
            if wifi_status.connected && wifi_status.channel > 0 {
                last_channel = wifi_status.channel;
            }

            st.interfaces = interfaces;
            st.total_rx_bps = total_rx;
            st.total_tx_bps = total_tx;
            st.wifi = wifi_status;
            st.gateway_ip = cached_gw.clone();

            if !skip_ping {
                if cached_gw.is_some() {
                    let sample = PingSample {
                        seq,
                        timestamp: Local::now(),
                        rtt_ms: gw_rtt,
                    };
                    if let Some(ms) = gw_rtt {
                        if ms >= 25.0 {
                            push_event(
                                &mut st,
                                &storage,
                                "网关毛刺",
                                Severity::Warning,
                                format!("网关延迟突发毛刺 {ms:.1} ms (≥25ms)"),
                            );
                        }
                    } else {
                        push_event(
                            &mut st,
                            &storage,
                            "局域网丢包",
                            Severity::Critical,
                            format!(
                                "网关 {} 本次 Ping 超时丢包",
                                cached_gw.as_deref().unwrap_or("--")
                            ),
                        );
                    }
                    st.gw_samples.push_back(sample);
                    while st.gw_samples.len() > 30 {
                        st.gw_samples.pop_front();
                    }
                    st.gw_stats = compute_ping_stats(&st.gw_samples);
                }

                let wan_sample = PingSample {
                    seq,
                    timestamp: Local::now(),
                    rtt_ms: wan_rtt,
                };
                st.wan_samples.push_back(wan_sample);
                while st.wan_samples.len() > 30 {
                    st.wan_samples.pop_front();
                }
                st.wan_stats = compute_ping_stats(&st.wan_samples);
            }

            evaluate_diagnostics(&mut st);
            st.updated_at = Local::now();
            st.revision += 1;
        }
        notify_ui(&waker);

        let elapsed = tick_start.elapsed();
        if elapsed < Duration::from_secs(1) {
            thread::sleep(Duration::from_secs(1) - elapsed);
        }
    }
}

fn run_domain_probes(
    state: &Arc<Mutex<TelemetryState>>,
    waker: &Arc<Mutex<Option<WakeFn>>>,
    storage: &Arc<Storage>,
) {
    let (targets, proxy) = {
        let st = state.lock().unwrap();
        let targets: Vec<DomainTarget> = st.domains.iter().map(|d| d.target.clone()).collect();
        (targets, st.proxy.clone())
    };

    let handles: Vec<_> = targets
        .into_iter()
        .map(|target| {
            let proxy = proxy.clone();
            thread::spawn(move || {
                let rec = probe::probe_domain(&target, &proxy);
                (target.id, target.name, rec)
            })
        })
        .collect();

    let results: Vec<_> = handles.into_iter().filter_map(|h| h.join().ok()).collect();

    {
        let mut st = state.lock().unwrap();
        let mut overseas_sum = 0.0f64;
        let mut overseas_cnt = 0usize;

        for (id, name, rec) in results {
            if !rec.ok {
                push_event(
                    &mut st,
                    storage,
                    "域名不可达",
                    Severity::Critical,
                    format!(
                        "{} 探测失败 ({})",
                        name,
                        rec.error.as_deref().unwrap_or("超时")
                    ),
                );
            } else if let Some(ms) = rec.latency_ms
                && ms >= 1800.0
            {
                push_event(
                    &mut st,
                    storage,
                    "高延迟告警",
                    Severity::Warning,
                    format!("{name} 响应高达 {ms:.0} ms (≥1800ms)"),
                );
            }

            if id != "alidns"
                && rec.ok
                && let Some(ms) = rec.latency_ms
            {
                overseas_sum += ms;
                overseas_cnt += 1;
            }

            if let Some(slot) = st.domains.iter_mut().find(|d| d.target.id == id) {
                slot.push_record(rec);
            }
        }

        if overseas_cnt > 0 {
            st.overseas_ms = Some(overseas_sum / overseas_cnt as f64);
        } else if !st.domains.is_empty() {
            // Clear stale latency when all monitored overseas targets fail.
            st.overseas_ms = None;
        }
        evaluate_diagnostics(&mut st);
        st.revision += 1;
    }
    notify_ui(waker);
}

fn watch24_loop(
    state: Arc<Mutex<TelemetryState>>,
    waker: Arc<Mutex<Option<WakeFn>>>,
    storage: Arc<Storage>,
) {
    thread::sleep(Duration::from_secs(12));
    loop {
        run_domain_probes(&state, &waker, &storage);

        {
            let mut st = state.lock().unwrap();
            let pt = HistoryPoint {
                timestamp: Local::now(),
                gw_avg_ms: st.gw_stats.avg_ms,
                gw_peak_ms: st.gw_stats.max_ms,
                wan_ms: st.wan_stats.avg_ms,
                health_score: st.health.total,
                rx_kbps: st.total_rx_bps as f64 / 1024.0,
                tx_kbps: st.total_tx_bps as f64 / 1024.0,
            };
            storage.append_history(&pt);
            st.history.push_back(pt);
            while st.history.len() > 2880 {
                st.history.pop_front();
            }
            st.revision += 1;
        }
        notify_ui(&waker);

        thread::sleep(Duration::from_secs(30));
    }
}

fn command_loop(
    rx: mpsc::Receiver<WorkerCommand>,
    state: Arc<Mutex<TelemetryState>>,
    waker: Arc<Mutex<Option<WakeFn>>>,
    storage: Arc<Storage>,
    rf_guard: Arc<AtomicBool>,
) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            WorkerCommand::TogglePause => {
                let mut st = state.lock().unwrap();
                st.paused = !st.paused;
                st.status_banner = Some(if st.paused {
                    "已暂停实时 Ping 探测".into()
                } else {
                    "已恢复实时 Ping 探测".into()
                });
                st.revision += 1;
                drop(st);
                notify_ui(&waker);
            }
            WorkerCommand::RefreshAll => {
                let st2 = Arc::clone(&state);
                let wk2 = Arc::clone(&waker);
                let sg2 = Arc::clone(&storage);
                let rf2 = Arc::clone(&rf_guard);
                thread::spawn(move || {
                    thread::scope(|s| {
                        s.spawn(|| do_system_audit(&st2, &wk2));
                        s.spawn(|| do_dns_benchmark(&st2, &wk2));
                        s.spawn(|| do_wifi_scan(&st2, &wk2, &rf2));
                        s.spawn(|| run_domain_probes(&st2, &wk2, &sg2));
                    });
                });
            }
            WorkerCommand::ScanWifiSpectrum => {
                let st2 = Arc::clone(&state);
                let wk2 = Arc::clone(&waker);
                let rf2 = Arc::clone(&rf_guard);
                thread::spawn(move || do_wifi_scan(&st2, &wk2, &rf2));
            }
            WorkerCommand::RunSystemAudit => {
                let st2 = Arc::clone(&state);
                let wk2 = Arc::clone(&waker);
                thread::spawn(move || do_system_audit(&st2, &wk2));
            }
            WorkerCommand::RunDnsBenchmark => {
                let st2 = Arc::clone(&state);
                let wk2 = Arc::clone(&waker);
                thread::spawn(move || do_dns_benchmark(&st2, &wk2));
            }
            WorkerCommand::ProbeAllDomains => {
                let st2 = Arc::clone(&state);
                let wk2 = Arc::clone(&waker);
                let sg2 = Arc::clone(&storage);
                thread::spawn(move || run_domain_probes(&st2, &wk2, &sg2));
            }
            WorkerCommand::SaveBaseline => {
                let mut st = state.lock().unwrap();
                let snap = make_snapshot("优化前基准", &st);
                st.snapshots.baseline = Some(snap);
                storage.save_snapshots(&st.snapshots);
                st.status_banner = Some("已保存当前状态为「优化前基准」快照".into());
                st.revision += 1;
                drop(st);
                notify_ui(&waker);
            }
            WorkerCommand::RunBurst30 => {
                let st2 = Arc::clone(&state);
                let wk2 = Arc::clone(&waker);
                let sg2 = Arc::clone(&storage);
                thread::spawn(move || do_burst_30(&st2, &wk2, &sg2));
            }
            WorkerCommand::AddDomain { name, url, mode } => {
                let normalized_url = if url.starts_with("http://") || url.starts_with("https://") {
                    url
                } else {
                    format!("https://{url}")
                };
                let id = format!("custom-{}", Local::now().timestamp_millis());
                let target = DomainTarget {
                    id,
                    name: if name.trim().is_empty() {
                        normalized_url
                            .trim_start_matches("https://")
                            .trim_start_matches("http://")
                            .split('/')
                            .next()
                            .unwrap_or("自定义域名")
                            .to_string()
                    } else {
                        name.trim().to_string()
                    },
                    url: normalized_url,
                    mode,
                    builtin: false,
                };
                {
                    let mut st = state.lock().unwrap();
                    st.domains.push(DomainStatus::new(target));
                    let all_targets: Vec<DomainTarget> =
                        st.domains.iter().map(|d| d.target.clone()).collect();
                    storage.save_domains(&all_targets);
                    st.status_banner = Some("已添加自定义监控域名，正在立即探测…".into());
                    st.revision += 1;
                }
                notify_ui(&waker);
                let st2 = Arc::clone(&state);
                let wk2 = Arc::clone(&waker);
                let sg2 = Arc::clone(&storage);
                thread::spawn(move || run_domain_probes(&st2, &wk2, &sg2));
            }
            WorkerCommand::RemoveDomain(id) => {
                let mut st = state.lock().unwrap();
                st.domains.retain(|d| d.target.id != id);
                let all_targets: Vec<DomainTarget> =
                    st.domains.iter().map(|d| d.target.clone()).collect();
                storage.save_domains(&all_targets);
                st.revision += 1;
                drop(st);
                notify_ui(&waker);
            }
            WorkerCommand::RunClaudeDiag => {
                let st2 = Arc::clone(&state);
                let wk2 = Arc::clone(&waker);
                thread::spawn(move || {
                    let interfaces = {
                        let mut st = st2.lock().unwrap();
                        st.claude_diag.running = true;
                        st.revision += 1;
                        st.interfaces.clone()
                    };
                    notify_ui(&wk2);
                    // Refresh live proxy & TUN state right before probing so toggles in Clash Verge take effect immediately.
                    let proxy = system::audit_proxy_and_system(&interfaces);
                    let report = probe::run_claude_diagnostics(&proxy);
                    let mut st = st2.lock().unwrap();
                    st.proxy = proxy;
                    st.claude_diag = report;
                    st.revision += 1;
                    drop(st);
                    notify_ui(&wk2);
                });
            }
            WorkerCommand::RunGeminiDiag => {
                let st2 = Arc::clone(&state);
                let wk2 = Arc::clone(&waker);
                thread::spawn(move || {
                    let interfaces = {
                        let mut st = st2.lock().unwrap();
                        st.gemini_diag.running = true;
                        st.revision += 1;
                        st.interfaces.clone()
                    };
                    notify_ui(&wk2);
                    // Refresh live proxy & TUN state right before probing so toggles in Clash Verge take effect immediately.
                    let proxy = system::audit_proxy_and_system(&interfaces);
                    let report = probe::run_gemini_diagnostics(&proxy);
                    let mut st = st2.lock().unwrap();
                    st.proxy = proxy;
                    st.gemini_diag = report;
                    st.revision += 1;
                    drop(st);
                    notify_ui(&wk2);
                });
            }
            WorkerCommand::RunRouteTrace => {
                let st2 = Arc::clone(&state);
                let wk2 = Arc::clone(&waker);
                thread::spawn(move || do_route_trace(&st2, &wk2));
            }
            WorkerCommand::AddRouteTarget { name, host_or_url } => {
                if let Some(target) = build_custom_route_target(&name, &host_or_url) {
                    {
                        let mut st = state.lock().unwrap();
                        if !st
                            .route_targets
                            .iter()
                            .any(|t| t.host.eq_ignore_ascii_case(&target.host))
                        {
                            st.route_targets.push(target.clone());
                            storage.save_route_targets(&st.route_targets);
                            st.status_banner = Some(format!(
                                "已添加路由检测目标 {} ({})，正在探测全链路…",
                                target.name, target.host
                            ));
                        } else {
                            st.status_banner = Some(format!(
                                "{} 已在路由检测列表中，正在刷新全链路…",
                                target.host
                            ));
                        }
                        st.revision += 1;
                    }
                    notify_ui(&waker);
                    let st2 = Arc::clone(&state);
                    let wk2 = Arc::clone(&waker);
                    thread::spawn(move || do_route_trace(&st2, &wk2));
                }
            }
            WorkerCommand::RemoveRouteTarget(id) => {
                let mut st = state.lock().unwrap();
                st.route_targets.retain(|t| t.builtin || t.id != id);
                st.route_topology
                    .services
                    .retain(|s| s.builtin || s.id != id);
                storage.save_route_targets(&st.route_targets);
                st.revision += 1;
                drop(st);
                notify_ui(&waker);
            }
            WorkerCommand::ShowAboutVersion => {
                let mut st = state.lock().unwrap();
                st.status_banner = Some(crate::model::app_about_summary());
                st.revision += 1;
                drop(st);
                notify_ui(&waker);
            }
        }
    }
}

fn build_custom_route_target(name: &str, host_or_url: &str) -> Option<RouteTarget> {
    let raw = host_or_url.trim();
    if raw.is_empty() {
        return None;
    }
    let url = if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.to_string()
    } else {
        format!("https://{raw}/")
    };
    let without_scheme = url
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let authority = without_scheme.split('/').next().unwrap_or("").trim();
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    let display_name = if name.trim().is_empty() {
        host.clone()
    } else {
        name.trim().to_string()
    };
    Some(RouteTarget {
        id: format!("custom-{}", Local::now().timestamp_millis()),
        name: display_name,
        host,
        url,
        builtin: false,
    })
}

fn do_route_trace(state: &Arc<Mutex<TelemetryState>>, waker: &Arc<Mutex<Option<WakeFn>>>) {
    let (interfaces, gw_ip, phys_iface, targets) = {
        let mut st = state.lock().unwrap();
        if st.route_topology.running {
            return;
        }
        st.route_topology.running = true;
        st.revision += 1;
        let phys = if !st.wifi.interface_name.is_empty() {
            Some(st.wifi.interface_name.clone())
        } else {
            st.interfaces
                .iter()
                .find(|i| i.name.starts_with("en") && !i.ips.is_empty())
                .map(|i| i.name.clone())
        };
        (
            st.interfaces.clone(),
            st.gateway_ip.clone(),
            phys,
            st.route_targets.clone(),
        )
    };
    notify_ui(waker);

    let proxy = system::audit_proxy_and_system(&interfaces);
    let report =
        route::collect_route_topology(&proxy, gw_ip.as_deref(), phys_iface.as_deref(), &targets);
    {
        let mut st = state.lock().unwrap();
        st.proxy = proxy;
        st.route_topology = report;
        st.revision += 1;
    }
    notify_ui(waker);
}

fn do_wifi_scan(
    state: &Arc<Mutex<TelemetryState>>,
    waker: &Arc<Mutex<Option<WakeFn>>>,
    rf_guard: &Arc<AtomicBool>,
) {
    if rf_guard.swap(true, Ordering::SeqCst) {
        return;
    }
    let (bssid, channel) = {
        let mut st = state.lock().unwrap();
        st.scanning_wifi = true;
        st.revision += 1;
        (st.wifi.bssid.clone(), st.wifi.channel)
    };
    notify_ui(waker);

    let aps = wifi::scan_nearby_aps(&bssid, channel);
    rf_guard.store(false, Ordering::SeqCst);

    {
        let mut st = state.lock().unwrap();
        st.scanning_wifi = false;
        st.nearby_aps = aps;
        evaluate_diagnostics(&mut st);
        st.status_banner = Some(format!(
            "频谱扫描完成：发现 {} 个周边无线 AP",
            st.nearby_aps.len()
        ));
        st.revision += 1;
    }
    notify_ui(waker);
}

fn do_system_audit(state: &Arc<Mutex<TelemetryState>>, waker: &Arc<Mutex<Option<WakeFn>>>) {
    let (cached_gw, interfaces) = {
        let st = state.lock().unwrap();
        (st.gateway_ip.clone(), st.interfaces.clone())
    };
    // Perform external gateway discovery outside the state mutex.
    let gw_ip = cached_gw.or_else(system::detect_default_gateway);
    let router = system::audit_router(gw_ip.as_deref());
    let proxy = system::audit_proxy_and_system(&interfaces);

    {
        let mut st = state.lock().unwrap();
        st.router = router;
        st.proxy = proxy;
        evaluate_diagnostics(&mut st);
        st.revision += 1;
    }
    notify_ui(waker);
}

fn do_dns_benchmark(state: &Arc<Mutex<TelemetryState>>, waker: &Arc<Mutex<Option<WakeFn>>>) {
    let sys_dns = {
        let mut st = state.lock().unwrap();
        st.dns_running = true;
        st.revision += 1;
        st.proxy.system_dns.clone()
    };
    notify_ui(waker);

    let benches = system::run_dns_benchmarks(&sys_dns);

    {
        let mut st = state.lock().unwrap();
        st.dns_running = false;
        st.dns_benchmarks = benches;
        evaluate_diagnostics(&mut st);
        st.revision += 1;
    }
    notify_ui(waker);
}

fn do_burst_30(
    state: &Arc<Mutex<TelemetryState>>,
    waker: &Arc<Mutex<Option<WakeFn>>>,
    storage: &Arc<Storage>,
) {
    let cached_gw = {
        let mut st = state.lock().unwrap();
        if st.burst_running {
            return;
        }
        st.burst_running = true;
        st.status_banner = Some("正在执行 30 包 × 0.2s 纯净网关复测…".into());
        st.revision += 1;
        st.gateway_ip.clone()
    };
    notify_ui(waker);

    let gw = cached_gw.or_else(system::detect_default_gateway);

    let Some(gw_ip) = gw else {
        let mut st = state.lock().unwrap();
        st.burst_running = false;
        st.status_banner = Some("未检测到默认网关，无法执行 30 包复测".into());
        st.revision += 1;
        drop(st);
        notify_ui(waker);
        return;
    };

    let mut samples = std::collections::VecDeque::with_capacity(30);
    for seq in 1..=30u64 {
        let start = Instant::now();
        let rtt = probe::ping_once(&gw_ip);
        samples.push_back(PingSample {
            seq,
            timestamp: Local::now(),
            rtt_ms: rtt,
        });
        let elapsed = start.elapsed();
        if elapsed < Duration::from_millis(200) {
            thread::sleep(Duration::from_millis(200) - elapsed);
        }
    }

    let stats = compute_ping_stats(&samples);
    {
        let mut st = state.lock().unwrap();
        st.burst_running = false;
        st.gw_samples = samples;
        st.gw_stats = stats;
        evaluate_diagnostics(&mut st);
        let after = make_snapshot("30包复测 (优化后)", &st);
        st.snapshots.after = Some(after);
        storage.save_snapshots(&st.snapshots);
        st.status_banner = Some(format!(
            "30 包复测完成：均值 {} · 峰值 {} · 抖动 {}",
            st.gw_stats
                .avg_ms
                .map(|v| format!("{v:.1}ms"))
                .unwrap_or_else(|| "--".into()),
            st.gw_stats
                .max_ms
                .map(|v| format!("{v:.1}ms"))
                .unwrap_or_else(|| "--".into()),
            st.gw_stats
                .jitter_ms
                .map(|v| format!("{v:.1}ms"))
                .unwrap_or_else(|| "--".into()),
        ));
        st.revision += 1;
    }
    notify_ui(waker);
}

fn make_snapshot(label: &str, st: &TelemetryState) -> BaselineSnapshot {
    BaselineSnapshot {
        label: label.to_string(),
        captured_at: Local::now(),
        ssid: st.wifi.ssid.clone(),
        band: st
            .wifi
            .band
            .map(|b| b.label().to_string())
            .unwrap_or_else(|| "有线/未知".into()),
        channel: st.wifi.channel,
        width_mhz: st.wifi.width_mhz,
        rssi_dbm: st.wifi.rssi_dbm,
        noise_dbm: st.wifi.noise_dbm,
        tx_rate_mbps: st.wifi.tx_rate_mbps,
        health_score: st.health.total,
        ping_stats: st.gw_stats.clone(),
        ping_series: st.gw_samples.iter().map(|s| s.rtt_ms).collect(),
    }
}
