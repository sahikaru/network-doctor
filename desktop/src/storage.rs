use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;

use chrono::{Duration, Local};

use crate::model::{
    AnomalyEvent, DomainTarget, HistoryPoint, RouteTarget, SnapshotStore, default_domains,
    default_route_targets,
};

const MAX_HISTORY_POINTS: usize = 2880;
const MAX_ANOMALY_EVENTS: usize = 200;
const COMPACT_INTERVAL_WRITES: usize = 256;

enum PersistJob {
    SaveDomains(Vec<DomainTarget>),
    SaveRouteTargets(Vec<RouteTarget>),
    SaveSnapshots(SnapshotStore),
    AppendHistory(HistoryPoint),
    AppendEvent(AnomalyEvent),
}

pub struct Storage {
    dir: PathBuf,
    tx: mpsc::Sender<PersistJob>,
}

impl Storage {
    pub fn open() -> Self {
        let dir = resolve_data_dir();
        let _ = fs::create_dir_all(&dir);
        let (tx, rx) = mpsc::channel::<PersistJob>();
        let worker_dir = dir.clone();
        let _ = thread::Builder::new()
            .name("nd-storage".into())
            .spawn(move || storage_writer_loop(worker_dir, rx));
        Self { dir, tx }
    }

    fn domains_path(&self) -> PathBuf {
        self.dir.join("domains.json")
    }

    fn route_targets_path(&self) -> PathBuf {
        self.dir.join("route_targets.json")
    }

    fn snapshots_path(&self) -> PathBuf {
        self.dir.join("snapshots.json")
    }

    fn history_path(&self) -> PathBuf {
        self.dir.join("history.jsonl")
    }

    fn events_path(&self) -> PathBuf {
        self.dir.join("events.jsonl")
    }

    pub fn load_domains(&self) -> Vec<DomainTarget> {
        let path = self.domains_path();
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(list) = serde_json::from_str::<Vec<DomainTarget>>(&raw)
            && !list.is_empty()
        {
            return list;
        }
        let defaults = default_domains();
        self.save_domains(&defaults);
        defaults
    }

    pub fn save_domains(&self, domains: &[DomainTarget]) {
        let _ = self.tx.send(PersistJob::SaveDomains(domains.to_vec()));
    }

    pub fn load_route_targets(&self) -> Vec<RouteTarget> {
        let path = self.route_targets_path();
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(list) = serde_json::from_str::<Vec<RouteTarget>>(&raw)
            && !list.is_empty()
        {
            return list;
        }
        let defaults = default_route_targets();
        self.save_route_targets(&defaults);
        defaults
    }

    pub fn save_route_targets(&self, targets: &[RouteTarget]) {
        let _ = self.tx.send(PersistJob::SaveRouteTargets(targets.to_vec()));
    }

    pub fn load_snapshots(&self) -> SnapshotStore {
        let path = self.snapshots_path();
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(store) = serde_json::from_str::<SnapshotStore>(&raw)
        {
            return store;
        }
        SnapshotStore::default()
    }

    pub fn save_snapshots(&self, store: &SnapshotStore) {
        let _ = self.tx.send(PersistJob::SaveSnapshots(store.clone()));
    }

    pub fn load_history_24h(&self) -> VecDeque<HistoryPoint> {
        load_history_from_path(&self.history_path())
    }

    pub fn append_history(&self, point: &HistoryPoint) {
        let _ = self.tx.send(PersistJob::AppendHistory(point.clone()));
    }

    pub fn load_events_24h(&self) -> VecDeque<AnomalyEvent> {
        load_events_from_path(&self.events_path())
    }

    pub fn append_event(&self, event: &AnomalyEvent) {
        let _ = self.tx.send(PersistJob::AppendEvent(event.clone()));
    }
}

fn atomic_write(path: &Path, content: &[u8]) {
    let tmp = path.with_extension("tmp");
    if fs::write(&tmp, content).is_ok() && fs::rename(&tmp, path).is_err() {
        let _ = fs::write(path, content);
        let _ = fs::remove_file(&tmp);
    }
}

fn load_history_from_path(path: &Path) -> VecDeque<HistoryPoint> {
    let cutoff = Local::now() - Duration::hours(24);
    let mut out = VecDeque::with_capacity(MAX_HISTORY_POINTS);
    let Ok(file) = fs::File::open(path) else {
        return out;
    };
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        if let Ok(pt) = serde_json::from_str::<HistoryPoint>(&line)
            && pt.timestamp >= cutoff
        {
            out.push_back(pt);
        }
    }
    while out.len() > MAX_HISTORY_POINTS {
        out.pop_front();
    }
    out
}

fn load_events_from_path(path: &Path) -> VecDeque<AnomalyEvent> {
    let cutoff = Local::now() - Duration::hours(24);
    let mut out = VecDeque::with_capacity(MAX_ANOMALY_EVENTS);
    let Ok(file) = fs::File::open(path) else {
        return out;
    };
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        if let Ok(ev) = serde_json::from_str::<AnomalyEvent>(&line)
            && ev.timestamp >= cutoff
        {
            out.push_back(ev);
        }
    }
    while out.len() > MAX_ANOMALY_EVENTS {
        out.pop_front();
    }
    out
}

fn compact_jsonl<T: serde::Serialize>(path: &Path, items: &VecDeque<T>) {
    let tmp = path.with_extension("compact.tmp");
    let Ok(file) = fs::File::create(&tmp) else {
        return;
    };
    let mut writer = BufWriter::new(file);
    for item in items {
        if let Ok(line) = serde_json::to_string(item) {
            let _ = writeln!(writer, "{line}");
        }
    }
    if writer.flush().is_ok() && fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

/// Dedicated background persistence loop so state mutex holders never block on disk I/O.
fn storage_writer_loop(dir: PathBuf, rx: mpsc::Receiver<PersistJob>) {
    let domains_path = dir.join("domains.json");
    let route_targets_path = dir.join("route_targets.json");
    let snapshots_path = dir.join("snapshots.json");
    let history_path = dir.join("history.jsonl");
    let events_path = dir.join("events.jsonl");

    let mut history_writes = 0usize;
    let mut event_writes = 0usize;

    while let Ok(job) = rx.recv() {
        match job {
            PersistJob::SaveDomains(domains) => {
                if let Ok(json) = serde_json::to_string_pretty(&domains) {
                    atomic_write(&domains_path, json.as_bytes());
                }
            }
            PersistJob::SaveRouteTargets(targets) => {
                if let Ok(json) = serde_json::to_string_pretty(&targets) {
                    atomic_write(&route_targets_path, json.as_bytes());
                }
            }
            PersistJob::SaveSnapshots(store) => {
                if let Ok(json) = serde_json::to_string_pretty(&store) {
                    atomic_write(&snapshots_path, json.as_bytes());
                }
            }
            PersistJob::AppendHistory(point) => {
                if let Ok(line) = serde_json::to_string(&point)
                    && let Ok(mut file) = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&history_path)
                {
                    let _ = writeln!(file, "{line}");
                }
                history_writes += 1;
                if history_writes >= COMPACT_INTERVAL_WRITES {
                    history_writes = 0;
                    let kept = load_history_from_path(&history_path);
                    compact_jsonl(&history_path, &kept);
                }
            }
            PersistJob::AppendEvent(event) => {
                if let Ok(line) = serde_json::to_string(&event)
                    && let Ok(mut file) = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&events_path)
                {
                    let _ = writeln!(file, "{line}");
                }
                event_writes += 1;
                if event_writes >= COMPACT_INTERVAL_WRITES {
                    event_writes = 0;
                    let kept = load_events_from_path(&events_path);
                    compact_jsonl(&events_path, &kept);
                }
            }
        }
    }
}

/// Resolve a writable per-user data directory across macOS `.app` bundles, Windows, and Linux.
/// Falls back to `./data` when standard environment variables are unavailable.
fn resolve_data_dir() -> PathBuf {
    let custom = std::env::var("NETWORK_DOCTOR_DATA_DIR").ok();
    let home = std::env::var("HOME").ok();
    let local_app_data = std::env::var("LOCALAPPDATA").ok();
    let app_data = std::env::var("APPDATA").ok();
    let xdg = std::env::var("XDG_DATA_HOME").ok();
    let cwd = std::env::current_dir().ok();
    resolve_data_dir_with(
        custom.as_deref(),
        home.as_deref(),
        local_app_data.as_deref(),
        app_data.as_deref(),
        xdg.as_deref(),
        cwd,
    )
}

pub(crate) fn resolve_data_dir_with(
    custom: Option<&str>,
    home: Option<&str>,
    local_app_data: Option<&str>,
    app_data: Option<&str>,
    xdg_data_home: Option<&str>,
    cwd: Option<PathBuf>,
) -> PathBuf {
    if let Some(trimmed) = custom.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(trimmed);
    }

    #[cfg(target_os = "macos")]
    {
        let _ = (local_app_data, app_data, xdg_data_home);
        if let Some(h) = home.map(str::trim).filter(|s| !s.is_empty()) {
            return PathBuf::from(h)
                .join("Library")
                .join("Application Support")
                .join("Network Doctor");
        }
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (home, xdg_data_home);
        if let Some(p) = local_app_data.map(str::trim).filter(|s| !s.is_empty()) {
            return PathBuf::from(p).join("Network Doctor");
        }
        if let Some(p) = app_data.map(str::trim).filter(|s| !s.is_empty()) {
            return PathBuf::from(p).join("Network Doctor");
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (local_app_data, app_data);
        if let Some(x) = xdg_data_home.map(str::trim).filter(|s| !s.is_empty()) {
            return PathBuf::from(x).join("network-doctor");
        }
        if let Some(h) = home.map(str::trim).filter(|s| !s.is_empty()) {
            return PathBuf::from(h)
                .join(".local")
                .join("share")
                .join("network-doctor");
        }
    }

    cwd.unwrap_or_else(|| PathBuf::from(".")).join("data")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_data_dir_is_non_empty() {
        let dir = resolve_data_dir();
        assert!(!dir.as_os_str().is_empty());
    }
}
