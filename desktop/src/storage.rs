use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

use chrono::{Duration, Local};

use crate::model::{AnomalyEvent, DomainTarget, HistoryPoint, SnapshotStore, default_domains};

pub struct Storage {
    dir: PathBuf,
}

impl Storage {
    pub fn open() -> Self {
        let dir = resolve_data_dir();
        let _ = fs::create_dir_all(&dir);
        Self { dir }
    }

    fn domains_path(&self) -> PathBuf {
        self.dir.join("domains.json")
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
        if let Ok(json) = serde_json::to_string_pretty(domains) {
            let _ = fs::write(self.domains_path(), json);
        }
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
        if let Ok(json) = serde_json::to_string_pretty(store) {
            let _ = fs::write(self.snapshots_path(), json);
        }
    }

    pub fn load_history_24h(&self) -> VecDeque<HistoryPoint> {
        let cutoff = Local::now() - Duration::hours(24);
        let mut out = VecDeque::with_capacity(2880);
        let Ok(file) = fs::File::open(self.history_path()) else {
            return out;
        };
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            if let Ok(pt) = serde_json::from_str::<HistoryPoint>(&line)
                && pt.timestamp >= cutoff
            {
                out.push_back(pt);
            }
        }
        while out.len() > 2880 {
            out.pop_front();
        }
        out
    }

    pub fn append_history(&self, point: &HistoryPoint) {
        if let Ok(line) = serde_json::to_string(point)
            && let Ok(mut file) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.history_path())
        {
            let _ = writeln!(file, "{line}");
        }
    }

    pub fn load_events_24h(&self) -> VecDeque<AnomalyEvent> {
        let cutoff = Local::now() - Duration::hours(24);
        let mut out = VecDeque::with_capacity(200);
        let Ok(file) = fs::File::open(self.events_path()) else {
            return out;
        };
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            if let Ok(ev) = serde_json::from_str::<AnomalyEvent>(&line)
                && ev.timestamp >= cutoff
            {
                out.push_back(ev);
            }
        }
        while out.len() > 200 {
            out.pop_front();
        }
        out
    }

    pub fn append_event(&self, event: &AnomalyEvent) {
        if let Ok(line) = serde_json::to_string(event)
            && let Ok(mut file) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.events_path())
        {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Resolve a writable per-user data directory across macOS `.app` bundles, Windows, and Linux.
/// Falls back to `./data` when standard environment variables are unavailable.
fn resolve_data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("NETWORK_DOCTOR_DATA_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("Network Doctor");
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA")
            && !local_app_data.trim().is_empty()
        {
            return PathBuf::from(local_app_data).join("Network Doctor");
        }
        if let Ok(app_data) = std::env::var("APPDATA")
            && !app_data.trim().is_empty()
        {
            return PathBuf::from(app_data).join("Network Doctor");
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("network-doctor");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("network-doctor");
        }
    }

    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("data")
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
