#!/usr/bin/env python3
"""
SQLite persistence for 24h Wi-Fi/latency rollups, spike events, and domain watch checks.
Zero third-party dependencies.
"""

import json
import os
import sqlite3
import threading
import time
from datetime import datetime

DEFAULT_DOMAINS = [
    {
        "id": "google",
        "name": "Google",
        "url": "https://www.google.com/generate_204",
        "host": "www.google.com",
        "category": "搜索 / 基础",
        "mode": "auto",
    },
    {
        "id": "openai",
        "name": "OpenAI API",
        "url": "https://api.openai.com/v1/models",
        "host": "api.openai.com",
        "category": "AI 服务",
        "mode": "auto",
    },
    {
        "id": "claude",
        "name": "Claude Code (Anthropic)",
        "url": "https://api.anthropic.com/v1/messages",
        "host": "api.anthropic.com",
        "category": "AI 服务",
        "mode": "auto",
    },
    {
        "id": "polymarket",
        "name": "Polymarket Gamma",
        "url": "https://gamma-api.polymarket.com/markets?limit=1",
        "host": "gamma-api.polymarket.com",
        "category": "交易 / 预测",
        "mode": "auto",
    },
    {
        "id": "polymarket_clob",
        "name": "Polymarket CLOB",
        "url": "https://clob.polymarket.com/time",
        "host": "clob.polymarket.com",
        "category": "交易 / 预测",
        "mode": "auto",
    },
    {
        "id": "github",
        "name": "GitHub",
        "url": "https://github.com/robots.txt",
        "host": "github.com",
        "category": "开发服务",
        "mode": "auto",
    },
]


class HistoryStore:
    def __init__(self, data_dir):
        self.data_dir = data_dir
        os.makedirs(self.data_dir, exist_ok=True)
        self.db_path = os.path.join(self.data_dir, "history.db")
        self.domains_path = os.path.join(self.data_dir, "domains.json")
        self.lock = threading.Lock()
        self._init_db()
        self.domains = self._load_domains()

    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self):
        with self.lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS metrics_1m (
                        ts REAL PRIMARY KEY,
                        gw_avg REAL,
                        gw_max REAL,
                        gw_std REAL,
                        gw_loss REAL,
                        inet_avg REAL,
                        proxy_avg REAL,
                        rssi INTEGER,
                        noise INTEGER,
                        tx_rate REAL,
                        channel INTEGER,
                        band TEXT,
                        score INTEGER
                    );

                    CREATE TABLE IF NOT EXISTS events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts REAL NOT NULL,
                        severity TEXT NOT NULL,
                        category TEXT NOT NULL,
                        title TEXT NOT NULL,
                        detail TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);

                    CREATE TABLE IF NOT EXISTS domain_checks (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts REAL NOT NULL,
                        domain_id TEXT NOT NULL,
                        ok INTEGER NOT NULL,
                        status_code INTEGER,
                        latency_ms REAL,
                        via_proxy INTEGER NOT NULL,
                        error TEXT,
                        edge_pop TEXT DEFAULT ''
                    );
                    CREATE INDEX IF NOT EXISTS idx_domain_ts ON domain_checks(domain_id, ts DESC);
                    """
                )
                # Graceful migration for existing DBs
                cols = {r["name"] for r in conn.execute("PRAGMA table_info(domain_checks)").fetchall()}
                if "edge_pop" not in cols:
                    conn.execute("ALTER TABLE domain_checks ADD COLUMN edge_pop TEXT DEFAULT ''")
                conn.commit()
            finally:
                conn.close()

    def _load_domains(self):
        if os.path.exists(self.domains_path):
            try:
                with open(self.domains_path, "r", encoding="utf-8") as f:
                    arr = json.load(f)
                    if isinstance(arr, list) and arr:
                        return arr
            except Exception:
                pass
        self._save_domains(DEFAULT_DOMAINS)
        return list(DEFAULT_DOMAINS)

    def _save_domains(self, arr):
        tmp = self.domains_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(arr, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.domains_path)

    def list_domains(self):
        with self.lock:
            return [dict(d) for d in self.domains]

    def add_domain(self, name, url, category="自定义", mode="auto"):
        url = (url or "").strip()
        if not url:
            return {"error": "请输入域名或 URL"}
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        from urllib.parse import urlparse

        parsed = urlparse(url)
        host = parsed.netloc or parsed.path.split("/")[0]
        if not host:
            return {"error": "无效的域名或 URL"}
        name = (name or host).strip()
        dom_id = f"custom_{int(time.time() * 1000)}"
        item = {
            "id": dom_id,
            "name": name,
            "url": url,
            "host": host,
            "category": category or "自定义",
            "mode": mode if mode in ("auto", "direct") else "auto",
        }
        with self.lock:
            self.domains.append(item)
            self._save_domains(self.domains)
        return {"ok": True, "domain": item}

    def remove_domain(self, domain_id):
        with self.lock:
            before = len(self.domains)
            self.domains = [d for d in self.domains if d["id"] != domain_id]
            if len(self.domains) == before:
                return {"error": "未找到该监控项"}
            self._save_domains(self.domains)
        return {"ok": True}

    def record_metric(self, row):
        now = time.time()
        cutoff = now - 48 * 3600
        with self.lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO metrics_1m
                    (ts, gw_avg, gw_max, gw_std, gw_loss, inet_avg, proxy_avg, rssi, noise, tx_rate, channel, band, score)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        row.get("ts", now),
                        row.get("gw_avg", 0.0),
                        row.get("gw_max", 0.0),
                        row.get("gw_std", 0.0),
                        row.get("gw_loss", 0.0),
                        row.get("inet_avg", 0.0),
                        row.get("proxy_avg", 0.0),
                        row.get("rssi", 0),
                        row.get("noise", -90),
                        row.get("tx_rate", 0.0),
                        row.get("channel", 0),
                        row.get("band", ""),
                        row.get("score", 0),
                    ),
                )
                conn.execute("DELETE FROM metrics_1m WHERE ts < ?", (cutoff,))
                conn.commit()
            finally:
                conn.close()

    def record_event(self, severity, category, title, detail):
        now = time.time()
        cutoff = now - 48 * 3600
        with self.lock:
            conn = self._connect()
            try:
                # Deduplicate identical category+title within 30s
                cur = conn.execute(
                    "SELECT ts FROM events WHERE category = ? AND title = ? ORDER BY ts DESC LIMIT 1",
                    (category, title),
                ).fetchone()
                if cur and (now - cur["ts"]) < 30:
                    return
                conn.execute(
                    "INSERT INTO events (ts, severity, category, title, detail) VALUES (?, ?, ?, ?, ?)",
                    (now, severity, category, title, detail),
                )
                conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
                conn.commit()
            finally:
                conn.close()

    def record_domain_check(self, domain_id, ok, status_code, latency_ms, via_proxy, error="", edge_pop=""):
        now = time.time()
        cutoff = now - 48 * 3600
        with self.lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO domain_checks (ts, domain_id, ok, status_code, latency_ms, via_proxy, error, edge_pop)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (now, domain_id, 1 if ok else 0, status_code, latency_ms, 1 if via_proxy else 0, error or "", edge_pop or ""),
                )
                conn.execute("DELETE FROM domain_checks WHERE ts < ?", (cutoff,))
                conn.commit()
            finally:
                conn.close()

    def get_history(self, hours=24):
        since = time.time() - max(1, min(48, hours)) * 3600
        with self.lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM metrics_1m WHERE ts >= ? ORDER BY ts ASC",
                    (since,),
                ).fetchall()
                ev_rows = conn.execute(
                    "SELECT * FROM events WHERE ts >= ? ORDER BY ts DESC LIMIT 60",
                    (since,),
                ).fetchall()
            finally:
                conn.close()

        points = [dict(r) for r in rows]
        # Downsample gracefully if > 240 points
        if len(points) > 240:
            step = max(1, len(points) // 240)
            points = points[::step]

        events = []
        for r in ev_rows:
            d = dict(r)
            d["timeStr"] = datetime.fromtimestamp(d["ts"]).strftime("%H:%M:%S")
            d["dateStr"] = datetime.fromtimestamp(d["ts"]).strftime("%m-%d %H:%M:%S")
            events.append(d)

        return {"hours": hours, "points": points, "events": events}

    def get_domains_summary(self, hours=24):
        since = time.time() - max(1, min(48, hours)) * 3600
        domains = self.list_domains()
        with self.lock:
            conn = self._connect()
            try:
                all_rows = conn.execute(
                    "SELECT * FROM domain_checks WHERE ts >= ? ORDER BY ts ASC",
                    (since,),
                ).fetchall()
            finally:
                conn.close()

        by_id = {}
        for r in all_rows:
            by_id.setdefault(r["domain_id"], []).append(dict(r))

        result = []
        for dom in domains:
            checks = by_id.get(dom["id"], [])
            total = len(checks)
            ok_checks = [c for c in checks if c["ok"]]
            uptime = round((len(ok_checks) / total) * 100.0, 1) if total else None
            lats = [c["latency_ms"] for c in ok_checks if c["latency_ms"] is not None]
            avg_ms = round(sum(lats) / len(lats), 1) if lats else None
            max_ms = round(max(lats), 1) if lats else None
            latest = checks[-1] if checks else None

            # Build up to 36 timeline bars (Uptime Kuma style)
            bars = []
            if checks:
                if len(checks) <= 36:
                    for c in checks:
                        bars.append(
                            {
                                "ts": c["ts"],
                                "time": datetime.fromtimestamp(c["ts"]).strftime("%H:%M"),
                                "ok": bool(c["ok"]),
                                "ms": round(c["latency_ms"], 1) if c["latency_ms"] is not None else None,
                                "code": c["status_code"],
                                "err": c["error"],
                            }
                        )
                else:
                    bucket_size = len(checks) / 36.0
                    for i in range(36):
                        chunk = checks[int(i * bucket_size) : int((i + 1) * bucket_size)]
                        if not chunk:
                            continue
                        ok_c = [x for x in chunk if x["ok"]]
                        c_lats = [x["latency_ms"] for x in ok_c if x["latency_ms"] is not None]
                        bars.append(
                            {
                                "ts": chunk[-1]["ts"],
                                "time": datetime.fromtimestamp(chunk[-1]["ts"]).strftime("%H:%M"),
                                "ok": len(ok_c) == len(chunk),
                                "partial": 0 < len(ok_c) < len(chunk),
                                "ms": round(sum(c_lats) / len(c_lats), 1) if c_lats else None,
                                "code": chunk[-1]["status_code"],
                                "err": chunk[-1]["error"],
                            }
                        )

            # Downsample series for chart (max 120 pts)
            series = checks[-120:] if len(checks) > 120 else checks
            series_pts = [
                {
                    "ts": c["ts"],
                    "time": datetime.fromtimestamp(c["ts"]).strftime("%H:%M"),
                    "ms": round(c["latency_ms"], 1) if (c["ok"] and c["latency_ms"] is not None) else None,
                    "ok": bool(c["ok"]),
                }
                for c in series
            ]

            result.append(
                {
                    **dom,
                    "totalChecks": total,
                    "uptimePct": uptime,
                    "avgMs": avg_ms,
                    "maxMs": max_ms,
                    "latest": {
                        "ok": bool(latest["ok"]),
                        "latencyMs": round(latest["latency_ms"], 1) if latest["latency_ms"] is not None else None,
                        "statusCode": latest["status_code"],
                        "viaProxy": bool(latest["via_proxy"]),
                        "error": latest["error"],
                        "edgePop": latest.get("edge_pop") or "",
                        "timeStr": datetime.fromtimestamp(latest["ts"]).strftime("%H:%M:%S"),
                    }
                    if latest
                    else None,
                    "bars": bars,
                    "series": series_pts,
                }
            )
        return result
