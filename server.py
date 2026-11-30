#!/usr/bin/env python3
"""
Network Doctor — Real-time macOS Wi-Fi, Blame Pipeline, Mac Audit & 24h Domain Monitor
Zero third-party dependencies (Python 3 stdlib + compiled CoreWLAN helper + SQLite).
"""

import collections
import concurrent.futures
import json
import math
import os
import re
import signal
import subprocess
import threading
import time
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from claude_diag import apply_claude_shell_fix, run_claude_diagnostics
from gemini_diag import apply_gemini_shell_fix, run_gemini_diagnostics
from diagnostics import (
    build_router_wizard,
    compute_health_and_blame,
    detect_proxy_info,
    detect_router_info,
    probe_domain,
    run_mac_audit,
)
from storage import HistoryStore

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(BASE_DIR, "web")
DATA_DIR = os.path.join(BASE_DIR, "data")
SCANNER_BIN = os.path.join(BASE_DIR, "scanner", "wifi_scanner")
SCANNER_SRC = os.path.join(BASE_DIR, "scanner", "wifi_scanner.swift")
SNAPSHOTS_FILE = os.path.join(DATA_DIR, "snapshots.json")

PING_WINDOW = 30
PING_INTERVAL = 0.2


def compute_ping_stats(samples):
    if not samples:
        return {"count": 0, "lossPct": 0.0, "min": 0.0, "avg": 0.0, "max": 0.0, "stddev": 0.0}
    total = len(samples)
    rtts = []
    for s in samples:
        if isinstance(s, (int, float)):
            rtts.append(float(s))
        elif isinstance(s, dict) and s.get("rtt") is not None:
            rtts.append(float(s["rtt"]))
    lost = total - len(rtts)
    loss_pct = round((lost / total) * 100.0, 1) if total else 0.0
    if not rtts:
        return {"count": total, "lossPct": loss_pct, "min": 0.0, "avg": 0.0, "max": 0.0, "stddev": 0.0}
    avg = sum(rtts) / len(rtts)
    var = sum((x - avg) ** 2 for x in rtts) / len(rtts)
    return {
        "count": total,
        "lossPct": loss_pct,
        "min": round(min(rtts), 2),
        "avg": round(avg, 2),
        "max": round(max(rtts), 2),
        "stddev": round(math.sqrt(var), 2),
    }


def channel_span_5g(ch, width):
    if ch <= 0:
        return [0, 0]
    if width >= 160:
        return [36, 64] if 36 <= ch <= 64 else [ch, ch]
    if width >= 80:
        if 36 <= ch <= 48:
            return [36, 48]
        if 52 <= ch <= 64:
            return [52, 64]
        if 149 <= ch <= 161:
            return [149, 161]
        return [ch, ch]
    if width >= 40:
        for a, b in [(36, 40), (44, 48), (52, 56), (60, 64), (149, 153), (157, 161)]:
            if ch in (a, b):
                return [a, b]
        return [ch, ch]
    return [ch, ch]


def spans_overlap(a, b):
    return a[0] > 0 and b[0] > 0 and a[0] <= b[1] and b[0] <= a[1]


def detect_gateway():
    try:
        out = subprocess.check_output(["route", "-n", "get", "default"], text=True, timeout=3, stderr=subprocess.DEVNULL)
        m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return "192.168.1.1"


def detect_awdl():
    try:
        out = subprocess.check_output(["ifconfig", "awdl0"], text=True, timeout=2, stderr=subprocess.DEVNULL)
        return "status: active" in out
    except Exception:
        return False


def detect_mcs_and_country():
    mcs = None
    cc = None
    try:
        out = subprocess.check_output(
            ["system_profiler", "SPAirPortDataType"],
            text=True,
            timeout=8,
            stderr=subprocess.DEVNULL,
        )
        m_mcs = re.search(r"MCS Index:\s*(\d+)", out)
        if m_mcs:
            mcs = int(m_mcs.group(1))
        m_cc = re.search(r"Country Code:\s*([A-Z]{2})", out)
        if m_cc:
            cc = m_cc.group(1)
    except Exception:
        pass
    return mcs, cc


class NetworkMonitor:
    def __init__(self):
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.store = HistoryStore(DATA_DIR)

        self.ping_paused = False
        self.scanning = False
        self.burst_running = False
        self.auditing = False
        self.probing_domains = False

        self.gateway = detect_gateway()
        self.awdl_active = detect_awdl()
        self.country_code = "CN"
        self.mcs_index = None
        self.peak_tx_rate = 0
        self._last_chan_key = None

        self.current_wifi = {
            "interface": "en1",
            "powerOn": True,
            "ssid": "",
            "band": "Unknown",
            "channel": 0,
            "width": 0,
            "phy": "802.11ax",
            "rssi": 0,
            "noise": -90,
            "snr": 0,
            "txRate": 0,
            "peakTxRate": 0,
            "txPower": 0,
            "mcs": None,
            "countryCode": "CN",
            "timestamp": time.time(),
        }
        self.networks = []
        self.last_scan_at = None
        self.scanner_error = None

        self.router_info = {
            "gateway": self.gateway,
            "mac": "检测中...",
            "oui": "",
            "vendor": "识别中...",
            "brandKey": "generic",
            "meshDetected": False,
            "siblingNodes": [],
            "lanCount": 0,
        }
        self.proxy_info = detect_proxy_info()
        self.mac_audit = None
        self.claude_diag = None
        self.claude_diag_running = False
        self.gemini_diag = None
        self.gemini_diag_running = False
        self.domains_summary = self.store.get_domains_summary(24)

        self.ping_seq = 0
        self.ping_ring = collections.deque(maxlen=PING_WINDOW)
        self.internet_ring = collections.deque(maxlen=20)
        self.snapshots = self._load_snapshots()

    def _load_snapshots(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        if os.path.exists(SNAPSHOTS_FILE):
            try:
                with open(SNAPSHOTS_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        data.setdefault("baseline", None)
                        data.setdefault("after", None)
                        return data
            except Exception:
                pass
        return {"baseline": None, "after": None}

    def _save_snapshots(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = SNAPSHOTS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.snapshots, f, ensure_ascii=False, indent=2)
        os.replace(tmp, SNAPSHOTS_FILE)

    def _run_scanner(self, full_scan=False):
        if full_scan:
            cmd = ["swift", SCANNER_SRC, "--scan"]
            timeout_s = 25
        else:
            cmd = [SCANNER_BIN] if os.path.exists(SCANNER_BIN) else ["swift", SCANNER_SRC]
            timeout_s = 10
        try:
            out = subprocess.check_output(cmd, text=True, timeout=timeout_s, stderr=subprocess.DEVNULL)
            return json.loads(out)
        except Exception as e:
            if full_scan and os.path.exists(SCANNER_BIN):
                try:
                    out = subprocess.check_output([SCANNER_BIN, "--scan"], text=True, timeout=15, stderr=subprocess.DEVNULL)
                    return json.loads(out)
                except Exception:
                    pass
            return {"error": str(e)}

    def _infer_current_ssid_locked(self, cur):
        ch = cur.get("channel", 0)
        band = cur.get("band", "")
        width = cur.get("width", 0)
        candidates = [
            n for n in self.networks
            if n.get("band") == band and n.get("channel") == ch and n.get("width") == width
        ]
        if candidates:
            candidates.sort(key=lambda x: x.get("rssi", -100), reverse=True)
            return candidates[0].get("ssid", "")
        return cur.get("ssid", "")

    def _update_peak_rate_locked(self, cur):
        chan_key = (cur.get("band"), cur.get("channel"), cur.get("width"))
        rate = round(cur.get("txRate") or 0)
        if self._last_chan_key is not None and chan_key != self._last_chan_key and cur.get("channel", 0) > 0:
            old_b, old_c, old_w = self._last_chan_key
            new_b, new_c, new_w = chan_key
            self.store.record_event(
                "info",
                "wifi_change",
                f"Wi-Fi 频段/信道切换：{old_b} Ch{old_c} → {new_b} Ch{new_c}",
                f"频宽 {old_w}MHz → {new_w}MHz，当前信号 {cur.get('rssi')} dBm / 底噪 {cur.get('noise')} dBm",
            )
            self.peak_tx_rate = rate
        elif self._last_chan_key is None:
            self.peak_tx_rate = rate
        elif rate > self.peak_tx_rate:
            self.peak_tx_rate = rate
        if cur.get("channel", 0) > 0:
            self._last_chan_key = chan_key
        cur["peakTxRate"] = self.peak_tx_rate

    def trigger_scan(self):
        with self.lock:
            if self.scanning:
                return False
            self.scanning = True

        def _do():
            try:
                res = self._run_scanner(full_scan=True)
                mcs, cc = detect_mcs_and_country()
                awdl = detect_awdl()
                gw = detect_gateway()
                with self.lock:
                    self.gateway = gw
                    self.awdl_active = awdl
                    if mcs is not None:
                        self.mcs_index = mcs
                    if cc:
                        self.country_code = cc
                    if "error" in res:
                        self.scanner_error = res["error"]
                    else:
                        self.scanner_error = None
                        cur = res.get("current", {})
                        if "networks" in res:
                            self.networks = res["networks"]
                            self.last_scan_at = time.time()
                        if cur:
                            cur["mcs"] = self.mcs_index
                            if not cur.get("countryCode"):
                                cur["countryCode"] = self.country_code
                            if not cur.get("ssid"):
                                cur["ssid"] = self._infer_current_ssid_locked(cur)
                            self._update_peak_rate_locked(cur)
                            self.current_wifi = cur
            finally:
                with self.lock:
                    self.scanning = False

        threading.Thread(target=_do, daemon=True).start()
        return True

    def trigger_audit(self):
        with self.lock:
            if self.auditing:
                return False
            self.auditing = True
            gw = self.gateway
            iface = self.current_wifi.get("interface") or "en1"
            ssid = self.current_wifi.get("ssid") or ""

        def _do():
            try:
                router = detect_router_info(gw)
                audit = run_mac_audit(interface_name=iface, current_ssid=ssid)
                with self.lock:
                    self.router_info = router
                    self.mac_audit = audit
                    self.proxy_info = audit.get("proxy", self.proxy_info)
            finally:
                with self.lock:
                    self.auditing = False

        threading.Thread(target=_do, daemon=True).start()
        return True

    def trigger_domain_probes(self, single_id=None):
        with self.lock:
            if self.probing_domains and single_id is None:
                return False
            if single_id is None:
                self.probing_domains = True

        def _do():
            try:
                proxy = detect_proxy_info()
                with self.lock:
                    self.proxy_info = proxy
                domains = self.store.list_domains()
                if single_id:
                    domains = [d for d in domains if d["id"] == single_id]
                if not domains:
                    return

                with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(domains))) as pool:
                    futs = {pool.submit(probe_domain, d, proxy): d for d in domains}
                    for fut in concurrent.futures.as_completed(futs):
                        d = futs[fut]
                        try:
                            r = fut.result()
                        except Exception as e:
                            r = {"ok": False, "statusCode": 0, "latencyMs": 0.0, "viaProxy": False, "error": str(e)}
                        self.store.record_domain_check(
                            d["id"], r["ok"], r["statusCode"], r["latencyMs"], r["viaProxy"], r["error"], r.get("edgePop", "")
                        )
                        if not r["ok"]:
                            self.store.record_event(
                                "bad",
                                "domain_down",
                                f"域名不可达：{d['name']}",
                                f"{d['host']} 探测失败（{r['error'] or '超时'}，{'代理' if r['viaProxy'] else '直连'}）",
                            )
                        elif r["latencyMs"] >= 1800:
                            self.store.record_event(
                                "warn",
                                "domain_slow",
                                f"域名高延迟：{d['name']} ({r['latencyMs']} ms)",
                                f"{d['host']} 响应偏慢（HTTP {r['statusCode']}，{'代理' if r['viaProxy'] else '直连'}）",
                            )
                summary = self.store.get_domains_summary(24)
                with self.lock:
                    self.domains_summary = summary
            finally:
                if single_id is None:
                    with self.lock:
                        self.probing_domains = False

        threading.Thread(target=_do, daemon=True).start()
        return True

    def get_claude_diag(self, force=False):
        with self.lock:
            if not force and self.claude_diag is not None:
                return self.claude_diag
            if self.claude_diag_running and self.claude_diag is not None:
                return self.claude_diag
            self.claude_diag_running = True
        try:
            res = run_claude_diagnostics()
            with self.lock:
                self.claude_diag = res
            return res
        finally:
            with self.lock:
                self.claude_diag_running = False

    def apply_claude_env_fix(self, mode="apply"):
        res = apply_claude_shell_fix(mode=mode)
        if res.get("ok"):
            threading.Thread(target=self.get_claude_diag, kwargs={"force": True}, daemon=True).start()
        return res

    def get_gemini_diag(self, force=False):
        with self.lock:
            if not force and self.gemini_diag is not None:
                return self.gemini_diag
            if self.gemini_diag_running and self.gemini_diag is not None:
                return self.gemini_diag
            self.gemini_diag_running = True
        try:
            res = run_gemini_diagnostics()
            with self.lock:
                self.gemini_diag = res
            return res
        finally:
            with self.lock:
                self.gemini_diag_running = False

    def apply_gemini_env_fix(self, mode="apply"):
        res = apply_gemini_shell_fix(mode=mode)
        if res.get("ok"):
            threading.Thread(target=self.get_gemini_diag, kwargs={"force": True}, daemon=True).start()
        return res

    def apply_dns_fix(self, mode="optimize"):
        """Safe DNS fix via networksetup (set AliDNS+DNSPod or revert to DHCP)."""
        try:
            if mode == "revert":
                cmd = ["networksetup", "-setdnsservers", "Wi-Fi", "Empty"]
            else:
                cmd = ["networksetup", "-setdnsservers", "Wi-Fi", "223.5.5.5", "119.29.29.29"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout or "需要系统管理员权限").strip()
                return {"ok": False, "error": err, "manualCmd": "sudo " + " ".join(cmd)}
            self.trigger_audit()
            return {"ok": True, "mode": mode}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def _wifi_loop(self):
        self.trigger_scan()
        self.trigger_audit()
        while not self.stop_event.is_set():
            time.sleep(1.0)
            if not self.scanning:
                res = self._run_scanner(full_scan=False)
                if "current" in res:
                    cur = res["current"]
                    with self.lock:
                        cur["mcs"] = self.mcs_index
                        if not cur.get("countryCode"):
                            cur["countryCode"] = self.country_code
                        if not cur.get("ssid"):
                            cur["ssid"] = self._infer_current_ssid_locked(cur)
                        self._update_peak_rate_locked(cur)
                        self.current_wifi = cur
                        self.scanner_error = None

    def _ping_loop(self):
        proc = None
        current_gw = None
        while not self.stop_event.is_set():
            if self.ping_paused or self.burst_running:
                if proc is not None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=1)
                    except Exception:
                        pass
                    proc = None
                time.sleep(0.2)
                continue

            with self.lock:
                gw = self.gateway
            if proc is None or current_gw != gw:
                if proc is not None:
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                current_gw = gw
                try:
                    proc = subprocess.Popen(
                        ["ping", "-i", str(PING_INTERVAL), gw],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        text=True,
                        bufsize=1,
                    )
                except Exception:
                    time.sleep(1.0)
                    continue

            line = proc.stdout.readline() if proc and proc.stdout else ""
            if not line:
                proc = None
                time.sleep(0.5)
                continue

            m_time = re.search(r"time=([\d.]+)\s*ms", line)
            if m_time:
                rtt = round(float(m_time.group(1)), 3)
                with self.lock:
                    if not self.scanning:
                        self.ping_seq += 1
                        self.ping_ring.append({"seq": self.ping_seq, "ts": time.time(), "rtt": rtt, "lost": False})
                        if rtt >= 25.0:
                            ch = self.current_wifi.get("channel", 0)
                            band = self.current_wifi.get("band", "")
                            self.store.record_event(
                                "bad" if rtt >= 50 else "warn",
                                "wifi_spike",
                                f"网关延迟毛刺：{rtt:.1f} ms",
                                f"网关 {gw} 出现瞬时抖动（当前 {band} Ch{ch}，RSSI {self.current_wifi.get('rssi')} dBm）",
                            )
            elif "Request timeout" in line or "100.0% packet loss" in line:
                with self.lock:
                    if not self.scanning:
                        self.ping_seq += 1
                        self.ping_ring.append({"seq": self.ping_seq, "ts": time.time(), "rtt": None, "lost": True})
                        self.store.record_event(
                            "bad",
                            "wifi_loss",
                            f"局域网网关丢包（{gw}）",
                            f"Ping {gw} 请求超时，请检查路由器信号或无线干扰",
                        )

        if proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass

    def _internet_ping_loop(self):
        proc = None
        while not self.stop_event.is_set():
            if self.ping_paused:
                if proc is not None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=1)
                    except Exception:
                        pass
                    proc = None
                time.sleep(0.5)
                continue
            if proc is None:
                try:
                    proc = subprocess.Popen(
                        ["ping", "-i", "1.0", "223.5.5.5"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        text=True,
                        bufsize=1,
                    )
                except Exception:
                    time.sleep(2.0)
                    continue
            line = proc.stdout.readline() if proc and proc.stdout else ""
            if not line:
                proc = None
                time.sleep(1.0)
                continue
            m_time = re.search(r"time=([\d.]+)\s*ms", line)
            if m_time:
                with self.lock:
                    self.internet_ring.append({"ts": time.time(), "rtt": round(float(m_time.group(1)), 3), "lost": False})
            elif "Request timeout" in line:
                with self.lock:
                    self.internet_ring.append({"ts": time.time(), "rtt": None, "lost": True})

        if proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass

    def _domain_loop(self):
        time.sleep(1.5)
        while not self.stop_event.is_set():
            self.trigger_domain_probes()
            for _ in range(30):
                if self.stop_event.is_set():
                    return
                time.sleep(1.0)

    def _history_loop(self):
        # First write quickly after 8s so 24h chart immediately has live data
        for _ in range(8):
            if self.stop_event.is_set():
                return
            time.sleep(1.0)
        while not self.stop_event.is_set():
            st = self.get_state()
            ps = st["pingStats"]
            ins = st["internetStats"]
            cur = st["current"]
            dom_lats = [
                d["latest"]["latencyMs"]
                for d in st["domainsSummary"]
                if d.get("latest") and d["latest"].get("ok") and d["latest"].get("latencyMs") is not None
            ]
            proxy_avg = round(sum(dom_lats) / len(dom_lats), 1) if dom_lats else 0.0
            if ps["count"] > 0:
                self.store.record_metric(
                    {
                        "ts": time.time(),
                        "gw_avg": ps["avg"],
                        "gw_max": ps["max"],
                        "gw_std": ps["stddev"],
                        "gw_loss": ps["lossPct"],
                        "inet_avg": ins["avg"],
                        "proxy_avg": proxy_avg,
                        "rssi": cur.get("rssi", 0),
                        "noise": cur.get("noise", -90),
                        "tx_rate": cur.get("txRate", 0),
                        "channel": cur.get("channel", 0),
                        "band": cur.get("band", ""),
                        "score": st["health"]["score"],
                    }
                )
            for _ in range(30):
                if self.stop_event.is_set():
                    return
                time.sleep(1.0)

    def run_burst(self, target_slot=None):
        with self.lock:
            if self.burst_running:
                return {"error": "采样正在进行中"}
            self.burst_running = True
            gw = self.gateway

        try:
            proc = subprocess.run(
                ["ping", "-c", str(PING_WINDOW), "-i", str(PING_INTERVAL), gw],
                capture_output=True,
                text=True,
                timeout=15,
            )
            rtts = []
            for line in proc.stdout.splitlines():
                m = re.search(r"time=([\d.]+)\s*ms", line)
                if m:
                    rtts.append(round(float(m.group(1)), 3))
                elif "Request timeout" in line:
                    rtts.append(None)

            with self.lock:
                self.ping_ring.clear()
                for v in rtts[-PING_WINDOW:]:
                    self.ping_seq += 1
                    self.ping_ring.append({"seq": self.ping_seq, "ts": time.time(), "rtt": v, "lost": v is None})
                if target_slot in ("baseline", "after"):
                    snap = self._build_snapshot_locked(target_slot)
                    self.snapshots[target_slot] = snap
                    self._save_snapshots()
            return {"ok": True, "count": len(rtts)}
        except Exception as e:
            return {"error": str(e)}
        finally:
            with self.lock:
                self.burst_running = False

    def _build_snapshot_locked(self, slot, custom_label=None):
        cur = dict(self.current_wifi)
        if not cur.get("ssid"):
            cur["ssid"] = self._infer_current_ssid_locked(cur)
        pings = [p["rtt"] for p in self.ping_ring if p["rtt"] is not None]
        stats = compute_ping_stats(list(self.ping_ring))
        inet_stats = compute_ping_stats(list(self.internet_ring))
        band_short = "5G" if cur.get("band") == "5GHz" else ("2.4G" if cur.get("band") == "2.4GHz" else cur.get("band", ""))
        ssid_str = cur.get("ssid") or "Wi-Fi"
        prefix = "优化前" if slot == "baseline" else "优化后"
        auto_label = f"{prefix}（{ssid_str} {band_short} Ch {cur.get('channel', 0)} · {cur.get('width', 0)}M）"
        return {
            "label": custom_label or auto_label,
            "savedAt": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "gateway": self.gateway,
            "intervalSec": PING_INTERVAL,
            "wifi": {
                "ssid": ssid_str,
                "band": cur.get("band", ""),
                "channel": cur.get("channel", 0),
                "width": cur.get("width", 0),
                "phy": cur.get("phy", ""),
                "rssi": cur.get("rssi", 0),
                "noise": cur.get("noise", -90),
                "snr": cur.get("snr", 0),
                "txRate": round(cur.get("peakTxRate") or cur.get("txRate", 0)),
                "mcs": cur.get("mcs"),
            },
            "pings": pings,
            "stats": stats,
            "internetAvg": inet_stats["avg"],
        }

    def save_snapshot(self, slot, label=None):
        if slot not in ("baseline", "after"):
            return {"error": "Invalid slot"}
        with self.lock:
            snap = self._build_snapshot_locked(slot, label)
            self.snapshots[slot] = snap
            self._save_snapshots()
            return {"ok": True, "snapshot": snap}

    def clear_after_snapshot(self):
        with self.lock:
            self.snapshots["after"] = None
            self._save_snapshots()
            return {"ok": True}

    def toggle_pause(self):
        with self.lock:
            self.ping_paused = not self.ping_paused
            return {"paused": self.ping_paused}

    def _build_diagnosis_locked(self, cur, nets, ping_stats):
        nets_5g = [n for n in nets if n.get("band") == "5GHz"]
        cur_band = cur.get("band", "")
        cur_ch = cur.get("channel", 0)
        cur_w = cur.get("width", 0)
        cur_ssid = cur.get("ssid") or self._infer_current_ssid_locked(cur)

        annotated_5g = []
        own_marked = False
        for n in nets_5g:
            span = channel_span_5g(n.get("channel", 0), n.get("width", 20))
            is_own = False
            if not own_marked:
                if cur_band == "5GHz" and n.get("channel") == cur_ch and n.get("width") == cur_w:
                    is_own = True
                    own_marked = True
                elif cur_band == "2.4GHz" and cur_ssid and n.get("ssid", "").startswith(cur_ssid):
                    is_own = True
                    own_marked = True
            annotated_5g.append({**n, "span": span, "isOwn": is_own})

        if not own_marked and annotated_5g and annotated_5g[0].get("rssi", -100) >= -60:
            annotated_5g[0]["isOwn"] = True

        own_5g = next((n for n in annotated_5g if n["isOwn"]), None)
        neighbors_5g = [n for n in annotated_5g if not n["isOwn"]]

        low_band_neighbors = [n for n in neighbors_5g if spans_overlap(n["span"], [36, 64])]
        high_band_neighbors = [n for n in neighbors_5g if spans_overlap(n["span"], [149, 165])]

        own_overlaps = [n for n in neighbors_5g if spans_overlap(own_5g["span"], n["span"])] if own_5g else []

        def block_score(span, is_awdl_aligned=False, is_dfs=False):
            penalty = 0.0
            for nb in neighbors_5g:
                if spans_overlap(nb["span"], span):
                    penalty += max(1.0, (nb.get("rssi", -95) + 100) * 1.5)
            if is_dfs:
                penalty += 15.0
            if is_awdl_aligned and self.awdl_active:
                penalty -= 10.0
            return penalty

        candidates = [
            {"ch": 149, "width": 80, "span": [149, 161], "awdl": True, "dfs": False},
            {"ch": 36, "width": 80, "span": [36, 48], "awdl": False, "dfs": False},
            {"ch": 52, "width": 80, "span": [52, 64], "awdl": False, "dfs": True},
        ]
        for c in candidates:
            c["neighbors"] = sum(1 for nb in neighbors_5g if spans_overlap(nb["span"], c["span"]))
            c["score"] = block_score(c["span"], c["awdl"], c["dfs"])
        best = min(candidates, key=lambda x: x["score"])

        issues = []
        if cur_band == "2.4GHz":
            issues.append(f"当前误连在 2.4GHz（Ch {cur_ch} · {cur_w}MHz），底噪 {cur.get('noise', 0)} dBm，速率受限于 {round(cur.get('txRate', 0))} Mbps。")
        if own_5g and len(own_overlaps) > 0:
            issues.append(f"5GHz（{own_5g.get('ssid') or '当前网络'} · Ch {own_5g['channel']} {own_5g['width']}MHz）与 {len(own_overlaps)} 个邻居 5G 信道重叠。")
        if own_5g and own_5g["span"][1] >= 52 and own_5g["span"][0] <= 64:
            issues.append("当前 5G 频宽跨入 52–64 DFS 雷达信道，存在被雷达侦测强制降频风险。")
        if self.awdl_active and (cur_band == "5GHz" and cur_ch != 149):
            issues.append(f"macOS AWDL（隔空投送/接力）活跃（中国区固定 5G Ch 149），当前 Ch {cur_ch} 存在周期性离道跳频风险。")
        if ping_stats["max"] >= 20 or ping_stats["stddev"] >= 5:
            issues.append(f"局域网网关延迟抖动偏高（均值 {ping_stats['avg']} ms / 峰值 {ping_stats['max']} ms / 抖动 {ping_stats['stddev']} ms）。")

        summary = (
            " ".join(issues)
            if issues
            else f"无线状态健康：当前运行在 {cur_band} Ch {cur_ch} ({cur_w}MHz)，内网延迟稳定在 {ping_stats['avg']} ms（抖动 {ping_stats['stddev']} ms）。"
        )

        return {
            "networks5g": annotated_5g,
            "networks24g": [n for n in nets if n.get("band") == "2.4GHz"],
            "lowBandNeighborCount": len(low_band_neighbors),
            "highBandNeighborCount": len(high_band_neighbors),
            "ownOverlapCount": len(own_overlaps),
            "recommended": {
                "channel": best["ch"],
                "width": best["width"],
                "span": best["span"],
                "neighborCount": best["neighbors"],
                "awdlAligned": best["awdl"] and self.awdl_active,
            },
            "issues": issues,
            "summary": summary,
        }

    def get_state(self):
        with self.lock:
            cur = dict(self.current_wifi)
            if not cur.get("ssid"):
                cur["ssid"] = self._infer_current_ssid_locked(cur)
            pings = list(self.ping_ring)
            ping_stats = compute_ping_stats(pings)
            inet_stats = compute_ping_stats(list(self.internet_ring))
            diag = self._build_diagnosis_locked(cur, self.networks, ping_stats)
            hb = compute_health_and_blame(
                cur, diag, ping_stats, inet_stats, self.domains_summary, self.proxy_info, self.awdl_active
            )
            wizard = build_router_wizard(self.router_info, diag["recommended"])
            return {
                "timestamp": time.time(),
                "gateway": self.gateway,
                "awdlActive": self.awdl_active,
                "pingPaused": self.ping_paused,
                "scanning": self.scanning,
                "burstRunning": self.burst_running,
                "auditing": self.auditing,
                "probingDomains": self.probing_domains,
                "scannerError": self.scanner_error,
                "lastScanAt": self.last_scan_at,
                "current": cur,
                "pingWindow": PING_WINDOW,
                "pingInterval": PING_INTERVAL,
                "pings": pings,
                "pingStats": ping_stats,
                "internetStats": inet_stats,
                "diagnosis": diag,
                "health": hb["health"],
                "blame": hb["blame"],
                "router": self.router_info,
                "wizard": wizard,
                "macAudit": self.mac_audit,
                "domainsSummary": self.domains_summary,
                "snapshots": self.snapshots,
            }

    def start(self):
        for target in (
            self._wifi_loop,
            self._ping_loop,
            self._internet_ping_loop,
            self._domain_loop,
            self._history_loop,
        ):
            threading.Thread(target=target, daemon=True).start()

    def stop(self):
        self.stop_event.set()


MONITOR = NetworkMonitor()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        if args and len(args) >= 2 and str(args[1]).startswith(("4", "5")):
            super().log_message(format, *args)

    def _send_json(self, obj, status=200):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _serve_file(self, filename, content_type):
        fpath = os.path.join(WEB_DIR, filename)
        if not os.path.isfile(fpath):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        with open(fpath, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            self._serve_file("index.html", "text/html; charset=utf-8")
        elif path in ("/claude", "/claude.html"):
            self._serve_file("claude.html", "text/html; charset=utf-8")
        elif path in ("/gemini", "/gemini.html"):
            self._serve_file("gemini.html", "text/html; charset=utf-8")
        elif path in ("/research", "/research.html"):
            self._serve_file("research.html", "text/html; charset=utf-8")
        elif path == "/styles.css":
            self._serve_file("styles.css", "text/css; charset=utf-8")
        elif path == "/app.js":
            self._serve_file("app.js", "application/javascript; charset=utf-8")
        elif path == "/api/state":
            self._send_json(MONITOR.get_state())
        elif path == "/api/claude/diag":
            force = qs.get("force", ["0"])[0] == "1"
            self._send_json(MONITOR.get_claude_diag(force=force))
        elif path == "/api/gemini/diag":
            force = qs.get("force", ["0"])[0] == "1"
            self._send_json(MONITOR.get_gemini_diag(force=force))
        elif path == "/api/history":
            hours = int(qs.get("hours", ["24"])[0] or "24")
            self._send_json(MONITOR.store.get_history(hours))
        elif path == "/api/domains":
            hours = int(qs.get("hours", ["24"])[0] or "24")
            self._send_json({"hours": hours, "domains": MONITOR.store.get_domains_summary(hours)})
        elif path == "/api/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            try:
                while not MONITOR.stop_event.is_set():
                    payload = json.dumps(MONITOR.get_state(), ensure_ascii=False)
                    chunk = f"data: {payload}\n\n".encode("utf-8")
                    self.wfile.write(chunk)
                    self.wfile.flush()
                    time.sleep(0.3)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
        else:
            self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = {}
        if length > 0:
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                body = {}

        if path == "/api/scan":
            started = MONITOR.trigger_scan()
            self._send_json({"ok": True, "started": started})
        elif path == "/api/audit":
            started = MONITOR.trigger_audit()
            self._send_json({"ok": True, "started": started})
        elif path == "/api/fix/dns":
            mode = body.get("mode", "optimize")
            self._send_json(MONITOR.apply_dns_fix(mode))
        elif path == "/api/claude/diag":
            self._send_json(MONITOR.get_claude_diag(force=True))
        elif path == "/api/claude/fix-env":
            mode = body.get("mode", "apply")
            self._send_json(MONITOR.apply_claude_env_fix(mode))
        elif path == "/api/gemini/diag":
            self._send_json(MONITOR.get_gemini_diag(force=True))
        elif path == "/api/gemini/fix-env":
            mode = body.get("mode", "apply")
            self._send_json(MONITOR.apply_gemini_env_fix(mode))
        elif path == "/api/domains":
            res = MONITOR.store.add_domain(
                body.get("name", ""),
                body.get("url", ""),
                body.get("category", "自定义"),
                body.get("mode", "auto"),
            )
            if res.get("ok"):
                MONITOR.trigger_domain_probes(single_id=res["domain"]["id"])
            self._send_json(res)
        elif path == "/api/domains/delete":
            res = MONITOR.store.remove_domain(body.get("id", ""))
            if res.get("ok"):
                with MONITOR.lock:
                    MONITOR.domains_summary = MONITOR.store.get_domains_summary(24)
            self._send_json(res)
        elif path == "/api/domains/probe":
            started = MONITOR.trigger_domain_probes(single_id=body.get("id"))
            self._send_json({"ok": True, "started": started})
        elif path == "/api/snapshot":
            slot = body.get("slot", "baseline")
            label = body.get("label")
            self._send_json(MONITOR.save_snapshot(slot, label))
        elif path == "/api/snapshot/clear-after":
            self._send_json(MONITOR.clear_after_snapshot())
        elif path == "/api/burst":
            slot = body.get("slot")
            self._send_json(MONITOR.run_burst(slot))
        elif path == "/api/ping/pause":
            self._send_json(MONITOR.toggle_pause())
        else:
            self.send_error(HTTPStatus.NOT_FOUND)


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    port = int(os.environ.get("PORT", "8799"))
    host = os.environ.get("HOST", "127.0.0.1")
    MONITOR.start()

    server = ReusableThreadingHTTPServer((host, port), Handler)

    def _shutdown(sig, frame):
        MONITOR.stop()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    print(f"Network Doctor running at http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    finally:
        MONITOR.stop()
        server.server_close()


if __name__ == "__main__":
    main()
