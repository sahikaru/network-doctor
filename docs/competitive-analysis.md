# Competitive Analysis: Home Wi-Fi & Latency Diagnostics Tools

This document summarizes the key findings distilled from the original competitive teardown (formerly `web/research.html`) that guided **Network Doctor**'s product design.

## Market Gap Summary

Existing diagnostics tools fall into two disconnected camps:

| Tool | Primary Strength | Core Limitation for Everyday Users |
| :--- | :--- | :--- |
| **WiFi Explorer / NetSpot** | Rich RF channel/spectrum visualization | No integrated gateway/ISP/overseas latency blame or before/after burst verification |
| **PingPlotter** | Deep hop-by-hop ICMP latency graphs | No Wi-Fi RF spectrum or Apple AWDL channel-hopping analysis |
| **Ubiquiti WiFiman / Orb** | Clean consumer UX and quick speed tests | Limited channel-conflict guidance; lacks router-brand OUI setup wizards |
| **macOS Wireless Diagnostics / Cellular-Z** | Native OS telemetry | Raw RF metrics (`RSSI`, `SNR`, `MCS`, `DFS`) without plain-language root-cause verdicts |

## Design Principles Adopted by Network Doctor

1. **Single-Core Unified Telemetry**: Combine native Wi-Fi RF scanning (`CoreWLAN` on macOS, `netsh wlan` on Windows), unprivileged native ICMP latency probing, router OUI recognition, DNS benchmarking, and 24-hour key-domain monitoring in one engine shared by both the native GPUI desktop app and `--web` mode.
2. **Actionable 3-Segment Blame**: Explicitly separate **Local Wi-Fi → Home Router**, **ISP Broadband Delta**, and **Cross-Border / Proxy / AI Endpoints** so users immediately know where slowdowns originate.
3. **Apple AWDL & DFS Awareness**: Prioritize non-DFS 80 MHz channel blocks and align with Apple AirDrop/AWDL channel `149` where spectrum is clear.
4. **Closed-Loop Verification**: Capture a baseline snapshot before changing router settings, then run a clean 30-packet burst retest to verify real-world jitter and peak reductions.
