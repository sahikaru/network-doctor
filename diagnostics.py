#!/usr/bin/env python3
"""
Diagnostics engine:
- Router vendor OUI identification & 3-step router optimization wizard
- Real UDP DNS latency benchmark (pure Python stdlib)
- macOS local network audit (Wi-Fi preferred order, DNS, Proxy/TUN, AWDL)
- 0-100 Health Score + plain-language report (Orb-style)
- 3-segment blame localization (Wi-Fi vs Broadband vs Proxy/Overseas)
- Proxy-aware HTTPS domain reachability & TTFB prober
"""

import re
import socket
import struct
import subprocess
import time
import urllib.error
import urllib.request

# Common Chinese & global router/FTTR OUI prefixes (uppercase XX:XX:XX)
ROUTER_OUIS = {
    # Huawei / FTTR / Honor
    "60:53:75": ("华为 / 华为 FTTR", "huawei"),
    "7C:39:85": ("华为 / 华为 FTTR", "huawei"),
    "00:E0:FC": ("华为", "huawei"),
    "28:6E:D4": ("华为", "huawei"),
    "48:46:FB": ("华为", "huawei"),
    "54:25:EA": ("华为", "huawei"),
    "70:72:3C": ("华为", "huawei"),
    "88:E3:AB": ("华为", "huawei"),
    "AC:E2:15": ("华为", "huawei"),
    "C8:D1:5E": ("华为", "huawei"),
    "D4:6A:A8": ("华为", "huawei"),
    "E0:24:7F": ("华为", "huawei"),
    "F4:55:9C": ("华为", "huawei"),
    # Xiaomi / Redmi
    "28:D1:27": ("小米 / Redmi 路由器", "xiaomi"),
    "34:CE:00": ("小米 / Redmi 路由器", "xiaomi"),
    "50:64:2B": ("小米 / Redmi 路由器", "xiaomi"),
    "64:09:80": ("小米 / Redmi 路由器", "xiaomi"),
    "78:11:DC": ("小米 / Redmi 路由器", "xiaomi"),
    "8C:BE:BE": ("小米 / Redmi 路由器", "xiaomi"),
    "9C:9D:7E": ("小米 / Redmi 路由器", "xiaomi"),
    "F0:B4:29": ("小米 / Redmi 路由器", "xiaomi"),
    # TP-Link / Mercury
    "14:CC:20": ("TP-Link", "tplink"),
    "50:C7:BF": ("TP-Link", "tplink"),
    "60:E3:27": ("TP-Link", "tplink"),
    "98:DA:C4": ("TP-Link", "tplink"),
    "B0:95:75": ("TP-Link", "tplink"),
    "C0:25:E9": ("TP-Link", "tplink"),
    "EC:08:6B": ("TP-Link", "tplink"),
    # ASUS
    "04:D4:C4": ("华硕 ASUS", "asus"),
    "1C:87:2C": ("华硕 ASUS", "asus"),
    "2C:FD:A1": ("华硕 ASUS", "asus"),
    "38:D5:47": ("华硕 ASUS", "asus"),
    "70:8B:CD": ("华硕 ASUS", "asus"),
    "B0:6E:BF": ("华硕 ASUS", "asus"),
    # ZTE
    "00:19:C6": ("中兴 ZTE 光猫/路由", "zte"),
    "34:4B:50": ("中兴 ZTE 光猫/路由", "zte"),
    "6C:8B:2F": ("中兴 ZTE 光猫/路由", "zte"),
    "98:F5:37": ("中兴 ZTE 光猫/路由", "zte"),
    "D0:15:4A": ("中兴 ZTE 光猫/路由", "zte"),
    # Ubiquiti
    "18:E8:29": ("Ubiquiti UniFi", "unifi"),
    "74:83:C2": ("Ubiquiti UniFi", "unifi"),
    "F0:9F:C2": ("Ubiquiti UniFi", "unifi"),
}

ROUTER_GUIDES = {
    "huawei": {
        "brandName": "华为路由器 / 华为 FTTR 光猫",
        "appHint": "推荐用「华为智慧生活 App」或联通/电信官方智家 App，也可电脑直访后台",
        "steps": [
            "打开浏览器访问 http://{gateway}（或手机打开「华为智慧生活 / 联通智家」App），使用机身背面贴纸密码登录。",
            "进入「更多功能 → Wi-Fi 设置 → Wi-Fi 高级 / 5G 频段设置」，关闭「双频合一 / 信道自动优化」（若已开启）。",
            "将 5GHz 信道手动固定为【{rec_ch}】、频宽改为【{rec_w} MHz】；2.4GHz 频宽保持 20 MHz。点击保存等待 10 秒重连，再点下方按钮一键验收！",
        ],
    },
    "xiaomi": {
        "brandName": "小米 / Redmi 路由器",
        "appHint": "推荐用「米家 App」或浏览器访问 miwifi.com / http://{gateway}",
        "steps": [
            "浏览器打开 http://{gateway}（或 miwifi.com），输入路由器管理密码登录。",
            "点击顶部「常用设置 → Wi-Fi 设置」，先关闭「双频合一」，展开 5G Wi-Fi 高级选项。",
            "将 5G 无线信道从“自动”改为【{rec_ch}】，频宽从 160MHz 改为【{rec_w} MHz】（跳过会自动避开 149 的默认策略），保存后点下方按钮验收！",
        ],
    },
    "tplink": {
        "brandName": "TP-Link 路由器",
        "appHint": "推荐用「TP-Link 物联 App」或浏览器访问 tplogin.cn / http://{gateway}",
        "steps": [
            "浏览器打开 http://{gateway}（或 tplogin.cn）登录管理后台。",
            "进入「路由设置 → 无线设置 → 5G 无线网络」，关闭「多频合一」。",
            "把 5G 信道设为【{rec_ch}】、频宽设为【{rec_w} MHz】，2.4G 频宽设为 20 MHz，保存重连后点下方按钮验收！",
        ],
    },
    "asus": {
        "brandName": "华硕 ASUS 路由器",
        "appHint": "浏览器访问 router.asus.com / http://{gateway} 或 ASUS Router App",
        "steps": [
            "浏览器打开 http://{gateway} 登录华硕管理后台。",
            "左侧进入「无线网络 → 一般设置」，频段选择 5 GHz，关闭 Smart Connect。",
            "将频道带宽设为【{rec_w} MHz】，控制频道手动选为【{rec_ch}】（同时确保地区为中国/CN），应用本页设置后点下方按钮验收！",
        ],
    },
    "generic": {
        "brandName": "家用路由器 / 运营商光猫",
        "appHint": "查看路由器底部标签上的管理地址（通常为 http://{gateway}）与管理密码",
        "steps": [
            "浏览器访问 http://{gateway}，输入路由器/光猫背面贴纸上的管理员密码登录。",
            "找到「无线设置 / Wi-Fi 高级设置 → 5GHz 频段」，关闭「自动选信道」或「双频合一」。",
            "将 5GHz 信道手动固定为【{rec_ch}】、频宽设为【{rec_w} MHz】，2.4GHz 保持 20 MHz。保存重连后点下方按钮验收！",
        ],
    },
}


def normalize_mac(mac_str):
    parts = [p.zfill(2).upper() for p in mac_str.strip().split(":")]
    if len(parts) == 6:
        return ":".join(parts)
    return mac_str.upper()


def detect_router_info(gateway_ip):
    """Read ARP table to get gateway MAC, identify vendor & sibling mesh/FTTR nodes."""
    gw_mac = ""
    lan_devices = []
    try:
        out = subprocess.check_output(["arp", "-an"], text=True, timeout=4, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)\s+on\s+(\S+)", line)
            if not m:
                continue
            ip, mac, iface = m.group(1), normalize_mac(m.group(2)), m.group(3)
            if ip.startswith("169.254.") or ip.startswith("224.") or ip.startswith("239.") or mac == "FF:FF:FF:FF:FF:FF":
                continue
            if ip == gateway_ip:
                gw_mac = mac
            oui = mac[:8]
            vendor = ROUTER_OUIS.get(oui, ("", ""))[0]
            lan_devices.append({"ip": ip, "mac": mac, "iface": iface, "vendor": vendor})
    except Exception:
        pass

    oui = gw_mac[:8] if len(gw_mac) >= 8 else ""
    vendor_name, brand_key = ROUTER_OUIS.get(oui, ("未知厂商（通用路由器）", "generic"))

    # Detect sibling nodes of same vendor (e.g. FTTR slave or Mesh node at .2)
    sibling_nodes = [
        d for d in lan_devices
        if d["ip"] != gateway_ip and brand_key != "generic" and ROUTER_OUIS.get(d["mac"][:8], ("", ""))[1] == brand_key
    ]

    return {
        "gateway": gateway_ip,
        "mac": gw_mac or "未获取到",
        "oui": oui,
        "vendor": vendor_name,
        "brandKey": brand_key,
        "meshDetected": len(sibling_nodes) > 0,
        "siblingNodes": sibling_nodes[:4],
        "lanCount": len(lan_devices),
    }


def build_router_wizard(router_info, recommended):
    brand_key = router_info.get("brandKey", "generic")
    tpl = ROUTER_GUIDES.get(brand_key, ROUTER_GUIDES["generic"])
    gw = router_info.get("gateway", "192.168.1.1")
    rec_ch = recommended.get("channel", 149)
    rec_w = recommended.get("width", 80)
    steps = [s.format(gateway=gw, rec_ch=rec_ch, rec_w=rec_w) for s in tpl["steps"]]
    return {
        "brandName": tpl["brandName"],
        "adminUrl": f"http://{gw}",
        "appHint": tpl["appHint"].format(gateway=gw),
        "targetChannel": rec_ch,
        "targetWidth": rec_w,
        "steps": steps,
    }


def detect_proxy_info():
    """Inspect macOS system proxy (`scutil --proxy`) and active utun interfaces."""
    info = {
        "httpEnabled": False,
        "httpHost": "",
        "httpPort": 0,
        "socksEnabled": False,
        "socksPort": 0,
        "tunActive": False,
        "tunIp": "",
        "proxyUrl": None,
    }
    try:
        out = subprocess.check_output(["scutil", "--proxy"], text=True, timeout=3, stderr=subprocess.DEVNULL)
        if re.search(r"HTTPEnable\s*:\s*1", out):
            info["httpEnabled"] = True
        m_host = re.search(r"HTTPProxy\s*:\s*(\S+)", out)
        m_port = re.search(r"HTTPPort\s*:\s*(\d+)", out)
        if m_host:
            info["httpHost"] = m_host.group(1)
        if m_port:
            info["httpPort"] = int(m_port.group(1))
        if re.search(r"SOCKSEnable\s*:\s*1", out):
            info["socksEnabled"] = True
        m_sp = re.search(r"SOCKSPort\s*:\s*(\d+)", out)
        if m_sp:
            info["socksPort"] = int(m_sp.group(1))
        if info["httpEnabled"] and info["httpHost"] and info["httpPort"]:
            info["proxyUrl"] = f"http://{info['httpHost']}:{info['httpPort']}"
    except Exception:
        pass

    try:
        out = subprocess.check_output(["ifconfig"], text=True, timeout=3, stderr=subprocess.DEVNULL)
        m_tun = re.search(r"utun\d+:.*?\n(?:[ \t].*\n)*?[ \t]+inet\s+(198\.18\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.\d+\.\d+\.\d+)", out)
        if m_tun:
            info["tunActive"] = True
            info["tunIp"] = m_tun.group(1)
    except Exception:
        pass
    return info


def udp_dns_latency(server_ip, domain="www.baidu.com", timeout=1.5):
    """Send a minimal DNS A-record query over UDP and return RTT in ms, or None on timeout."""
    txid = 0x4A2B
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    packet = header + question

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        sock.sendto(packet, (server_ip, 53))
        data, _ = sock.recvfrom(512)
        if len(data) >= 12:
            return round((time.perf_counter() - t0) * 1000.0, 1)
    except Exception:
        return None
    finally:
        sock.close()
    return None


def run_mac_audit(interface_name="en1", current_ssid=""):
    """Audit macOS preferred Wi-Fi order, DNS servers, DNS latencies, and Proxy/TUN."""
    preferred = []
    try:
        out = subprocess.check_output(
            ["networksetup", "-listpreferredwirelessnetworks", interface_name],
            text=True,
            timeout=5,
            stderr=subprocess.DEVNULL,
        )
        for line in out.splitlines()[1:]:
            s = line.strip()
            if s:
                preferred.append(s)
    except Exception:
        pass

    # Detect 2.4G SSID ranked above matching 5G SSID ONLY within top 5 or matching current SSID family
    order_issue = None
    top5 = preferred[:5]
    cur_base = re.sub(r"([-_ ]?5g|[-_ ]5)$", "", (current_ssid or "").strip(), flags=re.I).lower()
    scan_list = preferred[:8]
    for i, name in enumerate(scan_list):
        low_n = name.lower()
        if any(tag in low_n for tag in ("5g", "-5", "_5")):
            continue
        # Only care if it's in top 5 OR belongs to the currently connected Wi-Fi family
        if i >= 5 and (not cur_base or not low_n.startswith(cur_base)):
            continue
        has_higher_5g = any(
            scan_list[k].lower().startswith(low_n) and any(tag in scan_list[k].lower() for tag in ("5g", "-5", "_5"))
            for k in range(i)
        )
        if has_higher_5g:
            continue
        for j in range(i + 1, len(preferred[:12])):
            other = preferred[j]
            low_o = other.lower()
            if low_o.startswith(low_n) and any(tag in low_o for tag in ("5g", "-5", "_5")):
                order_issue = {
                    "ssid24": name,
                    "rank24": i + 1,
                    "ssid5g": other,
                    "rank5g": j + 1,
                    "fixHint": f"在「系统设置 → Wi-Fi → 已知网络」中点开 {name}，关闭「自动加入」，防止休眠唤醒或重启后掉回 2.4G。",
                }
                break
        if order_issue:
            break
    top15 = top5

    # Current system DNS
    sys_dns = []
    try:
        out = subprocess.check_output(["scutil", "--dns"], text=True, timeout=4, stderr=subprocess.DEVNULL)
        for m in re.finditer(r"nameserver\[\d+\]\s*:\s*([\d.]+)", out):
            ip = m.group(1)
            if ip not in sys_dns:
                sys_dns.append(ip)
            if len(sys_dns) >= 3:
                break
    except Exception:
        pass

    # Benchmark DNS servers
    dns_candidates = [
        ("阿里 DNS", "223.5.5.5"),
        ("腾讯 DNSPod", "119.29.29.29"),
        ("114 DNS", "114.114.114.114"),
        ("Cloudflare", "1.1.1.1"),
    ]
    for ip in sys_dns:
        if ip not in [c[1] for c in dns_candidates]:
            dns_candidates.insert(0, ("当前 DNS", ip))

    dns_bench = []
    for label, ip in dns_candidates:
        ms = udp_dns_latency(ip)
        dns_bench.append(
            {
                "label": label,
                "ip": ip,
                "ms": ms,
                "isCurrent": ip in sys_dns,
            }
        )
    dns_bench.sort(key=lambda x: x["ms"] if x["ms"] is not None else 9999)

    proxy = detect_proxy_info()
    best_dns = dns_bench[0] if dns_bench and dns_bench[0]["ms"] is not None else None
    dns_can_improve = bool(
        best_dns and sys_dns and best_dns["ip"] not in sys_dns and ("114.114.114.114" in sys_dns or best_dns["ms"] < 25)
    )

    checks = []
    # Check 1: Preferred Wi-Fi order
    if order_issue:
        checks.append(
            {
                "id": "wifi_order",
                "title": "Wi-Fi 首选网络顺序",
                "status": "warn",
                "summary": f"2.4G ({order_issue['ssid24']} 第 #{order_issue['rank24']}) 排在 5G ({order_issue['ssid5g']} 第 #{order_issue['rank5g']}) 前面",
                "action": order_issue["fixHint"],
                "fixCmd": None,
                "canQuickFix": False,
            }
        )
    else:
        checks.append(
            {
                "id": "wifi_order",
                "title": "Wi-Fi 首选网络顺序",
                "status": "ok",
                "summary": f"前 5 优先网络：{', '.join(top15[:5]) or '未读取'}（未发现 2.4G 抢占 5G）",
                "action": "排序健康，无需修改",
                "canQuickFix": False,
            }
        )

    # Check 2: DNS
    cur_dns_str = ", ".join(sys_dns) if sys_dns else "自动 (DHCP)"
    tun_dns_hijack = proxy["tunActive"] and best_dns and best_dns["ms"] is not None and best_dns["ms"] < 1.0
    if tun_dns_hijack:
        dns_summary = f"当前：{cur_dns_str}（UDP 53 由本机 TUN 接管本地响应 ~{best_dns['ms']} ms）"
        dns_action = "当前由代理 TUN 统一接管 DNS 解析；如需直连备选更快，也可改为 223.5.5.5 + 119.29.29.29"
    else:
        best_str = f"{best_dns['label']} ({best_dns['ip']}, {best_dns['ms']} ms)" if best_dns else "223.5.5.5"
        dns_summary = f"当前：{cur_dns_str}；实测最快：{best_str}"
        dns_action = "建议设为 223.5.5.5 + 119.29.29.29，解析更快且无劫持" if dns_can_improve else "当前 DNS 响应良好"
    checks.append(
        {
            "id": "dns",
            "title": "系统 DNS 解析速度",
            "status": "warn" if (dns_can_improve and not tun_dns_hijack) else "ok",
            "summary": dns_summary,
            "action": dns_action,
            "fixCmd": "networksetup -setdnsservers Wi-Fi 223.5.5.5 119.29.29.29",
            "canQuickFix": dns_can_improve or ("114.114.114.114" in sys_dns),
        }
    )

    # Check 3: Proxy / TUN
    if proxy["httpEnabled"] or proxy["tunActive"]:
        mode_desc = []
        if proxy["httpEnabled"]:
            mode_desc.append(f"系统代理 {proxy['httpHost']}:{proxy['httpPort']}")
        if proxy["tunActive"]:
            mode_desc.append(f"TUN 虚拟网卡 ({proxy['tunIp']})")
        both = proxy["httpEnabled"] and proxy["tunActive"]
        checks.append(
            {
                "id": "proxy",
                "title": "代理 / TUN 分流状态",
                "status": "info" if not both else "warn",
                "summary": " + ".join(mode_desc),
                "action": "同时开启了系统代理与 TUN 模式，部分场景可能存在重复接管；如无特殊需求可保留单模式。" if both else "代理状态正常，域名监控将自动跟随当前代理探测海外服务。",
                "canQuickFix": False,
            }
        )
    else:
        checks.append(
            {
                "id": "proxy",
                "title": "代理 / TUN 分流状态",
                "status": "ok",
                "summary": "直连模式（未检测到本机代理）",
                "action": "国内网络直连最低延迟；如需监控 Google/OpenAI/Claude 等海外域名请确保具备跨境路由。",
                "canQuickFix": False,
            }
        )

    return {
        "checkedAt": time.time(),
        "preferredTop": top15[:8],
        "orderIssue": order_issue,
        "systemDns": sys_dns,
        "dnsBench": dns_bench,
        "proxy": proxy,
        "checks": checks,
    }


def _extract_edge_pop(headers):
    if not headers:
        return ""
    cf_ray = headers.get("cf-ray") or headers.get("CF-RAY") or ""
    if "-" in cf_ray:
        return "CF-" + cf_ray.split("-")[-1].strip().upper()
    amz_pop = headers.get("x-amz-cf-pop") or headers.get("X-Amz-Cf-Pop") or ""
    if amz_pop:
        return "AWS-" + amz_pop.strip().split("-")[0].upper()
    fastly = headers.get("x-served-by") or ""
    if fastly:
        m = re.search(r"cache-([a-z]{3})", fastly, re.I)
        if m:
            return "CDN-" + m.group(1).upper()
    return ""


def probe_domain(domain_cfg, proxy_info, timeout=8.0):
    """Probe an HTTPS URL and measure reachability, TTFB latency in ms, and CDN Edge PoP."""
    url = domain_cfg["url"]
    mode = domain_cfg.get("mode", "auto")
    use_proxy = (mode == "auto") and bool(proxy_info.get("proxyUrl"))

    handlers = []
    if use_proxy:
        p_url = proxy_info["proxyUrl"]
        handlers.append(urllib.request.ProxyHandler({"http": p_url, "https": p_url}))
    else:
        handlers.append(urllib.request.ProxyHandler({}))

    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "NetworkDoctor/1.0 (+macOS)",
            "Accept": "*/*",
        },
        method="GET",
    )

    t0 = time.perf_counter()
    try:
        with opener.open(req, timeout=timeout) as resp:
            code = getattr(resp, "status", 200)
            pop = _extract_edge_pop(resp.headers)
            resp.read(128)
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            return {"ok": True, "statusCode": code, "latencyMs": ms, "viaProxy": use_proxy, "error": "", "edgePop": pop}
    except urllib.error.HTTPError as e:
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        code = e.code
        pop = _extract_edge_pop(getattr(e, "headers", None))
        is_reachable = code in (200, 204, 301, 302, 400, 401, 403, 404, 405, 429)
        return {
            "ok": is_reachable,
            "statusCode": code,
            "latencyMs": ms,
            "viaProxy": use_proxy,
            "error": "" if is_reachable else f"HTTP {code}",
            "edgePop": pop,
        }
    except Exception as e:
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        msg = str(e)
        if len(msg) > 90:
            msg = msg[:87] + "..."
        return {"ok": False, "statusCode": 0, "latencyMs": ms, "viaProxy": use_proxy, "error": msg, "edgePop": ""}


def compute_health_and_blame(cur, diag, ping_stats, inet_stats, domains_summary, proxy_info, awdl_active):
    """
    Compute:
    1) Orb-style 0-100 Health Score + 3 sub-scores + plain-language cards
    2) 3-segment Blame Pipeline: Wi-Fi -> Broadband -> Overseas/Proxy
    """
    # --- 1. Wireless Sub-score (0-100) ---
    w_score = 100
    band = cur.get("band", "")
    noise = cur.get("noise", -90)
    snr = cur.get("snr", 35)
    ch = cur.get("channel", 0)
    overlaps = diag.get("ownOverlapCount", 0)

    if band == "2.4GHz":
        w_score -= 35
    if noise > -80:
        w_score -= min(22, (noise + 80) * 2)
    if snr < 25:
        w_score -= min(20, (25 - snr) * 2)
    if overlaps > 0:
        w_score -= min(18, overlaps * 5)
    if awdl_active and band == "5GHz" and ch != 149:
        w_score -= 8
    w_score = max(10, min(100, int(round(w_score))))

    # --- 2. Stability Sub-score (0-100) ---
    s_score = 100
    if ping_stats["count"] > 0:
        if ping_stats["lossPct"] > 0:
            s_score -= min(50, int(ping_stats["lossPct"] * 8))
        if ping_stats["avg"] > 5:
            s_score -= min(30, int((ping_stats["avg"] - 5) * 2.2))
        if ping_stats["stddev"] > 2:
            s_score -= min(30, int((ping_stats["stddev"] - 2) * 2.5))
        if ping_stats["max"] > 25:
            s_score -= min(15, int((ping_stats["max"] - 25) * 0.25))
    s_score = max(10, min(100, int(round(s_score))))

    # --- 3. Internet & Services Sub-score (0-100) ---
    i_score = 100
    inet_extra = max(0.0, (inet_stats.get("avg") or 0.0) - (ping_stats.get("avg") or 0.0))
    if inet_stats.get("lossPct", 0) > 0:
        i_score -= min(35, int(inet_stats["lossPct"] * 6))
    if inet_extra > 35:
        i_score -= min(20, int((inet_extra - 35) * 0.4))

    checked_domains = [d for d in domains_summary if d.get("latest")]
    ok_domains = [d for d in checked_domains if d["latest"]["ok"]]
    avg_dom_ms = 0.0
    if checked_domains:
        fail_ratio = (len(checked_domains) - len(ok_domains)) / len(checked_domains)
        i_score -= int(fail_ratio * 45)
        ok_lats = [d["latest"]["latencyMs"] for d in ok_domains if d["latest"].get("latencyMs") is not None]
        if ok_lats:
            avg_dom_ms = round(sum(ok_lats) / len(ok_lats), 1)
            if avg_dom_ms > 1200:
                i_score -= 15
            elif avg_dom_ms > 600:
                i_score -= 6
    i_score = max(10, min(100, int(round(i_score))))

    total_score = int(round(w_score * 0.35 + s_score * 0.40 + i_score * 0.25))
    if total_score >= 85:
        grade, grade_label = "excellent", "网络非常流畅"
    elif total_score >= 70:
        grade, grade_label = "good", "整体可用，仍有优化空间"
    elif total_score >= 50:
        grade, grade_label = "warn", "存在明显瓶颈，建议按向导调优"
    else:
        grade, grade_label = "bad", "网络状态较差，卡顿风险高"

    # Plain-language cards (小白人话病历)
    plain_cards = []
    if band == "2.4GHz":
        plain_cards.append(
            {
                "level": "bad",
                "title": "连在了慢速 2.4G Wi-Fi 上",
                "desc": f"你现在连着 2.4G（底噪 {noise} dBm），速度被压在约 {round(cur.get('txRate', 0))} Mbps。切换到 5G Wi-Fi 后速度通常可直接翻 8–10 倍。",
            }
        )
    if overlaps > 0:
        rec = diag.get("recommended", {})
        plain_cards.append(
            {
                "level": "warn",
                "title": f"你家 5G 和 {overlaps} 家邻居挤在同一条车道",
                "desc": f"当前在信道 {ch}，周围邻居扎堆容易抢信道卡顿。下方「3步向导」建议改到完全空旷的信道 {rec.get('channel', 149)}（{rec.get('width', 80)}MHz）。",
            }
        )
    if awdl_active and band == "5GHz" and ch != 149:
        plain_cards.append(
            {
                "level": "warn",
                "title": "苹果隔空投送（AWDL）可能引起偶发跳 Ping",
                "desc": f"Mac 隔空投送/接力在中国区固定走 149 信道，你现在在 {ch} 信道，网卡偶尔跳频会导致瞬时延迟飙升。把 5G 固定在 149 信道可彻底根治。",
            }
        )
    if checked_domains and len(ok_domains) < len(checked_domains):
        bad_names = "、".join(d["name"] for d in checked_domains if not d["latest"]["ok"])
        plain_cards.append(
            {
                "level": "bad",
                "title": f"部分海外/AI 域名不可达：{bad_names}",
                "desc": "你的室内 Wi-Fi 没问题，但这些域名目前探测失败，建议检查代理节点或切换线路。",
            }
        )
    if not plain_cards:
        plain_cards.append(
            {
                "level": "ok",
                "title": "无线信道干净，全链路响应健康",
                "desc": f"当前运行在 {band} 信道 {ch}，内网平均延迟 {ping_stats.get('avg', 0)} ms，抖动仅 {ping_stats.get('stddev', 0)} ms，可以放心办公/游戏。",
            }
        )

    # --- 3-Segment Blame Pipeline ---
    gw_avg = ping_stats.get("avg", 0.0)
    gw_std = ping_stats.get("stddev", 0.0)
    gw_loss = ping_stats.get("lossPct", 0.0)
    wifi_status = "bad" if (gw_avg >= 12 or gw_std >= 5 or gw_loss > 0 or band == "2.4GHz") else ("warn" if (gw_avg >= 6 or gw_std >= 2.5 or overlaps > 0) else "ok")

    inet_avg = inet_stats.get("avg", 0.0)
    inet_loss = inet_stats.get("lossPct", 0.0)
    wan_delta = round(max(0.0, inet_avg - gw_avg), 1) if inet_avg > 0 else 0.0
    wan_status = "bad" if (inet_loss > 2 or wan_delta >= 50) else ("warn" if (wan_delta >= 25 or inet_loss > 0) else "ok")

    dom_fail_cnt = len(checked_domains) - len(ok_domains)
    if not checked_domains:
        overseas_status = "info"
        overseas_metric = "--"
        overseas_detail = "域名探测中..."
    elif dom_fail_cnt > 0:
        overseas_status = "bad"
        overseas_metric = f"{round(avg_dom_ms)} ms" if avg_dom_ms > 0 else "异常"
        overseas_detail = f"{len(ok_domains)}/{len(checked_domains)} 可达 · " + (f"代理 {proxy_info['httpHost']}:{proxy_info['httpPort']}" if proxy_info.get("httpEnabled") else "直连")
    elif avg_dom_ms >= 900:
        overseas_status = "warn"
        overseas_metric = f"{round(avg_dom_ms)} ms"
        overseas_detail = f"全通 ({len(ok_domains)}/{len(checked_domains)}) · " + (f"代理 {proxy_info['httpHost']}:{proxy_info['httpPort']}" if proxy_info.get("httpEnabled") else "直连")
    else:
        overseas_status = "ok"
        overseas_metric = f"{round(avg_dom_ms)} ms"
        overseas_detail = f"全通 ({len(ok_domains)}/{len(checked_domains)}) · " + (f"代理 {proxy_info['httpHost']}:{proxy_info['httpPort']}" if proxy_info.get("httpEnabled") else "直连")

    # Verdict sentence
    if wifi_status == "bad":
        blame_verdict = "主要卡顿源：【家里室内 Wi-Fi 段】——到路由器这一跳延迟/抖动偏高，先按向导优化 Wi-Fi 频段与信道。"
        blame_level = "bad"
    elif wan_status == "bad":
        blame_verdict = "主要卡顿源：【运营商宽带段】——室内 Wi-Fi 正常，但光猫到国内骨干网延迟/丢包异常，可重启光猫或报修宽带。"
        blame_level = "bad"
    elif overseas_status == "bad":
        blame_verdict = f"主要卡顿源：【代理 / 海外服务段】——家里 Wi-Fi 与国内宽带均正常，问题出在跨境节点或目标服务（{dom_fail_cnt} 个域名异常）。"
        blame_level = "warn"
    elif wifi_status == "warn":
        blame_verdict = "当前整体可用，但【室内 Wi-Fi 存在信道拥堵/优化空间】——建议把 5G 调整至空旷的 149 信道获得更稳体验。"
        blame_level = "warn"
    else:
        blame_verdict = "全链路绿灯畅通：室内 Wi-Fi、国内宽带与海外/AI 服务均表现健康！"
        blame_level = "ok"

    return {
        "health": {
            "score": total_score,
            "grade": grade,
            "gradeLabel": grade_label,
            "subScores": {
                "wireless": w_score,
                "stability": s_score,
                "services": i_score,
            },
            "plainCards": plain_cards,
        },
        "blame": {
            "level": blame_level,
            "verdict": blame_verdict,
            "segments": [
                {
                    "id": "wifi",
                    "from": "本机 Mac",
                    "to": "路由器",
                    "status": wifi_status,
                    "metric": f"{gw_avg:.1f} ms" if ping_stats["count"] else "--",
                    "sub": f"抖动 {gw_std:.2f} ms · {band or '--'} Ch {ch}",
                },
                {
                    "id": "wan",
                    "from": "路由器",
                    "to": "国内宽带",
                    "status": wan_status,
                    "metric": f"+{wan_delta:.1f} ms" if inet_avg > 0 else "--",
                    "sub": f"端到端 {inet_avg:.1f} ms · 丢包 {inet_loss}%",
                },
                {
                    "id": "overseas",
                    "from": "国内宽带",
                    "to": "海外 / AI",
                    "status": overseas_status,
                    "metric": overseas_metric,
                    "sub": overseas_detail,
                },
            ],
        },
    }
