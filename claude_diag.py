#!/usr/bin/env python3
"""
Claude Code Dedicated Network & Account Risk Diagnostics Engine.
Zero third-party dependencies. Never reads or exposes API keys/tokens.
"""

import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime

from diagnostics import _extract_edge_pop, detect_proxy_info

# Full Claude Code domain matrix (core API, OAuth/auth, download/update, telemetry/observability)
CLAUDE_DOMAINS = [
    {
        "id": "api",
        "domain": "api.anthropic.com",
        "url": "https://api.anthropic.com/v1/messages",
        "group": "核心必通",
        "role": "对话/Agent 主 API、WebFetch 安全检查、事件上报",
        "required": True,
    },
    {
        "id": "claude_ai",
        "domain": "claude.ai",
        "url": "https://claude.ai/",
        "group": "核心必通",
        "role": "账号网页登录与主站会话",
        "required": True,
    },
    {
        "id": "platform",
        "domain": "platform.claude.com",
        "url": "https://platform.claude.com/",
        "group": "核心必通",
        "role": "OAuth Token 签发/刷新/撤销（漏配会导致频繁掉登录）",
        "required": True,
    },
    {
        "id": "claude_com",
        "domain": "claude.com",
        "url": "https://claude.com/",
        "group": "核心必通",
        "role": "登录重定向与官方文档 WebFetch",
        "required": True,
    },
    {
        "id": "console",
        "domain": "console.anthropic.com",
        "url": "https://console.anthropic.com/",
        "group": "控制台与更新",
        "role": "Anthropic Console 计费与 Key 管理",
        "required": False,
    },
    {
        "id": "downloads",
        "domain": "downloads.claude.ai",
        "url": "https://downloads.claude.ai/",
        "group": "控制台与更新",
        "role": "原生 CLI 安装与版本更新",
        "required": False,
    },
    {
        "id": "gcs",
        "domain": "storage.googleapis.com",
        "url": "https://storage.googleapis.com/",
        "group": "控制台与更新",
        "role": "二进制包与更新清单分发 (GCS)",
        "required": False,
    },
    {
        "id": "statsig",
        "domain": "statsig.anthropic.com",
        "url": "https://statsig.anthropic.com/",
        "group": "遥测与监控",
        "role": "功能开关 / 实验分流与统计（建议与主 API 同出口或禁用遥测）",
        "required": False,
    },
    {
        "id": "sentry",
        "domain": "o1158394.ingest.us.sentry.io",
        "url": "https://o1158394.ingest.us.sentry.io/",
        "group": "遥测与监控",
        "role": "崩溃日志上报（若走直连或不同地区易暴露真实出口）",
        "required": False,
    },
    {
        "id": "datadog",
        "domain": "http-intake.logs.us5.datadoghq.com",
        "url": "https://http-intake.logs.us5.datadoghq.com/",
        "group": "遥测与监控",
        "role": "新版可观测性遥测上报通道（若分流不一致存在地区分裂风险）",
        "required": False,
    },
]

BLOCKED_COUNTRIES = {"CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"}
DATACENTER_HINTS = (
    "cloud", "hosting", "datacenter", "data center", "vps", "server", "colo",
    "digitalocean", "vultr", "linode", "akamai", "aws", "amazon", "google",
    "microsoft", "azure", "oracle", "ovh", "hetzner", "choopa", "m247",
    "cogent", "zenlayer", "vertex", "lesuyun", "shenzhen", "alibaba", "tencent",
    "ucloud", "bandwagon", "it7", "racknerd", "leaseweb", "sharktech", "psychz",
    "fdcservers", "quadranet", "host", "network technology", "edge llc",
)

RC_START_MARKER = "# >>> network-doctor claude-code optimization >>>"
RC_END_MARKER = "# <<< network-doctor claude-code optimization <<<"


def _build_opener(proxy_url=None):
    if proxy_url:
        return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _probe_single_claude_domain(item, proxy_url, timeout=8.0):
    opener = _build_opener(proxy_url)
    req = urllib.request.Request(
        item["url"],
        headers={"User-Agent": "ClaudeCode-NetDiag/1.0", "Accept": "*/*"},
        method="GET",
    )
    t0 = time.perf_counter()
    try:
        with opener.open(req, timeout=timeout) as resp:
            code = getattr(resp, "status", 200)
            pop = _extract_edge_pop(resp.headers)
            resp.read(64)
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            return {**item, "ok": True, "statusCode": code, "latencyMs": ms, "edgePop": pop, "error": ""}
    except urllib.error.HTTPError as e:
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        code = e.code
        pop = _extract_edge_pop(getattr(e, "headers", None))
        # 401/403/404/405/400 on API/ingest endpoints mean TLS + endpoint reachable; note 403 on claude.ai may be CF challenge
        reachable = code in (200, 204, 301, 302, 400, 401, 403, 404, 405, 429)
        cf_challenge = (item["id"] in ("claude_ai", "claude_com", "platform")) and code == 403
        return {
            **item,
            "ok": reachable,
            "cfChallenge": cf_challenge,
            "statusCode": code,
            "latencyMs": ms,
            "edgePop": pop,
            "error": "CF 403 质询（机房 IP 或非浏览器 TLS 常见）" if cf_challenge else ("" if reachable else f"HTTP {code}"),
        }
    except Exception as e:
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        msg = str(e)
        if len(msg) > 90:
            msg = msg[:87] + "..."
        return {**item, "ok": False, "cfChallenge": False, "statusCode": 0, "latencyMs": ms, "edgePop": "", "error": msg}


def _check_exit_ip_risk(proxy_url):
    opener = _build_opener(proxy_url)

    # 1. Cloudflare trace
    cf_info = {"ip": "", "loc": "", "colo": "", "warp": ""}
    try:
        req = urllib.request.Request("https://www.cloudflare.com/cdn-cgi/trace", headers={"User-Agent": "curl/8.0"})
        with opener.open(req, timeout=6) as r:
            for line in r.read().decode("utf-8", errors="ignore").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    if k in cf_info:
                        cf_info[k] = v.strip()
    except Exception:
        pass

    # 2. ip-api.com detailed ASN / ISP / hosting / proxy metadata
    ip_meta = {}
    try:
        req = urllib.request.Request(
            "http://ip-api.com/json/?fields=status,country,countryCode,regionName,city,isp,org,as,hosting,proxy,mobile,query",
            headers={"User-Agent": "curl/8.0"},
        )
        with opener.open(req, timeout=6) as r:
            ip_meta = json.loads(r.read().decode("utf-8", errors="ignore"))
    except Exception:
        pass

    # 3. Local public IPv6 check (via ifconfig)
    local_ipv6 = []
    try:
        out = subprocess.check_output(["ifconfig"], text=True, timeout=3, stderr=subprocess.DEVNULL)
        for m in re.finditer(r"inet6\s+(2[0-9a-fA-F:]+)\s+prefixlen", out):
            addr = m.group(1)
            if addr not in local_ipv6:
                local_ipv6.append(addr)
    except Exception:
        pass

    exit_ip = ip_meta.get("query") or cf_info.get("ip") or ""
    cc = (ip_meta.get("countryCode") or cf_info.get("loc") or "").upper()
    isp = ip_meta.get("isp") or ""
    org = ip_meta.get("org") or ""
    asn = ip_meta.get("as") or ""
    combined_isp = f"{isp} {org} {asn}".lower()

    is_blocked_region = cc in BLOCKED_COUNTRIES
    is_hosting = bool(ip_meta.get("hosting"))
    is_proxy = bool(ip_meta.get("proxy"))
    is_mobile = bool(ip_meta.get("mobile"))
    matched_dc_hints = [kw for kw in DATACENTER_HINTS if kw in combined_isp]
    is_broadcast_or_dc = is_hosting or is_proxy or len(matched_dc_hints) > 0
    ip_mismatch = bool(cf_info.get("ip") and ip_meta.get("query") and cf_info["ip"] != ip_meta["query"])

    # Compute IP purity score (0-100, similar spirit to ip.net.coffee/claude)
    purity = 95
    risk_reasons = []
    if not exit_ip:
        purity = 20
        risk_reasons.append("无法探测到当前代理出口 IP（请检查代理是否可用）")
    if is_blocked_region:
        purity -= 65
        risk_reasons.append(f"出口归属地为 Anthropic 封禁/受限区（{cc}），极高概率 403 或触发封号")
    if is_hosting or is_proxy:
        purity -= 35
        risk_reasons.append("被 IP 库标记为机房/代理节点（Datacenter/Proxy），易触发 Cloudflare 盾或风控")
    elif matched_dc_hints:
        purity -= 28
        risk_reasons.append(f"ISP/ASN 含机房或商业云特征（{isp or org}），属共享机场/广播机房 IP，中度风控风险")
    if ip_mismatch:
        purity -= 15
        risk_reasons.append(f"默认出口 IP（{ip_meta.get('query')}）与 Cloudflare 出口（{cf_info.get('ip')}）不一致，存在多出口分裂风险")
    if local_ipv6:
        purity -= 6
        risk_reasons.append(f"本机网卡存在运营商公网 IPv6（{local_ipv6[0][:18]}...），需确保 Node.js / TUN 不绕过 IPv4 代理")

    purity = max(5, min(100, purity))
    if is_blocked_region or purity < 45:
        risk_level = "high"
        risk_label = "高风险"
    elif purity < 78:
        risk_level = "medium"
        risk_label = "中风险（机房/共享出口）"
    else:
        risk_level = "low"
        risk_label = "低风险（较纯净）"

    ip_type = "移动网络 IP" if is_mobile else ("机房 / 商业广播 IP" if is_broadcast_or_dc else "住宅 / 常规 ISP")

    return {
        "exitIp": exit_ip,
        "cfIp": cf_info.get("ip") or "",
        "cfColo": cf_info.get("colo") or "",
        "country": ip_meta.get("country") or cc,
        "countryCode": cc,
        "region": ip_meta.get("regionName") or "",
        "city": ip_meta.get("city") or "",
        "isp": isp,
        "org": org,
        "asn": asn,
        "ipType": ip_type,
        "isBlockedRegion": is_blocked_region,
        "isDatacenter": is_broadcast_or_dc,
        "ipMismatch": ip_mismatch,
        "localIpv6": local_ipv6[:2],
        "purityScore": purity,
        "riskLevel": risk_level,
        "riskLabel": risk_label,
        "riskReasons": risk_reasons,
    }


def _check_shell_and_claude_env():
    """Read-only check of ~/.zshrc and current env keys (NEVER reads secret values!)."""
    zshrc_path = os.path.expanduser("~/.zshrc")
    rc_text = ""
    if os.path.isfile(zshrc_path):
        try:
            with open(zshrc_path, "r", encoding="utf-8", errors="ignore") as f:
                rc_text = f.read()
        except Exception:
            pass

    def has_var(name):
        if os.environ.get(name):
            return True
        return bool(re.search(rf"^\s*export\s+{re.escape(name)}=", rc_text, re.M))

    has_ipv4_first = ("ipv4first" in os.environ.get("NODE_OPTIONS", "")) or ("ipv4first" in rc_text)
    has_no_proxy = has_var("NO_PROXY") or has_var("no_proxy")
    has_timeout = has_var("API_TIMEOUT_MS")
    has_disable_telemetry = has_var("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
    has_managed_block = RC_START_MARKER in rc_text

    # Check if ~/.claude/settings.json exists (without reading any secrets)
    claude_settings_path = os.path.expanduser("~/.claude/settings.json")
    has_claude_settings = os.path.isfile(claude_settings_path)
    claude_env_keys = []
    if has_claude_settings:
        try:
            with open(claude_settings_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict) and isinstance(data.get("env"), dict):
                    claude_env_keys = list(data["env"].keys())
        except Exception:
            pass

    return {
        "zshrcPath": zshrc_path,
        "hasIpv4First": has_ipv4_first,
        "hasNoProxy": has_no_proxy,
        "hasApiTimeout": has_timeout or ("API_TIMEOUT_MS" in claude_env_keys),
        "hasDisableTelemetry": has_disable_telemetry or ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC" in claude_env_keys),
        "hasManagedBlock": has_managed_block,
        "hasClaudeSettings": has_claude_settings,
        "claudeEnvKeys": [k for k in claude_env_keys if not any(s in k.upper() for s in ("KEY", "TOKEN", "SECRET", "PASS"))],
    }


def _check_clash_claude_routing():
    """Read-only inspect Clash Verge Rev unix socket if present to verify Claude domain rules."""
    sock_path = "/tmp/verge/verge-mihomo.sock"
    if not os.path.exists(sock_path):
        return {"detected": False}
    try:
        r_out = subprocess.check_output(
            ["curl", "-sS", "--unix-socket", sock_path, "http://localhost/rules"],
            text=True,
            timeout=4,
            stderr=subprocess.DEVNULL,
        )
        p_out = subprocess.check_output(
            ["curl", "-sS", "--unix-socket", sock_path, "http://localhost/proxies"],
            text=True,
            timeout=4,
            stderr=subprocess.DEVNULL,
        )
        rules = json.loads(r_out).get("rules", [])
        proxies = json.loads(p_out).get("proxies", {})

        targets = [
            "anthropic.com",
            "claude.ai",
            "claude.com",
            "sentry.io",
            "datadoghq.com",
        ]
        matched = {}
        for t in targets:
            hit = next((r for r in rules if t in (r.get("payload") or "").lower()), None)
            if hit:
                grp = hit.get("proxy", "")
                resolved = grp
                ginfo = proxies.get(grp, {})
                gtype = ginfo.get("type", "")
                # Unwrap up to 2 levels
                seen = set()
                while resolved in proxies and proxies[resolved].get("now") and resolved not in seen:
                    seen.add(resolved)
                    resolved = proxies[resolved]["now"]
                matched[t] = {
                    "explicit": True,
                    "rule": f"{hit.get('type')},{hit.get('payload')},{grp}",
                    "group": grp,
                    "groupType": gtype,
                    "resolvedNode": resolved,
                }
            else:
                # Falls through to MATCH
                match_rule = next((r for r in reversed(rules) if r.get("type") == "Match"), None)
                grp = match_rule.get("proxy", "MATCH") if match_rule else "MATCH"
                resolved = grp
                seen = set()
                while resolved in proxies and proxies[resolved].get("now") and resolved not in seen:
                    seen.add(resolved)
                    resolved = proxies[resolved]["now"]
                matched[t] = {
                    "explicit": False,
                    "rule": f"未单独配置（走兜底 {grp}）",
                    "group": grp,
                    "groupType": proxies.get(grp, {}).get("type", ""),
                    "resolvedNode": resolved,
                }

        resolved_nodes = {v["resolvedNode"] for v in matched.values()}
        explicit_core = all(matched[k]["explicit"] for k in ("anthropic.com", "claude.ai"))
        uses_auto_group = any(v["groupType"] in ("URLTest", "Fallback", "LoadBalance") for v in matched.values())
        uses_hk_or_cn = any(any(w in v["resolvedNode"] for w in ("香港", "HK", "DIRECT", "直连")) for v in matched.values())

        return {
            "detected": True,
            "matched": matched,
            "uniqueNodes": list(resolved_nodes),
            "explicitCore": explicit_core,
            "usesAutoGroup": uses_auto_group,
            "usesHkOrDirect": uses_hk_or_cn,
            "defaultNode": matched["anthropic.com"]["resolvedNode"],
        }
    except Exception as e:
        return {"detected": False, "error": str(e)}


def apply_claude_shell_fix(mode="apply"):
    """Safely add or remove Claude Code network optimization env vars in ~/.zshrc (with backup)."""
    zshrc = os.path.expanduser("~/.zshrc")
    try:
        orig = ""
        if os.path.isfile(zshrc):
            with open(zshrc, "r", encoding="utf-8", errors="ignore") as f:
                orig = f.read()
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            shutil.copy2(zshrc, f"{zshrc}.bak.{ts}")

        # Remove existing managed block if any
        cleaned = re.sub(
            rf"\n?{re.escape(RC_START_MARKER)}.*?{re.escape(RC_END_MARKER)}\n?",
            "\n",
            orig,
            flags=re.S,
        ).rstrip()

        if mode == "revert":
            new_text = cleaned + "\n"
        else:
            block = "\n".join(
                [
                    RC_START_MARKER,
                    'export NODE_OPTIONS="--dns-result-order=ipv4first"',
                    'export NO_PROXY="localhost,127.0.0.1,::1,.local"',
                    "export API_TIMEOUT_MS=600000",
                    "export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
                    RC_END_MARKER,
                ]
            )
            new_text = (cleaned + "\n\n" + block + "\n") if cleaned else (block + "\n")

        with open(zshrc, "w", encoding="utf-8") as f:
            f.write(new_text)
        return {
            "ok": True,
            "mode": mode,
            "zshrcPath": zshrc,
            "message": "已写入 ~/.zshrc（已自动备份原文件）。请在新终端或执行 `source ~/.zshrc` 生效。"
            if mode == "apply"
            else "已移除 ~/.zshrc 中的优化配置块。",
        }
    except Exception as e:
        return {"ok": False, "error": str(e)}


def run_claude_diagnostics():
    """Run complete Claude Code network & account-risk diagnostic report with actionable fixes & AI TODOs."""
    proxy = detect_proxy_info()
    proxy_url = proxy.get("proxyUrl")

    # 1. Parallel probe all 10 Claude Code domains + IP purity + env + Clash routing
    domain_results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        f_doms = [pool.submit(_probe_single_claude_domain, d, proxy_url) for d in CLAUDE_DOMAINS]
        f_ip = pool.submit(_check_exit_ip_risk, proxy_url)
        f_env = pool.submit(_check_shell_and_claude_env)
        f_clash = pool.submit(_check_clash_claude_routing)

        for f in f_doms:
            domain_results.append(f.result())
        ip_risk = f_ip.result()
        shell_env = f_env.result()
        clash_info = f_clash.result()

    # Keep original order
    order_map = {d["id"]: i for i, d in enumerate(CLAUDE_DOMAINS)}
    domain_results.sort(key=lambda x: order_map.get(x["id"], 99))

    core_doms = [d for d in domain_results if d["required"]]
    core_reachable = all(d["ok"] for d in core_doms)
    cf_challenges = [d["domain"] for d in domain_results if d.get("cfChallenge")]
    failed_doms = [d["domain"] for d in domain_results if not d["ok"]]

    # Check CDN edge consistency across probed domains
    pops = {d["domain"]: d["edgePop"] for d in domain_results if d.get("edgePop")}
    pop_regions = {p.split("-")[-1][:3] for p in pops.values() if p}
    telemetry_doms = [d for d in domain_results if d["group"] == "遥测与监控"]
    telemetry_pops = {d["edgePop"].split("-")[-1][:3] for d in telemetry_doms if d.get("edgePop")}
    core_pops = {d["edgePop"].split("-")[-1][:3] for d in core_doms if d.get("edgePop")}
    pop_split = bool(core_pops and telemetry_pops and not telemetry_pops.issubset(core_pops))

    # Build structured diagnostic items (each with manualSteps, autoFix, aiTodo!)
    items = []

    # ---- Item 1: Exit IP Purity & Region Compliance ----
    ip_status = "bad" if ip_risk["riskLevel"] == "high" else ("warn" if ip_risk["riskLevel"] == "medium" else "ok")
    items.append(
        {
            "id": "ip_purity",
            "title": "出口 IP 纯净度与地区合规（对标 ip.net.coffee/claude）",
            "status": ip_status,
            "severity": "高" if ip_status == "bad" else ("中" if ip_status == "warn" else "低"),
            "evidence": f"出口 IP {ip_risk['exitIp'] or '未知'} · {ip_risk['country']} ({ip_risk['countryCode']}) · {ip_risk['ipType']} · ISP: {ip_risk['isp'] or '未知'} · 纯净分 {ip_risk['purityScore']}/100",
            "why": "；".join(ip_risk["riskReasons"]) if ip_risk["riskReasons"] else "出口地区合规且未检测到明显机房/代理风险标签。",
            "manualSteps": [
                "打开 https://ip.net.coffee/claude/ 交叉复核当前出口的 Trust Score 与住宅/机房属性。",
                "若为共享机场广播 IP 或受限区（中国大陆/香港/俄罗斯等），为 Claude 单独购买一条干净的美国/日本/新加坡「静态住宅 IP」或「家宽/原生解锁专线」。",
                "切忌在同一个 Claude 账号下频繁跨国切换 IP（如上午美西、下午日本、晚上台湾）。",
            ],
            "autoFix": None,
            "aiTodo": (
                f"检查我当前的代理出口 IP（{ip_risk['exitIp']}，ISP: {ip_risk['isp']}，归属 {ip_risk['countryCode']}，纯净度 {ip_risk['purityScore']}/100）：\n"
                "1. 帮我在 Clash 节点列表里筛选出支持 Anthropic（美国/日本/新加坡/台湾，严禁香港）且低延迟、稳定的固定专线节点；\n"
                "2. 不要使用 URLTest 自动切换组，为 Claude 创建专属固定策略组并锁定单一节点；\n"
                "3. 切换后重新测速 api.anthropic.com 与 claude.ai 并验证不再触发 Cloudflare 403。"
            ),
        }
    )

    # ---- Item 2: Full 10-Domain Reachability & Cloudflare Challenge ----
    dom_status = "bad" if not core_reachable else ("warn" if (cf_challenges or pop_split or any(d["id"] != "statsig" and not d["ok"] for d in domain_results)) else "ok")
    dom_ev = f"核心 4 域名 {'全通' if core_reachable else '存在不可达'} · 全量 {sum(1 for d in domain_results if d['ok'])}/{len(domain_results)} 可达"
    if cf_challenges:
        dom_ev += f" · 触发 CF 403：{', '.join(cf_challenges)}"
    if failed_doms:
        dom_ev += f" · 不可达：{', '.join(failed_doms)}"

    node_hint = clash_info.get("defaultNode", "你的稳定美国专线节点") if clash_info.get("detected") else "你的稳定美国专线节点"
    clash_yaml_snippet = "\n".join(
        [
            f"- DOMAIN-SUFFIX,anthropic.com,{node_hint}",
            f"- DOMAIN-SUFFIX,claude.ai,{node_hint}",
            f"- DOMAIN-SUFFIX,claude.com,{node_hint}",
            f"- DOMAIN,o1158394.ingest.us.sentry.io,{node_hint}",
            f"- DOMAIN,http-intake.logs.us5.datadoghq.com,{node_hint}",
        ]
    )
    items.append(
        {
            "id": "all_domains",
            "title": "Claude Code 全量域名连通性与分流一致性（含 OAuth / 遥测）",
            "status": dom_status if not pop_split else "warn",
            "severity": "高" if dom_status == "bad" else ("中" if (dom_status == "warn" or pop_split) else "低"),
            "evidence": dom_ev + (f" · 检测到机房区域分裂（{', '.join(sorted(pop_regions))}）" if pop_split else f" · 命中边缘：{', '.join(sorted(pop_regions)) or '统一'}"),
            "why": (
                "Claude Code 不仅连 api.anthropic.com，还依赖 platform.claude.com 刷新 OAuth Token、downloads.claude.ai 更新，以及 statsig/sentry/datadog 上报遥测。"
                "如果主 API 走美国而遥测/登录域名走直连或香港，会导致频繁掉登录或向 Anthropic 暴露不同地区 IP！"
            ),
            "manualSteps": [
                "在 Clash Verge 的「订阅 → 右键当前配置 → 编辑规则 / 扩展覆写」prepend-rules 中加入下方全套规则，确保 10 个域名全部走同一条固定节点：",
                clash_yaml_snippet,
                "如果不需要遥测，可直接配置 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 关闭 statsig/sentry/datadog 上报。",
            ],
            "codeBlock": clash_yaml_snippet,
            "autoFix": None,
            "aiTodo": (
                "帮我检查并完善 Clash Verge 的 Claude Code 分流规则（修改前先备份原配置，且不要动 Polymarket 和 localhost 规则）：\n"
                "1. 将以下域名全部显式指向同一个固定合规节点（严禁香港/直连，不要走自动切换）：\n"
                "   - DOMAIN-SUFFIX,anthropic.com\n"
                "   - DOMAIN-SUFFIX,claude.ai\n"
                "   - DOMAIN-SUFFIX,claude.com\n"
                "   - DOMAIN,o1158394.ingest.us.sentry.io\n"
                "   - DOMAIN,http-intake.logs.us5.datadoghq.com\n"
                "2. 重载 Clash 规则后，逐一验证 10 个域名的出口机房保持一致。"
            ),
        }
    )

    # ---- Item 3: Clash Explicit Rule & Sticky Node Check ----
    if clash_info.get("detected"):
        c_status = "bad" if clash_info["usesHkOrDirect"] else ("warn" if (not clash_info["explicitCore"] or clash_info["usesAutoGroup"] or len(clash_info["uniqueNodes"]) > 1) else "ok")
        c_ev = f"检测到 Clash Verge · 当前 anthropic.com 落点：{clash_info['defaultNode']} · 显式规则：{'已配置' if clash_info['explicitCore'] else '未单独配置（走兜底）'}"
        items.append(
            {
                "id": "clash_sticky",
                "title": "Clash 分流规则独立性与固定节点锁定",
                "status": c_status,
                "severity": "高" if c_status == "bad" else ("中" if c_status == "warn" else "低"),
                "evidence": c_ev + (f" · 5 类域名分散到 {len(clash_info['uniqueNodes'])} 个出口" if len(clash_info["uniqueNodes"]) > 1 else ""),
                "why": "当前 Claude 流量如果靠「漏网之鱼 / 节点选择」兜底，你平时切换看视频/网页节点时，会连带把 Claude Code 的 IP 也切走，极易导致长连接断流或风控。",
                "manualSteps": [
                    "在 Clash Verge 中单独建一个「Claude」Selector 策略组（不要用 URLTest/Fallback），只放 1~2 条最稳的固定专线。",
                    "把上面 5 条 Claude 域名规则放到 rules 最顶部（Polymarket 规则下面），彻底与日常上网节点隔离。",
                ],
                "autoFix": None,
                "aiTodo": (
                    "帮我在 Clash Verge 里为 Claude Code 隔离专属固定分流：\n"
                    f"1. 当前 anthropic.com 走的是「{clash_info['defaultNode']}」（是否显式规则：{clash_info['explicitCore']}）；\n"
                    "2. 在 Clash 覆写配置里新建固定策略组或显式规则，把 anthropic.com / claude.ai / claude.com / sentry / datadog 统一锁定，和我日常切换节点完全隔离；\n"
                    "3. 修改前自动备份配置，确认不影响本地 8000/8799 端口与 Polymarket 策略组。"
                ),
            }
        )

    # ---- Item 4: Shell Env Vars (IPv4-first, NO_PROXY, Timeout, Disable Telemetry) ----
    missing_env = []
    if not shell_env["hasIpv4First"]:
        missing_env.append('NODE_OPTIONS="--dns-result-order=ipv4first"')
    if not shell_env["hasNoProxy"]:
        missing_env.append('NO_PROXY="localhost,127.0.0.1,::1,.local"')
    if not shell_env["hasApiTimeout"]:
        missing_env.append("API_TIMEOUT_MS=600000")
    if not shell_env["hasDisableTelemetry"]:
        missing_env.append("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1")

    env_status = "ok" if not missing_env else "warn"
    env_code = "\n".join(
        [
            'export NODE_OPTIONS="--dns-result-order=ipv4first"',
            'export NO_PROXY="localhost,127.0.0.1,::1,.local"',
            "export API_TIMEOUT_MS=600000",
            "export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
        ]
    )
    items.append(
        {
            "id": "shell_env",
            "title": "本机 Shell 环境变量优化（防 IPv6 卡顿 / 防断流 / 关冗余遥测）",
            "status": env_status,
            "severity": "中" if env_status == "warn" else "低",
            "evidence": "4 项核心环境变量已全部就绪" if not missing_env else f"缺少 {len(missing_env)} 项推荐配置：{', '.join(missing_env)}",
            "why": (
                "1) 你家宽带有公网 IPv6，Node.js 默认可能先尝试 IPv6 导致每次建连干等 2~5 秒；"
                "2) 缺少 NO_PROXY 易导致本地 MCP Server 误走代理；"
                "3) 长思维链任务需要拉长 API_TIMEOUT_MS 避免中途超时；"
                "4) 关闭非必要遥测可彻底省掉 statsig/sentry/datadog 额外请求与地区暴露风险。"
            ),
            "manualSteps": [
                "将下方 4 行环境变量添加到 ~/.zshrc 末尾：",
                env_code,
                "在终端执行 `source ~/.zshrc` 并重启 Claude Code 生效。",
            ],
            "codeBlock": env_code,
            "autoFix": {
                "endpoint": "/api/claude/fix-env",
                "label": "一键写入 ~/.zshrc（自动备份）" if missing_env else "重新写入 / 更新配置",
                "revertLabel": "撤销写入",
                "applied": shell_env["hasManagedBlock"],
            },
            "aiTodo": (
                "帮我优化本机 ~/.zshrc 中的 Claude Code 网络环境变量：\n"
                "1. 先备份 ~/.zshrc，再添加以下 4 项（避免重复）：\n"
                "   - export NODE_OPTIONS=\"--dns-result-order=ipv4first\"\n"
                "   - export NO_PROXY=\"localhost,127.0.0.1,::1,.local\"\n"
                "   - export API_TIMEOUT_MS=600000\n"
                "   - export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1\n"
                "2. 验证 `zsh -lc 'env | grep -E \"NODE_OPTIONS|NO_PROXY|API_TIMEOUT_MS|CLAUDE_CODE\"'` 生效。"
            ),
        }
    )

    # ---- Item 5: Dual Proxy (System Proxy + TUN) & IPv6 Check ----
    dual_proxy = proxy["httpEnabled"] and proxy["tunActive"]
    ipv6_present = len(ip_risk["localIpv6"]) > 0
    proxy_status = "warn" if (dual_proxy or ipv6_present) else "ok"
    items.append(
        {
            "id": "proxy_tun",
            "title": "系统代理 + TUN 双开与 IPv6 泄露检查",
            "status": proxy_status,
            "severity": "中" if dual_proxy else "低",
            "evidence": (
                f"系统代理：{proxy['httpHost'] + ':' + str(proxy['httpPort']) if proxy['httpEnabled'] else '关闭'} · "
                f"TUN 网卡：{proxy['tunIp'] if proxy['tunActive'] else '关闭'} · "
                f"本机公网 IPv6：{'检测到 (' + ip_risk['localIpv6'][0][:16] + '...)' if ipv6_present else '无'}"
            ),
            "why": "同时开启系统代理和 TUN 时，部分 CLI 工具会先发给 7890 再进内核转发，偶发长连接 SSE 重置；若 TUN 开启了 IPv6 而节点不支持 IPv6，则会走运营商直连泄露真实国内 IP。",
            "manualSteps": [
                "在 Clash Verge 中建议二选一：日常命令行开发（Claude Code / git / curl）推荐【仅开启 TUN 模式】并关闭「系统代理」，全局透明接管更干净。",
                "在 Clash Verge「设置 → 虚拟网卡 (TUN) 设置」中确认关闭 IPv6（或确保 `ipv6: false`），杜绝 IPv6 泄露。",
            ],
            "autoFix": None,
            "aiTodo": (
                "帮我检查 Clash Verge 的 TUN 与 IPv6 配置（只读检查并给出修改方案，不要直接重启断网）：\n"
                "1. 检查 Clash Verge 配置里 `tun.enable`、`ipv6` 与 `dns.ipv6` 的当前值；\n"
                "2. 验证关闭 IPv6 后用 `curl -6` 不会泄露本机联通 IPv6 地址；\n"
                "3. 建议只保留 TUN 模式或单一系统代理模式，避免 Claude Code 长连接 SSE 偶发断流。"
            ),
        }
    )

    # Compute overall Claude Code Readiness Score (0-100)
    score = 100
    for it in items:
        if it["status"] == "bad":
            score -= 28
        elif it["status"] == "warn":
            score -= 12
    score = max(10, min(100, score))

    # Build Master AI TODO Prompt combining all non-ok items
    pending_items = [it for it in items if it["status"] != "ok"]
    if pending_items:
        master_lines = [
            "请帮我按以下实测诊断结果，逐项优化我这台 Mac 上的 Claude Code 网络与防风控配置（任何配置文件修改前先备份，不要影响我本地 8000 端口服务和 Polymarket 规则）：",
            "",
        ]
        for idx, it in enumerate(pending_items, 1):
            master_lines.append(f"## TODO {idx}：{it['title']}（风险：{it['severity']}）")
            master_lines.append(f"- 现状：{it['evidence']}")
            master_lines.append(it["aiTodo"])
            master_lines.append("")
        master_todo = "\n".join(master_lines).strip()
    else:
        master_todo = "当前 Claude Code 全部 5 大项诊断均已通过，暂无需修复。"

    return {
        "checkedAt": time.time(),
        "timeStr": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "score": score,
        "pendingCount": len(pending_items),
        "ipRisk": ip_risk,
        "domains": domain_results,
        "clash": clash_info,
        "shellEnv": shell_env,
        "proxy": proxy,
        "items": items,
        "masterAiTodo": master_todo,
    }
