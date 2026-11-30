#!/usr/bin/env python3
"""
Gemini & Google Antigravity Dedicated Network, Google-GeoIP & Leak Diagnostics Engine.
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

from claude_diag import BLOCKED_COUNTRIES, DATACENTER_HINTS, _check_exit_ip_risk
from diagnostics import _extract_edge_pop, detect_proxy_info

# Gemini & Antigravity restricted regions (Google AI / Antigravity blocks CN, HK, MO, RU, BY, IR, KP, SY, CU)
GOOGLE_AI_BLOCKED = {"CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"}

GEMINI_DOMAINS = [
    {
        "id": "ag_home",
        "domain": "antigravity.google",
        "url": "https://antigravity.google/",
        "group": "Antigravity 核心",
        "role": "Antigravity 主服务与门户",
        "required": True,
    },
    {
        "id": "ag_unleash",
        "domain": "antigravity-unleash.goog",
        "url": "https://antigravity-unleash.goog/",
        "group": "Antigravity 核心",
        "role": "Antigravity 特性开关与实验控制（极易漏配）",
        "required": True,
    },
    {
        "id": "cloudcode",
        "domain": "cloudcode-pa.googleapis.com",
        "url": "https://cloudcode-pa.googleapis.com/",
        "group": "Antigravity 核心",
        "role": "Antigravity / Cloud Code 核心后端（Location Not Supported 报错重灾区）",
        "required": True,
    },
    {
        "id": "daily_cloudcode",
        "domain": "daily-cloudcode-pa.googleapis.com",
        "url": "https://daily-cloudcode-pa.googleapis.com/",
        "group": "Antigravity 核心",
        "role": "Antigravity Daily / 内测后端通道（漏配易导致卡死循环）",
        "required": True,
    },
    {
        "id": "aicode",
        "domain": "aicode.googleapis.com",
        "url": "https://aicode.googleapis.com/",
        "group": "Antigravity 核心",
        "role": "Google AI Code 辅助接口",
        "required": False,
    },
    {
        "id": "gemini_web",
        "domain": "gemini.google.com",
        "url": "https://gemini.google.com/app",
        "group": "Gemini / AI Studio",
        "role": "Gemini 网页端（直接探测是否被重定向至不支持地区页）",
        "required": True,
        "noRedirect": True,
    },
    {
        "id": "genlang",
        "domain": "generativelanguage.googleapis.com",
        "url": "https://generativelanguage.googleapis.com/",
        "group": "Gemini / AI Studio",
        "role": "Gemini API 核心推理接口",
        "required": True,
    },
    {
        "id": "aistudio",
        "domain": "aistudio.google.com",
        "url": "https://aistudio.google.com/",
        "group": "Gemini / AI Studio",
        "role": "Google AI Studio 控制台",
        "required": False,
    },
    {
        "id": "accounts",
        "domain": "accounts.google.com",
        "url": "https://accounts.google.com/",
        "group": "OAuth 与更新",
        "role": "Google OAuth 账号登录",
        "required": True,
    },
    {
        "id": "oauth2",
        "domain": "oauth2.googleapis.com",
        "url": "https://oauth2.googleapis.com/",
        "group": "OAuth 与更新",
        "role": "OAuth Token 换取与刷新（IDE 不走 TUN 时最常卡死）",
        "required": True,
    },
    {
        "id": "play_api",
        "domain": "play.googleapis.com",
        "url": "https://play.googleapis.com/",
        "group": "OAuth 与更新",
        "role": "Google 客户端遥测校验（常被旧规则漏进直连导致定位泄露）",
        "required": False,
    },
    {
        "id": "edgedl",
        "domain": "edgedl.me.gvt1.com",
        "url": "https://edgedl.me.gvt1.com/",
        "group": "OAuth 与更新",
        "role": "Antigravity IDE / CLI 二进制更新分发",
        "required": False,
    },
]

# Classic Clash ACL4SSR / airport rules that leak Google traffic to DIRECT!
GOOGLE_LEAK_DOMAINS = [
    "mtalk.google.com",
    "dl.google.com",
    "safebrowsing-cache.google.com",
    "googleapis.cn",
    "googletagmanager.com",
    "play.googleapis.com",
]

GEMINI_RC_START = "# >>> network-doctor gemini-antigravity optimization >>>"
GEMINI_RC_END = "# <<< network-doctor gemini-antigravity optimization <<<"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_opener(proxy_url=None, no_redirect=False):
    handlers = []
    if proxy_url:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    else:
        handlers.append(urllib.request.ProxyHandler({}))
    if no_redirect:
        handlers.append(_NoRedirectHandler())
    return urllib.request.build_opener(*handlers)


def _probe_single_gemini_domain(item, proxy_url, timeout=8.0):
    no_red = bool(item.get("noRedirect"))
    opener = _build_opener(proxy_url, no_redirect=no_red)
    req = urllib.request.Request(
        item["url"],
        headers={
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
            "Accept": "*/*",
        },
        method="GET",
    )
    t0 = time.perf_counter()
    try:
        with opener.open(req, timeout=timeout) as resp:
            code = getattr(resp, "status", 200)
            pop = _extract_edge_pop(resp.headers)
            final_url = resp.geturl()
            body = resp.read(2048).decode("utf-8", errors="ignore")
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            geo_blocked = bool(re.search(r"available_regions|not available in your|unsupported country", final_url + " " + body, re.I))
            return {
                **item,
                "ok": not geo_blocked,
                "geoBlocked": geo_blocked,
                "statusCode": code,
                "latencyMs": ms,
                "edgePop": pop,
                "error": "检测到地区不支持页面" if geo_blocked else "",
            }
    except urllib.error.HTTPError as e:
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        code = e.code
        hdrs = getattr(e, "headers", None) or {}
        pop = _extract_edge_pop(hdrs)
        loc = hdrs.get("Location") or hdrs.get("location") or ""
        geo_blocked = bool(re.search(r"faq|unsupported|not-available|available_regions", loc, re.I))
        google_sorry = "/sorry/" in loc.lower()
        # On Google API endpoints, 400/401/403/404/301/302 (not pointing to unsupported) prove reachability
        reachable = (not geo_blocked) and code in (200, 204, 301, 302, 303, 307, 308, 400, 401, 403, 404, 405, 429)
        return {
            **item,
            "ok": reachable,
            "geoBlocked": geo_blocked,
            "googleSorry": google_sorry,
            "statusCode": code,
            "latencyMs": ms,
            "edgePop": pop,
            "error": "触发 Google /sorry IP 滥用风控页（共享机房 IP 常见）"
            if google_sorry
            else (f"被重定向至不支持地区页 ({loc[:45]})" if geo_blocked else ("" if reachable else f"HTTP {code}")),
        }
    except Exception as e:
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        msg = str(e)
        if len(msg) > 90:
            msg = msg[:87] + "..."
        return {**item, "ok": False, "geoBlocked": False, "statusCode": 0, "latencyMs": ms, "edgePop": "", "error": msg}


def _check_google_internal_geoip(proxy_url):
    """
    Detect Google's OWN internal GeoIP perception (via YouTube GL + Gemini /app redirect + AI Studio).
    This catches the #1 X/forum complaint: 'ip-api says US, but Google thinks my broadcast IP is CN/HK!'
    """
    res = {
        "googleGl": "",
        "geminiEligible": None,
        "geminiRedirect": "",
        "aistudioUrl": "",
        "aistudioEligible": None,
    }
    ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"

    # 1. Google's own GL country code via YouTube Premium landing HTML
    try:
        op = _build_opener(proxy_url, no_redirect=False)
        req = urllib.request.Request("https://www.youtube.com/premium?hl=en", headers={"User-Agent": ua})
        with op.open(req, timeout=8) as r:
            body = r.read(140000).decode("utf-8", errors="ignore")
            m = re.search(r'"GL":"([A-Z]{2})"', body) or re.search(r'"countryCode":"([A-Z]{2})"', body)
            if m:
                res["googleGl"] = m.group(1).upper()
    except Exception:
        pass

    # 2. Gemini /app non-redirect location probe
    try:
        op_nr = _build_opener(proxy_url, no_redirect=True)
        req = urllib.request.Request("https://gemini.google.com/app", headers={"User-Agent": ua})
        with op_nr.open(req, timeout=8) as r:
            res["geminiEligible"] = True
            res["geminiRedirect"] = f"HTTP {r.status}"
    except urllib.error.HTTPError as e:
        loc = (getattr(e, "headers", None) or {}).get("Location") or ""
        res["geminiRedirect"] = loc[:80] if loc else f"HTTP {e.code}"
        res["googleSorry"] = "/sorry/" in loc.lower()
        if re.search(r"faq|unsupported|not-available|ineligible", loc, re.I):
            res["geminiEligible"] = False
        elif e.code in (301, 302, 303, 307, 308):
            res["geminiEligible"] = True
    except Exception:
        pass

    # 3. AI Studio probe
    try:
        op = _build_opener(proxy_url, no_redirect=False)
        req = urllib.request.Request("https://aistudio.google.com/", headers={"User-Agent": ua})
        with op.open(req, timeout=8) as r:
            u = r.geturl()
            res["aistudioUrl"] = u[:80]
            res["aistudioEligible"] = "available_regions" not in u.lower()
    except Exception:
        pass

    return res


def _check_clash_google_leaks():
    """Inspect Clash Verge Rev rules for Google DIRECT leaks, split exits, QUIC UDP 443, and TUN status."""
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
        c_out = subprocess.check_output(
            ["curl", "-sS", "--unix-socket", sock_path, "http://localhost/configs"],
            text=True,
            timeout=4,
            stderr=subprocess.DEVNULL,
        )
        rules = json.loads(r_out).get("rules", [])
        proxies = json.loads(p_out).get("proxies", {})
        configs = json.loads(c_out)

        def unwrap(grp):
            cur = grp
            seen = set()
            while cur in proxies and proxies[cur].get("now") and cur not in seen:
                seen.add(cur)
                cur = proxies[cur]["now"]
            return cur

        def find_rule(domain):
            low = domain.lower()
            for r in rules:
                pl = (r.get("payload") or "").lower()
                rtype = r.get("type") or ""
                if rtype == "Domain" and pl == low:
                    return r
                if rtype == "DomainSuffix" and (low == pl or low.endswith("." + pl)):
                    return r
                if rtype == "DomainKeyword" and pl and pl in low:
                    return r
            return next((r for r in reversed(rules) if r.get("type") == "Match"), None)

        # Check core Antigravity/Gemini domains routing
        core_targets = [
            "antigravity.google",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "generativelanguage.googleapis.com",
            "gemini.google.com",
            "oauth2.googleapis.com",
        ]
        core_routes = {}
        for t in core_targets:
            hit = find_rule(t)
            grp = hit.get("proxy", "MATCH") if hit else "MATCH"
            node = unwrap(grp)
            core_routes[t] = {
                "explicit": bool(hit and hit.get("type") != "Match"),
                "rule": f"{hit.get('type')},{hit.get('payload')},{grp}" if hit else "MATCH",
                "group": grp,
                "resolvedNode": node,
            }

        # Check infamous Google DIRECT leaks (mtalk / dl.google / safebrowsing / googleapis.cn / play.googleapis.com)
        direct_leaks = []
        for ld in GOOGLE_LEAK_DOMAINS:
            hit = find_rule(ld)
            grp = hit.get("proxy", "") if hit else ""
            node = unwrap(grp)
            if node == "DIRECT" or "直连" in grp or "DIRECT" in grp.upper():
                direct_leaks.append({"domain": ld, "rule": f"{hit.get('type')},{hit.get('payload')},{grp}"})

        # Check QUIC (UDP 443) reject rule
        has_quic_reject = any(
            ("443" in str(r.get("payload", "")) and "UDP" in str(r.get("payload", "")).upper() and "REJECT" in str(r.get("proxy", "")).upper())
            for r in rules[:200]
        )

        tun_cfg = configs.get("tun") or {}
        tun_enabled = bool(tun_cfg.get("enable"))
        ipv6_enabled = bool(configs.get("ipv6"))

        unique_core_nodes = list({v["resolvedNode"] for v in core_routes.values()})
        any_hk_or_direct = any(any(w in n for w in ("香港", "HK", "DIRECT", "直连")) for n in unique_core_nodes)

        return {
            "detected": True,
            "tunEnabled": tun_enabled,
            "ipv6Enabled": ipv6_enabled,
            "hasQuicReject": has_quic_reject,
            "coreRoutes": core_routes,
            "uniqueCoreNodes": unique_core_nodes,
            "anyHkOrDirect": any_hk_or_direct,
            "directLeaks": direct_leaks,
            "defaultNode": core_routes["cloudcode-pa.googleapis.com"]["resolvedNode"],
        }
    except Exception as e:
        return {"detected": False, "error": str(e)}


def _check_gemini_local_env():
    zshrc_path = os.path.expanduser("~/.zshrc")
    rc_text = ""
    if os.path.isfile(zshrc_path):
        try:
            with open(zshrc_path, "r", encoding="utf-8", errors="ignore") as f:
                rc_text = f.read()
        except Exception:
            pass

    has_ipv4_first = ("ipv4first" in os.environ.get("NODE_OPTIONS", "")) or ("ipv4first" in rc_text)
    has_no_proxy = bool(os.environ.get("NO_PROXY") or re.search(r"^\s*export\s+NO_PROXY=", rc_text, re.M))
    has_grpc_proxy = bool(os.environ.get("GRPC_PROXY_EXP") or re.search(r"^\s*export\s+HTTPS_PROXY=", rc_text, re.M))
    has_managed_block = GEMINI_RC_START in rc_text

    # Check if local ~/.gemini directory exists (stale token/location cache hint)
    gemini_dir = os.path.expanduser("~/.gemini")
    has_gemini_dir = os.path.isdir(gemini_dir)

    return {
        "hasIpv4First": has_ipv4_first,
        "hasNoProxy": has_no_proxy,
        "hasProxyEnv": has_grpc_proxy,
        "hasManagedBlock": has_managed_block,
        "hasGeminiDir": has_gemini_dir,
    }


def apply_gemini_shell_fix(mode="apply"):
    """Safely add or remove Gemini/Antigravity CLI network env vars in ~/.zshrc (auto-backup)."""
    zshrc = os.path.expanduser("~/.zshrc")
    proxy = detect_proxy_info()
    p_url = proxy.get("proxyUrl") or "http://127.0.0.1:7890"
    try:
        orig = ""
        if os.path.isfile(zshrc):
            with open(zshrc, "r", encoding="utf-8", errors="ignore") as f:
                orig = f.read()
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            shutil.copy2(zshrc, f"{zshrc}.bak.{ts}")

        cleaned = re.sub(
            rf"\n?{re.escape(GEMINI_RC_START)}.*?{re.escape(GEMINI_RC_END)}\n?",
            "\n",
            orig,
            flags=re.S,
        ).rstrip()

        if mode == "revert":
            new_text = cleaned + "\n"
        else:
            block = "\n".join(
                [
                    GEMINI_RC_START,
                    'export NODE_OPTIONS="--dns-result-order=ipv4first"',
                    'export NO_PROXY="localhost,127.0.0.1,::1,.local"',
                    f'export HTTP_PROXY="{p_url}"',
                    f'export HTTPS_PROXY="{p_url}"',
                    GEMINI_RC_END,
                ]
            )
            new_text = (cleaned + "\n\n" + block + "\n") if cleaned else (block + "\n")

        with open(zshrc, "w", encoding="utf-8") as f:
            f.write(new_text)
        return {
            "ok": True,
            "mode": mode,
            "message": "已安全写入 ~/.zshrc（已自动备份原文件）。执行 `source ~/.zshrc` 并重启 Antigravity/终端生效。"
            if mode == "apply"
            else "已撤销 ~/.zshrc 中的 Gemini/Antigravity 优化块。",
        }
    except Exception as e:
        return {"ok": False, "error": str(e)}


def run_gemini_diagnostics():
    """Run full Gemini & Antigravity GeoIP, leak, TUN, and 12-domain diagnostics."""
    proxy = detect_proxy_info()
    proxy_url = proxy.get("proxyUrl")

    domain_results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        f_doms = [pool.submit(_probe_single_gemini_domain, d, proxy_url) for d in GEMINI_DOMAINS]
        f_ip = pool.submit(_check_exit_ip_risk, proxy_url)
        f_geo = pool.submit(_check_google_internal_geoip, proxy_url)
        f_clash = pool.submit(_check_clash_google_leaks)
        f_env = pool.submit(_check_gemini_local_env)

        for f in f_doms:
            domain_results.append(f.result())
        ip_risk = f_ip.result()
        google_geo = f_geo.result()
        clash_info = f_clash.result()
        local_env = f_env.result()

    order_map = {d["id"]: i for i, d in enumerate(GEMINI_DOMAINS)}
    domain_results.sort(key=lambda x: order_map.get(x["id"], 99))

    # Cross-check Public IP Country vs Google's OWN Internal GL Country!
    pub_cc = (ip_risk.get("countryCode") or "").upper()
    gg_gl = (google_geo.get("googleGl") or "").upper()
    geo_sent_to_cn = bool(gg_gl in GOOGLE_AI_BLOCKED)
    geo_mismatch = bool(pub_cc and gg_gl and pub_cc != gg_gl)
    gemini_blocked = (google_geo.get("geminiEligible") is False) or (google_geo.get("aistudioEligible") is False) or any(d.get("geoBlocked") for d in domain_results)

    items = []

    # ---- Item 1: Google Internal GeoIP ("送中" / Location Not Supported) ----
    if geo_sent_to_cn or gemini_blocked or ip_risk["isBlockedRegion"]:
        g_status = "bad"
    elif geo_mismatch or ip_risk["isDatacenter"]:
        g_status = "warn"
    else:
        g_status = "ok"

    g_ev = (
        f"外部库归属：{pub_cc or '?'}（{ip_risk['exitIp'] or '未知'}） · "
        f"Google 内部 GeoIP (GL)：{gg_gl or '未解析'} · "
        f"Gemini 网页：{'可用' if google_geo.get('geminiEligible') else ('地区受限' if google_geo.get('geminiEligible') is False else '待定')} · "
        f"AI Studio：{'可用' if google_geo.get('aistudioEligible') else ('地区受限' if google_geo.get('aistudioEligible') is False else '待定')}"
    )
    items.append(
        {
            "id": "google_geoip",
            "title": "Google 内部 GeoIP 与地区资格检测（专查「国外 IP 却被送中/报 Location Not Supported」）",
            "status": g_status,
            "severity": "高" if g_status == "bad" else ("中" if g_status == "warn" else "低"),
            "evidence": g_ev,
            "why": (
                "X/社区大量反馈「明明连了美国/日本 IP，Antigravity/Gemini 却报 location not supported」，两大真凶："
                "1) 中资广播机房 IP 在外部 IP 库显示美国，但 Google 自有 GeoIP 库仍把它判成 CN/HK（俗称送中）；"
                "2) Google 账号本身的「账号归属地」仍绑定在中国/香港，光换 IP 无法解锁，必须提交官方改区表单！"
            ),
            "manualSteps": [
                "先核对上方「Google 内部 GeoIP (GL)」是否为美国(US)/日本(JP)/新加坡(SG)/台湾(TW)等支持地区（绝不能是 CN/HK）。",
                "若 IP 属于中资广播机房 IP（如 ISP 含 Shenzhen/Cloud 等），建议给 Google/Antigravity 切换到更纯净的美国/日本原生专线或家宽 IP。",
                "若 IP 和 GL 都正常仍报错，打开 https://policies.google.com/country-association-form 检查并申请将「Google 账号归属地」改为 US/JP，并核对 payments.google.com 账单地址（通常 24–48 小时生效）。",
            ],
            "autoFix": None,
            "aiTodo": (
                f"排查我的 Gemini / Antigravity 地区资格问题（当前出口 {ip_risk['exitIp']}，外部归属 {pub_cc}，Google 内部 GL={gg_gl or '未知'}，ISP={ip_risk['isp']}）：\n"
                "1. 在 Clash 节点中筛选出支持 Google AI（US / JP / SG / TW，严禁香港）且 Google 内部 GL 不送中、延迟低的固定专线节点；\n"
                "2. 用 curl 通过候选节点验证 `youtube.com/premium` 的 GL 与 `aistudio.google.com` 不跳转 available_regions；\n"
                "3. 给出最优节点名称供我锁定，并提醒我核对 policies.google.com/country-association-form 账号归属地。"
            ),
        }
    )

    # ---- Item 2: Clash Google Direct-Leak Audit (mtalk / dl.google / googleapis.cn) ----
    if clash_info.get("detected"):
        leaks = clash_info.get("directLeaks", [])
        leak_names = [x["domain"] for x in leaks]
        split_exits = len(clash_info.get("uniqueCoreNodes", [])) > 1
        leak_status = "bad" if (clash_info.get("anyHkOrDirect") or not clash_info.get("tunEnabled")) else ("warn" if (leaks or split_exits) else "ok")
        node_hint = clash_info.get("defaultNode", "你的稳定美国专线节点")
        ag_rules_yaml = "\n".join(
            [
                f"# --- Google Antigravity & Gemini 防泄露统一规则 ---",
                f"- DOMAIN-SUFFIX,antigravity.google,{node_hint}",
                f"- DOMAIN-SUFFIX,antigravity-unleash.goog,{node_hint}",
                f"- DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,{node_hint}",
                f"- DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,{node_hint}",
                f"- DOMAIN-SUFFIX,generativelanguage.googleapis.com,{node_hint}",
                f"- DOMAIN-SUFFIX,gemini.google.com,{node_hint}",
                f"- DOMAIN-SUFFIX,aistudio.google.com,{node_hint}",
                f"- DOMAIN-SUFFIX,googleapis.com,{node_hint}",
                f"- DOMAIN-SUFFIX,google.com,{node_hint}",
                f"- DOMAIN-SUFFIX,gvt1.com,{node_hint}",
                f"- AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
            ]
        )
        items.append(
            {
                "id": "google_leaks",
                "title": "Google 接口直连泄露 & Antigravity TUN 接管审计（X 上高频报错根因！）",
                "status": leak_status,
                "severity": "高" if leak_status == "bad" else ("中" if leak_status == "warn" else "低"),
                "evidence": (
                    f"Clash TUN 模式：{'已开启 ✓' if clash_info['tunEnabled'] else '未开启 ❌'} · "
                    f"核心 6 域名出口：{', '.join(clash_info['uniqueCoreNodes']) or '未知'} · "
                    f"发现 {len(leaks)} 个 Google 关联域名走直连：{', '.join(leak_names) if leak_names else '无'}"
                ),
                "why": (
                    "1) 许多通用机场规则（ACL4SSR 等）把 mtalk.google.com、dl.google.com、safebrowsing-cache.google.com、googleapis.cn 放进「全球直连」，"
                    "导致 Google 同时收到你的国内直连 IP 和代理 IP，瞬间触发位置异常或 Antigravity 403；"
                    "2) Antigravity IDE/CLI 的底层 language_server（Go/Rust）经常无视 macOS 系统代理，必须开启 Clash TUN 才能彻底兜住 OAuth 和 cloudcode-pa 流量！"
                ),
                "manualSteps": [
                    "确保 Clash Verge 已开启【TUN 虚拟网卡模式】，保证 Antigravity 底层进程不会绕过系统代理直连。",
                    "在 Clash Verge 覆写规则（prepend-rules）顶部加入下方完整 Google/Antigravity 规则，覆盖掉机场自带的直连规则（放在 Polymarket 规则下面、直连规则上面）：",
                    ag_rules_yaml,
                    "（可选）如规则含 UDP 443 REJECT，可强制 Google 走稳定 TCP/HTTP2，避免 QUIC/HTTP3 在代理节点上丢包或泄露。",
                ],
                "codeBlock": ag_rules_yaml,
                "autoFix": None,
                "aiTodo": (
                    "帮我修复 Clash Verge 中的 Google / Antigravity 接口直连泄露问题（修改前务必备份原配置，绝对不要动 Polymarket 策略组和 localhost/127.0.0.1 规则）：\n"
                    f"1. 当前检测到以下 Google 域名走直连：{', '.join(leak_names) or '需核查'}，且核心域名落点为 {node_hint}；\n"
                    "2. 在 Clash 覆写配置 prepend-rules 中把 antigravity.google、antigravity-unleash.goog、cloudcode-pa.googleapis.com、daily-cloudcode-pa.googleapis.com、generativelanguage.googleapis.com、gemini.google.com、googleapis.com、google.com、gvt1.com 全部统一锁定到同一条非香港/非中国固定专线节点；\n"
                    "3. 确认 Clash TUN 已开启且禁用 IPv6；重载后回到 Network Doctor /gemini 页面复测验证零泄露。"
                ),
            }
        )

    # ---- Item 3: Full 12-Domain Reachability Matrix ----
    core_doms = [d for d in domain_results if d["required"]]
    core_ok = all(d["ok"] for d in core_doms)
    failed = [d["domain"] for d in domain_results if not d["ok"]]
    d_status = "bad" if not core_ok else ("warn" if failed else "ok")
    items.append(
        {
            "id": "gemini_domains",
            "title": "Gemini & Antigravity 全量 12 大域名连通性（含 cloudcode-pa / daily / unleash / oauth2）",
            "status": d_status,
            "severity": "高" if d_status == "bad" else ("中" if d_status == "warn" else "低"),
            "evidence": f"核心 8 域名 {'全通 ✓' if core_ok else '存在阻断 ❌'} · 全量 {sum(1 for d in domain_results if d['ok'])}/{len(domain_results)} 可达" + (f" · 异常：{', '.join(failed)}" if failed else ""),
            "why": "Antigravity 登录依赖 accounts.google.com + oauth2.googleapis.com，代码生成依赖 cloudcode-pa 与 daily-cloudcode-pa，特性开关依赖 antigravity-unleash.goog；任意一个被墙或超时都会表现为「登录转圈」或「Agent 无响应」。",
            "manualSteps": [
                "检查上方 12 域名表格中标红的域名，确认其在代理规则中未被误判为直连或 REJECT。",
                "若更换节点后 Antigravity 依然报旧的地区错误，彻底退出 Antigravity 并清理旧会话缓存后重新登录。",
            ],
            "autoFix": None,
            "aiTodo": (
                f"排查 Gemini/Antigravity 12 个域名的连通性异常（当前异常：{', '.join(failed) if failed else '全部可达，请做延迟优化'}）：\n"
                "1. 用 curl 分别测试 cloudcode-pa.googleapis.com、daily-cloudcode-pa.googleapis.com、antigravity-unleash.goog、oauth2.googleapis.com 的 TLS 与首字节耗时；\n"
                "2. 确保上述域名全部命中同一个非 HK/非 CN 的高速代理节点。"
            ),
        }
    )

    # ---- Item 4: IPv6 Leak & QUIC (UDP 443) Check ----
    has_v6 = len(ip_risk["localIpv6"]) > 0
    clash_v6 = clash_info.get("ipv6Enabled", False) if clash_info.get("detected") else False
    quic_ok = clash_info.get("hasQuicReject", False) if clash_info.get("detected") else False
    v6_status = "warn" if (has_v6 or clash_v6 or not quic_ok) else "ok"
    items.append(
        {
            "id": "ipv6_quic",
            "title": "IPv6 泄露 & Google QUIC (UDP 443) 稳定性检查",
            "status": v6_status,
            "severity": "中" if (has_v6 and clash_v6) else "低",
            "evidence": (
                f"本机运营商公网 IPv6：{'存在 (' + ip_risk['localIpv6'][0][:16] + '...)' if has_v6 else '无'} · "
                f"Clash IPv6：{'开启' if clash_v6 else '关闭'} · "
                f"UDP 443 (QUIC) 屏蔽规则：{'已配置 ✓' if quic_ok else '未配置'}"
            ),
            "why": "Google 全家桶极度偏好 IPv6 和 QUIC (HTTP/3 over UDP 443)。如果机场节点不支持 IPv6 或 UDP 转发丢包，Google 流量可能通过运营商 IPv6 直连泄露国内位置，或导致 Antigravity 流式响应频繁卡死。",
            "manualSteps": [
                "在 Clash Verge「设置 → Clash 内核设置 / TUN 设置」中关闭 IPv6（`ipv6: false`），杜绝通过联通/电信公网 IPv6 泄露真实地区。",
                "在 Clash 规则顶部添加 `- AND,((NETWORK,UDP),(DST-PORT,443)),REJECT` 屏蔽 QUIC，强制 Chrome/Antigravity 回退到最稳的 TCP HTTP/2 通道。",
            ],
            "codeBlock": "- AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
            "autoFix": None,
            "aiTodo": (
                "帮我检查本机 IPv6 泄露与 Google QUIC (UDP 443) 配置：\n"
                "1. 检查 Clash Verge 配置中 `ipv6` 是否关闭，确认访问 Google/Antigravity 时不会走本机 2408:... 联通 IPv6；\n"
                "2. 如需消除 Google HTTP/3 代理卡顿，在 Clash 覆写规则顶部安全加入 UDP 443 REJECT（先备份配置）。"
            ),
        }
    )

    # ---- Item 5: CLI / IDE Local Proxy Env & Stale Cache ----
    missing_local = []
    if not local_env["hasIpv4First"]:
        missing_local.append('NODE_OPTIONS="--dns-result-order=ipv4first"')
    if not local_env["hasNoProxy"]:
        missing_local.append('NO_PROXY="localhost,127.0.0.1,::1,.local"')
    if not local_env["hasProxyEnv"]:
        missing_local.append(f'HTTPS_PROXY="{proxy_url or "http://127.0.0.1:7890"}"')

    env_st = "ok" if not missing_local else "warn"
    p_str = proxy_url or "http://127.0.0.1:7890"
    env_snippet = "\n".join(
        [
            'export NODE_OPTIONS="--dns-result-order=ipv4first"',
            'export NO_PROXY="localhost,127.0.0.1,::1,.local"',
            f'export HTTP_PROXY="{p_str}"',
            f'export HTTPS_PROXY="{p_str}"',
        ]
    )
    items.append(
        {
            "id": "gemini_env",
            "title": "终端 CLI / Antigravity 代理环境变量与旧会话缓存",
            "status": env_st,
            "severity": "中" if env_st == "warn" else "低",
            "evidence": "代理与 IPv4 优先环境变量已就绪" if not missing_local else f"~/.zshrc 建议补充：{', '.join(missing_local)}",
            "why": "即使开了系统代理，终端里跑 `agy` / `gemini` CLI 或子进程脚本时仍依赖 `HTTP_PROXY`/`HTTPS_PROXY` 与 `NODE_OPTIONS=--dns-result-order=ipv4first`；同时必须配好 `NO_PROXY` 防止本地 8000/8799 服务误走代理。",
            "manualSteps": [
                "将下方环境变量写入 ~/.zshrc 并执行 `source ~/.zshrc`：",
                env_snippet,
                "如果你刚换完干净节点或刚改完 Google 账号归属地，记得重启 Antigravity / 重新登录 OAuth，避免继续复用旧的地域判定缓存。",
            ],
            "codeBlock": env_snippet,
            "autoFix": {
                "endpoint": "/api/gemini/fix-env",
                "label": "一键写入 ~/.zshrc（自动备份）" if missing_local else "更新 ~/.zshrc 配置",
                "revertLabel": "撤销写入",
                "applied": local_env["hasManagedBlock"],
            },
            "aiTodo": (
                "帮我配置本机 ~/.zshrc 以优化 Gemini CLI / Antigravity 命令行网络（先备份 ~/.zshrc）：\n"
                f"1. 安全写入 NODE_OPTIONS=--dns-result-order=ipv4first、NO_PROXY=localhost,127.0.0.1,::1,.local、HTTP_PROXY={p_str}、HTTPS_PROXY={p_str}；\n"
                "2. 验证本地 127.0.0.1:8000 与 127.0.0.1:8799 均命中 NO_PROXY 直连不受影响。"
            ),
        }
    )

    score = 100
    for it in items:
        if it["status"] == "bad":
            score -= 28
        elif it["status"] == "warn":
            score -= 12
    score = max(10, min(100, score))

    pending = [it for it in items if it["status"] != "ok"]
    if pending:
        lines = [
            "请帮我按以下实测诊断结果，逐项修复我这台 Mac 上的 Gemini / Google Antigravity 网络、地区归属与防泄露配置（任何配置修改前先备份，绝不要影响本地 8000 端口服务和 Polymarket 规则）：",
            "",
        ]
        for idx, it in enumerate(pending, 1):
            lines.append(f"## TODO {idx}：{it['title']}（风险：{it['severity']}）")
            lines.append(f"- 现状：{it['evidence']}")
            lines.append(it["aiTodo"])
            lines.append("")
        master_todo = "\n".join(lines).strip()
    else:
        master_todo = "当前 Gemini / Antigravity 全部 5 大项诊断均已通过，暂无需修复。"

    return {
        "checkedAt": time.time(),
        "timeStr": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "score": score,
        "pendingCount": len(pending),
        "ipRisk": ip_risk,
        "googleGeo": google_geo,
        "geoSentToCn": geo_sent_to_cn,
        "geoMismatch": geo_mismatch,
        "domains": domain_results,
        "clash": clash_info,
        "localEnv": local_env,
        "proxy": proxy,
        "items": items,
        "masterAiTodo": master_todo,
    }
