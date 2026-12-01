(() => {
  const $ = (id) => document.getElementById(id);

  let latestState = null;
  let historyData = { hours: 24, points: [], events: [] };
  let domainsHoursData = null;
  let selectedHours = 24;
  let selectedDomainId = null;
  let eventsExpanded = false;
  let toastTimer = null;

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 3000);
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtPctDrop(before, after) {
    if (!before || before <= 0) return { text: "—", good: true };
    const pct = ((before - after) / before) * 100;
    if (Math.abs(pct) < 0.5) return { text: "基本持平", good: true };
    if (pct > 0) return { text: `↓ ${pct.toFixed(1)}%`, good: true };
    return { text: `↑ ${Math.abs(pct).toFixed(1)}%`, good: false };
  }

  function bandShort(band) {
    if (band === "5GHz") return "5G";
    if (band === "2.4GHz") return "2.4G";
    return band || "--";
  }

  async function postJson(url, body = {}) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return res.json();
  }

  // ==================== 0. HEALTH SCORE, BLAME, WIZARD, MAC AUDIT ====================
  function renderHealthAndBlame(state) {
    const h = state.health || { score: 0, grade: "good", gradeLabel: "", subScores: {}, plainCards: [] };
    const score = h.score || 0;
    const color = score >= 85 ? "#34d399" : score >= 70 ? "#4da3ff" : score >= 50 ? "#fbbf24" : "#ff6b6b";

    $("healthGradeSub").textContent = h.gradeLabel || "实时评估中";
    const sb = $("scoreBadge");
    sb.textContent = `${score} / 100`;
    sb.className = "mode-pill" + (score < 50 ? " bad" : score < 75 ? " warn" : "");

    const circ = 2 * Math.PI * 44;
    const dash = (score / 100) * circ;
    $("scoreRing").innerHTML = `
      <svg viewBox="0 0 112 112" width="112" height="112">
        <circle cx="56" cy="56" r="44" fill="none" stroke="#222634" stroke-width="10"/>
        <circle cx="56" cy="56" r="44" fill="none" stroke="${color}" stroke-width="10"
          stroke-dasharray="${dash.toFixed(1)} ${circ.toFixed(1)}" stroke-linecap="round" transform="rotate(-90 56 56)"/>
        <text x="56" y="55" text-anchor="middle" fill="#f9fafb" font-size="27" font-weight="800" font-family="SF Mono, Menlo, monospace">${score}</text>
        <text x="56" y="73" text-anchor="middle" fill="${color}" font-size="10.5" font-weight="600">健康分</text>
      </svg>
    `;

    const setBar = (valId, barId, val) => {
      const v = val ?? 0;
      const c = v >= 85 ? "#34d399" : v >= 65 ? "#4da3ff" : v >= 45 ? "#fbbf24" : "#ff6b6b";
      $(valId).textContent = `${v} 分`;
      $(barId).style.width = `${v}%`;
      $(barId).style.background = c;
    };
    setBar("subWireless", "barWireless", h.subScores?.wireless);
    setBar("subStability", "barStability", h.subScores?.stability);
    setBar("subServices", "barServices", h.subScores?.services);

    $("plainCards").innerHTML = (h.plainCards || [])
      .map(
        (c) => `
      <div class="plain-card ${esc(c.level)}">
        <div class="plain-card-title"><span class="st-dot ${esc(c.level)}"></span><span>${esc(c.title)}</span></div>
        <div class="plain-card-desc">${esc(c.desc)}</div>
      </div>`
      )
      .join("");

    // 3-Segment Blame Pipeline
    const bl = state.blame || { level: "ok", verdict: "", segments: [] };
    $("blamePipeline").innerHTML = (bl.segments || [])
      .map(
        (s) => `
      <div class="seg-card ${esc(s.status)}">
        <div class="seg-route">
          <span>${esc(s.from)} → ${esc(s.to)}</span>
          <span class="seg-dot"></span>
        </div>
        <div class="seg-metric">${esc(s.metric)}</div>
        <div class="seg-sub">${esc(s.sub)}</div>
      </div>`
      )
      .join("");
    const bv = $("blameVerdict");
    bv.textContent = bl.verdict || "正在检测链路...";
    bv.className = `blame-verdict ${bl.level || ""}`;

    // Visual latency breakdown proportion bar (balances panel height with real insight)
    const gwMs = state.pingStats?.avg || 0;
    const inetMs = state.internetStats?.avg || 0;
    const wanMs = Math.max(0, inetMs - gwMs);
    const domLats = (state.domainsSummary || [])
      .filter((d) => d.latest && d.latest.ok && d.latest.latencyMs != null)
      .map((d) => d.latest.latencyMs);
    const ovMs = domLats.length ? domLats.reduce((a, b) => a + b, 0) / domLats.length : 0;
    const sumMs = Math.max(1, gwMs + wanMs + ovMs);
    const pWifi = Math.max(3, Math.round((gwMs / sumMs) * 100));
    const pWan = Math.max(3, Math.round((wanMs / sumMs) * 100));
    const pOv = Math.max(3, 100 - pWifi - pWan);
    const ratioEl = $("blameRatioBox");
    if (ratioEl) {
      ratioEl.innerHTML = `
        <div class="ratio-head">
          <span>各段耗时占比参考（本地 → 宽带 → 跨境冷连接）</span>
          <span style="font-family:var(--mono);color:var(--text-muted);">Wi-Fi ${gwMs.toFixed(1)}ms / 国内 +${wanMs.toFixed(1)}ms</span>
        </div>
        <div class="ratio-bar">
          <div class="ratio-seg" style="width:${pWifi}%;background:#34d399;"></div>
          <div class="ratio-seg" style="width:${pWan}%;background:#4da3ff;"></div>
          <div class="ratio-seg" style="width:${pOv}%;background:#a78bfa;"></div>
        </div>
        <div class="ratio-legend">
          <span>● 室内 Wi-Fi ${((gwMs / sumMs) * 100).toFixed(1)}%</span>
          <span>● 国内宽带 ${((wanMs / sumMs) * 100).toFixed(1)}%</span>
          <span>● 海外/代理 ${((ovMs / sumMs) * 100).toFixed(1)}%</span>
        </div>`;
    }
  }

  function renderWizardAndAudit(state) {
    const r = state.router || {};
    const w = state.wizard || {};
    $("routerMetaSub").textContent = `网关 ${r.gateway || state.gateway} · 识别厂商：${r.vendor || "识别中"}（MAC ${r.mac || "--"}）`;
    $("routerAdminBtn").href = w.adminUrl || `http://${state.gateway}`;

    const chips = [
      `<span class="chip-24 good">推荐 5G 信道：Ch ${w.targetChannel || 149}</span>`,
      `<span class="chip-24 good">推荐频宽：${w.targetWidth || 80} MHz</span>`,
      `<span class="chip-24">局域网活跃设备：${r.lanCount || 0} 台</span>`,
    ];
    if (r.meshDetected) {
      chips.push(`<span class="chip-24">检测到同品牌从节点/FTTR (${r.siblingNodes.map((x) => x.ip).join(", ")})</span>`);
    }
    $("routerChips").innerHTML = chips.join("");
    $("wizardSteps").innerHTML = (w.steps || []).map((s) => `<li>${esc(s)}</li>`).join("");
    $("wizardAppHint").textContent = w.appHint || "";

    // Mac Audit
    const audit = state.macAudit;
    $("btnReAudit").disabled = !!state.auditing;
    $("btnReAudit").textContent = state.auditing ? "体检中..." : "重新体检";
    if (!audit) return;

    $("auditList").innerHTML = (audit.checks || [])
      .map((ck) => {
        const badgeTxt = ck.status === "ok" ? "健康" : ck.status === "warn" ? "建议优化" : "已启用";
        const fixBtn =
          ck.id === "dns" && ck.canQuickFix
            ? `<div class="audit-fix-row">
                 <button class="mini-btn accent-link" data-fix-dns="optimize">一键切至 223.5.5.5 + 119.29.29.29</button>
                 <button class="mini-btn" data-copy-cmd="${esc(ck.fixCmd || "")}">复制终端命令</button>
               </div>`
            : ck.id === "dns"
            ? `<div class="audit-fix-row"><button class="mini-btn" data-fix-dns="revert">恢复 DHCP 自动 DNS</button></div>`
            : "";
        return `
          <div class="audit-item">
            <div class="audit-item-head">
              <span class="audit-title">${esc(ck.title)}</span>
              <span class="audit-badge ${esc(ck.status)}">${badgeTxt}</span>
            </div>
            <div class="audit-summary">${esc(ck.summary)}</div>
            <div class="audit-action">${esc(ck.action)}</div>
            ${fixBtn}
          </div>`;
      })
      .join("");

    // Bind quick DNS fix & copy buttons
    $("auditList").querySelectorAll("[data-fix-dns]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const mode = btn.getAttribute("data-fix-dns");
        btn.disabled = true;
        const res = await postJson("/api/fix/dns", { mode });
        if (res.ok) {
          showToast(mode === "revert" ? "已恢复 DHCP 自动 DNS" : "已将 Wi-Fi DNS 设为阿里+腾讯 DNS！");
        } else {
          showToast(`自动修改受权限限制，请终端执行：${res.manualCmd || res.error}`);
        }
        btn.disabled = false;
      });
    });
    $("auditList").querySelectorAll("[data-copy-cmd]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const cmd = btn.getAttribute("data-copy-cmd");
        if (cmd) {
          try { await navigator.clipboard.writeText("sudo " + cmd); } catch {}
          showToast("已复制修复命令到剪贴板");
        }
      });
    });

    const bench = audit.dnsBench || [];
    $("dnsBenchRow").innerHTML =
      `<span>DNS 实测延迟：</span>` +
      bench
        .map(
          (b, i) =>
            `<span class="chip-24 ${i === 0 && b.ms != null ? "good" : ""}">${esc(b.label)} ${b.ip} · ${
              b.ms != null ? b.ms + "ms" : "超时"
            }${b.isCurrent ? " (当前)" : ""}</span>`
        )
        .join("");
  }

  // ==================== 1. 5GHz SPECTRUM SVG ====================
  function renderSpectrum(state) {
    const diag = state.diagnosis;
    const cur = state.current;
    const nets5g = diag.networks5g || [];
    const rec = diag.recommended || { channel: 149, width: 80, span: [149, 161], neighborCount: 0, awdlAligned: true };

    const lowCount = nets5g.filter((n) => n.span[0] <= 64).length;
    const highNeighborCount = diag.highBandNeighborCount || 0;

    $("spectrumTitle").textContent =
      `1. 实测 5GHz 信道频谱占用（36–64 ${lowCount >= 3 ? "拥堵" : "低频"} vs 149–165 ${highNeighborCount === 0 ? "黄金空位" : "高频"}）`;

    if (state.lastScanAt) {
      const ago = Math.max(0, Math.round(Date.now() / 1000 - state.lastScanAt));
      $("scanAge").textContent = state.scanning ? "正在扫描周边频谱..." : `上次扫描：${ago}s 前 · 共 ${nets5g.length} 个 5G 网络`;
    } else {
      $("scanAge").textContent = state.scanning ? "首次扫描中..." : "等待扫描";
    }

    const W = 900, H = 272;
    const yTopDbm = -40, yBotDbm = -95, yTopPx = 38, yBotPx = 224;
    const yDbm = (dbm) => {
      const c = Math.max(yBotDbm, Math.min(yTopDbm, dbm));
      return yTopPx + ((yTopDbm - c) / (yTopDbm - yBotDbm)) * (yBotPx - yTopPx);
    };

    const leftChs = [36, 40, 44, 48, 52, 56, 60, 64];
    const rightChs = [149, 153, 157, 161, 165];
    const leftX = {}, rightX = {};
    leftChs.forEach((ch, i) => (leftX[ch] = 94 + i * 60));
    rightChs.forEach((ch, i) => (rightX[ch] = 618 + i * 60));
    const chToX = (ch) => leftX[ch] ?? rightX[ch] ?? 94;

    const trapPts = (x1, x2, dbm, slope = 12) => {
      const yt = yDbm(dbm);
      const s = Math.min(slope, (x2 - x1) * 0.25);
      return `${x1.toFixed(1)},${yBotPx.toFixed(1)} ${(x1 + s).toFixed(1)},${yt.toFixed(1)} ${(x2 - s).toFixed(1)},${yt.toFixed(1)} ${x2.toFixed(1)},${yBotPx.toFixed(1)}`;
    };

    const svg = [`<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" xmlns="http://www.w3.org/2000/svg">`];
    svg.push(`<rect x="64" y="28" width="482" height="${yBotPx - 28}" rx="6" fill="rgba(248,113,113,0.035)" stroke="rgba(248,113,113,0.14)" stroke-width="1"/>`);
    svg.push(`<rect x="588" y="28" width="302" height="${yBotPx - 28}" rx="6" fill="rgba(77,163,255,0.035)" stroke="rgba(77,163,255,0.14)" stroke-width="1"/>`);

    const lowTitle = lowCount > 0 ? `5GHz 低频 / DFS (36–64)：${lowCount} 个 5G 网络${lowCount >= 3 ? "扎堆重叠" : ""}` : "5GHz 低频 / DFS (36–64)：空闲";
    const highTitle = highNeighborCount === 0 ? "5GHz 高频 (149–165)：0 邻居 · 干净无雷达" : `5GHz 高频 (149–165)：${highNeighborCount} 个邻居 · 无 DFS 雷达`;
    svg.push(`<text x="305" y="18" text-anchor="middle" fill="#f87171" font-size="12" font-weight="600">${esc(lowTitle)}</text>`);
    svg.push(`<text x="739" y="18" text-anchor="middle" fill="#4da3ff" font-size="12" font-weight="600">${esc(highTitle)}</text>`);

    for (const dbm of [-50, -60, -70, -80, -90]) {
      const y = yDbm(dbm);
      svg.push(`<line x1="60" y1="${y.toFixed(1)}" x2="${W - 8}" y2="${y.toFixed(1)}" stroke="#25262e" stroke-width="1" stroke-dasharray="3,4"/>`);
      svg.push(`<text x="52" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="#71717a" font-size="11" font-family="SF Mono, Menlo, monospace">${dbm} dBm</text>`);
    }

    const neighbors = nets5g.filter((n) => !n.isOwn).sort((a, b) => a.rssi - b.rssi);
    const own = nets5g.find((n) => n.isOwn);
    const ordered = [...neighbors, ...(own ? [own] : [])];
    const dispName = (n, idx) => (n.ssid && n.ssid !== "<hidden>" ? n.ssid : n.isOwn ? "当前 5G" : `邻居 #${neighbors.length - idx}`);

    const labelSlots = [];
    ordered.forEach((n, idx) => {
      const [sCh, eCh] = n.span;
      if (!chToX(sCh) || !chToX(eCh)) return;
      const pad = n.width >= 160 ? 26 : 24;
      const x1 = chToX(sCh) - pad + (n.isOwn ? 0 : (idx % 3) * 1.5);
      const x2 = chToX(eCh) + pad - (n.isOwn ? 0 : (idx % 3) * 1.5);
      const rssi = n.rssi || -85;
      const yt = yDbm(rssi);

      let fill = "rgba(161,161,170,0.10)", stroke = "rgba(161,161,170,0.45)", sw = 1.2, textColor = "#d4d4d8";
      if (n.isOwn) { fill = "rgba(77,163,255,0.16)"; stroke = "#60a5fa"; sw = 2.1; textColor = "#bfdbfe"; }
      else if (n.width >= 160 && rssi >= -80) { fill = "rgba(248,113,113,0.20)"; stroke = "#f87171"; sw = 1.7; textColor = "#fca5a5"; }
      else if (n.width >= 80 && rssi >= -85) { fill = "rgba(251,191,36,0.11)"; stroke = "rgba(251,191,36,0.62)"; sw = 1.3; textColor = "#fde68a"; }

      const name = dispName(n, idx);
      const tip = esc(`${n.isOwn ? "【你家 5G】" : "邻居："}${name} | Ch ${n.channel} (${n.width}MHz, 占用 ${sCh}–${eCh}) | ${rssi} dBm`);
      svg.push(`<polygon class="spec-poly" data-tip="${tip}" points="${trapPts(x1, x2, rssi)}" fill="${fill}" stroke="${stroke}" stroke-width="${sw}"/>`);

      const cx = (x1 + x2) / 2;
      let ly = n.isOwn ? yt + 17 : yt - 5;
      if (ly < 46) ly = yt + 16;
      for (const prev of labelSlots) if (Math.abs(prev.cx - cx) < 180 && Math.abs(prev.y - ly) < 15) ly += 15;
      if (ly < yBotPx - 6) {
        labelSlots.push({ cx, y: ly });
        const shortName = name.length > 18 ? name.slice(0, 17) + "…" : name;
        const lbl = n.isOwn ? `你家 5G：${shortName} · Ch${n.channel} ${n.width}M (${rssi} dBm)` : `${shortName} · Ch${n.channel} ${n.width}M (${rssi})`;
        svg.push(`<text x="${cx.toFixed(1)}" y="${ly.toFixed(1)}" text-anchor="middle" fill="${textColor}" font-size="${n.isOwn ? "11.5" : "10.5"}" font-weight="${n.isOwn ? "600" : "500"}" paint-order="stroke" stroke="#14151b" stroke-width="3.5" pointer-events="none">${esc(lbl)}</text>`);
      }
    });

    const alreadyOptimal = own && own.channel === rec.channel && own.width <= rec.width;
    if (!alreadyOptimal) {
      const rx1 = chToX(rec.span[0]) - 24, rx2 = chToX(rec.span[1]) + 24;
      const targetRssi = own ? Math.min(-48, own.rssi) : -52;
      const recTip = esc(`推荐目标：Ch ${rec.channel} (${rec.width}MHz, 占用 ${rec.span[0]}–${rec.span[1]}) | 周边邻居 ${rec.neighborCount} 个`);
      svg.push(`<polygon class="spec-poly" data-tip="${recTip}" points="${trapPts(rx1, rx2, targetRssi)}" fill="rgba(77,163,255,0.13)" stroke="#4da3ff" stroke-width="2" stroke-dasharray="6,4"/>`);
      const rcx = (rx1 + rx2) / 2;
      svg.push(`<text x="${rcx.toFixed(1)}" y="${(yDbm(targetRssi) - 8).toFixed(1)}" text-anchor="middle" fill="#60a5fa" font-size="11.5" font-weight="600" pointer-events="none">推荐切换：Ch${rec.channel} (${rec.width}MHz)</text>`);
      svg.push(`<text x="${rcx.toFixed(1)}" y="${yDbm(-68).toFixed(1)}" text-anchor="middle" fill="#93c5fd" font-size="12" font-weight="600" pointer-events="none">实测 ${rec.neighborCount} 个邻居占用</text>`);
      svg.push(`<text x="${rcx.toFixed(1)}" y="${yDbm(-76).toFixed(1)}" text-anchor="middle" fill="#71717a" font-size="10.5" pointer-events="none">${rec.channel >= 149 ? "无 DFS 雷达 · 对齐苹果 AWDL" : "更少同频竞争"}</text>`);
    }

    const noiseDbm = cur.band === "5GHz" && cur.noise < -50 ? cur.noise : -90;
    const yn = yDbm(noiseDbm);
    svg.push(`<line x1="64" y1="${yn.toFixed(1)}" x2="${W - 8}" y2="${yn.toFixed(1)}" stroke="#d4d4d8" stroke-width="1" stroke-dasharray="2,3" opacity="0.65"/>`);
    svg.push(`<text x="${W - 14}" y="${(yn - 6).toFixed(1)}" text-anchor="end" fill="#a1a1aa" font-size="10.5" paint-order="stroke" stroke="#14151b" stroke-width="4">底噪 ${noiseDbm} dBm</text>`);

    svg.push(`<line x1="60" y1="${yBotPx}" x2="${W - 8}" y2="${yBotPx}" stroke="#3f3f46" stroke-width="1"/>`);
    leftChs.forEach((ch) => svg.push(`<text x="${leftX[ch]}" y="${yBotPx + 17}" text-anchor="middle" fill="#a1a1aa" font-size="11.5" font-family="SF Mono, Menlo, monospace">${ch}</text>`));
    svg.push(`<text x="566" y="${yBotPx + 17}" text-anchor="middle" fill="#52525b" font-size="12">···</text>`);
    rightChs.forEach((ch) => svg.push(`<text x="${rightX[ch]}" y="${yBotPx + 17}" text-anchor="middle" fill="#a1a1aa" font-size="11.5" font-family="SF Mono, Menlo, monospace">${ch}</text>`));

    if (own && chToX(own.channel)) svg.push(`<text x="${chToX(own.channel)}" y="${yBotPx + 35}" text-anchor="middle" fill="#93c5fd" font-size="11">▲ 当前 5G</text>`);
    if (!alreadyOptimal && chToX(rec.channel)) svg.push(`<text x="${chToX(rec.channel)}" y="${yBotPx + 35}" text-anchor="middle" fill="#4da3ff" font-size="11" font-weight="600">▲ 推荐${rec.awdlAligned ? " (AWDL)" : ""}</text>`);
    svg.push("</svg>");
    $("spectrumChart").innerHTML = svg.join("");

    const tipEl = $("spectrumTooltip");
    const wrap = $("spectrumChart").parentElement;
    $("spectrumChart").querySelectorAll(".spec-poly").forEach((poly) => {
      poly.addEventListener("mousemove", (e) => {
        const rect = wrap.getBoundingClientRect();
        tipEl.textContent = poly.getAttribute("data-tip");
        tipEl.classList.remove("hidden");
        tipEl.style.left = `${Math.min(rect.width - tipEl.offsetWidth - 8, Math.max(8, e.clientX - rect.left + 12))}px`;
        tipEl.style.top = `${Math.max(6, e.clientY - rect.top - 38)}px`;
      });
      poly.addEventListener("mouseleave", () => tipEl.classList.add("hidden"));
    });

    const ownDesc = own ? `${own.ssid && own.ssid !== "<hidden>" ? own.ssid : "当前 5G"} (Ch ${own.channel} · ${own.width}MHz · ${own.rssi} dBm)` : "未检测到 5G";
    $("spectrumLegend").innerHTML = `
      <span class="legend-item"><span class="swatch" style="background:rgba(77,163,255,0.45);border:1px solid #60a5fa;"></span>你家 5G：${esc(ownDesc)}</span>
      <span class="legend-item"><span class="swatch" style="background:rgba(248,113,113,0.45);border:1px solid #f87171;"></span>强邻 160MHz（36–64 重叠）</span>
      <span class="legend-item"><span class="swatch" style="background:rgba(251,191,36,0.35);border:1px solid #fbbf24;"></span>其他 80MHz 邻居</span>
      <span class="legend-item"><span class="swatch dashed"></span>推荐目标 (Ch ${rec.channel} · ${rec.width}MHz · ${rec.neighborCount} 邻居)</span>
    `;

    const n24 = diag.networks24g || [];
    $("neighbors24g").innerHTML = n24.length
      ? `<span>周边 2.4GHz（${n24.length} 个）：</span>` +
        n24.slice(0, 7).map((n) => `<span class="chip-24">${esc(n.ssid)} · Ch${n.channel} ${n.width}M (${n.rssi} dBm)</span>`).join("")
      : "";
  }

  // ==================== 2. PING CHARTS ====================
  function buildPingSvg({ beforeVals, afterVals, mode, intervalSec = 0.2, windowSize = 30 }) {
    const W = 900, H = 216, x0 = 56, x1 = 884, y0 = 22, y1 = 180;
    const allNums = [...(beforeVals || []), ...(afterVals || [])].filter((v) => typeof v === "number" && !Number.isNaN(v));
    const rawMax = allNums.length ? Math.max(...allNums) : 20;
    let yMax = 16;
    if (rawMax > 100) yMax = Math.ceil(rawMax / 50) * 50;
    else if (rawMax > 50) yMax = 100;
    else if (rawMax > 25) yMax = 60;
    else if (rawMax > 12) yMax = 25;

    const px = (i, len) => x0 + (i / Math.max(1, len - 1)) * (x1 - x0);
    const py = (ms) => y1 - (Math.min(ms, yMax) / yMax) * (y1 - y0);

    const uid = mode + "_" + Math.floor(Math.random() * 1e5);
    const svg = [`<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" xmlns="http://www.w3.org/2000/svg">`];
    svg.push(`<defs>
      <linearGradient id="redGrad_${uid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#f87171" stop-opacity="0.34"/><stop offset="100%" stop-color="#f87171" stop-opacity="0.03"/></linearGradient>
      <linearGradient id="blueGrad_${uid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#4da3ff" stop-opacity="0.28"/><stop offset="100%" stop-color="#4da3ff" stop-opacity="0.02"/></linearGradient>
    </defs>`);

    const y5 = py(5);
    svg.push(`<rect x="${x0}" y="${y5.toFixed(1)}" width="${x1 - x0}" height="${(y1 - y5).toFixed(1)}" fill="rgba(52,211,153,0.08)"/>`);
    svg.push(`<line x1="${x0}" y1="${y5.toFixed(1)}" x2="${x1}" y2="${y5.toFixed(1)}" stroke="rgba(52,211,153,0.28)" stroke-width="1" stroke-dasharray="3,3"/>`);

    for (let k = 0; k <= 4; k++) {
      const ms = (yMax * k) / 4;
      const y = py(ms);
      svg.push(`<line x1="${x0}" y1="${y.toFixed(1)}" x2="${x1}" y2="${y.toFixed(1)}" stroke="${k === 0 ? "#3f3f46" : "#232530"}" stroke-width="1" ${k === 0 ? "" : 'stroke-dasharray="3,4"'}/>`);
      svg.push(`<text x="${x0 - 10}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="#71717a" font-size="11" font-family="SF Mono, Menlo, monospace">${Number.isInteger(ms) ? ms : ms.toFixed(1)} ms</text>`);
    }

    const drawSeries = (vals, strokeColor, gradId, strokeW) => {
      if (!vals || !vals.length) return [];
      const len = Math.max(windowSize, vals.length);
      const offset = len - vals.length;
      const pts = [];
      vals.forEach((v, idx) => { if (typeof v === "number") pts.push({ i: idx + offset, v, x: px(idx + offset, len), y: py(v) }); });
      if (pts.length >= 2) {
        const poly = `${pts[0].x.toFixed(1)},${y1.toFixed(1)} ` + pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ") + ` ${pts[pts.length - 1].x.toFixed(1)},${y1.toFixed(1)}`;
        const path = "M " + pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" L ");
        svg.push(`<polygon points="${poly}" fill="url(#${gradId})"/>`);
        svg.push(`<path d="${path}" fill="none" stroke="${strokeColor}" stroke-width="${strokeW}" stroke-linejoin="round"/>`);
      } else if (pts.length === 1) {
        svg.push(`<circle cx="${pts[0].x.toFixed(1)}" cy="${pts[0].y.toFixed(1)}" r="3.5" fill="${strokeColor}"/>`);
      }
      return pts;
    };

    if (mode === "single") {
      const isHealthy = rawMax < 12;
      const pts = drawSeries(beforeVals, isHealthy ? "#4da3ff" : "#93c5fd", isHealthy ? `blueGrad_${uid}` : `redGrad_${uid}`, 2.1);
      if (pts.length) {
        let maxPt = pts.reduce((a, b) => (b.v > a.v ? b : a), pts[0]);
        svg.push(`<circle cx="${maxPt.x.toFixed(1)}" cy="${maxPt.y.toFixed(1)}" r="3.8" fill="${maxPt.v >= 15 ? "#ff6b6b" : "#4da3ff"}" stroke="#14151b" stroke-width="1.5"/>`);
        const anchor = maxPt.x > x1 - 70 ? "end" : maxPt.x < x0 + 70 ? "start" : "middle";
        svg.push(`<text x="${maxPt.x.toFixed(1)}" y="${(maxPt.y - 9).toFixed(1)}" text-anchor="${anchor}" fill="#e4e4e7" font-size="11" font-weight="600" font-family="SF Mono, Menlo, monospace" paint-order="stroke" stroke="#14151b" stroke-width="4">峰值 ${maxPt.v.toFixed(1)}ms</text>`);
      }
      svg.push(`<text x="${x1 - 6}" y="${Math.max(36, y5 - 6).toFixed(1)}" text-anchor="end" fill="#6ee7b7" font-size="10.5" opacity="0.88" paint-order="stroke" stroke="#14151b" stroke-width="4">健康内网 Wi-Fi 区间 (&lt; 5 ms)</text>`);
    } else {
      const ptsB = drawSeries(beforeVals, "#f87171", `redGrad_${uid}`, 1.7);
      const ptsA = drawSeries(afterVals, "#4da3ff", `blueGrad_${uid}`, 2.4);
      if (ptsB.length) {
        let maxB = ptsB.reduce((a, b) => (b.v > a.v ? b : a), ptsB[0]);
        svg.push(`<circle cx="${maxB.x.toFixed(1)}" cy="${maxB.y.toFixed(1)}" r="3.8" fill="#ff6b6b" stroke="#14151b" stroke-width="1.5"/>`);
        const anchorB = maxB.x > x1 - 120 ? "end" : "start";
        svg.push(`<text x="${(maxB.x + (anchorB === "start" ? 10 : -10)).toFixed(1)}" y="${(maxB.y - 5).toFixed(1)}" text-anchor="${anchorB}" fill="#fca5a5" font-size="11.5" font-weight="600" paint-order="stroke" stroke="#14151b" stroke-width="4">原峰值 ${maxB.v.toFixed(1)}ms</text>`);
      }
      if (ptsA.length) {
        let maxA = ptsA.reduce((a, b) => (b.v > a.v ? b : a), ptsA[0]);
        svg.push(`<circle cx="${maxA.x.toFixed(1)}" cy="${maxA.y.toFixed(1)}" r="3.8" fill="#4da3ff" stroke="#14151b" stroke-width="1.5"/>`);
        const toLeft = maxA.x > x0 + 220;
        const lx = toLeft ? maxA.x - 32 : maxA.x + 32;
        const ly = Math.max(40, maxA.y - 34);
        svg.push(`<line x1="${maxA.x.toFixed(1)}" y1="${(maxA.y - 4).toFixed(1)}" x2="${lx.toFixed(1)}" y2="${(ly + 4).toFixed(1)}" stroke="#4da3ff" stroke-width="1.2" stroke-dasharray="2,2"/>`);
        const lbl = maxA.v <= 10 ? `现最高仅 ${maxA.v.toFixed(1)}ms` : `现峰值 ${maxA.v.toFixed(1)}ms`;
        svg.push(`<text x="${(lx + (toLeft ? -4 : 4)).toFixed(1)}" y="${(ly + 2).toFixed(1)}" text-anchor="${toLeft ? "end" : "start"}" fill="#93c5fd" font-size="11.5" font-weight="600" paint-order="stroke" stroke="#14151b" stroke-width="4">${lbl}</text>`);
      }
    }

    const totalSec = (windowSize - 1) * intervalSec;
    for (let s = 0; s <= Math.floor(totalSec); s += 1) {
      const x = px(Math.round(s / intervalSec), windowSize);
      if (x < x1 - 48) svg.push(`<text x="${x.toFixed(1)}" y="${y1 + 19}" text-anchor="middle" fill="#71717a" font-size="11" font-family="SF Mono, Menlo, monospace">${s}.0s</text>`);
    }
    svg.push(`<text x="${x1.toFixed(1)}" y="${y1 + 19}" text-anchor="end" fill="#71717a" font-size="11" font-family="SF Mono, Menlo, monospace">${totalSec.toFixed(1)}s (#${windowSize})</text>`);
    svg.push("</svg>");
    return svg.join("");
  }

  // ==================== 3. 24H DOMAINS & HISTORY CHARTS ====================
  function renderDomainsSection(domains) {
    if (!domains || !domains.length) {
      $("domainGrid").innerHTML = `<div class="muted-empty">暂无监控域名，可在下方添加。</div>`;
      $("domainTrendChart").innerHTML = "";
      return;
    }
    if (!selectedDomainId || !domains.some((d) => d.id === selectedDomainId)) {
      selectedDomainId = domains[0].id;
    }

    $("domainGrid").innerHTML = domains
      .map((d) => {
        const lat = d.latest;
        let cls = "";
        let latText = "探测中...";
        let codeTxt = "";
        if (lat) {
          if (!lat.ok) { cls = "bad"; latText = "不可达"; codeTxt = lat.error || "超时"; }
          else if (lat.latencyMs >= 800) { cls = "slow"; latText = `${lat.latencyMs} ms`; codeTxt = `HTTP ${lat.statusCode}`; }
          else { cls = "ok"; latText = `${lat.latencyMs} ms`; codeTxt = `HTTP ${lat.statusCode}`; }
        }
        const upTxt = d.uptimePct != null ? `可用率 ${d.uptimePct}%` : "等待采样";
        const avgTxt = d.avgMs != null ? `均 ${d.avgMs}ms · 峰 ${d.maxMs}ms` : "尚未累计数据";

        // Pad bars to 30 slots
        const bars = d.bars || [];
        const padCount = Math.max(0, 28 - bars.length);
        const barsHtml =
          Array(padCount).fill('<span class="u-bar"></span>').join("") +
          bars
            .map((b) => {
              const bc = !b.ok ? "bad" : b.ms != null && b.ms >= 800 ? "slow" : "ok";
              const title = `${b.time} | ${b.ok ? (b.ms != null ? b.ms + " ms" : "OK") : "失败: " + (b.err || "")}`;
              return `<span class="u-bar ${bc}" title="${esc(title)}"></span>`;
            })
            .join("");

        const popBadge = lat?.edgePop ? `<span class="chip-24" style="font-size:10px;padding:1px 5px;">${esc(lat.edgePop)}</span>` : "";
        return `
          <div class="dom-card ${d.id === selectedDomainId ? "selected" : ""}" data-dom-id="${esc(d.id)}">
            <div class="dom-head">
              <div class="dom-name"><span class="dom-dot ${cls}"></span>${esc(d.name)} ${popBadge}</div>
              <button class="dom-del" data-del-dom="${esc(d.id)}" title="删除该监控">✕</button>
            </div>
            <div class="dom-host">${esc(d.host)} · ${d.mode === "direct" ? "直连" : lat?.viaProxy ? "走代理" : "自动"}</div>
            <div class="dom-metrics">
              <span class="dom-lat ${cls}">${esc(latText)}</span>
              <span class="dom-uptime">${esc(upTxt)}</span>
            </div>
            <div class="uptime-bars">${barsHtml}</div>
            <div class="dom-foot">
              <span>${esc(avgTxt)}</span>
              <span>${esc(codeTxt || (lat?.timeStr || ""))}</span>
            </div>
          </div>`;
      })
      .join("");

    $("domainGrid").querySelectorAll(".dom-card").forEach((el) => {
      el.addEventListener("click", (e) => {
        if (e.target.closest("[data-del-dom]")) return;
        selectedDomainId = el.getAttribute("data-dom-id");
        renderDomainsSection(domains);
      });
    });

    $("domainGrid").querySelectorAll("[data-del-dom]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        const id = btn.getAttribute("data-del-dom");
        const res = await postJson("/api/domains/delete", { id });
        if (res.ok) {
          showToast("已删除该域名监控");
          refresh24hData();
        }
      });
    });

    // Render selected domain 24h latency chart
    const sel = domains.find((d) => d.id === selectedDomainId);
    if (!sel) return;
    $("domainChartTitle").textContent = `${sel.name}（${sel.host}）· 近 ${selectedHours}h 响应延迟趋势`;
    $("domainChartMeta").textContent = sel.totalChecks
      ? `累计 ${sel.totalChecks} 次探测 · 可用率 ${sel.uptimePct}% · 均值 ${sel.avgMs ?? "--"} ms`
      : "正在采集首批探测数据...";

    $("domainTrendChart").innerHTML = buildTimeSeriesSvg(
      [{ key: "ms", color: "#4da3ff", fill: "rgba(77,163,255,0.16)", points: sel.series || [] }],
      150
    );
  }

  function buildTimeSeriesSvg(seriesList, H = 175) {
    const W = 900, x0 = 56, x1 = 884, y0 = 18, y1 = H - 28;
    const allPts = seriesList.flatMap((s) => s.points || []);
    const allVals = [];
    seriesList.forEach((s) => {
      (s.points || []).forEach((p) => {
        const v = p[s.key];
        if (typeof v === "number" && !Number.isNaN(v)) allVals.push(v);
      });
    });
    if (!allVals.length) {
      return `<div class="muted-empty" style="padding:36px 0;">数据持续积累中（每 30 秒写入一次 SQLite 持久化记录）...</div>`;
    }
    const maxV = Math.max(10, ...allVals);
    const yMax = Math.ceil((maxV * 1.15) / 10) * 10;

    const basePts = seriesList[0].points || [];
    const n = basePts.length;
    const px = (i) => (n <= 1 ? (x0 + x1) / 2 : x0 + (i / (n - 1)) * (x1 - x0));
    const py = (v) => y1 - (Math.min(v, yMax) / yMax) * (y1 - y0);

    const svg = [`<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" xmlns="http://www.w3.org/2000/svg">`];
    for (let k = 0; k <= 3; k++) {
      const val = (yMax * k) / 3;
      const y = py(val);
      svg.push(`<line x1="${x0}" y1="${y.toFixed(1)}" x2="${x1}" y2="${y.toFixed(1)}" stroke="${k === 0 ? "#3f3f46" : "#222531"}" stroke-width="1" ${k === 0 ? "" : 'stroke-dasharray="3,4"'}/>`);
      svg.push(`<text x="${x0 - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="#71717a" font-size="10.5" font-family="SF Mono, Menlo, monospace">${Math.round(val)}ms</text>`);
    }

    seriesList.forEach((s) => {
      const pts = [];
      (s.points || []).forEach((p, i) => {
        const v = p[s.key];
        if (typeof v === "number") pts.push({ x: px(i), y: py(v), v });
      });
      if (pts.length >= 2) {
        if (s.fill) {
          const poly = `${pts[0].x.toFixed(1)},${y1.toFixed(1)} ` + pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ") + ` ${pts[pts.length - 1].x.toFixed(1)},${y1.toFixed(1)}`;
          svg.push(`<polygon points="${poly}" fill="${s.fill}"/>`);
        }
        const path = "M " + pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" L ");
        svg.push(`<path d="${path}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linejoin="round"/>`);
      } else if (pts.length === 1) {
        svg.push(`<circle cx="${pts[0].x.toFixed(1)}" cy="${pts[0].y.toFixed(1)}" r="4" fill="${s.color}"/>`);
      }
    });

    // Time labels
    if (n >= 1) {
      const fmtT = (p) => {
        if (p.time) return p.time;
        const d = new Date((p.ts || 0) * 1000);
        return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
      };
      const idxs = n === 1 ? [0] : n <= 4 ? [0, n - 1] : [0, Math.floor(n / 3), Math.floor((2 * n) / 3), n - 1];
      [...new Set(idxs)].forEach((i) => {
        svg.push(`<text x="${px(i).toFixed(1)}" y="${y1 + 18}" text-anchor="${i === 0 ? "start" : i === n - 1 ? "end" : "middle"}" fill="#71717a" font-size="10.5" font-family="SF Mono, Menlo, monospace">${fmtT(basePts[i])}</text>`);
      });
    }
    svg.push("</svg>");
    return svg.join("");
  }

  function renderHistorySection(hist) {
    const pts = hist.points || [];
    const evs = hist.events || [];
    $("histTrendTitle").textContent = `近 ${hist.hours} 小时内网/公网延迟趋势（SQLite 持久化）`;
    $("histCountBadge").textContent = `${pts.length} 条记录`;
    $("eventCountBadge").textContent = `${evs.length} 条事件`;

    $("historyTrendChart").innerHTML = buildTimeSeriesSvg(
      [
        { key: "gw_max", color: "#f87171", fill: "rgba(248,113,113,0.10)", points: pts },
        { key: "inet_avg", color: "#34d399", fill: null, points: pts },
        { key: "gw_avg", color: "#4da3ff", fill: "rgba(77,163,255,0.14)", points: pts },
      ],
      200
    );

    if (!evs.length) {
      $("eventList").innerHTML = `<div class="muted-empty">近 ${hist.hours} 小时运行平稳，未记录到 ≥25ms 毛刺、丢包或域名故障。</div>`;
    } else {
      const limit = 4;
      const shown = eventsExpanded ? evs : evs.slice(0, limit);
      const hiddenCount = Math.max(0, evs.length - limit);
      const toggleBtn =
        hiddenCount > 0
          ? `<button type="button" class="event-toggle-btn" id="btnToggleEvents">${
              eventsExpanded ? `收起（仅显示最近 ${limit} 条）` : `展开其余 ${hiddenCount} 条异常记录（共 ${evs.length} 条）`
            }</button>`
          : "";
      $("eventList").innerHTML =
        shown
          .map(
            (ev) => `
        <div class="event-item ${esc(ev.severity)}">
          <div class="event-top">
            <span class="event-title-wrap"><span class="st-dot ${esc(ev.severity)}"></span><span>${esc(ev.title)}</span></span>
            <span class="event-time">${esc(ev.dateStr || ev.timeStr)}</span>
          </div>
          <div class="event-detail">${esc(ev.detail)}</div>
        </div>`
          )
          .join("") + toggleBtn;
      const tBtn = $("btnToggleEvents");
      if (tBtn) {
        tBtn.addEventListener("click", () => {
          eventsExpanded = !eventsExpanded;
          renderHistorySection();
        });
      }
    }
  }

  // ==================== 4. MAIN STATE RENDER ====================
  function renderState(state) {
    latestState = state;
    const cur = state.current;
    const pStats = state.pingStats;
    const iStats = state.internetStats;
    const diag = state.diagnosis;

    const dot = $("liveDot");
    dot.classList.remove("paused", "offline");
    if (state.pingPaused) dot.classList.add("paused");

    const ssid = cur.ssid || "Wi-Fi";
    $("statusBadge").textContent = `${ssid} · ${bandShort(cur.band)} Ch ${cur.channel} · ${state.gateway}`;
    const awdlEl = $("awdlBadge");
    if (state.awdlActive) {
      const awdlOk = cur.band === "5GHz" && cur.channel === 149;
      awdlEl.textContent = awdlOk ? "AWDL 已对齐 Ch149" : "AWDL 活跃 (CN Ch149)";
      awdlEl.className = `meta-pill ${awdlOk ? "ok" : "warn"}`;
    } else {
      awdlEl.textContent = "AWDL 空闲";
      awdlEl.className = "meta-pill muted";
    }

    $("btnPause").textContent = state.pingPaused ? "继续 Ping" : "暂停 Ping";
    $("btnScan").disabled = !!state.scanning;
    $("btnScan").textContent = state.scanning ? "扫描中..." : "扫描频谱";
    $("btnBurstAfter").disabled = !!state.burstRunning;
    $("btnBurstAfter").textContent = state.burstRunning ? "采样中..." : "30包复测";
    $("btnProbeDomains").disabled = !!state.probingDomains;
    $("btnProbeDomains").textContent = state.probingDomains ? "探测中..." : "立即全部探测";

    if (state.scannerError) {
      $("errorBanner").textContent = `CoreWLAN 读取异常：${state.scannerError}`;
      $("errorBanner").classList.remove("hidden");
    } else {
      $("errorBanner").classList.add("hidden");
    }

    // Section 0
    renderHealthAndBlame(state);
    renderWizardAndAudit(state);

    // Section 1 KPIs & Charts
    $("diagMeta").textContent = `${cur.interface || "en1"} · ${cur.phy || "802.11ax"} · 国家码 ${cur.countryCode || "CN"}`;
    $("kpiChannel").textContent = `Ch ${cur.channel || "--"} · ${cur.width || "--"}M`;
    $("kpiChannel").className = "kpi-val" + (cur.band === "2.4GHz" ? " red" : diag.ownOverlapCount > 0 ? " amber" : "");
    $("kpiChannelSub").textContent =
      cur.band === "2.4GHz"
        ? `当前连在 2.4G (${ssid})，建议切至 5G`
        : diag.ownOverlapCount > 0
        ? `${ssid} (5G) · 与 ${diag.ownOverlapCount} 个邻居重叠`
        : `${ssid} (5G) · 信道干净无邻居`;

    $("kpiRssi").textContent = `${cur.rssi || "--"} / ${cur.noise || "--"}`;
    $("kpiRssi").className = "kpi-val" + (cur.noise > -80 ? " red" : "");
    $("kpiRssiSub").textContent = `SNR ${cur.snr ?? "--"} dB · ${cur.noise > -80 ? "底噪偏高，干扰明显" : "底噪干净，覆盖健康"}`;

    const txRate = Math.round(cur.txRate || 0);
    const peakRate = Math.round(cur.peakTxRate || txRate);
    $("kpiRate").textContent = `${txRate} M`;
    $("kpiRate").className = "kpi-val" + (peakRate > 0 && peakRate < 300 ? " red" : "");
    const mcsTxt = cur.mcs != null ? `MCS ${cur.mcs}` : cur.phy || "Wi-Fi";
    $("kpiRateSub").textContent =
      peakRate > txRate + 50 ? `空闲降频 · 近期峰值 ${peakRate}M (${mcsTxt})` : `${mcsTxt} · ${cur.width || 0}MHz`;

    const hasPing = pStats.count > 0;
    $("kpiPing").textContent = hasPing ? `${pStats.min.toFixed(1)} → ${pStats.max.toFixed(1)} ms` : "采样中...";
    $("kpiPing").className = "kpi-val" + (pStats.max >= 20 || pStats.stddev >= 5 ? " red" : pStats.max > 0 ? " blue" : "");
    $("kpiPingSub").textContent = hasPing ? `均 ${pStats.avg.toFixed(2)} ms · 抖动 ${pStats.stddev.toFixed(2)} ms · 丢包 ${pStats.lossPct}%` : `正在 Ping ${state.gateway}...`;

    renderSpectrum(state);

    $("livePingTitle").textContent = `2. 局域网网关实时延迟（最近 ${state.pingWindow} 次 Ping ${state.gateway} · ${state.pingInterval}s 间隔）`;
    $("livePingSub").textContent = hasPing
      ? `${pStats.lossPct}% 丢包 · 区间 ${pStats.min.toFixed(2)}–${pStats.max.toFixed(2)} ms，均值 ${pStats.avg.toFixed(2)} ms，抖动 ${pStats.stddev.toFixed(2)} ms`
      : "正在采集首批数据包...";
    $("inetChip").textContent = iStats.count > 0 ? `公网 223.5.5.5：均 ${iStats.avg.toFixed(1)} ms` : "公网 223.5.5.5：采样中...";
    $("livePingChart").innerHTML = buildPingSvg({
      beforeVals: (state.pings || []).map((p) => p.rtt),
      mode: "single",
      intervalSec: state.pingInterval,
      windowSize: state.pingWindow,
    });
    $("diagFootnote").textContent = `实时诊断结论：${diag.summary}`;

    // Section 2 Compare
    renderComparison(state);

    // Section 3 Domains (live summary if selectedHours === 24)
    if (selectedHours === 24 && state.domainsSummary) {
      renderDomainsSection(state.domainsSummary);
    } else if (domainsHoursData) {
      renderDomainsSection(domainsHoursData);
    }
  }

  function renderComparison(state) {
    const base = state.snapshots?.baseline;
    const lockedAfter = state.snapshots?.after;
    const cur = state.current;
    const liveStats = state.pingStats;
    const useLocked = !!lockedAfter;
    $("btnLiveAfter").classList.toggle("hidden", !useLocked);

    const afterObj = useLocked
      ? lockedAfter
      : {
          label: `实时（${cur.ssid || "Wi-Fi"} ${bandShort(cur.band)} Ch ${cur.channel} · ${cur.width}M）`,
          wifi: {
            ssid: cur.ssid || "Wi-Fi",
            band: cur.band,
            channel: cur.channel,
            width: cur.width,
            rssi: cur.rssi,
            noise: cur.noise,
            snr: cur.snr,
            txRate: Math.round(cur.peakTxRate || cur.txRate || 0),
            mcs: cur.mcs,
          },
          pings: (state.pings || []).map((p) => p.rtt),
          stats: liveStats,
          internetAvg: state.internetStats?.avg || 0,
        };

    if (!base) {
      $("cmpTitle").textContent = "Wi-Fi 优化前后实测对比（尚未保存优化前基准）";
      $("cmpChartSub").textContent = "请先点击顶部「存为基准」保存当前网络数据，优化路由器或切换频段后再回来实时对比。";
      $("cmpPingChart").innerHTML = `<div class="muted-empty" style="padding:36px 0;">点击右上角「存为基准」后，此处将自动叠加优化前 vs 实时延迟曲线。</div>`;
      $("cmpLegend").innerHTML = "";
      $("cmpTableBody").innerHTML = `<tr><td colspan="4" class="muted-empty">尚无基准快照，点击顶部「存为基准」即可开始记录前后对比。</td></tr>`;
      return;
    }

    const bWifi = base.wifi || {}, aWifi = afterObj.wifi || {};
    const bSt = base.stats || {}, aSt = afterObj.stats || {};
    const dAvg = fmtPctDrop(bSt.avg, aSt.avg), dMax = fmtPctDrop(bSt.max, aSt.max), dStd = fmtPctDrop(bSt.stddev, aSt.stddev);

    $("cmpTitle").textContent = `Wi-Fi 优化前后实测对比（${bWifi.ssid || "原"} ${bandShort(bWifi.band)} → ${aWifi.ssid || "现"} ${bandShort(aWifi.band)}）`;
    $("cmpMeta").textContent = `${state.gateway} · ${state.pingWindow} 包 ${state.pingInterval}s 采样 · ${useLocked ? "已锁定快照" : "实时流对比"}`;
    $("cmpGwPill").textContent = state.gateway;

    $("cmpAvg").textContent = `${(aSt.avg || 0).toFixed(2)} ms`;
    $("cmpAvg").className = `kpi-val ${dAvg.good ? "blue" : "red"}`;
    $("cmpAvgSub").textContent = `原 ${(bSt.avg || 0).toFixed(2)} ms (${dAvg.text})`;

    $("cmpMax").textContent = `${(aSt.max || 0).toFixed(2)} ms`;
    $("cmpMax").className = `kpi-val ${dMax.good ? "blue" : "red"}`;
    $("cmpMaxSub").textContent = `原 ${(bSt.max || 0).toFixed(2)} ms (${dMax.text})`;

    $("cmpStd").textContent = `${(aSt.stddev || 0).toFixed(2)} ms`;
    $("cmpStd").className = `kpi-val ${dStd.good ? "blue" : "red"}`;
    $("cmpStdSub").textContent = `原 ${(bSt.stddev || 0).toFixed(2)} ms (${dStd.text})`;

    $("cmpRateNoise").textContent = `${aWifi.txRate || 0}M / ${aWifi.noise || "--"}`;
    $("cmpRateNoise").className = `kpi-val ${(aWifi.txRate || 0) >= (bWifi.txRate || 0) ? "blue" : "red"}`;
    $("cmpRateNoiseSub").textContent = `原 ${bWifi.txRate || 0}M / 底噪 ${bWifi.noise || "--"} dBm`;

    $("cmpChartTitle").textContent = `局域网网关延迟曲线对比（${state.pingWindow} 次连续 Ping ${state.gateway}）`;
    $("cmpChartSub").textContent = aSt.max < bSt.max * 0.5
      ? `原峰值 ${(bSt.max || 0).toFixed(1)} ms 的延迟毛刺已大幅消除，当前稳定在 ${(aSt.min || 0).toFixed(2)}–${(aSt.max || 0).toFixed(2)} ms`
      : `优化前均 ${(bSt.avg || 0).toFixed(2)} ms vs 当前均 ${(aSt.avg || 0).toFixed(2)} ms（实时叠加更新）`;

    $("cmpPingChart").innerHTML = buildPingSvg({
      beforeVals: base.pings || [],
      afterVals: afterObj.pings || [],
      mode: "compare",
      intervalSec: state.pingInterval,
      windowSize: state.pingWindow,
    });

    $("cmpLegend").innerHTML = `
      <span class="legend-item"><span class="swatch-line" style="background:#f87171;"></span>${esc(base.label)} · avg ${(bSt.avg || 0).toFixed(2)} ms / max ${(bSt.max || 0).toFixed(2)} ms / stddev ${(bSt.stddev || 0).toFixed(2)} ms</span>
      <span class="legend-item"><span class="swatch-line" style="background:#4da3ff;"></span>${esc(afterObj.label)} · avg ${(aSt.avg || 0).toFixed(2)} ms / max ${(aSt.max || 0).toFixed(2)} ms / stddev ${(aSt.stddev || 0).toFixed(2)} ms</span>
    `;

    $("thBefore").textContent = base.label || "优化前";
    $("thAfter").textContent = afterObj.label || "优化后";

    const rateRatio = bWifi.txRate > 0 ? (aWifi.txRate / bWifi.txRate).toFixed(1) : "--";
    const noiseDelta = (bWifi.noise || 0) - (aWifi.noise || 0);
    const snrDelta = (aWifi.snr || 0) - (bWifi.snr || 0);
    const rows = [
      { name: "平均延迟 (avg)", b: `${(bSt.avg || 0).toFixed(2)} ms`, a: `${(aSt.avg || 0).toFixed(2)} ms`, good: dAvg.good, delta: `<span class="${dAvg.good ? "delta-hl" : "delta-bad"}">${dAvg.text}</span>` },
      { name: "峰值延迟 (max)", b: `${(bSt.max || 0).toFixed(2)} ms`, a: `${(aSt.max || 0).toFixed(2)} ms`, good: dMax.good, delta: `<span class="${dMax.good ? "delta-hl" : "delta-bad"}">${dMax.text}</span>` },
      { name: "抖动 (stddev)", b: `${(bSt.stddev || 0).toFixed(2)} ms`, a: `${(aSt.stddev || 0).toFixed(2)} ms`, good: dStd.good, delta: `<span class="${dStd.good ? "delta-hl" : "delta-bad"}">${dStd.text}</span>` },
      { name: "物理协商速率", b: `${bWifi.txRate || 0} Mbps`, a: `${aWifi.txRate || 0} Mbps`, good: (aWifi.txRate || 0) >= (bWifi.txRate || 0), delta: `<span class="${(aWifi.txRate || 0) >= (bWifi.txRate || 0) ? "delta-hl" : "delta-bad"}">${rateRatio}×</span>` },
      { name: "底噪 / 信噪比", b: `${bWifi.noise || "--"} dBm / SNR ${bWifi.snr ?? "--"} dB`, a: `${aWifi.noise || "--"} dBm / SNR ${aWifi.snr ?? "--"} dB`, good: noiseDelta >= 0, delta: `底噪 ${noiseDelta >= 0 ? "降" : "升"} ${Math.abs(noiseDelta)} dB，SNR ${snrDelta >= 0 ? "涨" : "降"} ${Math.abs(snrDelta)} dB` },
    ];
    $("cmpTableBody").innerHTML = rows
      .map((r) => `<tr><td>${esc(r.name)}</td><td><span class="val-badge">${esc(r.b)}</span></td><td><span class="val-badge ${r.good ? "good" : "warn"}">${esc(r.a)}</span></td><td>${r.delta}</td></tr>`)
      .join("");
  }

  // ==================== 5. FETCH 24H HISTORY & EVENTS ====================
  async function refresh24hData() {
    try {
      const [hRes, dRes] = await Promise.all([
        fetch(`/api/history?hours=${selectedHours}`).then((r) => r.json()),
        fetch(`/api/domains?hours=${selectedHours}`).then((r) => r.json()),
      ]);
      historyData = hRes;
      domainsHoursData = dRes.domains || [];
      renderHistorySection(historyData);
      renderDomainsSection(domainsHoursData);
    } catch (e) {
      console.error(e);
    }
  }

  // ==================== 6. CONTROLS & SSE ====================
  document.querySelectorAll(".subbar .view-tabs .tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".subbar .view-tabs .tab-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const v = btn.dataset.view;
      $("sectionHealth").classList.toggle("hidden", v !== "all" && v !== "health");
      $("sectionDiag").classList.toggle("hidden", v !== "all" && v !== "diag");
      $("sectionCompare").classList.toggle("hidden", v !== "all" && v !== "compare");
      $("sectionWatch24").classList.toggle("hidden", v !== "all" && v !== "watch24");
      document.querySelectorAll(".section-divider").forEach((d) => d.classList.toggle("hidden", v !== "all"));
    });
  });

  $("hoursTabs").querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("hoursTabs").querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      selectedHours = Number(btn.dataset.hours || 24);
      refresh24hData();
    });
  });

  $("btnScan").addEventListener("click", async () => {
    await postJson("/api/scan");
    showToast("已触发 CoreWLAN 周边频谱扫描...");
  });
  $("btnPause").addEventListener("click", async () => {
    const r = await postJson("/api/ping/pause");
    showToast(r.paused ? "已暂停实时 Ping 采集" : "已恢复实时 Ping 采集");
  });
  $("btnSaveBaseline").addEventListener("click", async () => {
    const r = await postJson("/api/snapshot", { slot: "baseline" });
    if (r.ok) showToast(`已保存优化前基准：${r.snapshot.label}`);
  });
  const doBurst = async () => {
    showToast("正在进行 30 包（6 秒）纯净同口径复测...");
    $("btnBurstAfter").disabled = true;
    const r = await postJson("/api/burst", { slot: "after" });
    if (r.ok) showToast("30 包复测完成，已更新优化后对比！");
    else showToast(`复测失败：${r.error || "未知错误"}`);
  };
  $("btnBurstAfter").addEventListener("click", doBurst);
  $("btnWizardVerify").addEventListener("click", doBurst);
  $("btnLockAfter").addEventListener("click", async () => {
    const r = await postJson("/api/snapshot", { slot: "after" });
    if (r.ok) showToast("已锁定当前状态为「优化后快照」");
  });
  $("btnLiveAfter").addEventListener("click", async () => {
    await postJson("/api/snapshot/clear-after");
    showToast("已切换回与实时流动态对比");
  });
  $("btnReAudit").addEventListener("click", async () => {
    await postJson("/api/audit");
    showToast("正在重新体检本机 Wi-Fi 顺序、DNS 与代理...");
  });
  $("btnProbeDomains").addEventListener("click", async () => {
    await postJson("/api/domains/probe");
    showToast("正在探测全部 24h 监控域名...");
    setTimeout(refresh24hData, 3500);
  });

  $("addDomainForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = $("inDomName").value.trim();
    const url = $("inDomUrl").value.trim();
    const mode = $("inDomMode").value;
    if (!url) return;
    const res = await postJson("/api/domains", { name, url, mode });
    if (res.ok) {
      $("inDomName").value = "";
      $("inDomUrl").value = "";
      selectedDomainId = res.domain.id;
      showToast(`已添加监控：${res.domain.name}，正在首次探测...`);
      setTimeout(refresh24hData, 2000);
    } else {
      showToast(`添加失败：${res.error || "无效输入"}`);
    }
  });

  function connectStream() {
    const es = new EventSource("/api/stream");
    es.onmessage = (ev) => {
      try {
        renderState(JSON.parse(ev.data));
      } catch (e) {
        console.error(e);
      }
    };
    es.onerror = () => {
      $("liveDot").classList.add("offline");
      $("statusBadge").textContent = "连接断开，正在重连...";
      es.close();
      setTimeout(connectStream, 1500);
    };
  }

  const params = new URLSearchParams(window.location.search);
  const onceMode = params.get("once") === "1";
  const initView = params.get("view");
  if (initView) {
    const tBtn = document.querySelector(`.subbar .view-tabs .tab-btn[data-view="${initView}"]`);
    if (tBtn) tBtn.click();
  }
  fetch("/api/state").then((r) => r.json()).then(renderState).catch(() => {});
  refresh24hData();
  if (!onceMode) {
    connectStream();
    setInterval(refresh24hData, 15000);
  }
})();
