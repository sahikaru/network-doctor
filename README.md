# Network Doctor

> 一款专为 **macOS & Windows** 打造的本地实时家庭 Wi-Fi 深度诊断、路由器调优向导与 **24 小时关键域名监控**工具（提供 **Rust 原生桌面客户端** 与 **零依赖 Web 面板** 双形态）。
> 100% 本地运行 · 隐私零上传。

![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows-black?logo=apple)
![Desktop](https://img.shields.io/badge/Desktop-Rust%20%2B%20GPUI%20Kit-DEA584?logo=rust&logoColor=white)
![Python](https://img.shields.io/badge/Web%20Edition-Python%203.9%2B%20(Stdlib%20Only)-3776AB?logo=python&logoColor=white)
![Swift](https://img.shields.io/badge/Scanner-CoreWLAN%20%7C%20netsh%20WLAN-F05138?logo=swift&logoColor=white)
![Storage](https://img.shields.io/badge/History-SQLite%20WAL%2024h-003B57?logo=sqlite&logoColor=white)

## 桌面客户端一键下载（Rust 原生客户端）

无需安装 Python 或任何运行环境，下载即可运行，原生支持系统托盘、GPU 矢量频谱图、Wi-Fi 诊断与 24h 域名监控（每次提交自动构建更新）：

[![Download macOS Apple Silicon](https://img.shields.io/badge/Download-macOS%20Apple%20Silicon%20(M1--M4)%20.dmg-000000?style=for-the-badge&logo=apple&logoColor=white)](https://github.com/sahikaru/network-doctor/releases/download/nightly/Network-Doctor-nightly-macos-arm64.dmg)
[![Download macOS Intel](https://img.shields.io/badge/Download-macOS%20Intel%20(x86__64)%20.dmg-333333?style=for-the-badge&logo=apple&logoColor=white)](https://github.com/sahikaru/network-doctor/releases/download/nightly/Network-Doctor-nightly-macos-x86_64.dmg)
[![Download Windows x64](https://img.shields.io/badge/Download-Windows%20x64%20.zip-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/sahikaru/network-doctor/releases/download/nightly/Network-Doctor-nightly-windows-x86_64.zip)
[![All Releases](https://img.shields.io/badge/Releases-全部版本与更新日志-2EA44F?style=for-the-badge&logo=github&logoColor=white)](https://github.com/sahikaru/network-doctor/releases)

| 平台 | 直链下载（最新自动构建） | 说明 |
| :--- | :--- | :--- |
| **macOS Apple Silicon (M1–M4)** | [Network-Doctor-nightly-macos-arm64.dmg](https://github.com/sahikaru/network-doctor/releases/download/nightly/Network-Doctor-nightly-macos-arm64.dmg)（[`.zip`](https://github.com/sahikaru/network-doctor/releases/download/nightly/Network-Doctor-nightly-macos-arm64.zip)） | 原生 CoreWLAN 扫描 · 约 4 MB |
| **macOS Intel (x86_64)** | [Network-Doctor-nightly-macos-x86_64.dmg](https://github.com/sahikaru/network-doctor/releases/download/nightly/Network-Doctor-nightly-macos-x86_64.dmg)（[`.zip`](https://github.com/sahikaru/network-doctor/releases/download/nightly/Network-Doctor-nightly-macos-x86_64.zip)） | 原生 CoreWLAN 扫描 |
| **Windows x64** | [Network-Doctor-nightly-windows-x86_64.zip](https://github.com/sahikaru/network-doctor/releases/download/nightly/Network-Doctor-nightly-windows-x86_64.zip) | 原生 `netsh wlan` 频谱 · 绿色解压即用 |
| **校验文件 / 正式版** | [SHA256SUMS.txt](https://github.com/sahikaru/network-doctor/releases/download/nightly/SHA256SUMS.txt) · [全部 Releases](https://github.com/sahikaru/network-doctor/releases) | 含完整 Release Notes |

> **macOS 首次打开提示**：安装包当前使用 ad-hoc 签名，若拖入「应用程序」后首次打开提示“已损坏”或“无法验证开发者”，在终端执行一行即可正常打开：
> ```bash
> xattr -cr "/Applications/Network Doctor.app"
> ```
> 桌面端源码与本地构建说明见 [`desktop/README.md`](desktop/README.md)。

---

## 界面预览

### 1. 一键健康总分 · 三段式「卡顿定责」 · 路由器 3 步向导 & Mac 本机体检
![主诊断面板总览](docs/screenshots/01-dashboard-overview.png)

### 2. 24 小时关键域名持续监测 & SQLite 延迟趋势日志
![24h 关键域名与延迟趋势](docs/screenshots/02-watch24-monitor.png)

### 3. 实时 5GHz 频谱占用（36–64 拥堵 vs 149–165 黄金空位）& 30 包网关延迟流
![实时 5GHz 频谱与网关延迟](docs/screenshots/03-wifi-spectrum.png)

### 4. Claude Code 专项网络与防风控诊断（`/claude`）
![Claude Code 诊断页](docs/screenshots/04-claude-diag.png)

### 5. Gemini / Google Antigravity 地区防送中与接口防泄露诊断（`/gemini`）
![Gemini / Antigravity 诊断页](docs/screenshots/05-gemini-diag.png)

---

## 为什么做 Network Doctor？

市面上现有的网络工具往往陷入「两极割裂」：
- **专业工具**（如 WiFi Explorer、PingPlotter、Cellular-Z）：看频谱的不测延迟，测延迟的看不见频谱，而且满屏 `-73 dBm`、`SNR`、`MCS`、`DFS`、`Hop Loss`，普通用户看完依然不知道**“到底是谁的锅？路由器应该改成几信道？改完有没有变好？”**
- **小白工具**（如 WiFiman、Orb）：界面好看、上手简单，但缺少无线信道冲突分析、不识别 **Apple AWDL（隔空投送）149 信道跳频冲突**，也缺少优化前后同口径复测验收。

**Network Doctor 把完整的「体检 → 定责 → 改配 → 复测验收 → 24 小时守护」闭环装进了一个开箱即用的本地网页里。**

---

## 核心功能全景

### 1. 一键健康总分 (0–100) + 大白话体检报告
- 综合 **无线信号与信道**、**内网延迟与稳定**、**宽带与海外/AI 服务** 三个维度，实时计算 `0–100` 综合健康分。
- 自动把晦涩的无线参数翻译成人话病历卡片，例如：
  - *“连在了慢速 2.4G Wi-Fi 上，切到 5G 预计提速 8–10 倍”*
  - *“你家 5G 和 3 家邻居挤在同一条车道，建议改到空旷的 149 信道”*
  - *“苹果隔空投送（AWDL）在中国区固定走 149 信道，当前信道存在周期性跳频风险”*

### 2. 三段式「卡顿定责」链路图
- 横向实时监测三段关键跳数，红 / 黄 / 绿状态灯一目了然：
  ```
  本机 Mac ──(室内 Wi-Fi 延迟与抖动)──▶ 家庭路由器 ──(国内宽带增量)──▶ 223.5.5.5 ──(跨境/代理延迟)──▶ 海外 / AI 服务
  ```
- 自动给出一句话定责结论，1 秒分辨当前卡顿究竟是 **家里 Wi-Fi 锅**、**运营商宽带锅**，还是 **代理节点 / 目标服务锅**。

### 3. 24 小时关键域名持续监测 & SQLite 延迟趋势日志
- **关键域名 24h 持续监控**：默认每 30 秒并发探测 **Google**、**OpenAI API**、**Claude Code (Anthropic)**、**Polymarket (Gamma & CLOB)**、**GitHub**，自动跟随 macOS 当前代理或按单域名指定直连。
  - 每张卡片展示：**实时延迟**、**24h 可用率 (%)**、**Uptime 状态条**、**均值 / 峰值** 以及 **实际命中的 CDN 机房码**（自动解析 `cf-ray` / `x-amz-cf-pop`，如 `CF-HKG`、`CF-LAX`、`AWS-SFO`）。
  - 点击任意卡片可查看其 `近 1h / 近 6h / 近 24h` 响应延迟折线图；页面下方支持**随时添加/删除任意自定义网站**（直接输入域名如 `example.com` 即可）。
- **24h 延迟趋势与异常事件日志**：基于 SQLite WAL（`data/history.db`）每 30 秒持久化归档网关均值/峰值、公网延迟与健康分，并自动抓拍以下异常事件：
  - 网关延迟毛刺（`≥ 25 ms`）与局域网丢包
  - Wi-Fi 频段 / 信道切换
  - 监控域名不可达或超高延迟（`≥ 1800 ms`）

### 4. 实时 5GHz 信道频谱占用图 & 30 包网关延迟曲线
- **动态 5GHz 频谱梯形图**：原生调用 macOS `CoreWLAN` 扫描周边所有 AP，清晰对比 **36–64（低频 / 含 DFS 雷达信道）** 与 **149–165（高频非 DFS 信道）** 的占用与重叠情况，悬停可查看每个 AP 的 SSID、信道、频宽与信号强度，并自动用虚线标出推荐切换目标（优先推荐空旷且对齐 Apple AWDL 的 **Ch 149 · 80 MHz**）。
- **纯净 30 包实时网关 Ping 流（0.2s 间隔）**：RF 扫描瞬间自动隔离 Ping 写入，防止扫描自激毛刺污染延迟指标。

### 5. 路由器品牌自动识别 + 3 步修改向导 & 前后实测对比
- 通过 ARP 表网关 MAC OUI 自动识别常见品牌（华为 / 华为 FTTR、小米 / Redmi、TP-Link、华硕 ASUS、中兴 ZTE、Ubiquiti 等），同时发现局域网内的 Mesh / FTTR 从节点。
- 给出针对该品牌的 **后台入口 + 3 步修改向导**，并提供：
  - **「存为基准」**：优化前保存当前无线参数与 30 包 Ping 曲线；
  - **「30 包复测」**：改完路由器后一键发起 6 秒纯净同口径采样，将**优化前（红线）vs 优化后（蓝线）**叠加在同一张图表和对比明细表里，直观验收延迟、峰值、抖动、协商速率与底噪的改善幅度。

### 6. Claude Code 专项网络与防风控诊断页（`/claude`）
- **出口 IP 纯净度与风险体检**（对标 `ip.net.coffee/claude`）：自动核验当前出口 IP 归属、住宅/机房/商业广播特征、ISP/ASN、Cloudflare 出口一致性与本机 IPv6 泄露风险。
- **全量 10 大域名矩阵探测**：一次性并发探测 `api.anthropic.com`、`claude.ai`、`platform.claude.com`、`claude.com`、`console.anthropic.com`、`downloads.claude.ai`、`storage.googleapis.com`、`statsig.anthropic.com`、`o1158394.ingest.us.sentry.io`、`http-intake.logs.us5.datadoghq.com`，核对连通性、Cloudflare 403 盾与 CDN 机房一致性。
- **手动 / 自动修复 + 一键复制给 AI 的 TODO**：每条问题均附带手动步骤、安全项一键自动修复（如带自动备份写入 `~/.zshrc` 环境变量）以及可直接复制发给 AI 执行的 TODO Prompt。

### 7. Gemini / Google Antigravity 地区与防泄露专项诊断页（`/gemini`）
- **Google 内部 GeoIP（防“送中”）交叉检测**：比对外部 IP 库归属与 Google 内部真实 `GL` 判定，以及 `gemini.google.com` / `aistudio.google.com` 地区资格，专查「国外 IP 仍报 Location Not Supported」。
- **Clash Google 接口直连泄露审计**：自动抓拍通用规则把 `mtalk.google.com`、`dl.google.com`、`safebrowsing-cache.google.com`、`googleapis.cn`、`play.googleapis.com` 漏进直连，同时核查 Antigravity 必备的 TUN 接管、IPv6 泄露与 UDP 443 (QUIC) 屏蔽。
- **全量 12 域名矩阵 + 手动/自动修复 + AI TODO**：覆盖 `antigravity.google`、`antigravity-unleash.goog`、`cloudcode-pa.googleapis.com`、`daily-cloudcode-pa.googleapis.com`、`generativelanguage.googleapis.com`、`oauth2.googleapis.com` 等 12 个端点，每项均支持一键复制给 AI 执行的 TODO 清单。

### 8. Mac 本机网络一键体检 & 内置竞品调研页
- **Mac 本机体检**：自动检查 Wi-Fi 首选网络排序（排查 2.4G 排在 5G 前面导致休眠/重启掉回 2.4G）、UDP DNS 响应速度对比（阿里 `223.5.5.5` / 腾讯 `119.29.29.29` / `114` / Cloudflare `1.1.1.1`，支持一键修改或复制命令）、系统代理与 TUN 分流状态。
- **内置竞品调研页**（`/research`）：对比拆解 WiFi Explorer、NetSpot、Ubiquiti WiFiman、Orb、PingPlotter、LanFi、macOS 无线诊断与 Cellular-Z 的界面与小白可用度。

---

## 环境要求

| 项目 | 要求 |
| :--- | :--- |
| 操作系统 | **macOS**（Apple Silicon M 系列 / Intel 均可） |
| Python | **Python 3.9+**（macOS 自带，无需 `pip install` 任何第三方包） |
| 编译器 | **Xcode Command Line Tools**（用于首次自动编译 `scanner/wifi_scanner.swift`） |

> 如未安装 Xcode Command Line Tools，先执行 `xcode-select --install` 即可。

---

## 快速开始

```bash
git clone https://github.com/sahikaru/network-doctor.git
cd network-doctor
./start.sh
```

启动成功后，打开浏览器访问：

- **主诊断面板**：`http://127.0.0.1:8799`
- **Claude Code 专项诊断页**：`http://127.0.0.1:8799/claude`
- **Gemini / Antigravity 专项诊断页**：`http://127.0.0.1:8799/gemini`
- **竞品调研页**：`http://127.0.0.1:8799/research`
- **直达 24h 域名视图**：`http://127.0.0.1:8799/?view=watch24`

自定义端口或绑定地址：

```bash
PORT=9000 ./start.sh
```

---

## 小白 3 分钟优化家庭 Wi-Fi 指南

1. **启动并查看总分**：运行 `./start.sh` 打开网页，先看顶部的**健康总分**和**三段式定责图**，确认问题在室内 Wi-Fi 还是外网/代理。
2. **保存优化前基准**：点右上角「**存为基准**」，留存当前优化前的 30 包延迟和无线参数。
3. **照着 3 步向导改路由器**：
   - 如果连在 2.4G 上，先切到家里的 5G Wi-Fi，并在 macOS「系统设置 → Wi-Fi → 已知网络」里关闭 2.4G 的「自动加入」。
   - 如果 5G 频谱图显示 36–64 信道邻居扎堆，按「**路由器 3 步修改向导**」进后台把 5G 改为推荐信道（国内苹果设备最推荐 **信道 149 + 频宽 80 MHz**，避开 DFS 雷达并完美对齐隔空投送 AWDL）。
4. **一键复测验收**：改完等 10 秒重连，点「**30 包复测**」，直接看「优化前后对比」里的平均延迟、峰值毛刺与抖动降幅。

---

## 系统架构与目录结构

```mermaid
flowchart LR
    subgraph macOS["macOS 本地采集层"]
        CW["scanner/wifi_scanner.swift\n(CoreWLAN 1s瞬时 + 按需频谱)"]
        PING["ICMP Ping 流\n(网关 0.2s + 223.5.5.5 1s)"]
        AUDIT["ARP OUI / DNS UDP / scutil\n(路由器识别与本机体检)"]
        DOM["并发 HTTPS 域名探测\n(30s / 代理感知 / CDN PoP)"]
    end

    subgraph Backend["server.py (零依赖 Python 3)"]
        API["REST API + SSE (300ms 推送)"]
        DIAG["diagnostics.py\n(健康分 / 定责 / 向导)"]
        DB["storage.py\n(SQLite WAL 24h + JSON)"]
    end

    subgraph Web["web/ 深色单页前端"]
        UI["index.html / app.js / styles.css\n(纯原生 SVG 动态图表)"]
        RES["research.html\n(竞品调研与规划)"]
    end

    CW --> API
    PING --> API
    AUDIT --> DIAG
    DOM --> DB
    DIAG --> API
    DB --> API
    API --> UI
```

```text
network-doctor/
├── .github/workflows/       # GitHub Actions CI (fmt/clippy/test) 与自动编译发版 Release 工作流
├── desktop/                 # 纯 Rust + GPUI Kit 跨平台桌面客户端源码 (macOS & Windows)
│   ├── packaging/macos/     # Info.plist 模板与纯 Python Retina AppIcon.icns 生成器
│   └── src/                 # CoreWLAN / netsh WLAN 采集、诊断引擎、托盘与 GPU 矢量图表
├── scripts/
│   └── package-macos.sh     # macOS .app / .dmg / .zip 自动化打包脚本
├── start.sh                 # Web 版一键编译原生扫描器并启动本地服务
├── server.py                # 零依赖多线程 HTTP / SSE 实时采集服务
├── diagnostics.py           # 路由器 OUI 识别、DNS 测速、本机体检、健康分与域名探测
├── claude_diag.py           # Claude Code 10 域名探测、IP 纯净度、Clash 规则审计与 AI TODO 生成
├── gemini_diag.py           # Gemini / Antigravity 12 域名探测、Google 内部 GeoIP 与防直连泄露审计
├── storage.py               # SQLite 24h 历史/事件/域名持久化存储
├── scanner/
│   └── wifi_scanner.swift   # macOS 原生 CoreWLAN 扫描器源码
├── web/
│   ├── index.html           # 实时诊断与 24h 监控主界面
│   ├── styles.css           # 深色模式样式
│   ├── app.js               # 动态 SVG 频谱图、Ping 曲线、24h 趋势与交互逻辑
│   ├── claude.html          # Claude Code 专项网络与防风控诊断页 (/claude)
│   ├── gemini.html          # Gemini / Antigravity 专项诊断页 (/gemini)
│   └── research.html        # 同类 Wi-Fi 诊断工具深度调研报告 (/research)
├── docs/
│   └── screenshots/         # README 脱敏演示截图
└── data/                    # 运行时自动生成（已在 .gitignore 中忽略）
    ├── history.db           # 24h SQLite 归档与毛刺事件日志
    ├── domains.json         # 自定义 24h 监控域名列表
    └── snapshots.json       # 优化前/优化后对比快照
```

---

## API 接口参考

| 方法与路径 | 说明 |
| :--- | :--- |
| `GET /api/state` | 获取完整实时状态（无线参数、频谱、Ping、健康分、定责、路由器向导、本机体检、域名概况） |
| `GET /api/stream` | Server-Sent Events (SSE) 实时推送流（每 300ms） |
| `GET /api/history?hours=24` | 获取指定时间窗口（1~48h）的延迟归档序列与异常事件日志 |
| `GET /api/domains?hours=24` | 获取全部监控域名的可用率、Uptime 状态条、CDN 机房码与延迟序列 |
| `POST /api/domains` | 新增自定义监控域名 `{"name": "...", "url": "...", "mode": "auto\|direct"}` |
| `POST /api/domains/delete` | 删除指定监控域名 `{"id": "..."}` |
| `POST /api/domains/probe` | 立即触发全量或单个域名探测 |
| `GET /api/claude/diag` | 执行 Claude Code 全量 10 域名、IP 纯净度与 Clash 规则诊断（支持 `?force=1`） |
| `POST /api/claude/fix-env` | 安全写入/撤销 `~/.zshrc` 中的 Claude Code 网络优化环境变量（带自动备份） |
| `GET /api/gemini/diag` | 执行 Gemini / Antigravity 全量 12 域名、Google 内部 GeoIP 与防直连泄露诊断 |
| `POST /api/gemini/fix-env` | 安全写入/撤销 `~/.zshrc` 中的 Gemini / Antigravity 代理与 IPv4 优先配置 |
| `POST /api/scan` | 手动触发一次周边 2.4G/5G 频谱扫描 |
| `POST /api/audit` | 重新执行路由器 OUI 识别与 Mac 本机体检 |
| `POST /api/snapshot` | 保存当前状态为 `baseline`（优化前）或 `after`（优化后）快照 |
| `POST /api/burst` | 执行一次 30 包 × 0.2s 纯净网关复测并写入对比快照 |
| `POST /api/ping/pause` | 暂停 / 恢复实时 Ping 采集 |

---

## 常见问题（FAQ）

<details>
<summary><strong>1. 为什么全量频谱扫描通过 <code>swift</code> 运行，而每秒轮询用编译后的二进制？</strong></summary>

在 macOS 14+ 的隐私机制下，未签名的本地编译二进制调用 `CoreWLAN` 扫描周边网络时 SSID 可能被隐去（显示为 `<hidden>`），而通过系统自带的 Apple 签名 `swift` 运行偶发扫描可完整保留周边 SSID；每秒读取当前网卡的 RSSI / 底噪 / 速率则走编译后的原生二进制 `scanner/wifi_scanner`，耗时仅 ~25 ms，几乎不占 CPU 且不干扰网络。
</details>

<details>
<summary><strong>2. 开启了 Clash / Surge 等代理软件（含 TUN 模式）时域名监控怎么工作？</strong></summary>

监控域名选择「跟随系统代理」时，会自动读取 macOS `scutil --proxy` 配置走代理探测（并解析目标返回的 `CF-RAY` / `AWS PoP` 机房码，方便验证分流规则是否命中预期地区）。注意：若代理软件开启了全局 **TUN 模式**，即使在面板里选「强制直连」，系统流量仍会按代理软件自身的分流规则路由。
</details>

<details>
<summary><strong>3. 修改系统 DNS 提示权限不足怎么办？</strong></summary>

部分 macOS 版本要求管理员权限才能执行 `networksetup -setdnsservers`。此时可点击卡片上的「复制终端命令」，在终端粘贴并输入开机密码即可安全应用。
</details>

<details>
<summary><strong>4. 数据会上传到云端吗？</strong></summary>

**不会。** 服务默认仅监听 `127.0.0.1`，所有扫描结果、历史数据库和快照都只保存在你电脑的 `data/` 目录下（且已配置 `.gitignore`，不会误提交）。
</details>

---

## 开源协议

MIT License
