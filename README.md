# Network Doctor

一款专为 **macOS** 打造的本地实时家庭 Wi-Fi 深度诊断、路由器调优向导与 **24 小时关键域名监控** Web 面板。

**零第三方依赖**（纯 Python 3 标准库 + macOS 原生 Swift CoreWLAN + SQLite），所有检测与数据 100% 运行并保存在你本地电脑。

---

## 核心功能

- **一键健康总分 (0–100) + 大白话体检报告**
  - 综合「无线信号与信道」「内网延迟与稳定」「宽带与海外/AI 服务」实时评分，直接用人话指出问题根因（如误连 2.4G、5G 同频拥堵、Apple AWDL 149 信道跳频风险）。
- **三段式「卡顿定责」链路图**
  - 横向实时监测 **本机 Mac → 家庭路由器 → 国内宽带 (`223.5.5.5`) → 海外 / AI 服务**，1 秒区分卡顿究竟是室内 Wi-Fi、宽带运营商还是代理节点的锅。
- **24 小时关键域名持续监测 & 延迟趋势日志（SQLite 持久化）**
  - 默认每 30 秒自动探测 **Google / OpenAI API / Claude Code / Polymarket / GitHub**，展示 24h 可用率、Uptime 状态条、CDN 命中机房码（如 `CF-HKG` / `CF-LAX` / `AWS-SFO`）与延迟趋势曲线；支持网页端一键添加/删除任意自定义域名。
  - 自动记录 24h 内网/公网延迟趋势，以及 ≥25 ms 延迟毛刺、丢包、信道切换与域名超时事件日志。
- **实时 5GHz 信道频谱占用图 & 30 包网关 Ping 曲线**
  - 原生调用 macOS `CoreWLAN` 绘制 36–64（低频/DFS）与 149–165（高频）信道占用梯形图，自动推荐最干净且对齐 Apple AWDL 的 80 MHz 目标信道。
- **路由器品牌自动识别 + 3 步修改向导 & 优化前后实测对比**
  - 自动识别华为 / 小米 / TP-Link / 华硕 / 中兴等网关品牌，给出对应 3 步改配指引，并支持一键「存为基准」与「30 包复测」，实时叠加对比优化前后的延迟曲线与指标变化。
- **Mac 本机网络体检**
  - 自动检查 Wi-Fi 首选网络排序（防重启掉回 2.4G）、UDP DNS 响应速度对比，以及系统代理 / TUN 分流状态。
- **内置竞品调研页**
  - 访问 `/research` 可查看主流 Wi-Fi 诊断工具（WiFi Explorer / NetSpot / WiFiman / Orb / PingPlotter / LanFi / Cellular-Z）的界面对比与分析。

---

## 环境要求

- **macOS**（Apple Silicon / Intel 均可）
- **Python 3.9+**（macOS 自带）
- **Xcode Command Line Tools**（用于首次自动编译 `scanner/wifi_scanner.swift`；如未安装可运行 `xcode-select --install`）

---

## 快速启动

```bash
git clone https://github.com/sahikaru/network-doctor.git
cd network-doctor
./start.sh
```

启动后在浏览器打开：

- 主面板：**http://127.0.0.1:8799**
- 竞品调研页：**http://127.0.0.1:8799/research**

自定义端口：

```bash
PORT=9000 ./start.sh
```

---

## 隐私与安全说明

- 服务默认仅监听本机回环地址 `127.0.0.1`，不对外网暴露。
- 所有 24h 历史数据（`data/history.db`）、快照（`data/snapshots.json`）与自定义域名（`data/domains.json`）均仅保存在本地，并已加入 `.gitignore`。
