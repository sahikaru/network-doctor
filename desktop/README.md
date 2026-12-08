# Network Doctor Desktop

Pure Rust native desktop & system tray client for **Network Doctor**, built with [GPUI Kit](https://gpui-kit.com/docs/) (`0.12.0`).

## Features

- Native macOS menu bar tray icon with live health score and quick controls
- GPU-accelerated latency waveform and 5 GHz Wi-Fi spectrum charts
- Native CoreWLAN Wi-Fi scanning on macOS (`aarch64` and `x86_64`)
- 24-hour key-domain monitoring, router brand detection, and DNS benchmarking
- Persistent per-user storage (`~/Library/Application Support/Network Doctor` on macOS, `%LOCALAPPDATA%\Network Doctor` on Windows, overridable via `NETWORK_DOCTOR_DATA_DIR`)

## Platform Support

| Platform | Status | Notes |
| :--- | :--- | :--- |
| macOS Apple Silicon (`aarch64-apple-darwin`) | Full support | Native CoreWLAN Wi-Fi scanning, tray, and full diagnostics |
| macOS Intel (`x86_64-apple-darwin`) | Full support | Native CoreWLAN Wi-Fi scanning, tray, and full diagnostics |
| Windows x64 (`x86_64-pc-windows-msvc`) | Experimental | Network interfaces, gateway ping, router ARP, DNS, and domain probes work; native Wi-Fi spectrum scan and window hide/float helpers are not yet implemented |

## Local Development

Requires latest Rust `stable` toolchain (Edition 2024, Rust `1.93+`, configured in `rust-toolchain.toml`).

```bash
cd desktop
cargo run --release
```

Run checks and unit tests:

```bash
cd desktop
cargo fmt --check
cargo clippy --all-targets
cargo test
```

## Local macOS Packaging

From the repository root:

```bash
./scripts/package-macos.sh --target aarch64-apple-darwin --version 0.1.0
```

This produces `Network-Doctor-0.1.0-macos-arm64.dmg` and `.zip` in `dist/` with an ad-hoc signed `Network Doctor.app` bundle.
