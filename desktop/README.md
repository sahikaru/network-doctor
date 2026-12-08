# Network Doctor Desktop

Pure Rust native desktop & system tray client for **Network Doctor**, built with [GPUI Kit](https://gpui-kit.com/docs/) (`0.12.0`).

## Features

- Native system tray icon with live health score and quick controls
- GPU-accelerated latency waveform and 5 GHz Wi-Fi spectrum charts
- Native Wi-Fi status and nearby AP spectrum scanning (`CoreWLAN` on macOS, `netsh wlan` on Windows)
- System proxy & DNS audit, gateway ping, router brand detection, and 24-hour key-domain monitoring
- Persistent per-user storage (`~/Library/Application Support/Network Doctor` on macOS, `%LOCALAPPDATA%\Network Doctor` on Windows, overridable via `NETWORK_DOCTOR_DATA_DIR`)

## Platform Support

| Platform | Status | Notes |
| :--- | :--- | :--- |
| macOS Apple Silicon (`aarch64-apple-darwin`) | Full support | Native CoreWLAN Wi-Fi scanning, tray, system proxy/DNS audit, and full diagnostics |
| macOS Intel (`x86_64-apple-darwin`) | Full support | Native CoreWLAN Wi-Fi scanning, tray, system proxy/DNS audit, and full diagnostics |
| Windows x64 (`x86_64-pc-windows-msvc`) | Full support | Native `netsh wlan` Wi-Fi & 5 GHz spectrum scanning, gateway ping, router ARP, registry proxy & DNS audit, and domain probes |

## Local Development

Requires latest Rust `stable` toolchain (Edition 2024, Rust `1.93+`, configured in `rust-toolchain.toml`).

Run the native desktop tray app:

```bash
cd desktop
cargo run --release
```

Run the embedded single-core Web Panel (`--web`):

```bash
cd desktop
cargo run --release -- --web --host 127.0.0.1 --port 8799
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
