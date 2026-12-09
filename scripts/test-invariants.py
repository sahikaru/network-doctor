#!/usr/bin/env python3
"""Cross-repository invariant & regression property tests.

Verifies:
1. macOS ICNS generator binary framing, chunk closure, and embedded PNG CRC32 integrity.
2. Rust toolchain consistency across rust-toolchain.toml and GitHub Actions workflows.
3. Single-core web panel asset presence and Rust Google /sorry regression coverage.
"""

import re
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def verify_png_bytes(data: bytes, label: str) -> None:
    assert data.startswith(b"\x89PNG\r\n\x1a\n"), f"{label}: invalid PNG signature"
    pos = 8
    saw_ihdr = False
    saw_iend = False
    while pos < len(data):
        assert pos + 12 <= len(data), f"{label}: truncated PNG chunk header"
        length = struct.unpack("!I", data[pos : pos + 4])[0]
        tag = data[pos + 4 : pos + 8]
        payload = data[pos + 8 : pos + 8 + length]
        crc_actual = struct.unpack("!I", data[pos + 8 + length : pos + 12 + length])[0]
        crc_expected = zlib.crc32(tag + payload) & 0xFFFFFFFF
        assert crc_actual == crc_expected, f"{label}: CRC mismatch on chunk {tag!r}"
        if tag == b"IHDR":
            saw_ihdr = True
        elif tag == b"IEND":
            saw_iend = True
        pos += 12 + length
    assert pos == len(data), f"{label}: trailing bytes after PNG stream"
    assert saw_ihdr and saw_iend, f"{label}: missing IHDR or IEND"


def test_icns_binary_invariants() -> None:
    gen_script = ROOT / "desktop" / "packaging" / "macos" / "generate-icon.py"
    assert gen_script.is_file(), "generate-icon.py missing"
    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / "AppIcon.icns"
        subprocess.run([sys.executable, str(gen_script), str(out_path)], check=True)
        raw = out_path.read_bytes()

    assert len(raw) >= 8, "ICNS file too short"
    assert raw[:4] == b"icns", f"Invalid ICNS magic: {raw[:4]!r}"
    total_len = struct.unpack("!I", raw[4:8])[0]
    assert total_len == len(raw), f"Header total_len {total_len} != file size {len(raw)}"

    pos = 8
    seen_types = []
    while pos < len(raw):
        assert pos + 8 <= len(raw), "Truncated ICNS entry header"
        ostype = raw[pos : pos + 4]
        entry_len = struct.unpack("!I", raw[pos + 4 : pos + 8])[0]
        assert entry_len >= 8, f"Invalid ICNS entry_len {entry_len} for {ostype!r}"
        payload = raw[pos + 8 : pos + entry_len]
        assert len(payload) == entry_len - 8, f"Truncated payload for {ostype!r}"
        verify_png_bytes(payload, ostype.decode("ascii", errors="replace"))
        seen_types.append(ostype)
        pos += entry_len

    assert pos == total_len, "ICNS entry lengths did not close total_len"
    expected_types = {b"icp4", b"icp5", b"icp6", b"ic07", b"ic08", b"ic09", b"ic10", b"ic11", b"ic12", b"ic13", b"ic14"}
    assert expected_types.issubset(set(seen_types)), f"Missing icon entries: {expected_types - set(seen_types)}"
    print(f"[PASS] ICNS binary invariants ({len(seen_types)} valid Retina PNG entries, {len(raw)} bytes)")


def test_ci_toolchain_contract() -> None:
    tc_file = ROOT / "desktop" / "rust-toolchain.toml"
    ci_file = ROOT / ".github" / "workflows" / "desktop-ci.yml"
    rel_file = ROOT / ".github" / "workflows" / "desktop-release.yml"

    tc_text = tc_file.read_text(encoding="utf-8")
    m = re.search(r'channel\s*=\s*"([^"]+)"', tc_text)
    assert m, "desktop/rust-toolchain.toml missing channel"
    channel = m.group(1)
    assert channel == "stable", f"Expected stable channel for gpui-kit Edition 2024 compatibility, got {channel}"

    for wf in (ci_file, rel_file):
        text = wf.read_text(encoding="utf-8")
        assert f"dtolnay/rust-toolchain@{channel}" in text, f"{wf.name} out of sync with rust-toolchain.toml ({channel})"
        assert "1.90.0" not in text, f"{wf.name} must not pin stale Rust 1.90.0"
    print("[PASS] Rust toolchain contract aligned across rust-toolchain.toml and CI workflows")


def test_single_core_web_and_sorry_contract() -> None:
    probe_rs = ROOT / "desktop" / "src" / "collectors" / "probe.rs"
    wifi_rs = ROOT / "desktop" / "src" / "collectors" / "wifi.rs"
    web_html = ROOT / "web" / "index.html"
    assert web_html.is_file(), "Embedded web/index.html missing"
    assert '"/sorry/"' in probe_rs.read_text(encoding="utf-8"), "Rust probe.rs missing Google /sorry/ detection"
    assert "/api/stream" in web_html.read_text(encoding="utf-8"), "web/index.html missing SSE /api/stream integration"
    # Regression guard: macOS CoreWLAN worker calls must drain ObjC autoreleasepool
    # to prevent multi-gigabyte memory leaks on background threads without NSRunLoop.
    wifi_src = wifi_rs.read_text(encoding="utf-8")
    assert wifi_src.count("objc2::rc::autoreleasepool") >= 2, (
        "wifi.rs must wrap both collect_wifi_status and scan_nearby_aps in objc2::rc::autoreleasepool"
    )
    print("[PASS] Single-core web, Google /sorry/, and macOS autoreleasepool leak-guard invariants verified")


def main() -> None:
    test_icns_binary_invariants()
    test_ci_toolchain_contract()
    test_single_core_web_and_sorry_contract()


if __name__ == "__main__":
    main()
