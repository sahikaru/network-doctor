#!/usr/bin/env python3
"""Generate a standard macOS AppIcon.icns directly using Python stdlib only."""

import math
import struct
import sys
import zlib


def encode_png(width: int, height: int, rgba: bytearray) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        body = tag + data
        return struct.pack("!I", len(data)) + body + struct.pack("!I", zlib.crc32(body) & 0xFFFFFFFF)

    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        start = y * stride
        raw.extend(rgba[start : start + stride])

    ihdr = struct.pack("!IIBBBBB", width, height, 8, 6, 0, 0, 0)
    srgb = b"\x00"  # Perceptual rendering intent
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"sRGB", srgb)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 6))
        + chunk(b"IEND", b"")
    )


def clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if v < lo else hi if v > hi else v


def smoothstep(edge0: float, edge1: float, x: float) -> float:
    t = clamp((x - edge0) / (edge1 - edge0))
    return t * t * (3.0 - 2.0 * t)


def render_icon(size: int = 1024) -> bytearray:
    buf = bytearray(size * size * 4)
    pad = size * 0.08
    half = size * 0.5 - pad
    radius = size * 0.20

    cx = size * 0.5
    cy = size * 0.68
    dot_r = size * 0.058
    arcs = [size * 0.165, size * 0.275, size * 0.385]
    arc_half_w = size * 0.032

    for y in range(size):
        ny = (y + 0.5) / size
        dy_box = abs((y + 0.5) - size * 0.5) - (half - radius)
        for x in range(size):
            nx = (x + 0.5) / size
            dx_box = abs((x + 0.5) - size * 0.5) - (half - radius)
            qx = max(dx_box, 0.0)
            qy = max(dy_box, 0.0)
            sdf_box = math.hypot(qx, qy) + min(max(dx_box, dy_box), 0.0) - radius
            bg_alpha = 1.0 - smoothstep(-1.5, 1.5, sdf_box)
            if bg_alpha <= 0.001:
                continue

            g = clamp(0.65 * ny + 0.35 * nx)
            r = 12.0 + (18.0 - 12.0) * g
            gr = 24.0 + (62.0 - 24.0) * g
            b = 46.0 + (98.0 - 46.0) * g

            glow = math.exp(-((nx - 0.5) ** 2 + (ny - 0.68) ** 2) / 0.12)
            r += 14.0 * glow
            gr += 88.0 * glow
            b += 68.0 * glow

            rim = smoothstep(-radius * 0.08, 0.0, sdf_box) * (1.0 - smoothstep(0.0, 2.0, sdf_box))
            r += 45.0 * rim
            gr += 65.0 * rim
            b += 85.0 * rim

            dx = (x + 0.5) - cx
            dy = cy - (y + 0.5)
            dist = math.hypot(dx, dy)
            fg = 1.0 - smoothstep(dot_r - 1.8, dot_r + 1.8, dist)

            if dy > 0.0:
                angle = math.degrees(math.atan2(dy, dx))
                if 44.0 <= angle <= 136.0:
                    for ar in arcs:
                        edge = abs(dist - ar)
                        a = 1.0 - smoothstep(arc_half_w - 1.8, arc_half_w + 1.8, edge)
                        if a > 0.0:
                            cap_fade = smoothstep(44.0, 48.0, angle) * (1.0 - smoothstep(132.0, 136.0, angle))
                            fg = max(fg, a * cap_fade)

            if fg > 0.001:
                fg_r = 228.0 + 27.0 * (1.0 - ny)
                fg_g = 252.0
                fg_b = 245.0
                r = r * (1.0 - fg) + fg_r * fg
                gr = gr * (1.0 - fg) + fg_g * fg
                b = b * (1.0 - fg) + fg_b * fg

            idx = (y * size + x) * 4
            buf[idx] = int(clamp(r, 0.0, 255.0))
            buf[idx + 1] = int(clamp(gr, 0.0, 255.0))
            buf[idx + 2] = int(clamp(b, 0.0, 255.0))
            buf[idx + 3] = int(clamp(bg_alpha * 255.0, 0.0, 255.0))
    return buf


def downsample_half(size: int, src: bytearray) -> bytearray:
    dst_size = size // 2
    dst = bytearray(dst_size * dst_size * 4)
    for y in range(dst_size):
        sy = y * 2
        for x in range(dst_size):
            sx = x * 2
            p00 = (sy * size + sx) * 4
            p10 = p00 + 4
            p01 = ((sy + 1) * size + sx) * 4
            p11 = p01 + 4
            out = (y * dst_size + x) * 4
            for c in range(4):
                dst[out + c] = (src[p00 + c] + src[p10 + c] + src[p01 + c] + src[p11 + c] + 2) >> 2
    return dst


def write_icns(path: str) -> None:
    mipmaps: dict[int, bytearray] = {1024: render_icon(1024)}
    cur = 1024
    while cur > 16:
        nxt = cur // 2
        mipmaps[nxt] = downsample_half(cur, mipmaps[cur])
        cur = nxt

    pngs = {sz: encode_png(sz, sz, rgba) for sz, rgba in mipmaps.items()}
    entries = [
        (b"icp4", pngs[16]),
        (b"icp5", pngs[32]),
        (b"icp6", pngs[64]),
        (b"ic07", pngs[128]),
        (b"ic08", pngs[256]),
        (b"ic09", pngs[512]),
        (b"ic10", pngs[1024]),
        (b"ic11", pngs[32]),
        (b"ic12", pngs[64]),
        (b"ic13", pngs[256]),
        (b"ic14", pngs[512]),
    ]

    body = bytearray()
    for ostype, data in entries:
        body.extend(ostype)
        body.extend(struct.pack("!I", len(data) + 8))
        body.extend(data)

    total_len = 8 + len(body)
    with open(path, "wb") as f:
        f.write(b"icns")
        f.write(struct.pack("!I", total_len))
        f.write(body)


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("Usage: generate-icon.py <output.icns>")
    write_icns(sys.argv[1])


if __name__ == "__main__":
    main()
