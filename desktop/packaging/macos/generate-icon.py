#!/usr/bin/env python3
"""Generate an Apple macOS Liquid Glass (HIG-compliant) AppIcon.icns using Python stdlib only.

Design highlights:
- True macOS App Icon silhouette: 824x824 body inside 1024x1024 canvas with continuous Apple-style
  curvature corners (blended superellipse + 185px rounded rect) and calibrated soft drop shadow
- Deep obsidian-sapphire optical chamber with soft aurora subsurface glow and subtle radial ticks
- Floating Frosted Liquid Glass circular lens with specular top-left rim, bottom aqua dispersion
  bounce, and ultra-fine frosted micro-grain
- Sculpted translucent Liquid Glass Wi-Fi arcs (exact circular endcaps + specular glass ridge)
  above a luminous emerald-mint telemetry core beacon
"""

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
    srgb = b"\x00"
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
    if edge1 == edge0:
        return 1.0 if x >= edge1 else 0.0
    t = (x - edge0) / (edge1 - edge0)
    if t <= 0.0:
        return 0.0
    if t >= 1.0:
        return 1.0
    return t * t * (3.0 - 2.0 * t)


def apple_icon_sdf(px: float, py: float, half: float) -> float:
    """Continuous-curvature macOS squircle matching Apple HIG 824x824 Dock alignment."""
    # Blend a 22.37% rounded box with a power-5.6 superellipse for straight sides + G2 corners.
    r = half * 0.448
    bx = abs(px) - (half - r)
    by = abs(py) - (half - r)
    qx = bx if bx > 0.0 else 0.0
    qy = by if by > 0.0 else 0.0
    inside = max(bx, by)
    if inside > 0.0:
        inside = 0.0
    d_rrect = math.hypot(qx, qy) + inside - r

    ax = abs(px) / half
    ay = abs(py) / half
    if ax == 0.0 and ay == 0.0:
        d_super = -half
    else:
        p = 5.6
        d_super = ((ax**p + ay**p) ** (1.0 / p) - 1.0) * half * 0.94

    return 0.65 * d_rrect + 0.35 * d_super


def arc_sdf(dx: float, dy: float, radius: float, half_angle_rad: float) -> float:
    """Exact SDF to a circular arc centered at origin pointing up (+Y) with true round endcaps."""
    ax = abs(dx)
    sin_a = math.sin(half_angle_rad)
    cos_a = math.cos(half_angle_rad)
    if dy * sin_a >= ax * cos_a:
        return abs(math.hypot(ax, dy) - radius)
    ex = radius * sin_a
    ey = radius * cos_a
    return math.hypot(ax - ex, dy - ey)


def hash_noise(x: int, y: int) -> float:
    """Deterministic micro-grain in [-0.5, 0.5] for authentic frosted glass texture."""
    n = (x * 374761393 + y * 668265263) ^ ((x * 1274126177) >> 13)
    n = (n * 1274126177) & 0xFFFFFFFF
    return ((n ^ (n >> 16)) & 0xFFFF) / 65535.0 - 0.5


def render_icon(size: int = 1024) -> bytearray:
    buf = bytearray(size * size * 4)
    inv_s = 1.0 / size
    center = size * 0.5

    # Apple HIG: 824x824 icon body inside 1024x1024 canvas
    half = size * (412.0 / 1024.0)
    shadow_offset_y = size * 0.018
    shadow_blur = size * 0.044

    # Floating Frosted Liquid Glass lens
    lens_cx = center
    lens_cy = size * 0.505
    lens_r = size * 0.312

    # Wi-Fi signal arcs & telemetry core
    wx = center
    wy = size * 0.658
    dot_r = size * 0.044
    arcs = (
        (size * 0.136, math.radians(43.0), size * 0.0225),
        (size * 0.226, math.radians(45.0), size * 0.0225),
        (size * 0.316, math.radians(47.0), size * 0.0225),
    )

    radar_rings = (size * 0.175, size * 0.248, size * 0.365)
    # 12 subtle radial precision ticks around the frosted glass bezel
    tick_r0 = lens_r - size * 0.018
    tick_r1 = lens_r - size * 0.005

    for y in range(size):
        py = (y + 0.5) - center
        ny = (y + 0.5) * inv_s
        dy_sh = py - shadow_offset_y
        dy_lens = (y + 0.5) - lens_cy
        dy_w = wy - (y + 0.5)
        row_off = y * size * 4

        for x in range(size):
            px = (x + 0.5) - center
            nx = (x + 0.5) * inv_s

            d_body = apple_icon_sdf(px, py, half)

            # Soft calibrated macOS ambient drop shadow
            if d_body > 1.8:
                d_sh = apple_icon_sdf(px, dy_sh, half * 0.994)
                if d_sh < shadow_blur:
                    sh_a = (1.0 - smoothstep(-3.0, shadow_blur, d_sh)) ** 2.2 * 0.32
                    if sh_a > 0.002:
                        idx = row_off + x * 4
                        buf[idx] = 3
                        buf[idx + 1] = 8
                        buf[idx + 2] = 18
                        buf[idx + 3] = int(sh_a * 255.0)
                continue

            body_alpha = 1.0 - smoothstep(-1.3, 1.3, d_body)
            if body_alpha <= 0.001:
                continue

            # 1) Deep Apple Pro obsidian-sapphire optical base (high contrast for Liquid Glass)
            grad = clamp(0.68 * ny + 0.32 * nx)
            r = 5.0 + 9.0 * grad
            g = 11.0 + 28.0 * grad
            b = 26.0 + 58.0 * grad

            # Soft aurora subsurface light pockets (teal lower core + electric cobalt upper-right)
            glow_core = math.exp(-((nx - 0.50) ** 2 * 8.2 + (ny - 0.66) ** 2 * 7.2))
            r += 8.0 * glow_core
            g += 132.0 * glow_core
            b += 120.0 * glow_core

            glow_top = math.exp(-((nx - 0.72) ** 2 * 6.5 + (ny - 0.24) ** 2 * 6.5))
            r += 22.0 * glow_top
            g += 76.0 * glow_top
            b += 168.0 * glow_top

            glow_left = math.exp(-((nx - 0.24) ** 2 * 9.0 + (ny - 0.32) ** 2 * 9.0))
            r += 32.0 * glow_left
            g += 46.0 * glow_left
            b += 118.0 * glow_left

            # Subtle corner depth vignette
            vignette = smoothstep(-half * 0.55, 0.0, d_body)
            r *= 1.0 - 0.26 * vignette
            g *= 1.0 - 0.18 * vignette
            b *= 1.0 - 0.10 * vignette

            # 2) Precision radar concentric hairlines + soft gaussian telemetry sweep
            dx_lens = (x + 0.5) - lens_cx
            dist_lens = math.hypot(dx_lens, dy_lens)
            for rr in radar_rings:
                ring_d = abs(dist_lens - rr)
                if ring_d < 1.8:
                    ra = (1.0 - smoothstep(0.4, 1.8, ring_d)) * 0.09
                    r += 110.0 * ra
                    g += 225.0 * ra
                    b += 255.0 * ra

            # Smooth angular sweep aura (no harsh hard line)
            if size * 0.08 < dist_lens < size * 0.37:
                ang = math.atan2(-dy_lens, dx_lens)
                # Gaussian angular wave centered at 58 deg
                da = (ang - 1.01 + math.pi) % (2.0 * math.pi) - math.pi
                beam = math.exp(-(da * da) / 0.22) * (1.0 - smoothstep(size * 0.14, size * 0.37, dist_lens)) * 0.14
                r += 48.0 * beam
                g += 230.0 * beam
                b += 245.0 * beam

            # 3) Floating Frosted Liquid Glass Lens Disc
            d_lens = dist_lens - lens_r
            if d_lens < 3.0:
                lens_mask = 1.0 - smoothstep(-1.6, 1.6, d_lens)
                if lens_mask > 0.001:
                    # Frosted milk-glass translucency + specular dome inside disc + fine grain
                    dome_in = 1.0 - smoothstep(-lens_r, lens_r * 0.55, dy_lens)
                    frost = (0.095 + 0.105 * dome_in) * lens_mask
                    grain = hash_noise(x, y) * 6.0
                    r = r * (1.0 - frost) + (190.0 + grain) * frost
                    g = g * (1.0 - frost) + (232.0 + grain) * frost
                    b = b * (1.0 - frost) + (255.0 + grain) * frost

                    # 12 fine telemetry bezel tick marks inside lens edge
                    if tick_r0 <= dist_lens <= tick_r1:
                        ang = math.atan2(dy_lens, dx_lens)
                        sector = (ang / (math.pi / 6.0))
                        tick_dist = abs(sector - round(sector)) * (dist_lens * (math.pi / 6.0))
                        if tick_dist < 2.2:
                            ta = (1.0 - smoothstep(0.6, 2.2, tick_dist)) * 0.24 * lens_mask
                            r = r * (1.0 - ta) + 210.0 * ta
                            g = g * (1.0 - ta) + 245.0 * ta
                            b = b * (1.0 - ta) + 255.0 * ta

                # Crisp Liquid Glass bevel rim around the circular lens (top bright, bottom aqua dispersion)
                rim_l = 1.0 - smoothstep(0.0, 2.8, abs(d_lens))
                if rim_l > 0.001:
                    top_l = clamp(0.55 - dy_lens / (lens_r * 1.15) - dx_lens / (lens_r * 2.8), 0.0, 1.0)
                    bot_l = clamp((dy_lens / lens_r - 0.15) * 1.1, 0.0, 1.0)
                    ra = rim_l * (0.16 + 0.56 * top_l + 0.24 * bot_l)
                    lr = 248.0 * top_l + 68.0 * bot_l + 150.0 * (1.0 - top_l) * (1.0 - bot_l)
                    lg = 252.0 * top_l + 245.0 * bot_l + 210.0 * (1.0 - top_l) * (1.0 - bot_l)
                    lb = 255.0
                    r = r * (1.0 - ra) + clamp(lr, 0.0, 255.0) * ra
                    g = g * (1.0 - ra) + clamp(lg, 0.0, 255.0) * ra
                    b = b * (1.0 - ra) + lb * ra

            # 4) Subtle curved top Liquid Glass specular sheen on the outer icon shell
            dome_y = ny - (0.08 + 0.11 * ((nx - 0.5) ** 2) * 4.0)
            if dome_y < 0.38:
                sheen = (1.0 - smoothstep(0.01, 0.38, dome_y)) ** 2.0 * 0.15
                r = r * (1.0 - sheen) + 240.0 * sheen
                g = g * (1.0 - sheen) + 250.0 * sheen
                b = b * (1.0 - sheen) + 255.0 * sheen

            # 5) Sculpted Liquid Glass Wi-Fi Glyph + Luminous Emerald Core
            dx_w = (x + 0.5) - wx
            dist_dot = math.hypot(dx_w, dy_w)

            # Soft floating shadow beneath the Wi-Fi glass arcs
            sh_min = math.hypot(dx_w, dy_w + size * 0.013) - dot_r
            for ar, ha, hw in arcs:
                sd = arc_sdf(dx_w, dy_w + size * 0.013, ar, ha) - hw
                if sd < sh_min:
                    sh_min = sd
            if sh_min < size * 0.025:
                gsh = (1.0 - smoothstep(-2.0, size * 0.025, sh_min)) * 0.36
                r *= 1.0 - gsh
                g *= 1.0 - gsh
                b *= 1.0 - gsh

            # Core bioluminescent emerald halo
            if dist_dot < dot_r * 3.5:
                halo = math.exp(-((dist_dot / (dot_r * 1.55)) ** 2)) * 0.48
                r += 35.0 * halo
                g += 250.0 * halo
                b += 205.0 * halo

            # Core beacon sphere (3D glass orb with crisp specular highlight)
            d_dot = dist_dot - dot_r
            if d_dot < 2.0:
                a_dot = 1.0 - smoothstep(-1.4, 1.4, d_dot)
                orb_hi = 1.0 - smoothstep(0.0, dot_r * 0.92, math.hypot(dx_w + dot_r * 0.22, dy_w - dot_r * 0.24))
                orb_rim = smoothstep(-dot_r * 0.30, -dot_r * 0.04, d_dot) * 0.35
                dr = clamp(56.0 + 199.0 * orb_hi + 60.0 * orb_rim, 0.0, 255.0)
                dg = clamp(246.0 + 9.0 * orb_hi + 20.0 * orb_rim, 0.0, 255.0)
                db = clamp(198.0 + 57.0 * orb_hi + 30.0 * orb_rim, 0.0, 255.0)
                r = r * (1.0 - a_dot) + dr * a_dot
                g = g * (1.0 - a_dot) + dg * a_dot
                b = b * (1.0 - a_dot) + db * a_dot

            # Three sculpted Liquid Glass arcs with internal gradient & crisp upper specular ridge
            for idx_arc, (ar, ha, hw) in enumerate(arcs):
                d_arc = arc_sdf(dx_w, dy_w, ar, ha) - hw
                if d_arc < 2.2:
                    a_arc = 1.0 - smoothstep(-1.4, 1.4, d_arc)
                    # Cross-section shading across tube thickness
                    dist_from_origin = math.hypot(dx_w, dy_w)
                    tube_pos = clamp((dist_from_origin - (ar - hw)) / (2.0 * hw), 0.0, 1.0)
                    # Crisp glass ridge near top edge of each arc + gentle inner glass translucency
                    top_ridge = smoothstep(0.68, 0.96, tube_pos) * 0.62
                    inner_edge = (1.0 - smoothstep(0.04, 0.28, tube_pos)) * 0.24
                    if idx_arc == 0:
                        base_r, base_g, base_b = 200.0, 255.0, 244.0
                        glass_alpha = 0.94
                    elif idx_arc == 1:
                        base_r, base_g, base_b = 152.0, 236.0, 255.0
                        glass_alpha = 0.89
                    else:
                        base_r, base_g, base_b = 104.0, 206.0, 255.0
                        glass_alpha = 0.84

                    ar_r = clamp(base_r + 120.0 * top_ridge + 55.0 * inner_edge, 0.0, 255.0)
                    ar_g = clamp(base_g + 60.0 * top_ridge + 40.0 * inner_edge, 0.0, 255.0)
                    ar_b = clamp(base_b + 30.0 * top_ridge + 25.0 * inner_edge, 0.0, 255.0)

                    alpha = a_arc * glass_alpha
                    r = r * (1.0 - alpha) + ar_r * alpha
                    g = g * (1.0 - alpha) + ar_g * alpha
                    b = b * (1.0 - alpha) + ar_b * alpha

            # 6) Inset Apple Liquid Glass Fresnel Border (strictly inset so zero white halo on light Dock)
            if -size * 0.015 < d_body < -size * 0.0015:
                rim_band = smoothstep(-size * 0.015, -size * 0.0045, d_body) * (
                    1.0 - smoothstep(-size * 0.0032, -size * 0.0015, d_body)
                )
                if rim_band > 0.001:
                    top_light = clamp(0.72 - ny * 1.05, 0.0, 1.0)
                    bot_bounce = clamp((ny - 0.56) * 1.45, 0.0, 1.0)
                    rim_a = rim_band * (0.24 + 0.62 * top_light + 0.28 * bot_bounce)
                    rim_r = 232.0 * top_light + 62.0 * bot_bounce + 140.0 * (1.0 - top_light) * (1.0 - bot_bounce)
                    rim_g = 248.0 * top_light + 242.0 * bot_bounce + 205.0 * (1.0 - top_light) * (1.0 - bot_bounce)
                    rim_b = 255.0
                    r = r * (1.0 - rim_a) + clamp(rim_r, 0.0, 255.0) * rim_a
                    g = g * (1.0 - rim_a) + clamp(rim_g, 0.0, 255.0) * rim_a
                    b = b * (1.0 - rim_a) + rim_b * rim_a

            idx = row_off + x * 4
            buf[idx] = int(clamp(r, 0.0, 255.0))
            buf[idx + 1] = int(clamp(g, 0.0, 255.0))
            buf[idx + 2] = int(clamp(b, 0.0, 255.0))
            buf[idx + 3] = int(clamp(body_alpha * 255.0, 0.0, 255.0))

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
        sys.exit("Usage: generate-icon.py <output.icns|output.png>")
    out_path = sys.argv[1]
    if out_path.lower().endswith(".png"):
        rgba = render_icon(1024)
        with open(out_path, "wb") as f:
            f.write(encode_png(1024, 1024, rgba))
    else:
        write_icns(out_path)


if __name__ == "__main__":
    main()
