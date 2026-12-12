#!/usr/bin/env python3
"""生成 1024x1024 的盾牌图标源文件（仅用 Python 标准库）。

用法：python3 make_icon.py <输出.png>
然后：cargo tauri icon <输出.png>  生成 Tauri 需要的全套图标。
"""
import math
import struct
import sys
import zlib

N = 1024
SS = 3  # 每像素超采样，用于抗锯齿


def inside_shield(x, y):
    """x, y 归一化到 [0,1]。盾牌：上缘略弧，两侧直下后收成尖底。"""
    cx = 0.5
    top = 0.12 + 0.03 * ((x - cx) / 0.36) ** 2
    if y < top:
        return False
    half = 0.36
    if y < 0.55:
        return abs(x - cx) <= half
    # 下半部分：用二次曲线收到底尖 (0.5, 0.90)
    t = (y - 0.55) / (0.90 - 0.55)
    if t > 1:
        return False
    w = half * (1 - t ** 1.6)
    return abs(x - cx) <= w


def inside_check(x, y):
    """白色对勾：两段粗线。"""
    def seg(px, py, ax, ay, bx, by, r):
        dx, dy = bx - ax, by - ay
        t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
        qx, qy = ax + t * dx, ay + t * dy
        return math.hypot(px - qx, py - qy) <= r
    r = 0.045
    return seg(x, y, 0.34, 0.47, 0.46, 0.60, r) or seg(x, y, 0.46, 0.60, 0.68, 0.36, r)


def pixel(px, py):
    acc = [0, 0, 0, 0]
    for sy in range(SS):
        for sx in range(SS):
            x = (px + (sx + 0.5) / SS) / N
            y = (py + (sy + 0.5) / SS) / N
            if inside_shield(x, y):
                if inside_check(x, y):
                    c = (255, 255, 255)
                else:
                    # 由上到下的青绿到深青渐变
                    k = (y - 0.1) / 0.8
                    c = (int(30 + 10 * k), int(150 - 50 * k), int(136 - 30 * k))
                acc[0] += c[0]
                acc[1] += c[1]
                acc[2] += c[2]
                acc[3] += 255
    n = SS * SS
    a = acc[3] // n
    if a == 0:
        return (0, 0, 0, 0)
    cov = acc[3] / 255
    return (int(acc[0] / cov), int(acc[1] / cov), int(acc[2] / cov), a)


def main(out):
    rows = []
    for py in range(N):
        row = bytearray([0])
        for px in range(N):
            row.extend(pixel(px, py))
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", N, N, 8, 6, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(raw, 9))
    png += chunk(b"IEND", b"")
    with open(out, "wb") as f:
        f.write(png)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "icon-source.png")
