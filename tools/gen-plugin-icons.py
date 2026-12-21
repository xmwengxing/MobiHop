#!/usr/bin/env python3
"""生成三个内置插件的专用任务栏图标（Windows 多尺寸 ICO + 256px PNG）。

设计语言对齐主图标 `crates/mhop-desktop/icons/icon.png`：
深青→深靛圆角底板 + 青→紫圆头描边；三枚图标靠主体字形区分，
在 16px 任务栏尺寸下仍可辨认。

用法（仓库根目录）：
  python -m pip install pillow
  python tools/gen-plugin-icons.py
输出：
  crates/mhop-desktop/icons/plugins/<name>.ico  （16/20/24/32/40/48/64/128/256，PNG 帧）
  crates/mhop-desktop/icons/plugins/<name>.png  （256px 预览/通用窗口图标）
"""
from __future__ import annotations

import io
import os
import struct
from PIL import Image, ImageDraw

S = 512
SS = 4
W = S * SS
SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]

OUT_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "crates",
    "mhop-desktop",
    "icons",
    "plugins",
)


def lerp(a, b, t):
    return tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))


def gradient_image(size, c0, c1, horizontal=False):
    """线性渐变：horizontal=True 沿 X，否则沿左上→右下对角线。"""
    n = 64
    small = Image.new("RGB", (n, n))
    px = small.load()
    for y in range(n):
        for x in range(n):
            t = (x / (n - 1)) if horizontal else ((x + y) / (2 * (n - 1)))
            px[x, y] = lerp(c0, c1, t)
    return small.resize((size, size), Image.Resampling.BICUBIC).convert("RGBA")


def rounded_mask(size, radius):
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        (0, 0, size - 1, size - 1), radius=radius, fill=255
    )
    return mask


def scale_pts(pts, k):
    return [(x * k, y * k) for x, y in pts]


def draw_round_line(draw, pts, width, k):
    sp = scale_pts(pts, k)
    w = int(round(width * k))
    draw.line(sp, fill=255, width=w, joint="curve")
    r = w / 2
    for x, y in sp:
        draw.ellipse((x - r, y - r, x + r, y + r), fill=255)


def new_mask():
    return Image.new("L", (W, W), 0)


def background(radius=112):
    k = SS
    bg = gradient_image(W, (10, 46, 60), (27, 24, 52))
    mask = rounded_mask(W, radius * k)
    img = Image.new("RGBA", (W, W), (0, 0, 0, 0))
    img.paste(bg, (0, 0), mask)
    return img, mask


def paste_foreground(img, bgmask, mask, c0, c1):
    clipped = Image.composite(mask, Image.new("L", (W, W), 0), bgmask)
    grad = gradient_image(W, c0, c1, horizontal=True)
    img.paste(grad, (0, 0), clipped)


def icon_remote():
    img, bgmask = background()
    k = SS
    m = new_mask()
    d = ImageDraw.Draw(m)
    # 显示器轮廓 + 支架
    d.rounded_rectangle(
        (98 * k, 120 * k, 414 * k, 336 * k),
        radius=34 * k,
        outline=255,
        width=44 * k,
    )
    draw_round_line(d, [(256, 336), (256, 390)], 40, k)
    draw_round_line(d, [(190, 402), (322, 402)], 40, k)
    paste_foreground(img, bgmask, m, (60, 192, 244), (146, 128, 250))

    # 指针：深色底板描边隔开显示器轮廓，再用更亮的渐变填充
    arrow = [
        (303, 204),
        (303, 322),
        (332, 294),
        (356, 344),
        (386, 332),
        (362, 282),
        (402, 282),
    ]
    hp = scale_pts(arrow, k)
    halo = new_mask()
    hd = ImageDraw.Draw(halo)
    hd.polygon(hp, fill=255)
    hd.line(hp + [hp[0]], fill=255, width=30 * k, joint="curve")
    for x, y in hp:
        r = 15 * k
        hd.ellipse((x - r, y - r, x + r, y + r), fill=255)
    bg2 = gradient_image(W, (10, 46, 60), (27, 24, 52))
    img.paste(bg2, (0, 0), Image.composite(halo, Image.new("L", (W, W), 0), bgmask))

    am = new_mask()
    ad = ImageDraw.Draw(am)
    ad.polygon(hp, fill=255)
    ad.line(hp + [hp[0]], fill=255, width=22 * k, joint="curve")
    for x, y in hp:
        r = 11 * k
        ad.ellipse((x - r, y - r, x + r, y + r), fill=255)
    paste_foreground(img, bgmask, am, (160, 235, 255), (214, 216, 255))
    return img


def arrow_shape(draw, k, y, direction):
    if direction == 1:
        draw_round_line(draw, [(150, y), (350, y)], 54, k)
        head = [(312, y - 70), (404, y), (312, y + 70)]
    else:
        draw_round_line(draw, [(362, y), (162, y)], 54, k)
        head = [(200, y - 70), (108, y), (200, y + 70)]
    hp = scale_pts(head, k)
    draw.polygon(hp, fill=255)
    draw.line(hp + [hp[0]], fill=255, width=28 * k, joint="curve")
    for x, y2 in hp:
        r = 14 * k
        draw.ellipse((x - r, y2 - r, x + r, y2 + r), fill=255)


def icon_transfer():
    img, bgmask = background()
    k = SS
    m = new_mask()
    d = ImageDraw.Draw(m)
    arrow_shape(d, k, 190, 1)
    arrow_shape(d, k, 330, -1)
    paste_foreground(img, bgmask, m, (56, 200, 246), (100, 138, 255))
    return img


def icon_relay():
    img, bgmask = background()
    k = SS
    m = new_mask()
    d = ImageDraw.Draw(m)
    hub = (256, 142)
    left = (160, 360)
    right = (352, 360)
    draw_round_line(d, [hub, left], 38, k)
    draw_round_line(d, [hub, right], 38, k)
    for (x, y), r in [(hub, 56), (left, 48), (right, 48)]:
        d.ellipse(((x - r) * k, (y - r) * k, (x + r) * k, (y + r) * k), fill=255)
    for (x, y), ir in [(hub, 24), (left, 20), (right, 20)]:
        d.ellipse(((x - ir) * k, (y - ir) * k, (x + ir) * k, (y + ir) * k), fill=0)
    paste_foreground(img, bgmask, m, (70, 182, 246), (128, 124, 250))
    return img


def write_ico(path, source):
    """写 PNG 压缩帧的多尺寸 ICO。每帧独立从高分源图缩放，保证小尺寸清晰。"""
    frames = []
    for size in SIZES:
        frame = source.resize((size, size), Image.Resampling.LANCZOS)
        buf = io.BytesIO()
        frame.save(buf, format="PNG", optimize=True)
        frames.append((size, buf.getvalue()))
    header = struct.pack("<HHH", 0, 1, len(frames))
    offset = 6 + 16 * len(frames)
    entries = []
    blobs = []
    for size, data in frames:
        w = 0 if size >= 256 else size
        h = 0 if size >= 256 else size
        entries.append(struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(data), offset))
        blobs.append(data)
        offset += len(data)
    with open(path, "wb") as f:
        f.write(header)
        f.write(b"".join(entries))
        f.write(b"".join(blobs))


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    icons = {
        "remote-desktop": icon_remote(),
        "file-transfer": icon_transfer(),
        "relay-deploy": icon_relay(),
    }
    for name, image in icons.items():
        png_path = os.path.join(OUT_DIR, f"{name}.png")
        ico_path = os.path.join(OUT_DIR, f"{name}.ico")
        image.resize((256, 256), Image.Resampling.LANCZOS).save(png_path, optimize=True)
        write_ico(ico_path, image)
        print(f"{name}: {png_path} ({os.path.getsize(png_path)} bytes), "
              f"{ico_path} ({os.path.getsize(ico_path)} bytes)")


if __name__ == "__main__":
    main()