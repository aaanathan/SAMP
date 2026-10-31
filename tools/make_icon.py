"""Generates the SAMP product icon and installer artwork.

    python tools/make_icon.py

Writes:
    src/SAMP.App/Assets/samp.ico          multi-size app / installer / tray icon
    src/SAMP.App/Assets/samp.png          256 px logo used inside the app
    installer/wizard-large.bmp            164x314 installer side panel
    installer/wizard-small.bmp            55x55 installer header logo

Design: a shield (protection) carrying the USB trident symbol, on an indigo-to-violet rounded square.
Needs Pillow (pip install pillow).
"""
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
S = 1024  # master canvas; everything is drawn large and downsampled for smooth edges

INDIGO = (79, 70, 229)
VIOLET = (124, 58, 237)
DEEP = (49, 46, 129)
AMBER = (251, 191, 36)
WHITE = (255, 255, 255)


def gradient(size, top, bottom, diagonal=True):
    w, h = size
    img = Image.new("RGB", size)
    px = img.load()
    for y in range(h):
        for x in range(w):
            t = ((x / w) + (y / h)) / 2 if diagonal else y / h
            px[x, y] = tuple(round(top[i] + (bottom[i] - top[i]) * t) for i in range(3))
    return img


def bezier(p0, p1, p2, n=40):
    return [((1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t * t * p2[0],
             (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t * t * p2[1])
            for t in (i / n for i in range(n + 1))]


def shield_points(cx, top, width, height):
    half = width / 2
    shoulder = top + height * 0.16
    side = top + height * 0.50
    pts = [(cx, top), (cx + half, shoulder), (cx + half, side)]
    pts += bezier((cx + half, side), (cx + half * 0.95, top + height * 0.82), (cx, top + height))[1:]
    pts += bezier((cx, top + height), (cx - half * 0.95, top + height * 0.82), (cx - half, side))[1:]
    pts += [(cx - half, shoulder)]
    return pts


def draw_mark(size=S, with_background=True):
    """The logo at `size`px. Without background it is just the shield (for the transparent PNG)."""
    s = size / S
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))

    if with_background:
        bg = gradient((size, size), INDIGO, VIOLET).convert("RGBA")
        mask = Image.new("L", (size, size), 0)
        ImageDraw.Draw(mask).rounded_rectangle((0, 0, size - 1, size - 1), radius=int(size * 0.22), fill=255)
        img.paste(bg, (0, 0), mask)

    d = ImageDraw.Draw(img)
    cx = size / 2

    # soft shadow under the shield
    shadow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).polygon([(x, y + 22 * s) for x, y in shield_points(cx, 150 * s, 700 * s, 760 * s)], fill=(20, 10, 80, 90))
    img.alpha_composite(shadow)

    # shield: white body with an inner light-violet panel
    outer = shield_points(cx, 140 * s, 700 * s, 760 * s)
    d.polygon(outer, fill=WHITE)
    inner = shield_points(cx, 140 * s + 46 * s, 700 * s - 92 * s, 760 * s - 100 * s)
    inner_img = gradient((size, size), (99, 102, 241), DEEP, diagonal=False).convert("RGBA")
    inner_mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(inner_mask).polygon(inner, fill=255)
    img.paste(inner_img, (0, 0), inner_mask)
    d = ImageDraw.Draw(img)

    # USB trident, white on the panel
    w = max(2, int(30 * s))
    def P(x, y): return (cx + (x - 512) * s, y * s)
    d.line([P(512, 330), P(512, 690)], fill=WHITE, width=w)                       # stem
    d.polygon([P(512, 262), P(462, 345), P(562, 345)], fill=WHITE)                # top arrow
    d.ellipse([P(512 - 52, 690 - 0)[0], P(0, 690)[1], P(512 + 52, 0)[0], P(0, 794)[1]], fill=WHITE)  # base ring
    d.ellipse([P(512 - 24, 0)[0], P(0, 718)[1], P(512 + 24, 0)[0], P(0, 766)[1]], fill=DEEP)         # ring hole
    d.line([P(512, 590), P(398, 500), P(398, 452)], fill=WHITE, width=w, joint="curve")  # left branch
    r = 36 * s
    d.ellipse([P(398, 0)[0] - r, 420 * s - r, P(398, 0)[0] + r, 420 * s + r], fill=WHITE)                  # circle end
    d.line([P(512, 540), P(626, 450), P(626, 420)], fill=WHITE, width=w, joint="curve")  # right branch
    q = 36 * s
    d.rectangle([P(626, 0)[0] - q, 372 * s, P(626, 0)[0] + q, 372 * s + 2 * q], fill=WHITE)                # square end

    # amber lock-check badge, bottom right, to say "protected"
    bx, by, br = 770 * s, 790 * s, 118 * s
    d.ellipse([bx - br - 12 * s, by - br - 12 * s, bx + br + 12 * s, by + br + 12 * s], fill=WHITE)
    d.ellipse([bx - br, by - br, bx + br, by + br], fill=AMBER)
    d.line([(bx - 58 * s, by + 4 * s), (bx - 16 * s, by + 48 * s), (bx + 62 * s, by - 44 * s)],
           fill=DEEP, width=max(2, int(28 * s)), joint="curve")
    return img


def save_ico_and_png():
    out = ROOT / "src" / "SAMP.App" / "Assets"
    out.mkdir(parents=True, exist_ok=True)
    master = draw_mark(S)
    sizes = [16, 24, 32, 48, 64, 128, 256]
    # Pillow writes each requested size from the master image
    master.save(out / "samp.ico", format="ICO", sizes=[(n, n) for n in sizes])
    master.resize((256, 256), Image.LANCZOS).save(out / "samp.png")


def wizard_images():
    inst = ROOT / "installer"
    # side panel 164x314: deep gradient, logo at top, product name below
    panel = gradient((164, 314), DEEP, VIOLET, diagonal=False)
    logo = draw_mark(S).resize((120, 120), Image.LANCZOS)
    panel.paste(logo, (22, 36), logo)
    d = ImageDraw.Draw(panel)
    d.rectangle((22, 176, 142, 179), fill=AMBER)
    panel.save(inst / "wizard-large.bmp", format="BMP")
    small = Image.new("RGB", (55, 55), WHITE)
    mark = draw_mark(S).resize((55, 55), Image.LANCZOS)
    small.paste(mark, (0, 0), mark)
    small.save(inst / "wizard-small.bmp", format="BMP")


if __name__ == "__main__":
    save_ico_and_png()
    wizard_images()
    print("icon and installer artwork written")
