"""Generate packaging/shieldclean.png and shieldclean.ico.

The repo is pushed as text only, so the binary icon files are generated
at build time (CI runs this before PyInstaller/Inno Setup). Locally:
    python packaging/make_icon.py
Requires Pillow.

Design: gradient green shield (matching the Rust GUI accent) with a
soft outer glow, lighter rim, top highlight and a bold white check.
Rendered supersampled, then downscaled per ICO size for clean edges.
"""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

HERE = Path(__file__).resolve().parent
ICO_SIZES = [(16, 16), (24, 24), (32, 32), (48, 48),
             (64, 64), (128, 128), (256, 256)]

# GUI accent GREEN = (39, 174, 96); gradient runs bright teal-green at
# the top to deep green at the point.
TOP = (46, 204, 140)
BOTTOM = (20, 110, 62)
RIM = (120, 235, 180)


def _bezier(p0, p1, p2, p3, steps=40):
    pts = []
    for i in range(steps + 1):
        t = i / steps
        mt = 1 - t
        x = mt**3 * p0[0] + 3 * mt**2 * t * p1[0] + 3 * mt * t**2 * p2[0] + t**3 * p3[0]
        y = mt**3 * p0[1] + 3 * mt**2 * t * p1[1] + 3 * mt * t**2 * p2[1] + t**3 * p3[1]
        pts.append((x, y))
    return pts


def shield_points(cx, cy, w, h):
    """Shield outline centred at (cx, cy), w wide, h tall."""
    x0, x1 = cx - w / 2, cx + w / 2
    y0, y1 = cy - h / 2, cy + h / 2
    shoulder = y0 + h * 0.16
    pts = [(cx, y0), (x1, shoulder)]
    pts += _bezier((x1, shoulder), (x1, cy + h * 0.18),
                   (cx + w * 0.34, cy + h * 0.34), (cx, y1))
    pts += _bezier((cx, y1), (cx - w * 0.34, cy + h * 0.34),
                   (x0, cy + h * 0.18), (x0, shoulder))
    pts.append((cx, y0))
    return pts


def _gradient(width, height, top, bottom):
    img = Image.new("RGB", (1, height))
    for y in range(height):
        t = y / max(1, height - 1)
        img.putpixel((0, y), tuple(int(top[i] + (bottom[i] - top[i]) * t)
                                   for i in range(3)))
    return img.resize((width, height))


def draw_shield(canvas, cx, cy, w, h, glow=True):
    """Draw the shield (with check) onto an RGBA canvas in place."""
    S = canvas.width
    if glow:
        glow_img = Image.new("RGBA", canvas.size, (0, 0, 0, 0))
        gd = ImageDraw.Draw(glow_img)
        gd.polygon(shield_points(cx, cy, w * 1.04, h * 1.04),
                   fill=(39, 204, 130, 110))
        glow_img = glow_img.filter(ImageFilter.GaussianBlur(S * 0.03))
        canvas.alpha_composite(glow_img)

    mask = Image.new("L", canvas.size, 0)
    md = ImageDraw.Draw(mask)
    md.polygon(shield_points(cx, cy, w, h), fill=255)
    grad = _gradient(canvas.width, canvas.height, TOP, BOTTOM).convert("RGBA")
    canvas.paste(grad, (0, 0), mask)

    d = ImageDraw.Draw(canvas)
    # Rim + inner rim for a bevelled edge.
    d.line(shield_points(cx, cy, w, h), fill=RIM + (255,),
           width=max(2, int(S * 0.012)), joint="curve")
    d.line(shield_points(cx, cy, w * 0.86, h * 0.86), fill=(255, 255, 255, 70),
           width=max(1, int(S * 0.006)), joint="curve")
    # Top highlight sheen.
    sheen = Image.new("RGBA", canvas.size, (0, 0, 0, 0))
    sd = ImageDraw.Draw(sheen)
    sd.polygon(shield_points(cx, cy - h * 0.16, w * 0.8, h * 0.62),
               fill=(255, 255, 255, 46))
    sheen = sheen.filter(ImageFilter.GaussianBlur(S * 0.02))
    sheen.putalpha(Image.composite(sheen.getchannel("A"),
                                   Image.new("L", canvas.size, 0), mask))
    canvas.alpha_composite(sheen)

    # Bold white check, round caps/joins.
    cw = max(3, int(w * 0.11))
    p1 = (cx - w * 0.21, cy + h * 0.02)
    p2 = (cx - w * 0.06, cy + h * 0.17)
    p3 = (cx + w * 0.24, cy - h * 0.16)
    d = ImageDraw.Draw(canvas)
    d.line([p1, p2, p3], fill=(255, 255, 255, 255), width=cw, joint="curve")
    r = cw / 2
    for x, y in (p1, p3):
        d.ellipse([x - r, y - r, x + r, y + r], fill=(255, 255, 255, 255))
    return canvas


def draw(size=256):
    """Icon image at `size` px (supersampled 4x for smooth edges)."""
    ss = size * 4
    img = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    draw_shield(img, ss / 2, ss / 2, ss * 0.78, ss * 0.86)
    return img.resize((size, size), Image.LANCZOS)


def main():
    img = draw(256)
    img.save(HERE / "shieldclean.png")
    img.save(HERE / "shieldclean.ico", sizes=ICO_SIZES)
    print("wrote", HERE / "shieldclean.png", "and", HERE / "shieldclean.ico")


if __name__ == "__main__":
    main()
