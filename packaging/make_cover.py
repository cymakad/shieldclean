"""Generate docs/cover.png (1280x640 GitHub social preview) and
docs/cover.svg (text version, pushable through the GitHub API since
binary files cannot be pushed by the Muse GitHub App).

    python packaging/make_cover.py
Requires Pillow. Fonts: DejaVu Sans / Noto Sans if present, else the
Pillow default bitmap font scaled up is NOT used -- a real TTF is
required for a decent cover, so we fail loudly if none is found.
"""
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

sys.path.insert(0, str(Path(__file__).resolve().parent))
from make_icon import draw_shield  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
W, H = 1280, 640
BG_TOP = (13, 17, 23)       # GitHub dark
BG_BOTTOM = (18, 32, 28)
GREEN = (39, 204, 130)
TEXT = (240, 246, 252)
MUTED = (160, 175, 190)
CHIP_BG = (30, 42, 52)
CHIPS = ["Hash DB + feeds", "ClamAV + YARA", "Quarantine",
         "Cleanup / Docker / WSL", "Registry + Firewall",
         "Ransomware canary", "Scan-on-download", "Auto-update"]

FONT_CANDIDATES = [
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
    ("/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
     "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf"),
    ("/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
     "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"),
    ("C:/Windows/Fonts/segoeuib.ttf", "C:/Windows/Fonts/segoeui.ttf"),
]


def fonts():
    for bold, regular in FONT_CANDIDATES:
        if Path(bold).exists() and Path(regular).exists():
            return bold, regular
    raise SystemExit("no usable TTF font found for cover")


def make_png():
    bold_path, regular_path = fonts()
    img = Image.new("RGBA", (W, H), BG_TOP + (255,))
    # Vertical gradient background.
    grad = Image.new("RGB", (1, H))
    for y in range(H):
        t = y / (H - 1)
        grad.putpixel((0, y), tuple(int(BG_TOP[i] + (BG_BOTTOM[i] - BG_TOP[i]) * t)
                                    for i in range(3)))
    img.paste(grad.resize((W, H)), (0, 0))
    # Soft green radial glow behind the shield.
    glow = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse([60, 60, 560, 560], fill=(39, 204, 130, 70))
    img.alpha_composite(glow.filter(ImageFilter.GaussianBlur(90)))

    draw_shield(img, 285, 300, 310, 360)

    d = ImageDraw.Draw(img)
    title = ImageFont.truetype(bold_path, 88)
    tagline = ImageFont.truetype(regular_path, 38)
    small = ImageFont.truetype(regular_path, 30)
    chip_font = ImageFont.truetype(bold_path, 23)
    x = 560
    d.text((x, 104), "ShieldClean", font=title, fill=TEXT)
    d.text((x + 4, 220), "Windows antivirus", font=tagline, fill=GREEN)
    d.text((x + 4, 270), "C++ core · Rust GUI", font=tagline, fill=MUTED)

    # Feature chips, wrapped.
    cx, cy = x + 4, 352
    for chip in CHIPS:
        tw = d.textlength(chip, font=chip_font)
        if cx + tw + 36 > W - 40:
            cx, cy = x + 4, cy + 54
        d.rounded_rectangle([cx, cy, cx + tw + 36, cy + 44], radius=22,
                            fill=CHIP_BG, outline=(52, 74, 88), width=2)
        d.text((cx + 18, cy + 8), chip, font=chip_font, fill=TEXT)
        cx += tw + 52

    d.text((60, H - 58), "Coded by Muse", font=small, fill=MUTED)
    DOCS.mkdir(exist_ok=True)
    out = DOCS / "cover.png"
    img.convert("RGB").save(out)
    print("wrote", out)


def make_svg():
    chips = []
    cx, cy = 564, 352
    for chip in CHIPS:
        tw = len(chip) * 15 + 36
        if cx + tw > W - 40:
            cx, cy = 564, cy + 54
        chips.append(
            f'  <g><rect x="{cx}" y="{cy}" width="{tw}" height="44" rx="22" '
            f'fill="#1e2a34" stroke="#344a58" stroke-width="2"/>'
            f'<text x="{cx + tw / 2:.0f}" y="{cy + 30}" class="chip" '
            f'text-anchor="middle">{chip}</text></g>')
        cx += tw + 16
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#0d1117"/><stop offset="1" stop-color="#12201c"/>
    </linearGradient>
    <linearGradient id="shield" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#2ecc8c"/><stop offset="1" stop-color="#146e3e"/>
    </linearGradient>
    <radialGradient id="glow"><stop offset="0" stop-color="#27cc82" stop-opacity="0.35"/>
      <stop offset="1" stop-color="#27cc82" stop-opacity="0"/></radialGradient>
    <style>
      text {{ font-family: "Segoe UI", "DejaVu Sans", sans-serif; }}
      .title {{ font-size: 88px; font-weight: 700; fill: #f0f6fc; }}
      .tag {{ font-size: 40px; }} .chip {{ font-size: 25px; font-weight: 700; fill: #f0f6fc; }}
      .small {{ font-size: 30px; fill: #a0afbe; }}
    </style>
  </defs>
  <rect width="{W}" height="{H}" fill="url(#bg)"/>
  <circle cx="310" cy="310" r="280" fill="url(#glow)"/>
  <path d="M310 120 L475 181 C475 330 420 430 310 500 C200 430 145 330 145 181 Z"
        fill="url(#shield)" stroke="#78ebb4" stroke-width="5" stroke-linejoin="round"/>
  <path d="M310 152 L443 201 C443 322 398 405 310 462 C222 405 177 322 177 201 Z"
        fill="none" stroke="#ffffff" stroke-opacity="0.35" stroke-width="3"/>
  <polyline points="241,318 290,375 389,249" fill="none" stroke="#ffffff"
            stroke-width="36" stroke-linecap="round" stroke-linejoin="round"/>
  <text x="560" y="195" class="title">ShieldClean</text>
  <text x="564" y="258" class="tag" fill="#27cc82">Windows antivirus</text>
  <text x="564" y="308" class="tag" fill="#a0afbe">C++ core · Rust GUI</text>
{chr(10).join(chips)}
  <text x="60" y="{H - 28}" class="small">Coded by Muse</text>
</svg>
'''
    DOCS.mkdir(exist_ok=True)
    out = DOCS / "cover.svg"
    out.write_text(svg, encoding="utf-8")
    print("wrote", out)


if __name__ == "__main__":
    make_png()
    make_svg()
