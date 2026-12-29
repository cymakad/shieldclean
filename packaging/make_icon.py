"""Generate packaging/shieldclean.png and shieldclean.ico.

The repo is pushed as text only, so the binary icon files are generated
at build time (CI runs this before PyInstaller/Inno Setup). Locally:
    python packaging/make_icon.py
Requires Pillow.
"""
from pathlib import Path

from PIL import Image, ImageDraw

HERE = Path(__file__).resolve().parent
S = 256


def draw(size=S):
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    k = size / 256.0
    # Shield outline: top edge, curved sides to a bottom point.
    shield = [
        (128 * k, 14 * k), (218 * k, 44 * k), (218 * k, 120 * k),
        (200 * k, 182 * k), (128 * k, 242 * k), (56 * k, 182 * k),
        (38 * k, 120 * k), (38 * k, 44 * k),
    ]
    d.polygon(shield, fill=(23, 92, 168, 255))
    inner = [
        (128 * k, 34 * k), (198 * k, 58 * k), (198 * k, 118 * k),
        (184 * k, 170 * k), (128 * k, 220 * k), (72 * k, 170 * k),
        (58 * k, 118 * k), (58 * k, 58 * k),
    ]
    d.polygon(inner, fill=(37, 132, 216, 255))
    # Check mark.
    w = max(2, int(20 * k))
    d.line([(86 * k, 130 * k), (116 * k, 160 * k), (174 * k, 92 * k)],
           fill=(255, 255, 255, 255), width=w, joint="curve")
    r = w // 2
    for x, y in [(86, 130), (174, 92)]:
        d.ellipse([(x * k - r, y * k - r), (x * k + r, y * k + r)],
                  fill=(255, 255, 255, 255))
    return img


def main():
    img = draw()
    img.save(HERE / "shieldclean.png")
    img.save(HERE / "shieldclean.ico",
             sizes=[(16, 16), (24, 24), (32, 32), (48, 48),
                    (64, 64), (128, 128), (256, 256)])
    print("wrote", HERE / "shieldclean.png", "and", HERE / "shieldclean.ico")


if __name__ == "__main__":
    main()
