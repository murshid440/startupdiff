#!/usr/bin/env python3
"""Regenerate docs/demo.gif. Needs Pillow and a DejaVu Sans Mono font.

    python3 tools/make_demo_gif.py

The frames show the README example: wrapping an installer with
`startupdiff run` and reading the receipt. Output text is illustrative,
matching the confined-fixture tests in tests/test_install_scenarios.py.
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

COMMAND = "$ startupdiff run -- sh install.sh"
OUTPUT = [
    ("2 things will now run by themselves, 1 grants access", "warn"),
    ("Runs by itself", "head"),
    ("  added Cron /etc/cron.d frobnicate  | undo: vi /etc/cron.d/frobnicate", "text"),
    ("  changed Shell startup ~/.bashrc [1 line redacted]  | undo: vi ~/.bashrc", "text"),
    ("Grants access", "head"),
    ("  added SSH keys ~/.ssh/authorized_keys [1 line redacted]  | undo: vi ~/.ssh/authorized_keys", "text"),
    ("Other", "head"),
    ("  added Installed command ~/.local/bin frobnicate  | undo: vi ~/.local/bin/frobnicate", "text"),
    ("Command exit 0", "dim"),
    ("$ echo $?  # 1 = something now runs by itself or grants access", "cmd"),
    ("1", "warn"),
]
COLORS = {"bg": (13, 17, 23), "bar": (22, 27, 34), "text": (201, 209, 217),
          "cmd": (126, 231, 135), "head": (88, 166, 255),
          "warn": (255, 166, 87), "dim": (139, 148, 158)}
WIDTH, LINE, PAD, TOP = 960, 24, 22, 52
HEIGHT = TOP + LINE * (len(OUTPUT) + 2) + PAD


def font(size=15):
    for candidate in ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
                      "/System/Library/Fonts/Menlo.ttc"):
        if Path(candidate).exists():
            return ImageFont.truetype(candidate, size)
    return ImageFont.load_default()


def frame(typed, shown):
    image = Image.new("RGB", (WIDTH, HEIGHT), COLORS["bg"])
    draw = ImageDraw.Draw(image)
    draw.rectangle([0, 0, WIDTH, 38], fill=COLORS["bar"])
    for index, color in enumerate(((255, 95, 86), (255, 189, 46), (39, 201, 63))):
        draw.ellipse([16 + index * 24, 13, 28 + index * 24, 25], fill=color)
    draw.text((WIDTH // 2 - 60, 10), "startupdiff", font=font(15), fill=COLORS["dim"])
    y = TOP
    draw.text((PAD, y), COMMAND[:typed], font=font(), fill=COLORS["cmd"])
    if typed < len(COMMAND):
        x = PAD + draw.textlength(COMMAND[:typed], font=font())
        draw.rectangle([x + 2, y + 2, x + 11, y + 20], fill=COLORS["text"])
    y += LINE
    for text, kind in OUTPUT[:shown]:
        draw.text((PAD, y), text, font=font(), fill=COLORS[kind])
        y += LINE
    return image


def main():
    frames, durations = [], []
    for typed in range(0, len(COMMAND) + 1, 3):
        frames.append(frame(typed, 0))
        durations.append(45)
    frames.append(frame(len(COMMAND), 0))
    durations.append(500)
    for shown in range(1, len(OUTPUT) + 1):
        frames.append(frame(len(COMMAND), shown))
        durations.append(420)
    durations[-1] = 2600
    target = Path(__file__).parent.parent / "docs" / "demo.gif"
    frames[0].save(target, save_all=True, append_images=frames[1:],
                   duration=durations, loop=0, optimize=True)
    print(target, target.stat().st_size, "bytes")


if __name__ == "__main__":
    main()
