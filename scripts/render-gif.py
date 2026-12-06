#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# phpwn — ANSI transcript to animated terminal GIF (dev tool)
# © 2026 notnomoro — MIT — https://github.com/notnomoro/phpwn
#
"""Render an .ansi transcript as an animated GIF terminal (needs Pillow).

    scripts/render-gif.py docs/screenshots/src/exploit-gif.ansi \
        docs/screenshots/exploit.gif

The transcript format is the same as render-term.py: real ESC bytes or the
visible U+241B (␛) symbol, first line "$ ..." is the typed command.  Extra
directives for the animation:

    #!pause:900        hold the current frame 900 ms (line not rendered)
    #!type             the next line is typed, not shown at once
    #!transient:600    the next line is shown for 600 ms, then removed
                       (for progress bars and other self-overwriting lines)

Lines starting with "$ " or "phpwn > " are always typed.  Everything else
appears line by line.  The GIF loops; the last frame holds ~2.5 s.

Pillow is a *dev* dependency for screenshots, not a runtime one: phpwn itself
stays standard-library only.
"""

import re
import sys
from pathlib import Path

PALETTE = {
    "31": "#e84c40", "32": "#e0b13c", "33": "#e0b13c", "34": "#a29e96",
    "35": "#9a9690", "36": "#e84c40", "37": "#a29e96", "90": "#78746d",
    "91": "#e84c40", "92": "#e0b13c", "93": "#e0b13c", "94": "#a29e96",
    "95": "#9a9690", "96": "#e84c40", "97": "#f2efe7",
    "38;5;208": "#e0b13c", "38;5;213": "#a29e96", "38;5;154": "#e0b13c",
    "38;5;141": "#9a9690",
}
FG = "#ddd8cd"
BG = "#111111"
BAR = "#1c1b19"
BORDER = "#484643"
DOTS = ("#e84c40", "#e0b13c", "#78746d")
CURSOR = "#f2efe7"

# Cabecera estilo banner: el mismo ASCII art que imprime phpwn
# (src/phpwn/output.py) en degradado rojo -> dorado, y la cadena debajo.
ART = (
    "██████╗ ██╗  ██╗██████╗ ██╗    ██╗███╗   ██╗",
    "██╔══██╗██║  ██║██╔══██╗██║    ██║████╗  ██║",
    "██████╔╝███████║██████╔╝██║ █╗ ██║██╔██╗ ██║",
    "██╔═══╝ ██╔══██║██╔═══╝ ██║███╗██║██║╚██╗██║",
    "██║     ██║  ██║██║     ╚███╔███╔╝██║ ╚████║",
    "╚═╝     ╚═╝  ╚═╝╚═╝      ╚══╝╚══╝ ╚═╝  ╚═══╝",
)
CHAIN = (
    ("session.upload_progress", "#9a9690"),
    (" → ", "#78746d"),
    ("LFI", "#e0b13c"),
    (" → ", "#78746d"),
    ("RCE", "#e84c40"),
)


def _lerp_hex(a: str, b: str, t: float) -> str:
    ca = (int(a[i:i + 2], 16) for i in (1, 3, 5))
    cb = (int(b[i:i + 2], 16) for i in (1, 3, 5))
    return "#{:02x}{:02x}{:02x}".format(
        *(round(x + (y - x) * t) for x, y in zip(ca, cb)))


ART_LINES = [(line, _lerp_hex("#e84c40", "#e0b13c", i / (len(ART) - 1)))
             for i, line in enumerate(ART)]
HEADER_CHARS = max([len(line) for line in ART]
                   + [sum(len(text) for text, _ in CHAIN)])
HEADER_LINES = len(ART) + 2  # arte + hueco + línea de la cadena
FONT_SIZE = 15
PAD_X, BAR_HEIGHT, PAD_TOP, PAD_BOTTOM = 18, 36, 12, 16
TYPE_MS = 42          # per keystroke (2 chars per frame)
LINE_MS = 170         # per revealed line
HOLD_MS = 2500        # last frame
TYPED_PREFIXES = ("$ ", "phpwn > ")

SGR = re.compile(r"\x1b\[([0-9;]*)m")

FONT_CANDIDATES = (
    "C:/Windows/Fonts/consola.ttf",
    "C:/Windows/Fonts/cour.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    "/System/Library/Fonts/Menlo.ttc",
)


def load_font():
    from PIL import ImageFont
    for path in FONT_CANDIDATES:
        if Path(path).is_file():
            return ImageFont.truetype(path, FONT_SIZE)
    return ImageFont.load_default()


def spans(line: str) -> list:
    runs, style = [], {}
    pos = 0
    for match in SGR.finditer(line):
        if match.start() > pos:
            runs.append((line[pos:match.start()], dict(style)))
        pos = match.end()
        codes = [n for n in match.group(1).split(";") if n != ""]
        if not codes or "0" in codes:
            style = {}
        if "1" in codes:
            style["bold"] = True
        joined = ";".join(codes)
        if joined in PALETTE:
            style["colour"] = PALETTE[joined]
        else:
            colour = next((PALETTE[n] for n in codes if n in PALETTE), None)
            if colour:
                style["colour"] = colour
    if pos < len(line):
        runs.append((line[pos:], dict(style)))
    return runs


def strip(line: str) -> str:
    return SGR.sub("", line)


def events(lines: list) -> list:
    """Transcript -> [(kind, payload)] with kind in type|line|pause|transient."""
    out = []
    force_type = False
    transient_ms = 0
    for line in lines:
        if line.startswith("#!pause:"):
            out.append(("pause", int(line.split(":", 1)[1])))
            continue
        if line.startswith("#!transient:"):
            transient_ms = int(line.split(":", 1)[1])
            continue
        if line.startswith("#!type"):
            force_type = True
            continue
        if transient_ms:
            out.append(("transient", (line, transient_ms)))
            transient_ms = 0
            continue
        if any(strip(line).startswith(p) for p in TYPED_PREFIXES) or force_type:
            out.append(("type", line))
            force_type = False
        else:
            out.append(("line", line))
    return out


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    from PIL import Image, ImageDraw

    source, target = Path(sys.argv[1]), Path(sys.argv[2])
    raw = source.read_text(encoding="utf-8", errors="replace")
    lines = raw.replace("␛", "\x1b").splitlines()

    font = load_font()
    probe = Image.new("RGB", (10, 10))
    draw = ImageDraw.Draw(probe)
    char_w = draw.textlength("M", font=font)
    line_h = int(FONT_SIZE * 1.55)

    shown = []
    for kind, payload in events(lines):
        if kind == "transient":
            shown.append(payload[0])
        elif kind != "pause":
            shown.append(payload)
    body_chars = max(max(len(strip(l)) for l in shown), HEADER_CHARS)
    width = int(PAD_X * 2 + char_w * max(40, body_chars + 2))
    head_h = line_h * HEADER_LINES + 10  # + separador bajo la cabecera
    height = BAR_HEIGHT + PAD_TOP + head_h + line_h * len(shown) + PAD_BOTTOM

    def frame(visible: list, typing: str = "") -> "Image":
        img = Image.new("RGB", (width, height), BG)
        pen = ImageDraw.Draw(img)
        pen.rectangle([0, 0, width - 1, BAR_HEIGHT], fill=BAR)
        pen.line([0, BAR_HEIGHT, width, BAR_HEIGHT], fill=BORDER)
        for index, colour in enumerate(DOTS):
            cx = 18 + index * 18
            pen.ellipse([cx - 5, BAR_HEIGHT // 2 - 5,
                         cx + 5, BAR_HEIGHT // 2 + 5], fill=colour)
        pen.text((width / 2, BAR_HEIGHT / 2), target.stem, font=font,
                 fill="#a29e96", anchor="mm")
        y = BAR_HEIGHT + PAD_TOP
        for text, colour in ART_LINES:
            pen.text((PAD_X, y), text, font=font, fill=colour)
            y += line_h
        y += line_h
        x = PAD_X
        for text, colour in CHAIN:
            pen.text((x, y), text, font=font, fill=colour)
            x += draw.textlength(text, font=font)
        y += line_h
        pen.line([PAD_X, y + 2, width - PAD_X, y + 2], fill=BORDER)
        y += 10
        for entry in visible:
            x = PAD_X
            for text, style in spans(entry):
                pen.text((x, y), text, font=font,
                         fill=style.get("colour", FG))
                x += draw.textlength(text, font=font)
            y += line_h
        if typing:
            x = PAD_X
            for text, style in spans(typing):
                pen.text((x, y), text, font=font,
                         fill=style.get("colour", FG))
                x += draw.textlength(text, font=font)
            pen.rectangle([x + 1, y, x + 1 + char_w, y + line_h - 3],
                          fill=CURSOR)
        pen.rectangle([0, 0, width - 1, height - 1], outline=BORDER)
        return img

    frames, delays = [], []

    def push(img, ms: int) -> None:
        frames.append(img)
        delays.append(ms)

    visible: list = []
    for kind, payload in events(lines):
        if kind == "pause":
            if frames:
                delays[-1] += payload
            continue
        if kind == "line":
            visible.append(payload)
            push(frame(visible), LINE_MS)
            continue
        if kind == "transient":
            line, ms = payload
            push(frame(visible + [line]), ms)
            continue
        typed = ""
        plain = strip(payload)
        steps = max(1, (len(plain) + 1) // 2)
        for step in range(steps + 1):
            upto = min(len(plain), step * 2)
            cursor_frame = frame(visible, plain[:upto] + "")
            if step == steps:
                visible.append(payload)
                push(frame(visible), LINE_MS + 120)
            else:
                push(cursor_frame, TYPE_MS)
    if not frames:
        frames.append(frame([]))
        delays.append(HOLD_MS)
    delays[-1] = HOLD_MS

    base = frames[0].convert("P", palette=Image.ADAPTIVE, colors=256)
    rest = [f.convert("RGB").quantize(palette=base) for f in frames[1:]]
    target.parent.mkdir(parents=True, exist_ok=True)
    base.save(target, save_all=True, append_images=rest, duration=delays,
              loop=0, optimize=True)
    size_kb = target.stat().st_size // 1024
    print(f"{target}  ({len(frames)} frames, {size_kb} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
