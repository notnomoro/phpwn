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

# Colores tal y como los emite phpwn (src/phpwn/output.py: COLOURS).
PALETTE = {
    "31": "#ff7b72", "32": "#7ee787", "33": "#f2cc60", "34": "#79c0ff",
    "35": "#d2a8ff", "36": "#56d4dd", "37": "#c9d4e0", "90": "#8b949e",
    "91": "#ff7b72", "92": "#7ee787", "93": "#f2cc60", "94": "#79c0ff",
    "95": "#d2a8ff", "96": "#56d4dd", "97": "#ffffff",
    "38;5;208": "#ffa657", "38;5;213": "#ff93c6", "38;5;154": "#b8f35b",
    "38;5;141": "#d2a8ff",
}
FG = "#e2e9f2"
BG = "#111111"
BAR = "#1c1b19"
BORDER = "#484643"
DOTS = ("#ff5f57", "#febc2e", "#28c840")
CURSOR = "#f2efe7"

# Réplica del banner que imprime phpwn al arrancar (src/phpwn/output.py):
# arte slant con degradado de espectro completo, idéntico al real.
ART = (
    "           __",
    "     ____ / /_  ____  _      __  ____",
    "    / __ \\/ __ \\/ __ \\| | /| / // __ \\",
    "   / /_/ // / / // /_/ /| |/ |/ / / / /",
    "  / .___//_/ /_// .___/|__/|__/  /_/ /_/",
    " /_/          /_/",
)
ART_STOPS = ("#ff2e4d", "#ff7a38", "#ffb03d", "#56d4dd", "#d2a8ff")
EDGE_STOPS = ("#ff2e4d", "#ffb03d", "#56d4dd", "#d2a8ff")


def tool_version() -> str:
    try:
        pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
        match = re.search(r'(?m)^version\s*=\s*"([^"]+)"',
                          pyproject.read_text(encoding="utf-8"))
        if match:
            return match.group(1)
    except OSError:
        pass
    return "1.0.0"


def banner_ansi() -> list:
    """El banner de phpwn como líneas ANSI, igual que sale de la terminal."""
    def grad(text: str, stops: tuple) -> str:
        span = max(1, len(text) - 1)
        out = []
        for i, ch in enumerate(text):
            if ch == " ":
                out.append(ch)
                continue
            colour = stops[min(len(stops) - 1, i * len(stops) // (span + 1))]
            r, g, b = (int(colour[j:j + 2], 16) for j in (1, 3, 5))
            out.append(f"\x1b[38;2;{r};{g};{b}m{ch}\x1b[0m")
        return "".join(out)

    def c(text: str, code: str, bold: bool = False) -> str:
        return f"\x1b[{code}{';1' if bold else ''}m{text}\x1b[0m"

    edge = "▄" * 46
    lines = ["", "  " + grad(edge, EDGE_STOPS)]
    lines += ["  " + grad(line, ART_STOPS) for line in ART]
    lines.append("  " + grad(edge, tuple(reversed(EDGE_STOPS))))
    lines.append("   " + c("*", "33") + " "
                 + c("session.upload_progress", "38;5;213", bold=True)
                 + c("  →  ", "90") + c("LFI", "36", bold=True)
                 + c("  →  ", "90") + c("RCE", "38;5;154", bold=True))
    lines.append("   " + c("by notnomoro", "38;5;141")
                 + c(f" · v{tool_version()} · ", "90")
                 + c("automatic sink discovery and command execution", "90"))
    lines.append("   " + c("XX", "31") + " "
                 + c("CVE-2026-109618", "33") + c(" · ", "90")
                 + c("CVE-2026-109619", "33"))
    lines.append("   " + c("authorized testing only", "90"))
    lines.append("")
    return lines


def xterm256(code: int) -> str:
    """Colour hex for an xterm-256 palette index."""
    if code < 16:
        return PALETTE.get(str(code), FG)
    if code < 232:
        code -= 16
        r, g, b = code // 36, (code % 36) // 6, code % 6
        to_hex = lambda v: "00" if v == 0 else f"{55 + v * 40:02x}"  # noqa: E731
        return f"#{to_hex(r)}{to_hex(g)}{to_hex(b)}"
    grey = 8 + (code - 232) * 10
    return f"#{grey:02x}{grey:02x}{grey:02x}"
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
FONT_BOLD_CANDIDATES = (
    "C:/Windows/Fonts/consolab.ttf",
    "C:/Windows/Fonts/courbd.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
    "/System/Library/Fonts/Menlo.ttc",
)


def load_font(candidates=FONT_CANDIDATES):
    from PIL import ImageFont
    for path in candidates:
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
        core = ";".join(n for n in codes if n not in ("0", "1", "2"))
        if joined in PALETTE:
            style["colour"] = PALETTE[joined]
        elif core in PALETTE:
            style["colour"] = PALETTE[core]
        elif codes and codes[0] == "38" and len(codes) >= 3 and codes[1] == "5":
            style["colour"] = xterm256(int(codes[2]))
        elif codes and codes[0] == "38" and len(codes) >= 5 and codes[1] == "2":
            style["colour"] = "#" + "".join(f"{int(v):02x}" for v in codes[2:5])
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
    # El banner de phpwn va tras el comando tecleado, como en la terminal.
    insert_at = 1 if lines and lines[0].startswith("$ ") else 0
    lines = lines[:insert_at] + banner_ansi() + lines[insert_at:]
    lines = [line.replace("✦", "*") for line in lines]  # Consolas no tiene ✦

    font = load_font()
    font_bold = load_font(FONT_BOLD_CANDIDATES)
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
    width = int(PAD_X * 2 + char_w * max(40, max(len(strip(l)) for l in shown) + 2))
    height = BAR_HEIGHT + PAD_TOP + line_h * len(shown) + PAD_BOTTOM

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
        for entry in visible:
            x = PAD_X
            for text, style in spans(entry):
                run_font = font_bold if style.get("bold") else font
                pen.text((x, y), text, font=run_font,
                         fill=style.get("colour", FG))
                x += draw.textlength(text, font=run_font)
            y += line_h
        if typing:
            x = PAD_X
            for text, style in spans(typing):
                run_font = font_bold if style.get("bold") else font
                pen.text((x, y), text, font=run_font,
                         fill=style.get("colour", FG))
                x += draw.textlength(text, font=run_font)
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
