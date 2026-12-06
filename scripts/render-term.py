#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# phpwn — ANSI transcript to terminal SVG screenshot
# © 2026 notnomoro — MIT — https://github.com/notnomoro/phpwn
#
"""Turn a captured ANSI transcript into a terminal screenshot (SVG or HTML).

    phpwn diagnose ... --color always > /tmp/x.ansi
    scripts/render-term.py /tmp/x.ansi docs/screenshots/diagnose.svg
    scripts/render-term.py --html /tmp/x.ansi /tmp/diagnose.html

The transcript may contain real ESC bytes or the visible symbol U+241B (␛),
which keeps the .ansi files readable and diff-friendly in the repo.  When the
first line starts with "$ " it is rendered as the typed command.

SVG output is self-contained: no external fonts, no JavaScript — safe to embed
in a README on GitHub.
"""

import html
import math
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
FONT_SIZE = 13
LINE_HEIGHT = 20
PAD_X = 18
BAR_HEIGHT = 38
CHAR_W = 7.81  # advance of a 13px monospace glyph

SGR = re.compile(r"\x1b\[([0-9;]*)m")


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


def spans(line: str) -> list:
    """One line -> [(text, {colour, bold, dim}), ...] runs."""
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
        if "2" in codes:
            style["dim"] = True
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


def visible_len(line: str) -> int:
    return len(SGR.sub("", line))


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


def to_svg(title: str, command: str, lines: list) -> str:
    width_chars = max([visible_len(l) for l in lines] + [len(command) + 2, 40])
    width = int(math.ceil(PAD_X * 2 + width_chars * CHAR_W + 8))
    body_top = BAR_HEIGHT + 12
    height = body_top + LINE_HEIGHT * (len(lines) + (1 if command else 0)) + 14

    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}" '
        f'font-family="\'JetBrains Mono\',\'Cascadia Code\',Consolas,'
        f'\'DejaVu Sans Mono\',monospace" font-size="{FONT_SIZE}">',
        f'  <rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" '
        f'rx="10" fill="{BG}" stroke="{BORDER}"/>',
        f'  <path d="M0.5 10.5 a10 10 0 0 1 10 -10 h{width - 21} '
        f'a10 10 0 0 1 10 10 V{BAR_HEIGHT} H0.5 Z" fill="{BAR}"/>',
        f'  <line x1="0.5" y1="{BAR_HEIGHT}" x2="{width - 0.5}" '
        f'y2="{BAR_HEIGHT}" stroke="{BORDER}"/>',
        '  <circle cx="19" cy="19" r="5.5" fill="#ff5f57"/>',
        '  <circle cx="37" cy="19" r="5.5" fill="#febc2e"/>',
        '  <circle cx="55" cy="19" r="5.5" fill="#28c840"/>',
        f'  <text x="{width / 2}" y="23.5" fill="#a29e96" font-size="11.5" '
        f'text-anchor="middle">{html.escape(title)}</text>',
    ]
    y = body_top + FONT_SIZE
    if command:
        out.append(f'  <text x="{PAD_X}" y="{y}" fill="#a29e96">'
                   f'{html.escape(command)}</text>')
        y += LINE_HEIGHT
    for line in lines:
        if not visible_len(line):
            y += LINE_HEIGHT
            continue
        chunks = [f'  <text x="{PAD_X}" y="{y}" fill="{FG}">']
        for text, style in spans(line):
            attrs = []
            if style.get("colour"):
                attrs.append(f'fill="{style["colour"]}"')
            if style.get("bold"):
                attrs.append('font-weight="700"')
            if style.get("dim"):
                attrs.append('opacity="0.55"')
            attr = (" " + " ".join(attrs)) if attrs else ""
            chunks.append(f'<tspan{attr}>{html.escape(text)}</tspan>')
        chunks.append('</text>')
        out.append("".join(chunks))
        y += LINE_HEIGHT
    out.append('</svg>')
    return "\n".join(out) + "\n"


def to_html(title: str, command: str, lines: list) -> str:
    body_lines = []
    for line in lines:
        chunks = []
        for text, style in spans(line):
            css = []
            if style.get("bold"):
                css.append("font-weight:700")
            if style.get("dim"):
                css.append("opacity:.55")
            if style.get("colour"):
                css.append(f"color:{style['colour']}")
            if css:
                chunks.append(f'<span style="{";".join(css)}">'
                              f'{html.escape(text)}</span>')
            else:
                chunks.append(html.escape(text))
        body_lines.append("".join(chunks))
    body = "\n".join(body_lines)
    cmd = html.escape(command)
    return f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8"><title>{html.escape(title)}</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; padding:28px; background:
      radial-gradient(1200px 500px at 20% -10%, #332417 0%, #161210 55%, #100e0c 100%);
      font-family: "DejaVu Sans Mono", "Noto Sans Mono", monospace; }}
  .win {{ width:max-content; max-width:1100px; border-radius:12px; overflow:hidden;
      background:{BG}; border:1px solid {BORDER};
      box-shadow: 0 28px 70px rgba(0,0,0,.55); }}
  .bar {{ display:flex; align-items:center; gap:8px; padding:10px 14px;
      background:{BAR}; border-bottom:1px solid {BORDER}; }}
  .dot {{ width:11px; height:11px; border-radius:50%; }}
  .bar .t {{ margin-left:8px; color:#a29e96; font-size:12px; }}
  pre {{ margin:0; padding:18px 20px; font-size:13px; line-height:1.75;
      color:{FG}; white-space:pre; }}
  .cmd {{ color:#a29e96; }}
</style></head>
<body><div class="win">
  <div class="bar"><i class="dot" style="background:#ff5f57"></i>
    <i class="dot" style="background:#febc2e"></i>
    <i class="dot" style="background:#28c840"></i>
    <span class="t">{html.escape(title)}</span></div>
  <pre><span class="cmd">{cmd}</span>
{body}</pre>
</div></body></html>
"""


def main() -> int:
    args = sys.argv[1:]
    as_html = "--html" in args
    if as_html:
        args.remove("--html")
    if len(args) != 2:
        print(__doc__)
        return 2
    source, target = Path(args[0]), Path(args[1])
    raw = source.read_text(encoding="utf-8", errors="replace")
    lines = raw.replace("␛", "\x1b").splitlines()
    command = lines[0] if lines and lines[0].startswith("$ ") else ""
    rest = lines[1:] if command else lines
    # El banner de phpwn va tras el comando tecleado, como en la terminal.
    rest = banner_ansi() + rest
    title = target.stem
    target.parent.mkdir(parents=True, exist_ok=True)
    if as_html:
        target.write_text(to_html(title, command, rest), encoding="utf-8")
    else:
        target.write_text(to_svg(title, command, rest), encoding="utf-8")
    print(target)
    return 0


if __name__ == "__main__":
    sys.exit(main())
