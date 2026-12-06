# -*- coding: utf-8 -*-
#
# phpwn — terminal output: colour, icons, banner
# © 2026 notnomoro — MIT — https://github.com/notnomoro/phpwn
#
"""Terminal output: colour, icons and the banner.

Human output goes to stderr so stdout stays clean for JSON, results and
command output.  Colour follows the usual rules: off when stdout is not a
TTY, off with ``NO_COLOR``, forced with ``--color always``.  Icons fall back
to plain ASCII when the terminal cannot print UTF-8 (or with ``--no-icons``),
which keeps legacy Windows consoles readable.
"""

from __future__ import annotations

import os
import sys
import threading
import time

COLOURS = {
    "reset": "0", "bold": "1", "dim": "2", "ul": "4", "rev": "7",
    "red": "91", "green": "92", "yellow": "93", "blue": "94",
    "magenta": "95", "cyan": "96", "grey": "90", "white": "97",
    "bred": "31", "bgreen": "32", "byellow": "33", "bblue": "34",
    "bmagenta": "35", "bcyan": "36", "bgrey": "37", "orange": "38;5;208",
    "pink": "38;5;213", "lime": "38;5;154", "violet": "38;5;141",
}
_COLOUR_ON = True
_ICONS_UTF8 = True

# Unicode glyphs; the ASCII fallback keeps the same semantic slot.
ICON = {
    "info": "◆", "ok": "✔", "warn": "▲", "err": "✖", "step": "▸",
    "bullet": "•", "arrow": "→", "php": "🐘", "net": "🌐", "file": "📄",
    "dir": "📁", "key": "🔑", "bolt": "⚡", "shell": "🐚", "skull": "💀",
    "search": "🔎", "box": "📦", "save": "💾", "list": "📋", "lock": "🔒",
    "target": "🎯", "check": "✅", "cross": "❌", "gear": "⚙", "seed": "🌱",
    "plug": "🔌", "wave": "📡", "dl": "⬇", "ul": "⬆",
}
ASCII_ICON = {
    "info": "[i]", "ok": "[+]", "warn": "[!]", "err": "[-]", "step": ">",
    "bullet": "*", "arrow": "->", "php": "php", "net": "net", "file": "file",
    "dir": "dir", "key": "key", "bolt": "*", "shell": "sh", "skull": "XX",
    "search": "find", "box": "box", "save": "save", "list": "list",
    "lock": "lock", "target": "tgt", "check": "[ok]", "cross": "[x]",
    "gear": "cfg", "seed": "seed", "plug": "plug", "wave": "((.))",
    "dl": "v", "ul": "^",
}


def icon(name: str) -> str:
    """The glyph for *name*, honouring the ASCII fallback."""
    return (ICON if _ICONS_UTF8 else ASCII_ICON).get(name, "?")


def c(text: str, *styles: str) -> str:
    if not _COLOUR_ON:
        return text
    codes = ";".join(COLOURS[s] for s in styles if s in COLOURS)
    return f"\033[{codes}m{text}\033[0m" if codes else text


def rgb(hex_colour: str) -> str:
    """Truecolor helper: '#ff8800' -> an ANSI escape usable in gradients."""
    value = hex_colour.lstrip("#")
    r, g, b = (int(value[i:i + 2], 16) for i in (0, 2, 4))
    return f"\033[38;2;{r};{g};{b}m" if _COLOUR_ON else ""


def gradient(text: str, *stops: str) -> str:
    """Colour each visible character along a list of colour stops.

    Stops are palette names from :data:`COLOURS` or ``#rrggbb`` hex values.
    """
    if not _COLOUR_ON or not text or not stops:
        return text
    painted = []
    span = max(1, len(text) - 1)
    for index, char in enumerate(text):
        if char == " ":
            painted.append(char)
            continue
        stop = stops[min(len(stops) - 1, index * len(stops) // (span + 1))]
        if stop.startswith("#"):
            painted.append(rgb(stop) + char + "\033[0m")
        else:
            painted.append(c(char, stop))
    return "".join(painted)


def _enable_windows_ansi() -> None:
    """Ask the Windows console for virtual-terminal processing (no-op away)."""
    if os.name != "nt":  # pragma: no cover - platform specific
        return
    try:  # pragma: no cover - needs a real Windows console
        import ctypes
        kernel32 = ctypes.windll.kernel32
        for device in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            handle = kernel32.GetStdHandle(device)
            mode = ctypes.c_ulong()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:  # noqa: BLE001
        pass


def configure(colour: str = "auto", no_color: bool = False,
              no_icons: bool = False) -> None:
    """Apply the global colour/icon policy once per process."""
    global _COLOUR_ON, _ICONS_UTF8
    _enable_windows_ansi()
    _COLOUR_ON = (colour == "always"
                  or (not no_color
                      and os.environ.get("NO_COLOR") is None
                      and sys.stdout.isatty()))
    encoding = (getattr(sys.stdout, "encoding", None) or "").lower()
    _ICONS_UTF8 = not no_icons and "utf" in encoding


class Log:
    """Thread-safe logger; ``out`` is stdout (pipeable), the rest stderr."""

    def __init__(self, verbose: bool = False, quiet: bool = False,
                 prefix: str = ""):
        self.verbose_on = verbose
        self.quiet = quiet
        self.prefix = prefix
        self._lock = threading.Lock()
        self.t0 = time.monotonic()

    def stamp(self) -> str:
        """Elapsed '[mm:ss.d]' since this logger was created."""
        elapsed = time.monotonic() - self.t0
        minutes = int(elapsed // 60)
        seconds = elapsed - minutes * 60
        return c(f"[{minutes:02d}:{seconds:04.1f}]", "bgrey")

    def _emit(self, text: str) -> None:
        with self._lock:
            print(text, file=sys.stderr, flush=True)

    def _tag(self, glyph: str, colour: str, msg: str) -> None:
        prefix = c(self.prefix, "grey") if self.prefix else ""
        self._emit(f"{prefix}{self.stamp()} {c(glyph, colour)} {msg}")

    def raw(self, text: str = "") -> None:
        self._emit(text)

    def out(self, text: str = "") -> None:
        """Result output: stdout, so it can be piped."""
        with self._lock:
            print(text, file=sys.stdout, flush=True)

    def info(self, msg: str) -> None:
        self._tag(icon("info"), "cyan", msg)

    def ok(self, msg: str) -> None:
        self._tag(icon("ok"), "lime", msg)

    def warn(self, msg: str) -> None:
        self._tag(icon("warn"), "yellow", msg)

    def error(self, msg: str) -> None:
        self._tag(icon("err"), "red", msg)

    def step(self, msg: str) -> None:
        if not self.quiet:
            self._tag(icon("step"), "blue", msg)

    def detail(self, msg: str) -> None:
        if not self.quiet:
            self._emit(f"    {self.stamp()} {c('·', 'bgrey')} {c(msg, 'grey')}")

    def debug(self, msg: str) -> None:
        if self.verbose_on:
            self._emit(f"    {self.stamp()} {c(icon('gear') + ' ' + msg, 'bgrey')}")

    def phase(self, num: int, total: int, name: str, note: str = "",
              colour: str = "blue") -> None:
        """Numbered chain phase header, e.g. 01/03 DISCOVER."""
        if self.quiet:
            return
        prefix = c(self.prefix, "grey") if self.prefix else ""
        tag = (c(f"{num:02d}", colour, "bold") + c(f"/{total:02d}", "bgrey")
               + " " + c(name, colour, "bold"))
        self._emit(f"{prefix}{self.stamp()} {tag}"
                   + (c("  " + note, "bgrey") if note else ""))

    def progress(self, text: str) -> None:
        """Transient single-line progress (overwrites itself; needs a TTY)."""
        if self.quiet or not sys.stderr.isatty():
            return
        with self._lock:
            sys.stderr.write("\r\x1b[K" + text)
            sys.stderr.flush()

    def clear_progress(self) -> None:
        if not sys.stderr.isatty():
            return
        with self._lock:
            sys.stderr.write("\r\x1b[K")
            sys.stderr.flush()

    def sparkle(self) -> None:
        """Decorative separator printed just before a result panel (stdout)."""
        if self.quiet:
            return
        pattern = ("  ✦  ·  +  ·  ✦  ·  +  ·  ✦  ·  +  ·  ✦  ·  +  ·  ✦  ·  +"
                   "  ·  ✦")
        self.out(gradient(pattern, "#ff2e4d", "#ff7a38", "#ffb03d",
                          "#56d4dd", "#d2a8ff"))

    def rule(self, label: str = "", colour: str = "bcyan") -> None:
        """A horizontal section separator with an optional label."""
        width = 64
        if label:
            head = f"── {label} "
            pad = "─" * max(0, width - len(label) - 4)
            self._emit(c(head, colour, "bold") + c(pad, "bgrey"))
        else:
            self._emit(c("─" * width, "bgrey"))

    def kv(self, glyph: str, key: str, value: str,
           vcolour: str = "white") -> None:
        """Aligned key/value row used by the result panels (stdout)."""
        self.out(f"   {c(glyph, 'bgrey')} {c(f'{key:<11}', 'bgrey')}"
                 f"{c(value, vcolour)}")


# --------------------------------------------------------------------------- #
# banner
# --------------------------------------------------------------------------- #

BANNER_ART = (
    "           __",
    "     ____ / /_  ____  _      __  ____",
    "    / __ \\/ __ \\/ __ \\| | /| / // __ \\",
    "   / /_/ // / / // /_/ /| |/ |/ / / / / /",
    "  / .___//_/ /_// .___/|__/|__/  /_/ /_/",
    " /_/          /_/",
)
# Full-spectrum gradient: crimson -> ember -> amber -> cyan -> violet.
BANNER_STOPS = ("#ff2e4d", "#ff7a38", "#ffb03d", "#56d4dd", "#d2a8ff")


def print_banner(log: Log, version: str) -> None:
    if log.quiet:
        return
    edge = "▄" * 46
    log.raw("")
    log.raw("  " + gradient(edge, "#ff2e4d", "#ffb03d", "#56d4dd", "#d2a8ff"))
    for line in BANNER_ART:
        log.raw("  " + gradient(line, *BANNER_STOPS))
    log.raw("  " + gradient(edge, "#d2a8ff", "#56d4dd", "#ffb03d", "#ff2e4d"))
    log.raw("   " + c(icon("bolt"), "yellow") + " "
            + c("session.upload_progress", "pink", "bold")
            + c("  →  ", "bgrey") + c("LFI", "cyan", "bold")
            + c("  →  ", "bgrey") + c("RCE", "lime", "bold"))
    log.raw("   " + c("✦", "violet") + " "
            + c("by notnomoro", "violet")
            + c(f" · v{version} · ", "bgrey")
            + c("automatic sink discovery and command execution", "bgrey"))
    log.raw("   " + c(icon("skull"), "bred") + " "
            + c("CVE-2026-109618", "byellow") + c(" · ", "bgrey")
            + c("CVE-2026-109619", "byellow"))
    log.raw("   " + c(icon("lock"), "bgrey") + " "
            + c("authorized testing only", "bgrey", "dim"))
    log.raw("")
