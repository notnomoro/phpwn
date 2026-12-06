# -*- coding: utf-8 -*-
#
# phpwn — data model: targets, options, results
# © 2026 notnomoro — MIT — https://github.com/notnomoro/phpwn
#
"""Data model: targets, options, results and the shared knowledge lists."""

from __future__ import annotations

import urllib.parse
from dataclasses import dataclass, field
from typing import Optional

PROG = "phpwn"

SESSION_TEMPLATES = [
    "/tmp/sess_{sid}",
    "/var/lib/php/sessions/sess_{sid}",
    "/var/lib/php/session/sess_{sid}",
    "/var/lib/php5/sess_{sid}",
    "/var/lib/php7/sessions/sess_{sid}",
    "/var/tmp/sess_{sid}",
    "/var/tmp/php_sessions/sess_{sid}",
    "/tmp/php_sessions/sess_{sid}",
    "/run/php/sess_{sid}",
    "/usr/local/lib/php/sessions/sess_{sid}",
    "/usr/local/var/lib/php/sessions/sess_{sid}",
    "/opt/php/sessions/sess_{sid}",
    "/data/sessions/sess_{sid}",
    "/home/tmp/sess_{sid}",
    "C:/Windows/Temp/sess_{sid}",
    "C:/xampp/tmp/sess_{sid}",
]

# Tried first when the target looks like Windows.
WINDOWS_SESSION_TEMPLATES = [
    "C:/Windows/Temp/sess_{sid}",
    "C:/xampp/tmp/sess_{sid}",
    "C:/wamp64/tmp/sess_{sid}",
    "C:/wamp/tmp/sess_{sid}",
    "C:/laragon/tmp/sess_{sid}",
    "C:/php/sessions/sess_{sid}",
    "C:/UniServerZ/tmp/sess_{sid}",
]

LFI_PARAMS = [
    "page", "file", "include", "path", "template", "lang", "langue", "view",
    "p", "pg", "doc", "load", "read", "show", "content", "module", "dir",
    "src", "section", "layout", "theme", "config", "folder", "url", "uri",
    "route", "action", "name", "inc", "tpl", "site", "body", "menu", "tab",
]


@dataclass
class Target:
    url: str
    scheme: str
    host: str
    port: int
    path: str

    @property
    def tls(self) -> bool:
        return self.scheme == "https"

    @property
    def host_header(self) -> str:
        default = 443 if self.tls else 80
        return self.host if self.port == default else f"{self.host}:{self.port}"

    @property
    def label(self) -> str:
        return f"{self.host}:{self.port}"

    def merge(self, params: dict) -> str:
        parts = urllib.parse.urlsplit(self.url)
        query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        query += list(params.items())
        return urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path,
             urllib.parse.urlencode(query, doseq=True), ""))


def parse_target(raw: str) -> Target:
    raw = raw.strip()
    if not raw:
        raise ValueError("empty target")
    if "://" not in raw:
        raw = "http://" + raw
    parts = urllib.parse.urlsplit(raw)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError(f"invalid target: {raw}")
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return Target(raw, parts.scheme.lower(), parts.hostname, port, path)


@dataclass
class Options:
    timeout: float = 8.0
    insecure: bool = False
    user_agent: str = ""
    headers: dict = field(default_factory=dict)
    proxy: str = ""                   # http://127.0.0.1:8080 (Burp, ZAP, ...)

    rounds: int = 3
    window: float = 8.0
    chunk_bytes: int = 1024
    chunk_delay: float = 0.01
    max_body: int = 4 * 1024 * 1024
    poll_workers: int = 3
    max_candidates: int = 60
    traversal: bool = True
    all_paths: bool = False
    param_check: bool = True
    stub: bool = True
    fallback: bool = True
    race: str = "off"

    session_name: str = "PHPSESSID"
    progress_name: str = "PHP_SESSION_UPLOAD_PROGRESS"
    lfi_param: str = ""
    save_path: str = ""               # explicit session.save_path
    save_depth: int = 0
    command: str = "id"
    php: str = ""                     # PHP code to eval instead of a command
    where: str = "query"              # query | post | cookie
    inject: str = ""                  # raw URL template ({PATH}, {PARAM}, {VALUE})
    rate: float = 0.0                 # requests per minute, 0 = unlimited
    retries: int = 2
    max_params: int = 16
    extra_params: list = field(default_factory=list)  # from --param-wordlist
    force: bool = False
    clean: bool = False               # remove the planted stub afterwards
    dry_run: bool = False             # show the requests, send nothing volatile
    report: object = field(default=None, repr=False, compare=False)


@dataclass
class Result:
    target: str
    server: str = ""
    php_version: str = ""
    os: str = ""                      # linux | windows | ""
    verdict: str = "unknown"
    verdict_note: str = ""
    upload_progress: Optional[bool] = None
    php_detected: bool = True
    lfi_verified: bool = False
    lfi_param: str = ""
    session_path: str = ""
    stub: str = ""
    rce: bool = False
    method: str = ""
    output: str = ""
    elapsed: float = 0.0
    error: str = ""
    evidence: str = ""
    notes: list = field(default_factory=list)
    framework: str = ""
    sink: str = "unknown"             # confirmed | reactive | none | unknown
    sink_note: str = ""
    hints: list = field(default_factory=list)
    param_report: dict = field(default_factory=dict, repr=False)
    params: list = field(default_factory=list, repr=False)
    chain: object = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict:
        data = {k: getattr(self, k) for k in (
            "target", "server", "php_version", "os", "verdict", "verdict_note",
            "upload_progress", "php_detected", "lfi_verified", "lfi_param",
            "session_path", "stub", "rce", "method", "output", "error",
            "evidence", "notes", "framework", "sink", "sink_note", "hints")}
        data["params"] = self.param_report
        data["elapsed"] = round(self.elapsed, 2)
        return data
