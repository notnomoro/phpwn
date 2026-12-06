# -*- coding: utf-8 -*-
#
# phpwn — fingerprint: PHP version, OS, phpinfo, upload progress
# © 2026 notnomoro — MIT — https://github.com/notnomoro/phpwn
#
"""Fingerprinting: server, PHP version, OS hint, phpinfo, upload progress.

Nothing here fires the chain.  The verdict matrix only says which branch
carries a fix; an EOL branch is a warning, not a promise — the sink verdict
from :mod:`phpwn.discovery` is what decides whether the race is worth it.
"""

from __future__ import annotations

import re
import secrets
import socket
from typing import Optional

from . import __version__
from .http import open_socket
from .models import LFI_PARAMS, PROG, Result

# First release of each branch that carries the fix.
FIXED_IN = {
    (8, 2): (8, 2, 35),
    (8, 3): (8, 3, 36),
    (8, 4): (8, 4, 27),
    (8, 5): (8, 5, 12),
}

DEFAULT_UA = f"{PROG}/{__version__} (authorized security testing)"


def parse_version(text: str) -> Optional[tuple]:
    if not text:
        return None
    m = re.search(r"PHP[/ ]?(\d+)\.(\d+)\.(\d+)", text, re.I)
    return tuple(int(x) for x in m.groups()) if m else None


def version_verdict(version: Optional[tuple]) -> tuple:
    if not version:
        return "unknown", "PHP version not exposed"
    major, minor, _patch = version
    branch = (major, minor)
    if branch < (5, 4):
        return "unknown", f"{major}.{minor} predates the affected range"
    if branch <= (8, 1):
        return "vulnerable", "EOL branch, no fix was released"
    fixed = FIXED_IN.get(branch)
    if fixed is None:
        return "unknown", f"branch {major}.{minor} is not in the known matrix"
    text = ".".join(map(str, fixed))
    if version < fixed:
        return "vulnerable", f"fixed in {text}"
    return "patched", f"fixed in {text}"


def detect_os(headers: dict, body: str = "") -> str:
    """'windows' / 'linux' / '' from the Server and X-Powered-By headers."""
    blob = " ".join(str(v) for k, v in headers.items()
                    if k.lower() in ("server", "x-powered-by")).lower()
    if "win" in blob or "microsoft-iis" in blob:
        return "windows"
    if any(sign in blob for sign in
           ("debian", "ubuntu", "centos", "fedora", "rhel", "alpine",
            "unix", "linux", "freebsd")):
        return "linux"
    return ""


def fingerprint(client, target, log) -> Result:
    res = Result(target=target.url)
    response = client.get(target.url)
    if response.status == 0:
        res.error = f"connection failed: {response.error}"
        return res
    res.server = response.headers.get("Server", "")
    powered = response.headers.get("X-Powered-By", "")
    version = parse_version(powered) or parse_version(res.server)
    if not version and response.body:
        version = parse_version(response.body[:200000])
    res.php_version = ".".join(map(str, version)) if version else ""
    res.verdict, res.verdict_note = version_verdict(version)
    res.os = detect_os(response.headers, response.body)
    res.php_detected = (bool(version)
                        or "php" in (res.server + " " + powered).lower()
                        or "php" in response.body[:4000].lower())
    log.detail(f"server       {res.server or '?'}")
    log.detail(f"php          {res.php_version or 'not disclosed'}"
               f" ({res.verdict}: {res.verdict_note})")
    if res.os:
        log.detail(f"os           {res.os} (by headers)")
    return res


def probe_upload_progress(client, target, opts) -> Optional[bool]:
    """Heuristic: PHP answers the multipart POST with a session cookie once the
    upload-progress handler initialised the session.  No cookie is sent on
    purpose, so a Set-Cookie in the answer means the request started a session."""
    boundary = "----" + PROG + secrets.token_hex(8)
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{opts.progress_name}"\r\n\r\n'
        f"{PROG}probe\r\n"
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="p.bin"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\nprobe\r\n"
        f"--{boundary}--\r\n").encode()
    try:
        sock = open_socket(target.host, target.port, target.tls,
                           opts.insecure, opts.timeout, proxy=opts.proxy)
        sock.sendall(
            f"POST {target.path} HTTP/1.1\r\n"
            f"Host: {target.host_header}\r\n"
            f"User-Agent: {opts.user_agent}\r\n"
            f"Content-Type: multipart/form-data; boundary={boundary}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n".encode() + body)
        sock.settimeout(min(opts.timeout, 5))
        raw = b""
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw += chunk
        except socket.timeout:
            pass
        sock.close()
        head = raw.decode("utf-8", "replace").split("\r\n\r\n", 1)[0]
        match = re.search(r"set-cookie:\s*([A-Za-z0-9_]+)=", head, re.I)
        if match:
            if match.group(1) != opts.session_name:
                opts.session_name = match.group(1)  # php.ini session.name
            return True
        return f"{opts.session_name}=" in head
    except Exception:  # noqa: BLE001
        return None


def fetch_phpinfo(client, target, log) -> dict:
    info = {"save_path": "", "depth": 0, "session_name": "",
            "progress_name": "", "progress_enabled": None, "cleanup": None,
            "source": "", "disabled": "", "open_basedir": "", "system_os": ""}
    root = target.url.split("?")[0].rstrip("/")
    page = ""
    base = client.get(target.url)
    if base.status and "session.save_path" in base.body:
        page, info["source"] = base.body, target.url
    if not page:
        for candidate in ("phpinfo.php", "info.php", "php_info.php",
                          "test.php", "?phpinfo=1"):
            url = root + "/" + candidate
            response = client.get(url)
            if response.status == 200 and "session.save_path" in response.body:
                page, info["source"] = response.body, url
                break
    if not page:
        return info

    def value(key: str) -> str:
        m = re.search(rf"{re.escape(key)}\s*</td>\s*<td[^>]*>\s*(.*?)\s*</td>",
                      page, re.S)
        if not m:
            return ""
        val = re.sub(r"<[^>]+>", "", m.group(1)).strip()
        return "" if val in ("no value", "no", "-") else val

    save_path = value("session.save_path")
    if save_path:
        m = re.match(r"^(\d+)\s*;\s*(.+)$", save_path)
        if m:
            info["depth"] = int(m.group(1))
            save_path = m.group(2).strip()
        info["save_path"] = save_path.rstrip("/")
    info["session_name"] = value("session.name")
    info["progress_name"] = value("session.upload_progress.name")
    enabled = value("session.upload_progress.enabled")
    cleanup = value("session.upload_progress.cleanup")
    if enabled:
        info["progress_enabled"] = enabled.lower() in ("on", "1", "true")
    if cleanup:
        info["cleanup"] = cleanup.lower() in ("on", "1", "true")
    info["disabled"] = value("disable_functions")
    info["open_basedir"] = value("open_basedir")
    system = value("System").lower()
    if "windows" in system:
        info["system_os"] = "windows"
    elif "linux" in system or "darwin" in system or "bsd" in system:
        info["system_os"] = "linux"
    if info["disabled"]:
        log.detail(f"disabled     {info['disabled']}")
    if info["open_basedir"]:
        log.detail(f"open_basedir {info['open_basedir']}")
    if info["save_path"]:
        log.detail(f"save_path    {info['save_path']}"
                   + (f" (depth {info['depth']})" if info["depth"] else "")
                   + f"  [{info['source']}]")
    for key, label in (("session_name", "session.name"),
                       ("progress_name", "progress.name")):
        if info[key]:
            log.detail(f"{label:<12} {info[key]}")
    return info


def scrape_param_names(body: str) -> list:
    keys = re.findall(r"[?&]([A-Za-z0-9_\-]{1,24})=", body or "")
    keys += re.findall(
        r"""<input[^>]*\bname\s*=\s*["']([A-Za-z0-9_\-]{1,24})["']""",
        body or "", re.I)
    ordered, seen = [], set()
    for key in keys:
        if key.lower() in seen:
            continue
        seen.add(key.lower())
        ordered.append(key)
    known = [k.lower() for k in LFI_PARAMS]
    ordered.sort(key=lambda k: (k.lower() not in known,
                                known.index(k.lower())
                                if k.lower() in known else 99))
    return ordered
