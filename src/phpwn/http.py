# -*- coding: utf-8 -*-
#
# phpwn — the single network door: HTTP client, sockets, CONNECT
# © 2026 notnomoro — MIT — https://github.com/notnomoro/phpwn
#
"""The single network door.

Everything (fingerprint, discovery, poller, stub) goes through
:class:`HttpClient`, so the rate limit, retries, timeout and proxy are a
property of the client, not of each loop.  Raw sockets (the poisoned upload,
the upload-progress probe) go through :func:`open_socket`, which can tunnel
with HTTP CONNECT when ``--proxy`` is set — the whole chain stays visible in
Burp or ZAP.
"""

from __future__ import annotations

import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

MAX_GET_BODY = 4 * 1024 * 1024


@dataclass
class HttpResponse:
    status: int
    body: str
    headers: dict
    url: str
    error: str = ""

    def cookie(self, name: str) -> str:
        raw = "\n".join(str(v) for k, v in self.headers.items()
                        if k.lower() == "set-cookie")
        m = re.search(rf"(?:^|[;,\s]){re.escape(name)}=([^;,\s]+)", raw)
        return m.group(1) if m else ""


def parse_proxy(proxy: str) -> tuple:
    """'127.0.0.1:8080' or 'http://127.0.0.1:8080' -> (host, port)."""
    parts = urllib.parse.urlsplit(proxy if "://" in proxy else f"http://{proxy}")
    if not parts.hostname:
        raise ValueError(f"invalid proxy: {proxy}")
    return parts.hostname, parts.port or 8080


def open_socket(host: str, port: int, tls: bool, insecure: bool,
                timeout: float, proxy: str = "") -> socket.socket:
    """A TCP socket to host:port, TLS-wrapped when asked.

    With *proxy* set, the connection is tunnelled with HTTP CONNECT first, so
    the raw multipart race can be inspected like any other request.
    """
    if proxy:
        phost, pport = parse_proxy(proxy)
        sock = socket.create_connection((phost, pport), timeout=timeout)
        sock.settimeout(timeout)
        sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\n"
                     f"Host: {host}:{port}\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 65536:
            chunk = sock.recv(4096)
            if not chunk:
                break
            head += chunk
        status = head.split(b"\r\n", 1)[0].decode("utf-8", "replace").strip()
        if " 200" not in status:
            sock.close()
            raise OSError(f"proxy CONNECT failed: {status or 'no response'}")
    else:
        sock = socket.create_connection((host, port), timeout=timeout)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    if tls:
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        sock = ctx.wrap_socket(sock, server_hostname=host)
    return sock


class RateLimiter:
    """Evenly spaced requests, shared by every thread of a run."""

    def __init__(self, per_minute: float):
        self.gap = 60.0 / per_minute if per_minute > 0 else 0.0
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if not self.gap:
            return
        with self._lock:
            now = time.monotonic()
            delay = max(0.0, self._next - now)
            self._next = max(now, self._next) + self.gap
        if delay:
            time.sleep(delay)


def _header(headers: dict, name: str) -> str:
    for key, value in (headers or {}).items():
        if key.lower() == name.lower():
            return str(value)
    return ""


class HttpClient:
    def __init__(self, opts):
        self.opts = opts
        ctx = ssl.create_default_context()
        if opts.insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        handlers = [urllib.request.HTTPSHandler(context=ctx)]
        if opts.proxy:
            handlers.append(urllib.request.ProxyHandler(
                {"http": opts.proxy, "https": opts.proxy}))
        self._opener = urllib.request.build_opener(*handlers)
        self._limiter = RateLimiter(opts.rate)

    def _once(self, url: str, method: str, data: bytes,
              headers: dict, timeout: float) -> HttpResponse:
        hdrs = {"User-Agent": self.opts.user_agent}
        hdrs.update(self.opts.headers)
        if headers:
            hdrs.update(headers)
        request = urllib.request.Request(url, data=data, headers=hdrs,
                                         method=method)
        try:
            with self._opener.open(request, timeout=timeout) as response:
                body = response.read(MAX_GET_BODY).decode("utf-8", "replace")
                return HttpResponse(response.status, body,
                                    dict(response.headers), url)
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(MAX_GET_BODY).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                body = ""
            return HttpResponse(exc.code, body, dict(exc.headers), url)
        except Exception as exc:  # noqa: BLE001 - surfaced to the caller
            return HttpResponse(0, "", {}, url, error=str(exc))

    def request(self, url: str, method: str = "GET", data: bytes = None,
                headers: dict = None, timeout: float = None) -> HttpResponse:
        tmo = self.opts.timeout if timeout is None else timeout
        last = HttpResponse(0, "", {}, url, error="not sent")
        delay = 0.0
        for attempt in range(self.opts.retries + 1):
            if attempt:
                time.sleep(delay)
            self._limiter.wait()
            last = self._once(url, method, data, headers, tmo)
            if last.status == 429:
                try:
                    after = float(_header(last.headers, "Retry-After"))
                except ValueError:
                    after = 0.0
                delay = after or min(2 ** attempt, 10)
                continue
            if last.status == 0 or 500 <= last.status < 600:
                delay = min(2 ** attempt, 8)
                continue
            return last
        return last

    def get(self, url: str, headers: dict = None,
            timeout: float = None) -> HttpResponse:
        return self.request(url, "GET", None, headers, timeout)

    def post_form(self, url: str, fields: dict,
                  headers: dict = None) -> HttpResponse:
        data = urllib.parse.urlencode(fields).encode()
        hdrs = {"Content-Type": "application/x-www-form-urlencoded"}
        if headers:
            hdrs.update(headers)
        return self.request(url, "POST", data, hdrs)
