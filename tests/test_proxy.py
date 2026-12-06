# -*- coding: utf-8 -*-
"""Proxy support: CONNECT tunnels for raw sockets, absolute URIs for urllib."""

import http.client
import socket
import sys
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phpwn import http as phttp  # noqa: E402


class Origin(BaseHTTPRequestHandler):
    """The target: a single 200 with a body."""

    def log_message(self, *_args):
        pass

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"origin says hi")


class Proxy(BaseHTTPRequestHandler):
    """A minimal forward proxy: absolute-URI GET and CONNECT."""

    connect_hits = []
    get_hits = []

    def log_message(self, *_args):
        pass

    def do_GET(self):  # noqa: N802 - absolute URI form
        type(self).get_hits.append(self.path)
        parts = urllib.parse.urlsplit(self.path)
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80,
                                          timeout=5)
        conn.request("GET", parts.path or "/")
        upstream = conn.getresponse()
        body = upstream.read()
        self.send_response(upstream.status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self):  # noqa: N802 - host:port tunnel
        type(self).connect_hits.append(self.path)
        host, _, port = self.path.partition(":")
        try:
            upstream = socket.create_connection((host, int(port)), timeout=5)
        except OSError:
            self.send_error(502)
            return
        self.send_response(200, "Connection Established")
        self.end_headers()

        def pump(source, dest):
            try:
                while True:
                    data = source.recv(65536)
                    if not data:
                        break
                    dest.sendall(data)
            except OSError:
                pass
            finally:
                for sock in (source, dest):
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        threading.Thread(target=pump, args=(upstream, self.connection),
                         daemon=True).start()
        pump(self.connection, upstream)


class Opts:
    timeout = 3
    insecure = False
    user_agent = "phpwn-test"
    headers = {}
    proxy = ""
    rate = 0.0
    retries = 0


class ProxyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        cls.origin_port = cls.origin.server_address[1]
        cls.proxy = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        cls.proxy_port = cls.proxy.server_address[1]
        for server in (cls.origin, cls.proxy):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.origin.shutdown()
        cls.origin.server_close()
        cls.proxy.shutdown()
        cls.proxy.server_close()

    def setUp(self):
        Proxy.connect_hits = []
        Proxy.get_hits = []

    def test_parse_proxy(self):
        self.assertEqual(phttp.parse_proxy("127.0.0.1:8080"), ("127.0.0.1", 8080))
        self.assertEqual(phttp.parse_proxy("http://127.0.0.1:9000"),
                         ("127.0.0.1", 9000))

    def test_open_socket_tunnels_with_connect(self):
        sock = phttp.open_socket("127.0.0.1", self.origin_port, tls=False,
                                 insecure=True, timeout=3,
                                 proxy=f"http://127.0.0.1:{self.proxy_port}")
        sock.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                     b"Connection: close\r\n\r\n")
        raw = b""
        sock.settimeout(3)
        while True:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            raw += chunk
        sock.close()
        self.assertIn(b"origin says hi", raw)
        self.assertEqual(Proxy.connect_hits, [f"127.0.0.1:{self.origin_port}"])

    def test_http_client_uses_the_proxy(self):
        opts = Opts()
        opts.proxy = f"http://127.0.0.1:{self.proxy_port}"
        response = phttp.HttpClient(opts).get(
            f"http://127.0.0.1:{self.origin_port}/")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.body, "origin says hi")
        self.assertTrue(any(str(self.origin_port) in hit
                            for hit in Proxy.get_hits))

    def test_bad_proxy_is_reported_not_raised(self):
        opts = Opts()
        opts.proxy = "http://127.0.0.1:1"
        opts.timeout = 1
        response = phttp.HttpClient(opts).get("http://127.0.0.1:9/")
        self.assertEqual(response.status, 0)
        self.assertTrue(response.error)


if __name__ == "__main__":
    unittest.main()
