# -*- coding: utf-8 -*-
"""HTTP client: retries, Retry-After and the request rate cap."""

import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phpwn import http as phttp  # noqa: E402


class Opts:
    timeout = 3
    insecure = False
    user_agent = "phpwn-test"
    headers = {}
    proxy = ""
    rate = 0.0
    retries = 1


class Handler(BaseHTTPRequestHandler):
    hits = []
    mode = "ok"

    def log_message(self, *_args):
        pass

    def do_GET(self):  # noqa: N802
        type(self).hits.append(self.path)
        if type(self).mode == "429-once" and len(type(self).hits) == 1:
            self.send_response(429)
            self.send_header("Retry-After", "0")
            self.end_headers()
            self.wfile.write(b"slow down")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"hola")


class Http(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        Handler.hits = []
        Handler.mode = "ok"
        self.opts = Opts()

    def url(self, path="/"):
        return f"http://127.0.0.1:{self.port}{path}"

    def test_get_returns_body(self):
        response = phttp.HttpClient(self.opts).get(self.url())
        self.assertEqual(response.status, 200)
        self.assertEqual(response.body, "hola")

    def test_429_is_retried(self):
        Handler.mode = "429-once"
        response = phttp.HttpClient(self.opts).get(self.url())
        self.assertEqual(response.status, 200)
        self.assertEqual(len(Handler.hits), 2)

    def test_connection_refused_is_status_zero(self):
        opts = Opts()
        opts.timeout = 1
        response = phttp.HttpClient(opts).get("http://127.0.0.1:1/")
        self.assertEqual(response.status, 0)
        self.assertTrue(response.error)

    def test_rate_limiter_spaces_requests(self):
        limiter = phttp.RateLimiter(600)  # 10 per second
        start = time.monotonic()
        for _ in range(4):
            limiter.wait()
        self.assertGreaterEqual(time.monotonic() - start, 0.28)

    def test_no_rate_never_sleeps(self):
        start = time.monotonic()
        phttp.RateLimiter(0).wait()
        self.assertLess(time.monotonic() - start, 0.05)


if __name__ == "__main__":
    unittest.main()
