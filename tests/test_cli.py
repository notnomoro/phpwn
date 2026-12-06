# -*- coding: utf-8 -*-
"""Command line surface: exit codes, JSON and the "no sink" verdict."""

import json
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "phpwn.py"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<h1>router</h1>")


def run(*args, timeout=60):
    return subprocess.run([sys.executable, str(ENTRY), *args],
                          capture_output=True, text=True, timeout=timeout)


class Cli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_version(self):
        result = run("--version")
        self.assertEqual(result.returncode, 0)
        self.assertIn("phpwn", result.stdout)

    def test_help_lists_every_command(self):
        result = run("--help")
        self.assertEqual(result.returncode, 0)
        for name in ("probe", "diagnose", "exploit", "shell",
                     "revshell", "scan", "listen"):
            self.assertIn(name, result.stdout)

    def test_unknown_command(self):
        self.assertNotEqual(run("nada").returncode, 0)

    def test_diagnose_json_says_no_sink(self):
        result = run("diagnose", f"http://127.0.0.1:{self.port}/",
                     "--json", "--no-evidence", "--max-params", "2",
                     "--no-color")
        self.assertEqual(result.returncode, 1)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["report"]["sink"], "none")

    def test_dry_run_prints_request(self):
        result = run("exploit", f"http://127.0.0.1:{self.port}/", "--dry-run")
        self.assertEqual(result.returncode, 0)
        self.assertIn("PHP_SESSION_UPLOAD_PROGRESS", result.stdout)
        self.assertIn("GET", result.stdout)

    def test_php_and_command_are_exclusive(self):
        result = run("exploit", f"http://127.0.0.1:{self.port}/",
                     "-c", "id", "--php", "echo 1;")
        self.assertEqual(result.returncode, 2)

    def test_no_icons_falls_back_to_ascii(self):
        result = run("probe", f"http://127.0.0.1:{self.port}/",
                     "--no-icons", "--no-color", "--no-evidence",
                     "--max-params", "1")
        self.assertNotIn("◆", result.stderr)
        self.assertIn("[!]", result.stderr)


if __name__ == "__main__":
    unittest.main()
