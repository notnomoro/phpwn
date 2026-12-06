# -*- coding: utf-8 -*-
"""Sink classification: the rule is a reproduced delta, never a guess."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phpwn import discovery  # noqa: E402
from phpwn.discovery import Probe  # noqa: E402


class Response:
    def __init__(self, status=200, body="", headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}
        self.error = ""


class Client:
    """Answers like a router: only `page` is read, everything else is ignored."""

    def __init__(self, reacts_to=("page",), read_files=True, windows=False):
        self.reacts_to = reacts_to
        self.read_files = read_files
        self.windows = windows
        self.calls = 0

    def get(self, url, headers=None):
        self.calls += 1
        param, _, value = url.partition("?")[2].partition("=")
        param = param.split("&")[-1]
        if param in self.reacts_to:
            if self.read_files and "passwd" in value:
                if not self.windows:
                    return Response(200, "root:x:0:0:root:/root:/bin/bash\n")
                return Response(200, "included " + value)
            if self.read_files and self.windows and "win.ini" in value:
                return Response(200, "; for 16-bit app support\n[fonts]\n")
            return Response(200, "included " + value)
        return Response(200, "home page")


class Options:
    lfi_param = ""
    where = "query"
    inject = ""
    max_params = 4
    param_check = True
    extra_params = []


class Log:
    def detail(self, *_a, **_k):
        pass

    def ok(self, *_a, **_k):
        pass

    def warn(self, *_a, **_k):
        pass


class Target:
    url = "http://lab.test/"

    def merge(self, params):
        return ("http://lab.test/?"
                + "&".join(f"{k}={v}" for k, v in params.items()))


class ProbeKind(unittest.TestCase):
    def probe(self, **kwargs):
        return Probe(param="page", where="query", **kwargs)

    def test_file_read_is_confirmed(self):
        self.assertEqual(self.probe(passwd=True).kind, "confirmed")

    def test_winini_read_is_confirmed(self):
        self.assertEqual(self.probe(winini=True).kind, "confirmed")

    def test_big_delta_is_reactive(self):
        self.assertEqual(self.probe(delta=0.5).kind, "reactive")

    def test_include_warning_is_reactive(self):
        self.assertEqual(self.probe(warning=True, delta=0.0).kind, "reactive")

    def test_identical_is_ignored(self):
        self.assertEqual(self.probe(ignored=True).kind, "ignored")

    def test_small_noise_is_unknown(self):
        self.assertEqual(self.probe(delta=0.01).kind, "unknown")


class Analyze(unittest.TestCase):
    def test_ignored_router_reports_none(self):
        report = discovery.analyze(Client(reacts_to=()), Target(), Options(), Log())
        self.assertEqual(report.sink, "none")
        self.assertTrue(all(p.kind == "ignored" for p in report.probes))
        self.assertTrue(report.note)

    def test_reacting_parameter_reports_reactive(self):
        report = discovery.analyze(Client(read_files=False), Target(), Options(), Log())
        self.assertEqual(report.sink, "reactive")
        self.assertEqual(report.confirmed_param, "page")
        self.assertEqual(report.probes[0].param, "page")

    def test_file_read_reports_confirmed(self):
        report = discovery.analyze(Client(), Target(), Options(), Log())
        self.assertEqual(report.sink, "confirmed")
        self.assertTrue(report.probes[0].passwd)
        self.assertIn("exploit", " ".join(report.hints))

    def test_windows_read_marks_the_os(self):
        report = discovery.analyze(Client(windows=True), Target(), Options(), Log())
        self.assertEqual(report.sink, "confirmed")
        self.assertTrue(report.probes[0].winini)
        self.assertEqual(report.os, "windows")
        self.assertIn("windows", discovery.human_verdict(report))

    def test_skip_proof_is_cheap(self):
        opts = Options()
        opts.param_check = False
        client = Client()
        discovery.analyze(client, Target(), opts, Log())
        self.assertLess(client.calls, 10)

    def test_page_text_mentioning_include_is_not_a_sink(self):
        class Talky(Client):
            def get(self, url, headers=None):
                self.calls += 1
                return Response(200, "PHP 8.1 | no include() here")

        report = discovery.analyze(Talky(reacts_to=()), Target(), Options(), Log())
        self.assertEqual(report.sink, "none")
        self.assertTrue(all(p.kind == "ignored" for p in report.probes))

    def test_ordered_puts_confirmed_first(self):
        report = discovery.Report()
        report.probes = [Probe("file", "query", ignored=True),
                         Probe("page", "query", passwd=True)]
        self.assertEqual(report.ordered()[0], "page")

    def test_wordlist_params_join_the_matrix(self):
        opts = Options()
        opts.extra_params = ["zzcustom"]
        opts.max_params = 3
        report = discovery.analyze(Client(reacts_to=()), Target(), opts, Log())
        self.assertIn("zzcustom", [p.param for p in report.probes])


class Framework(unittest.TestCase):
    def test_laravel_header(self):
        name, sign = discovery.detect_framework(
            {"Set-Cookie": "laravel_session=abc"}, "")
        self.assertEqual(name, "laravel")
        self.assertEqual(sign, "laravel_session")

    def test_whoops_page(self):
        name, _sign = discovery.detect_framework({}, "<h1>Whoops!</h1> ignition")
        self.assertEqual(name, "laravel")

    def test_unknown(self):
        self.assertEqual(discovery.detect_framework({}, "hola")[0], "")

    def test_hints_follow_framework(self):
        report = discovery.Report(framework="symfony")
        self.assertIn("symfony", report.framework)


if __name__ == "__main__":
    unittest.main()
