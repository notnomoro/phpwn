# -*- coding: utf-8 -*-
"""Targets, URLs and session path templates."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phpwn import chain, payloads  # noqa: E402
from phpwn.models import parse_target  # noqa: E402


class TargetParse(unittest.TestCase):
    def test_missing_scheme_defaults_to_http(self):
        target = parse_target("lab.test/app?x=1")
        self.assertEqual(target.scheme, "http")
        self.assertEqual(target.host, "lab.test")
        self.assertEqual(target.path, "/app?x=1")

    def test_https_port(self):
        target = parse_target("https://lab.test/")
        self.assertEqual(target.port, 443)
        self.assertEqual(target.host_header, "lab.test")

    def test_custom_port_kept_in_host_header(self):
        target = parse_target("http://lab.test:8080/")
        self.assertEqual(target.host_header, "lab.test:8080")

    def test_bad_scheme(self):
        with self.assertRaises(ValueError):
            parse_target("ftp://lab.test/")

    def test_merge_keeps_existing_query(self):
        target = parse_target("http://lab.test/a?x=1")
        self.assertEqual(target.merge({"page": "/etc/passwd"}),
                         "http://lab.test/a?x=1&page=%2Fetc%2Fpasswd")


class Templates(unittest.TestCase):
    def test_plain_path(self):
        self.assertEqual(chain.session_templates("/tmp/sess", 0),
                         ["/tmp/sess/sess_{sid}"])

    def test_depth_builds_nested_levels(self):
        self.assertEqual(chain.session_templates("/var/s", 2),
                         ["/var/s/{d0}/{d1}/sess_{sid}"])

    def test_expand_uses_sid_bytes(self):
        sid = "abcdef0123456789abcdef0123456789"
        self.assertEqual(
            chain.expand_template("/s/{d0}/{d1}/sess_{sid}", sid),
            "/s/ab/cd/sess_" + sid)

    def test_trailing_slash_stripped(self):
        self.assertEqual(chain.session_templates("/tmp/sess/", 0),
                         ["/tmp/sess/sess_{sid}"])


class Payload(unittest.TestCase):
    def test_command_survives_quotes_and_newlines(self):
        command = 'printf "a|b?>c"\nid'
        block = payloads.command_block(command, "NA")
        self.assertIn("base64_decode", block)
        self.assertNotIn("?>", block)
        self.assertNotIn("|", block)
        encoded = block.split("base64_decode('")[1].split("'")[0]
        self.assertEqual(payloads.b64(command), encoded)

    def test_extract_output_between_markers(self):
        body = "noise NA_Suid=0 NA_E tail"
        self.assertEqual(chain.extract_output(body, "NA"), "uid=0 ")

    def test_extract_missing(self):
        self.assertIsNone(chain.extract_output("nada", "NA"))


if __name__ == "__main__":
    unittest.main()
