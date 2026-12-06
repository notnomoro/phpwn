# -*- coding: utf-8 -*-
"""Version matrix: an EOL branch is a warning, not a promise."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phpwn import recon  # noqa: E402


class Verdict(unittest.TestCase):
    def test_unknown_without_version(self):
        self.assertEqual(recon.version_verdict(None)[0], "unknown")

    def test_old_branch_is_unknown(self):
        self.assertEqual(recon.version_verdict((5, 3, 3))[0], "unknown")

    def test_eol_branch_is_vulnerable(self):
        verdict, note = recon.version_verdict((7, 3, 33))
        self.assertEqual(verdict, "vulnerable")
        self.assertIn("EOL", note)

    def test_patched_patch_level(self):
        self.assertEqual(recon.version_verdict((8, 4, 30))[0], "patched")

    def test_vulnerable_patch_level(self):
        verdict, note = recon.version_verdict((8, 4, 26))
        self.assertEqual(verdict, "vulnerable")
        self.assertIn("8.4.27", note)

    def test_unknown_branch(self):
        self.assertEqual(recon.version_verdict((9, 1, 0))[0], "unknown")

    def test_parse_version(self):
        self.assertEqual(recon.parse_version("PHP/8.2.35"), (8, 2, 35))
        self.assertIsNone(recon.parse_version("nginx"))

    def test_detect_os(self):
        self.assertEqual(recon.detect_os({"Server": "Microsoft-IIS/10.0"}),
                         "windows")
        self.assertEqual(recon.detect_os({"Server": "Apache/2.4.62 (Debian)"}),
                         "linux")
        self.assertEqual(recon.detect_os({"Server": "nginx"}), "")


if __name__ == "__main__":
    unittest.main()
