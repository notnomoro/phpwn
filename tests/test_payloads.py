# -*- coding: utf-8 -*-
"""Payload builders: stub hooks, eval blocks, reverse shells, transfers."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phpwn import payloads  # noqa: E402


class Blocks(unittest.TestCase):
    def test_command_block_has_markers_and_b64(self):
        block = payloads.command_block("id", "NA")
        self.assertIn("NA_S", block)
        self.assertIn("NA_E", block)
        self.assertIn("system(base64_decode('", block)

    def test_eval_block_uses_eval_not_system(self):
        block = payloads.eval_block("echo 1;", "NA")
        self.assertIn("eval(base64_decode('", block)
        self.assertNotIn("system(", block)
        self.assertNotIn("?>", block)

    def test_stub_answers_both_hooks(self):
        stub = payloads.stub_code()
        self.assertIn("$_GET['p']", stub)
        self.assertIn("$_GET['c']", stub)
        self.assertIn("$_GET['m']", stub)
        self.assertIn("eval(base64_decode(", stub)

    def test_stub_probe_needs_no_system(self):
        self.assertNotIn("system", payloads.stub_probe_code())


class Transfer(unittest.TestCase):
    def test_upload_first_chunk_truncates(self):
        code = payloads.upload_code("/tmp/x", "aGk=", append=False)
        self.assertIn("file_put_contents('/tmp/x'", code)
        self.assertIn(",0)", code)

    def test_upload_later_chunks_append(self):
        code = payloads.upload_code("/tmp/x", "aGk=", append=True)
        self.assertIn("FILE_APPEND", code)

    def test_upload_path_with_quote_is_escaped(self):
        code = payloads.upload_code("/tmp/a'b", "aGk=", append=False)
        self.assertIn("\\'", code)

    def test_download_reads_and_marks_missing(self):
        code = payloads.download_code("/etc/passwd")
        self.assertIn("file_get_contents('/etc/passwd')", code)
        self.assertIn("base64_encode", code)


class Shells(unittest.TestCase):
    def test_variants_carry_lhost_and_lport(self):
        shells = payloads.reverse_shells("10.10.14.5", 4444)
        self.assertGreaterEqual(len(shells), 8)
        for name, command in shells:
            self.assertIn("10.10.14.5", command)
            self.assertIn("4444", command)
            self.assertTrue(name)

    def test_php_variant_rides_the_target_interpreter(self):
        names = [n for n, _c in payloads.reverse_shells("h", 1)]
        self.assertIn("php", names)
        command = dict(payloads.reverse_shells("h", 1))["php"]
        self.assertIn("fsockopen", command)

    def test_socat_and_perl_variants_exist(self):
        names = [n for n, _c in payloads.reverse_shells("h", 1)]
        self.assertIn("socat", names)
        self.assertIn("perl", names)

    def test_bash_first_on_unix(self):
        self.assertEqual(payloads.reverse_shells("h", 1)[0][0], "bash")

    def test_powershell_first_on_windows(self):
        self.assertEqual(
            payloads.reverse_shells("h", 1, os_hint="windows")[0][0],
            "powershell")

    def test_backgrounded_unix(self):
        self.assertEqual(payloads.backgrounded("whoami"),
                         "nohup whoami >/dev/null 2>&1 &")

    def test_backgrounded_windows(self):
        self.assertTrue(
            payloads.backgrounded("whoami", "windows").startswith("start /b"))

    def test_tty_tips_not_empty(self):
        self.assertTrue(any("pty" in tip for tip in payloads.tty_tips()))


if __name__ == "__main__":
    unittest.main()
