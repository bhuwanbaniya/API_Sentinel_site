"""Tests for the CLI argument parser (offline — no scan triggered)."""
import io
import sys
import unittest
from contextlib import redirect_stdout

from scanner.cli import build_parser, cmd_profiles, cmd_version


class CliParserTests(unittest.TestCase):
    def test_help_includes_subcommands(self):
        p = build_parser()
        with self.assertRaises(SystemExit):
            p.parse_args(["--help"])

    def test_scan_requires_target(self):
        p = build_parser()
        with self.assertRaises(SystemExit):
            p.parse_args(["scan"])  # --target missing

    def test_scan_parses(self):
        p = build_parser()
        args = p.parse_args(["scan", "--target", "https://x.test", "--profile", "deep"])
        self.assertEqual(args.target, "https://x.test")
        self.assertEqual(args.profile, "deep")

    def test_invalid_profile_rejected(self):
        p = build_parser()
        with self.assertRaises(SystemExit):
            p.parse_args(["scan", "--target", "https://x", "--profile", "wat"])

    def test_fail_on_choices(self):
        p = build_parser()
        for v in ("low", "medium", "high", "critical"):
            args = p.parse_args(["scan", "--target", "https://x", "--fail-on", v])
            self.assertEqual(args.fail_on, v)


class CliSubcommandsTests(unittest.TestCase):
    def test_profiles_subcommand_prints_known_names(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cmd_profiles(None)
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        for name in ("passive", "quick", "standard", "deep"):
            self.assertIn(name, out)

    def test_version_subcommand(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cmd_version(None)
        self.assertEqual(rc, 0)
        self.assertIn("API Sentinel", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
