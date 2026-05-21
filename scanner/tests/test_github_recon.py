"""Tests for the GitHub code-search recon module."""
import unittest
from unittest.mock import patch

from scanner.github_recon import (
    _extract_apex, github_endpoint_leaks, _token,
)


class ApexTests(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(_extract_apex("api.example.com"), "example.com")
        self.assertEqual(_extract_apex("a.b.c.example.com"), "example.com")

    def test_two_label_tlds(self):
        self.assertEqual(_extract_apex("api.example.co.uk"), "example.co.uk")
        self.assertEqual(_extract_apex("foo.example.com.np"), "example.com.np")


class TokenTests(unittest.TestCase):
    def test_no_token_returns_none(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertIsNone(_token())

    def test_github_token_read(self):
        with patch.dict("os.environ", {"GITHUB_TOKEN": "ghp_xxxxxxxxxxxx"}, clear=True):
            self.assertEqual(_token(), "ghp_xxxxxxxxxxxx")

    def test_gh_token_fallback(self):
        with patch.dict("os.environ", {"GH_TOKEN": "ghp_yyyyy"}, clear=True):
            self.assertEqual(_token(), "ghp_yyyyy")


class NoTokenShortCircuitTests(unittest.TestCase):
    def test_returns_available_false(self):
        with patch.dict("os.environ", {}, clear=True):
            r = github_endpoint_leaks("https://api.example.com")
        self.assertFalse(r["available"])
        self.assertEqual(r["reason"], "no_token")
        self.assertEqual(r["endpoints"], [])
        self.assertEqual(r["leaks"], [])


class WithMockedApiTests(unittest.TestCase):
    @patch("scanner.github_recon._fetch_raw")
    @patch("scanner.github_recon._search_code")
    def test_extracts_endpoints_from_results(self, mock_search, mock_fetch):
        mock_search.return_value = [
            {"repository": {"full_name": "user/repo"}, "path": "src/api.py", "sha": "abc"}
        ]
        mock_fetch.return_value = (
            'API_BASE = "https://api.example.com/v1"\n'
            'fetch("/api/v1/internal/secrets")\n'
            'fetch("/api/v2/admin")\n'
        )
        with patch.dict("os.environ", {"GITHUB_TOKEN": "ghp_xxxx"}, clear=True):
            r = github_endpoint_leaks("https://api.example.com")
        self.assertTrue(r["available"])
        self.assertGreaterEqual(len(r["endpoints"]), 1)
        self.assertTrue(any("/api/v1/internal/secrets" in ep for ep in r["endpoints"]))


if __name__ == "__main__":
    unittest.main()
