"""Tests for the discovery (cert-transparency) module.

We test the pure functions; the network-bound functions are covered by
making sure they gracefully return [] when given excluded hosts.
"""
import unittest

from scanner.discovery import _extract_apex, fetch_crtsh_subdomains, _NEVER_ENUMERATE


class ApexExtractionTests(unittest.TestCase):
    def test_basic_apex(self):
        self.assertEqual(_extract_apex("api.example.com"), "example.com")
        self.assertEqual(_extract_apex("a.b.c.example.com"), "example.com")

    def test_two_label_tlds(self):
        self.assertEqual(_extract_apex("api.example.co.uk"), "example.co.uk")
        self.assertEqual(_extract_apex("foo.example.com.au"), "example.com.au")

    def test_single_label(self):
        # Unusual but should not crash
        self.assertEqual(_extract_apex("localhost"), "localhost")


class GuardrailsTests(unittest.TestCase):
    def test_localhost_short_circuits(self):
        # Must return [] without network because localhost is in the excluded set
        result = fetch_crtsh_subdomains("http://localhost")
        self.assertEqual(result, [])

    def test_example_com_short_circuits(self):
        result = fetch_crtsh_subdomains("https://api.example.com")
        # api.example.com -> apex extraction -> example.com which is in _NEVER_ENUMERATE
        self.assertEqual(result, [])

    def test_aws_short_circuits(self):
        result = fetch_crtsh_subdomains("https://my-bucket.s3.amazonaws.com")
        self.assertEqual(result, [])


if __name__ == "__main__":
    unittest.main()
