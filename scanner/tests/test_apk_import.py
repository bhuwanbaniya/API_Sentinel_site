"""Tests for the APK API extractor."""
import os
import tempfile
import unittest
import zipfile

from scanner.apk_import import (
    parse_apk, merge_with_endpoints, _looks_like_api_url, _extract_urls_from_bytes,
)


def _make_apk(entries: dict) -> str:
    """Build a temporary fake APK (just a ZIP) with the given file contents."""
    tf = tempfile.NamedTemporaryFile(suffix=".apk", delete=False)
    tf.close()
    with zipfile.ZipFile(tf.name, "w") as zf:
        for path, data in entries.items():
            zf.writestr(path, data)
    return tf.name


class UrlFilterTests(unittest.TestCase):
    def test_keeps_api_paths(self):
        self.assertTrue(_looks_like_api_url(b"/api/v1/users"))
        self.assertTrue(_looks_like_api_url(b"https://api.example.com/v1/me"))

    def test_drops_static_assets(self):
        self.assertFalse(_looks_like_api_url(b"https://x.com/logo.png"))
        self.assertFalse(_looks_like_api_url(b"https://x.com/main.js"))
        self.assertFalse(_looks_like_api_url(b"https://x.com/styles.css"))

    def test_drops_root(self):
        self.assertFalse(_looks_like_api_url(b"/"))

    def test_drops_analytics_noise(self):
        self.assertFalse(_looks_like_api_url(b"/cdn-cgi/scripts/x.js"))
        # google-analytics URL ends with .js so the static-asset filter fires first.
        # That's fine — it's still excluded, which is what we want.


class ExtractUrlsTests(unittest.TestCase):
    def test_extracts_https_url(self):
        urls = _extract_urls_from_bytes(b"x https://api.example.com/v1/users y")
        self.assertTrue(any("/v1/users" in u for u in urls))

    def test_extracts_path_only(self):
        urls = _extract_urls_from_bytes(b'"/api/admin/secrets"')
        self.assertTrue(any("/api/admin/secrets" in u for u in urls))

    def test_does_not_extract_random_text(self):
        urls = _extract_urls_from_bytes(b"just some text with no urls at all")
        self.assertEqual(urls, set())


class ParseApkTests(unittest.TestCase):
    def setUp(self):
        self.apk = _make_apk({
            "res/raw/config.json": b'{"api":"https://api.example.com/v1","auth":"/oauth2/token"}',
            "assets/endpoints.txt": b"/api/v1/users\n/api/v1/orders\n/api/admin/internal\n",
            "classes.dex": b"\x00\x00DEX\n /api/v1/payments /api/v2/refunds  /static/logo.png",
        })

    def tearDown(self):
        os.unlink(self.apk)

    def test_endpoints_extracted(self):
        result = parse_apk(self.apk)
        eps = result["endpoints"]
        # Hits from multiple files
        self.assertTrue(any("orders" in e for e in eps))
        self.assertTrue(any("payments" in e for e in eps))
        self.assertTrue(any("admin/internal" in e for e in eps))
        # Static assets filtered
        self.assertFalse(any("logo.png" in e for e in eps))

    def test_hosts_extracted(self):
        result = parse_apk(self.apk)
        self.assertIn("api.example.com", result["hosts"])


class MergeTests(unittest.TestCase):
    def test_merge_dedupes(self):
        apk_data = {"endpoints": ["GET /api/v1/users", "GET /api/v1/orders"]}
        existing = ["GET /api/v1/users", "GET /api/v1/products"]
        merged = merge_with_endpoints(apk_data, existing)
        self.assertEqual(merged.count("GET /api/v1/users"), 1)
        self.assertEqual(set(merged), {
            "GET /api/v1/users", "GET /api/v1/orders", "GET /api/v1/products",
        })


class ErrorTests(unittest.TestCase):
    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            parse_apk("/does/not/exist.apk")


if __name__ == "__main__":
    unittest.main()
