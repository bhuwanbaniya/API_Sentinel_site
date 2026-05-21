"""Tests for the HAR importer."""
import json
import unittest

from scanner.har_import import parse_har, merge_with_spec, _looks_like_api


HAR_FIXTURE = {
    "log": {
        "entries": [
            {
                "request": {
                    "url": "https://api.example.io/v1/users/me",
                    "method": "GET",
                    "headers": [
                        {"name": "Authorization", "value": "Bearer abc.def.ghi"},
                        {"name": "Accept", "value": "application/json"},
                    ],
                },
                "response": {"content": {"mimeType": "application/json"}},
            },
            {
                "request": {
                    "url": "https://api.example.io/v1/orders",
                    "method": "POST",
                    "headers": [
                        {"name": "Authorization", "value": "Bearer abc.def.ghi"},
                        {"name": "Content-Type", "value": "application/json"},
                    ],
                    "postData": {
                        "mimeType": "application/json",
                        "text": '{"product_id": 42, "qty": 1}',
                    },
                },
                "response": {"content": {"mimeType": "application/json"}},
            },
            # Static asset should be ignored
            {
                "request": {"url": "https://cdn.example.io/static/app.js", "method": "GET"},
                "response": {"content": {"mimeType": "application/javascript"}},
            },
            # Different origin — must NOT be merged into base_url's endpoints
            {
                "request": {"url": "https://other.example.io/v1/foo", "method": "GET"},
                "response": {"content": {"mimeType": "application/json"}},
            },
        ]
    }
}


class HarParseTests(unittest.TestCase):
    def setUp(self):
        self.parsed = parse_har(json.dumps(HAR_FIXTURE))

    def test_base_url(self):
        self.assertEqual(self.parsed["base_url"], "https://api.example.io")

    def test_endpoints(self):
        self.assertIn("GET /v1/users/me", self.parsed["endpoints"])
        self.assertIn("POST /v1/orders", self.parsed["endpoints"])

    def test_static_excluded(self):
        self.assertFalse(any("app.js" in e for e in self.parsed["endpoints"]))

    def test_other_origin_excluded(self):
        self.assertFalse(any("foo" in e for e in self.parsed["endpoints"]))

    def test_auth_header_extracted(self):
        self.assertEqual(self.parsed["auth_headers"]["Authorization"], "Bearer abc.def.ghi")

    def test_post_sample_captured(self):
        sample = self.parsed["request_samples"]["POST /v1/orders"]
        self.assertEqual(sample["json"], {"product_id": 42, "qty": 1})


class LooksLikeApiTests(unittest.TestCase):
    def test_json_response_is_api(self):
        self.assertTrue(_looks_like_api("https://x/api/users", "application/json"))

    def test_static_extensions_excluded(self):
        for url in ("https://x/app.js", "https://x/logo.png", "https://x/style.css"):
            self.assertFalse(_looks_like_api(url, "application/javascript"))


class MergeTests(unittest.TestCase):
    def test_merge_no_dupes(self):
        existing = ["GET /v1/products", "GET /v1/users/me"]
        har = {"endpoints": ["GET /v1/users/me", "POST /v1/orders"]}
        merged = merge_with_spec(har, existing)
        self.assertEqual(merged.count("GET /v1/users/me"), 1)
        self.assertEqual(set(merged), {"GET /v1/products", "GET /v1/users/me", "POST /v1/orders"})


class HarErrorTests(unittest.TestCase):
    def test_bad_json(self):
        self.assertIsNone(parse_har("not json"))

    def test_empty_log(self):
        r = parse_har('{"log": {"entries": []}}')
        self.assertEqual(r["endpoints"], [])


if __name__ == "__main__":
    unittest.main()
