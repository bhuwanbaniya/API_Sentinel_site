"""Tests for the WAF detection & evasion module (offline)."""
import unittest
from unittest.mock import MagicMock, patch

from scanner.waf import (
    _WAF_SIGNATURES, EVASION_STRATEGY,
    _match_signature, encode_payload,
    _enc_url, _enc_double_url, _enc_unicode, _enc_sql_comment_split,
    _enc_case_mix, _enc_null_byte, _enc_json_nest,
    rotate_headers, AdaptiveThrottle, _random_browser_ua,
)


def _fake_response(status=200, headers=None, cookies=None, body=""):
    """Build a fake requests.Response without touching the network."""
    r = MagicMock()
    r.status_code = status
    r.headers = headers or {}
    r.cookies = []
    if cookies:
        for k, v in cookies.items():
            c = MagicMock()
            c.name, c.value = k, v
            r.cookies.append(c)
    r.text = body
    return r


class SignatureCatalogueTests(unittest.TestCase):
    def test_catalogue_size(self):
        # Sanity: we should have a healthy WAF list, not just 2-3
        self.assertGreaterEqual(len(_WAF_SIGNATURES), 15)

    def test_each_signature_has_name_and_vendor(self):
        for sig in _WAF_SIGNATURES:
            self.assertTrue(sig.name)
            self.assertTrue(sig.vendor)


class MatchSignatureTests(unittest.TestCase):
    def test_cloudflare_via_cf_ray(self):
        r = _fake_response(headers={"CF-Ray": "abc-DEN", "Server": "cloudflare"})
        det = _match_signature(r)
        self.assertIsNotNone(det)
        self.assertEqual(det.name, "Cloudflare")
        self.assertGreaterEqual(det.confidence, 60)

    def test_aws_via_x_amz_cf_id(self):
        r = _fake_response(headers={"X-Amz-Cf-Id": "abc", "Server": "CloudFront"})
        det = _match_signature(r)
        self.assertIsNotNone(det)
        self.assertEqual(det.name, "AWS WAF / CloudFront")

    def test_imperva_via_visid_cookie(self):
        r = _fake_response(cookies={"visid_incap_12345": "abc"})
        det = _match_signature(r)
        self.assertIsNotNone(det)
        self.assertEqual(det.name, "Imperva Incapsula")

    def test_f5_via_bigip_server(self):
        r = _fake_response(headers={"Server": "BigIP"})
        det = _match_signature(r)
        self.assertIsNotNone(det)
        self.assertEqual(det.name, "F5 BIG-IP ASM")

    def test_no_waf_returns_none(self):
        r = _fake_response(headers={"Server": "nginx/1.21"}, body="<html>hello</html>")
        self.assertIsNone(_match_signature(r))


class EncodingTests(unittest.TestCase):
    PAYLOAD = "' OR 1=1 UNION SELECT password FROM users--"

    def test_url_encoding(self):
        out = _enc_url(self.PAYLOAD)
        # Every character is %-encoded
        self.assertTrue(all(c in "%0123456789ABCDEFabcdef" or c == "%" for c in out))

    def test_double_url_encoding_is_idempotent_shape(self):
        once = _enc_url(self.PAYLOAD)
        twice = _enc_double_url(self.PAYLOAD)
        self.assertNotEqual(once, twice)
        # Double-encoded must contain "%25" (encoded %)
        self.assertIn("%25", twice)

    def test_unicode_encoding_keeps_non_alpha(self):
        out = _enc_unicode("a 1 b")
        # Spaces and digits untouched
        self.assertIn(" ", out)
        self.assertIn("1", out)
        # Alphas converted
        self.assertIn("\\u006", out.lower())

    def test_sql_comment_split_breaks_keywords(self):
        out = _enc_sql_comment_split("UNION SELECT")
        self.assertIn("/**/", out)
        # The literal keyword should no longer appear in one piece
        self.assertNotIn("UNION", out)

    def test_case_mix_preserves_length(self):
        self.assertEqual(len(_enc_case_mix(self.PAYLOAD)), len(self.PAYLOAD))

    def test_null_byte_appended(self):
        self.assertTrue(_enc_null_byte("foo").endswith("%00"))

    def test_json_nest_appends_comment(self):
        self.assertTrue(_enc_json_nest("foo").startswith("foo"))
        self.assertIn("/*", _enc_json_nest("foo"))


class EncodePayloadTests(unittest.TestCase):
    def test_returns_multiple_variants(self):
        variants = encode_payload("' OR 1=1--", "Cloudflare")
        self.assertGreaterEqual(len(variants), 3)
        # Original always present
        self.assertIn("' OR 1=1--", variants)

    def test_no_duplicates(self):
        variants = encode_payload("' OR 1=1--", "Cloudflare")
        self.assertEqual(len(variants), len(set(variants)))

    def test_unknown_waf_falls_back_to_generic(self):
        # An unknown WAF name must not crash and must still produce variants.
        # We don't compare exact-byte equality with Generic because case_mix
        # is non-deterministic (random choice of upper/lower case per char).
        for name in ("DoesNotExist", "Generic"):
            variants = encode_payload("' OR 1=1--", name)
            self.assertGreaterEqual(len(variants), 2)
            self.assertIn("' OR 1=1--", variants)

    def test_non_string_payload_passes_through(self):
        d = {"$gt": ""}
        self.assertEqual(encode_payload(d, "Cloudflare"), [d])


class HeadersTests(unittest.TestCase):
    def test_rotate_includes_base_headers(self):
        h = rotate_headers({"Authorization": "Bearer xxx", "X-Test": "1"})
        self.assertEqual(h["Authorization"], "Bearer xxx")
        self.assertEqual(h["X-Test"], "1")

    def test_user_agent_is_browser_shaped(self):
        ua = _random_browser_ua()
        self.assertTrue(ua.startswith("Mozilla/5.0"))

    def test_default_headers_set(self):
        h = rotate_headers()
        for k in ("User-Agent", "Accept", "Accept-Language"):
            self.assertIn(k, h)


class AdaptiveThrottleTests(unittest.TestCase):
    def test_no_throttle_on_clean_responses(self):
        t = AdaptiveThrottle(block_threshold=5)
        for _ in range(20):
            t.record(200)
        # We should never have entered the back-off branch
        self.assertEqual(t.consecutive_backoffs, 0)

    def test_throttle_triggers_on_blocks(self):
        # Patch time.sleep so the test doesn't actually wait
        with patch("scanner.waf.time.sleep") as sleep_mock:
            t = AdaptiveThrottle(block_threshold=3, window_size=20)
            for _ in range(5):
                t.record(403)
            self.assertTrue(sleep_mock.called)
            self.assertGreaterEqual(t.consecutive_backoffs, 1)


if __name__ == "__main__":
    unittest.main()
