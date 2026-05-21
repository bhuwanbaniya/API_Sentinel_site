"""Tests for the JWT attack engine (offline-only — no network)."""
import base64
import hmac
import hashlib
import json
import unittest

from scanner.jwt_attacks import (
    parse_jwt, craft_alg_none, craft_hs256_with_key, _b64url_encode, _b64url_decode,
    _jwk_to_pem, COMMON_HS256_SECRETS,
)


def _make_hs256(secret: bytes, payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret, f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url_encode(sig)}"


class ParseTests(unittest.TestCase):
    def test_parse_valid(self):
        t = _make_hs256(b"secret", {"sub": "alice"})
        header, payload, sig = parse_jwt(t)
        self.assertEqual(header["alg"], "HS256")
        self.assertEqual(payload["sub"], "alice")
        self.assertTrue(sig)

    def test_parse_invalid_count(self):
        self.assertIsNone(parse_jwt("no.dots"))
        self.assertIsNone(parse_jwt("one.two"))

    def test_parse_garbage(self):
        self.assertIsNone(parse_jwt("not-a-token"))
        self.assertIsNone(parse_jwt(""))


class B64UrlTests(unittest.TestCase):
    def test_roundtrip(self):
        for s in (b"hi", b"hello world!", b"\x00\x01\x02"):
            self.assertEqual(_b64url_decode(_b64url_encode(s)), s)

    def test_no_padding(self):
        # Output must never contain '='
        self.assertNotIn("=", _b64url_encode(b"abc"))


class CraftTests(unittest.TestCase):
    def test_alg_none_token(self):
        t = craft_alg_none({"sub": "alice", "role": "admin"})
        # 3 parts, signature segment must be empty
        parts = t.split(".")
        self.assertEqual(len(parts), 3)
        self.assertEqual(parts[2], "")
        header, payload, _ = parse_jwt(t)
        self.assertEqual(header["alg"], "none")
        self.assertEqual(payload["role"], "admin")

    def test_hs256_signature_verifies(self):
        secret = b"my-secret"
        payload = {"sub": "alice"}
        t = craft_hs256_with_key(payload, secret)
        h, p, sig = t.split(".")
        expected = base64.urlsafe_b64encode(
            hmac.new(secret, f"{h}.{p}".encode(), hashlib.sha256).digest()
        ).rstrip(b"=").decode()
        self.assertEqual(sig, expected)


class JwkToPemTests(unittest.TestCase):
    def test_rsa_jwk_returns_pem(self):
        # 256-bit toy RSA modulus (n) — enough to exercise the encoder path
        jwk = {
            "kty": "RSA",
            "n": _b64url_encode((123456789).to_bytes(64, "big")),
            "e": "AQAB",
        }
        pem = _jwk_to_pem(jwk)
        self.assertTrue(pem)
        self.assertTrue(pem.startswith(b"-----BEGIN PUBLIC KEY-----"))
        self.assertTrue(pem.rstrip().endswith(b"-----END PUBLIC KEY-----"))

    def test_non_rsa_returns_none(self):
        self.assertIsNone(_jwk_to_pem({"kty": "oct", "k": "abc"}))
        self.assertIsNone(_jwk_to_pem({}))


class CommonSecretsTests(unittest.TestCase):
    def test_includes_typical_defaults(self):
        decoded = {s.decode() for s in COMMON_HS256_SECRETS}
        for canonical in ("secret", "password", "changeme", "your-256-bit-secret"):
            self.assertIn(canonical, decoded, f"missing canonical default secret: {canonical}")


if __name__ == "__main__":
    unittest.main()
