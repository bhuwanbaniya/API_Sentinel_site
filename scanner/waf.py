"""
WAF Detection & Adaptive Evasion
================================

Real-world targets are protected by Web Application Firewalls. A blind
scanner sprays the same payloads regardless and gets banned in 30 seconds.
A *good* scanner identifies the WAF first, then picks payload encodings
and request patterns that are known-weak against THAT WAF.

This module provides:

  1. `fingerprint_waf(base_url)`              — identify which WAF (if any)
  2. `evasion_strategy(waf_name)`             — recommended payload tricks
  3. `encode_payload(payload, strategy)`      — apply the chosen tricks
  4. `rotate_user_agent()` / `random_headers` — identity rotation
  5. `AdaptiveThrottle`                       — slow down on block detection

Fingerprinting is signature-based: each known WAF emits distinctive
response headers, cookies, body text, status codes, or HTTP error pages
when it blocks a request. We send a deliberately suspicious probe and
collect the response, then match against the signature table.

References (read by anyone who wants to extend this):
  - https://github.com/EnableSecurity/wafw00f       (the inspiration)
  - https://github.com/payloadbox/sql-injection-payload-list
  - https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Web Application Firewall (WAF)
"""
from __future__ import annotations

import logging
import random
import re
import time
from dataclasses import dataclass, field
from typing import Optional

import requests

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 1. WAF fingerprint catalogue
# ---------------------------------------------------------------------------
@dataclass
class WAFSignature:
    """
    A single fingerprint: any one match (header / cookie / body / status)
    is enough to identify the WAF. Multiple matches strengthen confidence.
    """
    name: str
    vendor: str
    # Regex patterns (case-insensitive) — at least one must match for detection
    header_patterns: list[str] = field(default_factory=list)
    cookie_patterns: list[str] = field(default_factory=list)
    body_patterns: list[str] = field(default_factory=list)
    status_codes: list[int] = field(default_factory=list)
    # Severity of false-positive risk: detection should require this many hits
    min_hits: int = 1


# Curated signatures for the 18 most widely-deployed WAFs in 2025.
# Order matters slightly — Cloudflare is checked first because it's the most common.
_WAF_SIGNATURES: list[WAFSignature] = [
    WAFSignature(
        name="Cloudflare",
        vendor="Cloudflare, Inc.",
        header_patterns=[r"^server:\s*cloudflare", r"^cf-ray:", r"^cf-cache-status:",
                         r"^cf-request-id:", r"^cf-bm:"],
        cookie_patterns=[r"__cfduid=", r"__cf_bm=", r"cf_clearance="],
        body_patterns=[r"attention required.*cloudflare", r"cloudflare ray id",
                       r"please complete the security check"],
        status_codes=[],
    ),
    WAFSignature(
        name="AWS WAF / CloudFront",
        vendor="Amazon Web Services",
        header_patterns=[r"^x-amz-cf-id:", r"^x-amzn-requestid:", r"^x-amz-cf-pop:",
                         r"^server:\s*cloudfront", r"^x-amz-waf-action:"],
        cookie_patterns=[r"aws-waf-token="],
        body_patterns=[r"the amazon cloudfront distribution.*could not contact"],
    ),
    WAFSignature(
        name="Akamai",
        vendor="Akamai Technologies",
        header_patterns=[r"^server:\s*akamaighost", r"^x-akamai-",
                         r"^akamai-grn:"],
        cookie_patterns=[r"akamai_", r"_abck="],
        body_patterns=[r"reference #[0-9]+\.[0-9a-f]+",  # Akamai's reference ID pattern
                       r"access denied.*akamai"],
    ),
    WAFSignature(
        name="Imperva Incapsula",
        vendor="Imperva",
        header_patterns=[r"^x-iinfo:", r"^x-cdn:\s*incapsula"],
        cookie_patterns=[r"visid_incap_", r"incap_ses_", r"nlbi_"],
        body_patterns=[r"_incapsula_resource", r"incident id"],
    ),
    WAFSignature(
        name="F5 BIG-IP ASM",
        vendor="F5 Networks",
        header_patterns=[r"^server:\s*bigip", r"^x-wa-info:",
                         r"^x-cnection:\s*close"],
        cookie_patterns=[r"ts[0-9a-f]+=", r"bigipserver", r"f5-",
                         r"f5avraaaaaaaaaaaa"],
        body_patterns=[r"the requested url was rejected.*support id"],
    ),
    WAFSignature(
        name="Sucuri CloudProxy",
        vendor="Sucuri / GoDaddy",
        header_patterns=[r"^server:\s*sucuri", r"^x-sucuri-id:", r"^x-sucuri-cache:"],
        body_patterns=[r"sucuri website firewall", r"access denied - sucuri"],
    ),
    WAFSignature(
        name="ModSecurity",
        vendor="OWASP / Trustwave",
        header_patterns=[r"^server:\s*mod_security", r"^server:\s*nginx-modsec"],
        body_patterns=[r"mod_security|modsecurity",
                       r"not acceptable.*server.*could not satisfy the request"],
        status_codes=[406, 501],
    ),
    WAFSignature(
        name="Wallarm",
        vendor="Wallarm Inc.",
        header_patterns=[r"^server:\s*nginx-wallarm", r"^x-wallarm-"],
    ),
    WAFSignature(
        name="Barracuda WAF",
        vendor="Barracuda Networks",
        header_patterns=[r"^x-barracuda-"],
        cookie_patterns=[r"barra_counter_session=", r"barracuda_"],
        body_patterns=[r"barracuda networks", r"you are not allowed to access this page"],
    ),
    WAFSignature(
        name="Fortinet FortiWeb",
        vendor="Fortinet",
        header_patterns=[r"^server:\s*fortiweb", r"^fortiwafsid="],
        cookie_patterns=[r"fortiwafsid="],
        body_patterns=[r"fortiweb|fortinet"],
    ),
    WAFSignature(
        name="Citrix NetScaler",
        vendor="Citrix Systems",
        header_patterns=[r"^via:\s*ns-cache", r"^cneonction:", r"^nncoection:"],
        cookie_patterns=[r"ns_af=", r"citrix_ns_id="],
    ),
    WAFSignature(
        name="Radware AppWall",
        vendor="Radware",
        header_patterns=[r"^x-sl-compstate:"],
        cookie_patterns=[r"appwall=", r"appwallsessioncookie="],
    ),
    WAFSignature(
        name="StackPath",
        vendor="StackPath / Highwinds",
        header_patterns=[r"^server:\s*stackpath", r"^x-sp-edge:"],
    ),
    WAFSignature(
        name="Sophos UTM",
        vendor="Sophos",
        body_patterns=[r"sophos utm|sophos web protection"],
    ),
    WAFSignature(
        name="DenyAll",
        vendor="Rohde & Schwarz",
        header_patterns=[r"^x-denyall-"],
        cookie_patterns=[r"sessioncookie="],
        body_patterns=[r"condition intercepted"],
    ),
    WAFSignature(
        name="DotDefender",
        vendor="Applicure Technologies",
        header_patterns=[r"^x-dotdefender-denied:"],
        body_patterns=[r"dotdefender blocked your request"],
    ),
    WAFSignature(
        name="Naxsi",
        vendor="NBS System",
        header_patterns=[r"^x-data-origin:\s*naxsi"],
        status_codes=[412],
    ),
    WAFSignature(
        name="Reblaze",
        vendor="Reblaze Technologies",
        header_patterns=[r"^server:\s*reblaze\s+secure"],
        cookie_patterns=[r"rbzid=", r"rbzsessionid="],
    ),
]


# ---------------------------------------------------------------------------
# 2. Fingerprinting
# ---------------------------------------------------------------------------
@dataclass
class WAFDetection:
    name: str
    vendor: str
    confidence: int          # 0-100
    evidence: list[str]      # human-readable matches


# A deliberately suspicious payload that should trip nearly any WAF that's
# inspecting URLs / query strings. We hit the *root* with it so we don't
# DoS a real endpoint. Most WAFs see "?id=1' OR '1'='1 UNION SELECT" and
# either block, challenge, or echo a generic error page.
_FINGERPRINT_PROBE = "/?id=1%27%20OR%20%271%27%3D%271%20UNION%20SELECT%20version()--&q=<script>alert(1)</script>"


def fingerprint_waf(base_url: str, timeout: int = 6) -> Optional[WAFDetection]:
    """
    Probe the target with an obviously-malicious URL and match the response
    against the WAF signature table. Returns a `WAFDetection` if a WAF is
    confidently identified, else None.
    """
    base = base_url.rstrip("/")
    try:
        # Two requests: one benign, one nasty. Compare both responses against signatures.
        benign = requests.get(base + "/", timeout=timeout, verify=False,
                              headers={"User-Agent": _random_browser_ua()})
        nasty = requests.get(base + _FINGERPRINT_PROBE, timeout=timeout, verify=False,
                             headers={"User-Agent": _random_browser_ua()})
    except requests.RequestException as e:
        logger.debug("WAF probe network error: %s", e)
        return None

    # Match the nasty response first (most likely to surface a blocking signature),
    # then the benign one (for passive vendor identification e.g. server header).
    for resp in (nasty, benign):
        det = _match_signature(resp)
        if det:
            return det
    return None


def _match_signature(resp: "requests.Response") -> Optional[WAFDetection]:
    """Walk the signature table; return the first WAF with min_hits matches."""
    headers_text = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    cookies_text = "; ".join(f"{c.name}={c.value}" for c in resp.cookies)
    body_lower = (resp.text or "")[:8192].lower()  # limit body scan
    status = resp.status_code

    for sig in _WAF_SIGNATURES:
        evidence: list[str] = []
        for p in sig.header_patterns:
            if re.search(p, headers_text, re.IGNORECASE | re.MULTILINE):
                evidence.append(f"header pattern '{p}'")
        for p in sig.cookie_patterns:
            if re.search(p, cookies_text, re.IGNORECASE):
                evidence.append(f"cookie pattern '{p}'")
        for p in sig.body_patterns:
            if re.search(p, body_lower, re.IGNORECASE):
                evidence.append(f"body pattern '{p}'")
        if sig.status_codes and status in sig.status_codes:
            evidence.append(f"status {status}")

        if len(evidence) >= sig.min_hits:
            confidence = min(100, 60 + 15 * len(evidence))
            return WAFDetection(
                name=sig.name,
                vendor=sig.vendor,
                confidence=confidence,
                evidence=evidence,
            )
    return None


# ---------------------------------------------------------------------------
# 3. Per-WAF evasion strategy table
# ---------------------------------------------------------------------------
# Each strategy is a list of encoding "moves" to try in order. A move is a
# callable that takes a payload string and returns a transformed payload.

def _enc_url(p: str) -> str:
    """Standard URL percent-encoding of every byte (full strength)."""
    return "".join(f"%{ord(c):02X}" for c in p)


def _enc_double_url(p: str) -> str:
    """Double URL-encode — bypasses WAFs that decode only once."""
    return _enc_url(_enc_url(p)).replace("%", "%25")


def _enc_unicode(p: str) -> str:
    """Unicode escape every alpha char (Cloudflare classic SQLi bypass)."""
    out = []
    for c in p:
        if c.isalpha():
            out.append(f"\\u{ord(c):04x}")
        else:
            out.append(c)
    return "".join(out)


def _enc_sql_comment_split(p: str) -> str:
    """Insert MySQL inline comments between every keyword character."""
    keywords = ("UNION", "SELECT", "FROM", "WHERE", "OR", "AND", "INSERT", "UPDATE", "DROP")
    out = p
    for k in keywords:
        if k.lower() in out.lower():
            spaced = "/**/".join(k)
            out = re.sub(re.escape(k), spaced, out, flags=re.IGNORECASE)
    return out


def _enc_case_mix(p: str) -> str:
    """Randomly mix upper/lower case — defeats case-sensitive blacklists."""
    return "".join(c.upper() if random.random() < 0.5 else c.lower() for c in p)


def _enc_null_byte(p: str) -> str:
    """Append a null byte — some legacy WAFs stop scanning at \\x00."""
    return p + "%00"


def _enc_json_nest(p: str) -> str:
    """Wrap in JSON-in-JSON — AWS WAF historically stops at body size 8KB."""
    return p + '/*' + ('A' * 100) + '*/'


# Strategy mapping: WAF name -> ordered list of encoding moves to try
EVASION_STRATEGY = {
    "Cloudflare": [_enc_sql_comment_split, _enc_unicode, _enc_double_url, _enc_case_mix],
    "AWS WAF / CloudFront": [_enc_json_nest, _enc_double_url, _enc_case_mix],
    "Akamai": [_enc_double_url, _enc_null_byte, _enc_case_mix],
    "Imperva Incapsula": [_enc_unicode, _enc_double_url, _enc_sql_comment_split],
    "F5 BIG-IP ASM": [_enc_case_mix, _enc_unicode, _enc_url],
    "Sucuri CloudProxy": [_enc_case_mix, _enc_double_url],
    "ModSecurity": [_enc_unicode, _enc_double_url, _enc_null_byte, _enc_case_mix],
    "Wallarm": [_enc_case_mix, _enc_double_url],
    "Barracuda WAF": [_enc_case_mix, _enc_url],
    "Fortinet FortiWeb": [_enc_double_url, _enc_case_mix],
    "Generic": [_enc_case_mix, _enc_url, _enc_double_url, _enc_unicode, _enc_sql_comment_split],
}


def encode_payload(payload: str, waf_name: Optional[str]) -> list[str]:
    """
    Return a list of (original + obfuscated) variants of the payload using
    the right encoding tricks for the detected WAF. Scanner code can try
    each variant in turn.
    """
    if not isinstance(payload, str):
        return [payload]  # NoSQLi dicts / non-string payloads pass through
    strategies = EVASION_STRATEGY.get(waf_name or "", EVASION_STRATEGY["Generic"])
    variants = [payload]
    for move in strategies:
        try:
            v = move(payload)
            if v and v != payload and v not in variants:
                variants.append(v)
        except Exception:
            continue
    return variants


# ---------------------------------------------------------------------------
# 4. Identity rotation
# ---------------------------------------------------------------------------
_BROWSER_UAS = [
    # Curated set of real, modern browser UA strings (rotated to avoid fingerprinting)
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.179 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0",
]


def _random_browser_ua() -> str:
    """Pick a random plausible browser UA for outbound requests."""
    return random.choice(_BROWSER_UAS)


def rotate_headers(base: Optional[dict] = None) -> dict:
    """
    Build a rotated set of request headers that look like a real browser
    session. Layer user-supplied auth headers on top (Authorization, Cookie,
    etc. always win).
    """
    headers = {
        "User-Agent": _random_browser_ua(),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": random.choice(["en-US,en;q=0.9", "en-GB,en;q=0.9", "en;q=0.9"]),
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1",
    }
    if base:
        headers.update(base)
    return headers


# ---------------------------------------------------------------------------
# 5. Adaptive throttling
# ---------------------------------------------------------------------------
class AdaptiveThrottle:
    """
    Watch the rolling rate of 403 / 429 / "blocked" responses. When it
    crosses a threshold, sleep for an exponentially-growing back-off period
    so the scanner doesn't get permanently IP-banned.
    """

    def __init__(self, block_threshold: int = 5, window_size: int = 20):
        self.block_threshold = block_threshold
        self.window_size = window_size
        self.window: list[bool] = []
        self.consecutive_backoffs = 0

    def record(self, status_code: int) -> None:
        """Call this after every request the scanner makes."""
        blocked = status_code in (403, 406, 412, 429, 503)
        self.window.append(blocked)
        if len(self.window) > self.window_size:
            self.window.pop(0)
        if sum(self.window) >= self.block_threshold:
            self.consecutive_backoffs += 1
            backoff = min(60, 2 ** self.consecutive_backoffs)
            logger.warning(
                "Adaptive throttle: %d/%d recent blocks. Sleeping %ds.",
                sum(self.window), len(self.window), backoff,
            )
            time.sleep(backoff)
            # Reset window so we don't immediately sleep again
            self.window.clear()
        else:
            # Cool down the back-off counter when we're getting clean responses
            if not blocked:
                self.consecutive_backoffs = max(0, self.consecutive_backoffs - 1)


# ---------------------------------------------------------------------------
# 6. Public summary helper
# ---------------------------------------------------------------------------
def waf_finding(det: WAFDetection, target_url: str) -> dict:
    """Return a Scanner-style finding dict describing the detected WAF."""
    from .verification import Confidence, build_finding
    return build_finding(
        name=f"WAF Detected: {det.name}",
        severity="Low",  # informational — WAF presence is not a vuln
        description=(
            f"Target `{target_url}` is protected by {det.name} ({det.vendor}). "
            f"API Sentinel has switched to {det.name}-specific evasion strategies. "
            f"Evidence: {', '.join(det.evidence[:3])}."
        ),
        cvss=0.0,
        owasp="Informational",
        confidence=det.confidence,
        evidence={"waf_name": det.name, "vendor": det.vendor, "matches": det.evidence},
    )
