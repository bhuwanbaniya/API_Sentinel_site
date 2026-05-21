"""
HAR (HTTP Archive) Importer
===========================

Lets users feed in a recorded HTTP session — exported from Burp, ZAP, Charles,
Chrome DevTools, or any HAR-1.2-compliant tool — and turn it into an API
Sentinel scan target. This is the *most practical* way to attack stateful
modern APIs: you record yourself using the app, hand the HAR to the scanner,
and it replays + mutates every request.

Why this matters
----------------
OpenAPI specs are aspirational. HAR captures are reality. Production APIs
nearly always have undocumented endpoints, hidden parameters, and stateful
flows (login → fetch CSRF → submit form → fetch tokens) that no OpenAPI doc
will admit to. HAR closes that gap by capturing exactly what the real app
sends.

Output shape (suitable for the scanner's existing endpoint list):

    {
        "base_url":  "https://target.example.com",
        "endpoints": ["GET /api/v1/me", "POST /api/v1/orders", ...],
        "auth_headers": {"Authorization": "Bearer <token>"},
        "request_samples": {  # used by the verification round
            "POST /api/v1/orders": {
                "url": "https://target.example.com/api/v1/orders",
                "headers": {"Content-Type": "application/json", ...},
                "json":    {"product_id": 42, "qty": 1},
            },
            ...
        }
    }
"""
from __future__ import annotations

import json
import logging
from collections import OrderedDict
from typing import Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


# Common static asset suffixes we never bother scanning.
_STATIC_SUFFIXES = (
    ".css", ".js", ".woff", ".woff2", ".ttf", ".eot", ".ico", ".png",
    ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".pdf", ".map", ".mp4",
    ".webm", ".mp3", ".wav", ".zip", ".tar", ".gz",
)


def _looks_like_api(url: str, mime: str = "") -> bool:
    """Heuristic: is this entry an API call worth scanning, vs. a static asset?"""
    parsed = urlparse(url)
    path = parsed.path.lower()
    if any(path.endswith(s) for s in _STATIC_SUFFIXES):
        return False
    if "application/json" in mime.lower() or "application/xml" in mime.lower() \
       or "graphql" in path or "/api/" in path or path.endswith(".json"):
        return True
    # Fallback: keep anything that looks dynamic and isn't obviously asset-shaped
    return "/" in path and not any(seg in path for seg in ("/static/", "/assets/", "/images/", "/css/", "/js/"))


def _extract_first_auth_header(entries: list[dict]) -> dict:
    """Return the most common Authorization header seen across the capture."""
    counts: dict[str, int] = {}
    for entry in entries:
        for h in entry.get("request", {}).get("headers", []):
            if h.get("name", "").lower() == "authorization":
                counts[h.get("value", "")] = counts.get(h.get("value", ""), 0) + 1
    if not counts:
        return {}
    best = max(counts.items(), key=lambda kv: kv[1])[0]
    return {"Authorization": best}


def parse_har(har_content: str) -> Optional[dict]:
    """
    Parse a HAR string (JSON) and return the canonical scanner-ready dict.
    Returns None on parse failure.
    """
    try:
        har = json.loads(har_content)
    except Exception as e:
        logger.warning("HAR parse failed: %s", e)
        return None

    entries = (har.get("log") or {}).get("entries") or []
    if not entries:
        logger.info("HAR contains no entries")
        return {"base_url": "", "endpoints": [], "auth_headers": {}, "request_samples": {}}

    # Pick the base URL = most-common origin
    origin_counts: dict[str, int] = {}
    for e in entries:
        req = e.get("request", {})
        url = req.get("url", "")
        if not url:
            continue
        p = urlparse(url)
        if not p.scheme or not p.netloc:
            continue
        origin_counts[f"{p.scheme}://{p.netloc}"] = origin_counts.get(f"{p.scheme}://{p.netloc}", 0) + 1
    if not origin_counts:
        return None
    base_url = max(origin_counts.items(), key=lambda kv: kv[1])[0]

    endpoints: OrderedDict[str, None] = OrderedDict()
    samples: dict[str, dict] = {}
    for entry in entries:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = req.get("url", "")
        method = (req.get("method") or "GET").upper()
        if not url:
            continue
        mime = (resp.get("content") or {}).get("mimeType", "")
        if not _looks_like_api(url, mime):
            continue

        parsed = urlparse(url)
        # We normalise to base_url so the existing scanner can consume relative paths
        if f"{parsed.scheme}://{parsed.netloc}" != base_url:
            continue  # different origin, skip — user can rerun with that origin
        path_with_query = parsed.path or "/"
        if parsed.query:
            path_with_query += f"?{parsed.query}"

        key = f"{method} {path_with_query}"
        endpoints[key] = None

        # Capture the request shape for later replay / mutation
        headers = {h["name"]: h["value"] for h in req.get("headers") or [] if "name" in h}
        post = req.get("postData") or {}
        sample = {"url": url, "method": method, "headers": headers}
        if post.get("text"):
            text = post["text"]
            ct = post.get("mimeType", "").lower()
            if "json" in ct or text.lstrip().startswith(("{", "[")):
                try:
                    sample["json"] = json.loads(text)
                except Exception:
                    sample["data"] = text
            else:
                sample["data"] = text
        samples[key] = sample

    return {
        "base_url": base_url,
        "endpoints": list(endpoints.keys()),
        "auth_headers": _extract_first_auth_header(entries),
        "request_samples": samples,
    }


def merge_with_spec(har_data: dict, existing_endpoints: list[str]) -> list[str]:
    """Combine HAR-derived endpoints with whatever the OpenAPI spec already gave us."""
    out: OrderedDict[str, None] = OrderedDict()
    for e in existing_endpoints or []:
        out[e] = None
    for e in (har_data or {}).get("endpoints", []):
        out[e] = None
    return list(out.keys())
