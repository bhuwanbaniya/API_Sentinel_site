"""
GitHub Code-Search Reconnaissance
=================================

Real-world recon technique: developers accidentally commit code that
references production endpoints (URLs, hostnames, internal API paths)
to public GitHub repos. Searching GitHub Code Search for the target's
apex domain typically returns dozens of matches — each of which is a
potential shadow API endpoint, leaked credential, or internal hostname.

Usage
-----
Requires a GitHub Personal Access Token in the GITHUB_TOKEN env var.
Without one, the module gracefully no-ops (so the scanner never errors
out when GitHub recon is unavailable).

Token requirements: a fine-grained token with "public_repo" read scope
is enough. Generate at https://github.com/settings/tokens

API endpoint used: https://docs.github.com/en/rest/search/search#search-code
Rate limit: 30 requests/minute authenticated, 10 req/min unauthenticated.
"""
from __future__ import annotations

import logging
import os
import re
import time
from collections import OrderedDict
from typing import Optional
from urllib.parse import urlparse

import requests

logger = logging.getLogger(__name__)


_API_BASE = "https://api.github.com/search/code"
_RAW_BASE = "https://raw.githubusercontent.com"


# URL-shaped tokens. We deliberately accept both full URLs (https://target...)
# and bare path-looking strings (/api/v1/...). The scanner's endpoint
# deduplication will sort it out downstream.
_URL_PATTERN = re.compile(
    r"""
    (?:
      https?://[A-Za-z0-9._\-]+(?:\:[0-9]+)?(?:/[A-Za-z0-9._/\-?&=%~#+]*)?
      |
      /(?:api|v[0-9]+(?:\.[0-9]+)?|graphql|graph|oauth2?|auth|admin|internal)/[A-Za-z0-9._/\-?&=%~#+]+
    )
    """,
    re.VERBOSE | re.IGNORECASE,
)


def _token() -> Optional[str]:
    """Return the GitHub PAT from env, or None."""
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    return tok.strip() if tok else None


def _extract_apex(host: str) -> str:
    """Cheap apex extraction (same logic as discovery.py)."""
    parts = host.split(".")
    if len(parts) < 2:
        return host
    last_two = ".".join(parts[-2:])
    two_label_tlds = {
        "co.uk", "ac.uk", "gov.uk", "co.jp", "co.in", "ac.in",
        "co.nz", "com.au", "com.br", "com.np", "edu.np",
    }
    if last_two in two_label_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _search_code(query: str, token: str, per_page: int = 30, timeout: int = 10) -> list[dict]:
    """One call to the GitHub Code Search API. Returns the `items` list."""
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github.text-match+json",
        "User-Agent": "api-sentinel-recon/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    try:
        r = requests.get(_API_BASE, params={"q": query, "per_page": per_page},
                         headers=headers, timeout=timeout)
        if r.status_code == 403 and "rate limit" in r.text.lower():
            logger.warning("GitHub rate limited; backing off 60s")
            time.sleep(60)
            return []
        if r.status_code != 200:
            logger.warning("GitHub code search returned %d: %s",
                           r.status_code, r.text[:200])
            return []
        return (r.json() or {}).get("items", [])
    except requests.RequestException as e:
        logger.warning("GitHub recon network error: %s", e)
        return []


def _fetch_raw(item: dict, timeout: int = 6) -> Optional[str]:
    """
    Pull the raw file contents for a search result so we can extract URLs.
    Skips binary or oversized files.
    """
    try:
        repo = item["repository"]["full_name"]
        path = item["path"]
        ref = item.get("sha") or "HEAD"
        url = f"{_RAW_BASE}/{repo}/{ref}/{path}"
        r = requests.get(url, timeout=timeout)
        if r.status_code != 200:
            return None
        if len(r.text) > 1_500_000:  # skip huge files
            return None
        return r.text
    except Exception:
        return None


def github_endpoint_leaks(target_url: str, max_results: int = 30) -> dict:
    """
    Top-level entry. Hunt GitHub for code that references the target's
    apex domain or hostname and extract URL-shaped tokens.

    Returns:
        {
            "available":     True,            # False if no token / API down
            "query":         "ingtech.io",
            "results_count": 12,
            "endpoints":     ["GET /api/v1/internal/...", ...],
            "leaks":         [
                {"repo": "user/repo", "path": "src/config.py", "url": "..."},
                ...
            ],
        }
    """
    token = _token()
    if not token:
        logger.info("GitHub recon skipped: no GITHUB_TOKEN env var set.")
        return {"available": False, "reason": "no_token", "endpoints": [], "leaks": []}

    try:
        host = urlparse(target_url).hostname or target_url
    except Exception:
        host = target_url
    apex = _extract_apex(host.lower())

    logger.info("GitHub code search for *.%s mentions", apex)
    items = _search_code(f'"{apex}"', token, per_page=min(max_results, 100))
    if not items:
        return {"available": True, "query": apex, "results_count": 0,
                "endpoints": [], "leaks": []}

    endpoints: OrderedDict[str, None] = OrderedDict()
    leaks = []
    for item in items[:max_results]:
        body = _fetch_raw(item)
        if not body:
            continue
        for m in _URL_PATTERN.finditer(body):
            token_str = m.group(0)
            # Only keep matches that reference the target apex (anti-noise)
            if apex in token_str.lower() or token_str.startswith("/"):
                path = token_str if token_str.startswith("/") else urlparse(token_str).path
                if path and path != "/" and len(path) < 200:
                    ep = f"GET {path}"
                    if ep not in endpoints:
                        endpoints[ep] = None
                        leaks.append({
                            "repo": item.get("repository", {}).get("full_name", ""),
                            "path": item.get("path", ""),
                            "url": token_str,
                        })

    logger.info("GitHub recon: %d unique endpoints across %d files",
                len(endpoints), len(items))
    return {
        "available": True,
        "query": apex,
        "results_count": len(items),
        "endpoints": list(endpoints.keys()),
        "leaks": leaks,
    }
