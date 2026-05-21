"""
Android APK API Endpoint Extractor
==================================

Most companies ship more API endpoints inside their Android app than they
document anywhere on the web. Bug-bounty hunters routinely pull the APK
from the Play Store, decompile it, and grep the output for URL patterns
— this is where the juicy shadow APIs live.

This module gives the scanner the same capability:

  parse_apk(path)            — extract endpoints from an APK file
  merge_with_endpoints(...)  — merge into the scanner's endpoint pool

Approach
--------
We use *two* extraction passes for resilience:

  1. ZIP-walk pass — APKs are ZIP archives. We crack them open with the
     stdlib `zipfile`, walk every entry, and grep printable strings for
     URL-shaped tokens. This catches API endpoints stored in:
       - res/raw/*  (config files shipped with the app)
       - assets/*   (config JSON, GraphQL schemas, etc.)
       - META-INF, classes.dex (dex strings, see below)

  2. Optional jadx pass — if `jadx` is installed on the host system, we
     run `jadx -d <tmp> <apk>` which decompiles Java/Kotlin back to
     readable source, then walk the source for URL patterns. This catches
     endpoints constructed via string concatenation that the raw ZIP-walk
     misses. Falls back silently if jadx isn't available.

URL extraction
--------------
We don't try to be clever about which URLs are "real" endpoints — we just
extract everything that looks like a URL and let the scanner's existing
deduplication + recon logic sort it out. Static asset URLs (.png, .js,
.css) are filtered.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from collections import OrderedDict
from typing import Iterable, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


# URL-shaped tokens. Two patterns:
#   1. Full URLs (http://... / https://...)
#   2. Path-only references that start with /api/, /v1/, /v2/, /graphql, etc.
_URL_PATTERN = re.compile(
    rb"""
    (?:
      https?://[A-Za-z0-9._\-]+(?:\:[0-9]+)?(?:/[A-Za-z0-9._/\-?&=%~#+]*)?
      |
      /(?:api|v[0-9]+(?:\.[0-9]+)?|graphql|graph|oauth2?|auth|admin|internal)/[A-Za-z0-9._/\-?&=%~#+]+
    )
    """,
    re.VERBOSE,
)

# Files inside an APK we don't bother scanning (binary assets, fonts, images).
_SKIP_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ttf", ".otf",
    ".woff", ".woff2", ".eot", ".mp3", ".mp4", ".wav", ".ogg", ".bin",
    ".so", ".pem", ".cer", ".p12",
)

_STATIC_PATH_SUFFIXES = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".map", ".zip",
)


def _looks_like_api_url(url_bytes: bytes) -> bool:
    """Filter out static-asset URLs from the extracted set."""
    try:
        s = url_bytes.decode("utf-8", errors="ignore").lower()
    except Exception:
        return False
    path = urlparse(s).path if s.startswith("http") else s
    if any(path.endswith(ext) for ext in _STATIC_PATH_SUFFIXES):
        return False
    # Throw away tracking pixels / analytics / CDN noise that contain spurious paths
    if any(noise in path for noise in ("/google-analytics", "/doubleclick", "/facebook.com/tr",
                                      "/fonts.googleapis", "/cdn-cgi/")):
        return False
    if not path or path == "/":
        return False
    return True


def _extract_urls_from_bytes(data: bytes) -> set[str]:
    """Find every URL-shaped token in a blob of bytes (file contents)."""
    out: set[str] = set()
    for m in _URL_PATTERN.finditer(data):
        token = m.group(0)
        if _looks_like_api_url(token):
            try:
                out.add(token.decode("utf-8", errors="ignore"))
            except Exception:
                continue
    return out


def _zip_walk_pass(apk_path: str, max_files: int = 2000) -> set[str]:
    """First pass: walk the APK as a ZIP and grep every text-shaped entry."""
    found: set[str] = set()
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            count = 0
            for info in zf.infolist():
                if count >= max_files:
                    break
                name_lower = info.filename.lower()
                if any(name_lower.endswith(s) for s in _SKIP_SUFFIXES):
                    continue
                # Limit per-file read size to avoid OOM on dex
                try:
                    with zf.open(info, "r") as f:
                        chunk = f.read(2_000_000)  # 2 MB cap per file
                    found |= _extract_urls_from_bytes(chunk)
                except Exception as e:
                    logger.debug("APK zip-walk skip %s: %s", info.filename, e)
                count += 1
    except zipfile.BadZipFile as e:
        logger.warning("APK is not a valid ZIP archive: %s", e)
    except Exception as e:
        logger.warning("APK zip-walk error: %s", e)
    return found


def _jadx_pass(apk_path: str, timeout: int = 120) -> set[str]:
    """
    Second pass: if `jadx` is on the system PATH, decompile the APK and
    grep the resulting Java/Kotlin source. Falls back to empty set
    silently if jadx isn't installed.
    """
    if not shutil.which("jadx"):
        logger.debug("jadx not installed — skipping decompile pass")
        return set()

    found: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="apk_jadx_") as tmpdir:
        try:
            subprocess.run(
                ["jadx", "--no-res", "--no-imports", "-d", tmpdir, apk_path],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=timeout, check=False,
            )
        except subprocess.TimeoutExpired:
            logger.warning("jadx decompile timed out after %ds", timeout)
            return set()
        except Exception as e:
            logger.warning("jadx run failed: %s", e)
            return set()

        for root, _dirs, files in os.walk(tmpdir):
            for fn in files:
                if not fn.endswith((".java", ".kt", ".txt", ".xml", ".json")):
                    continue
                p = os.path.join(root, fn)
                try:
                    with open(p, "rb") as f:
                        found |= _extract_urls_from_bytes(f.read(2_000_000))
                except Exception:
                    continue
    return found


def _normalise(url: str, prefer_host: Optional[str] = None) -> Optional[str]:
    """
    Turn an extracted URL into a scanner-friendly `METHOD PATH` entry.
    We default to GET unless the surrounding context suggests otherwise
    (which we can't tell from a raw string match, so GET it is).
    """
    if url.startswith("http"):
        parsed = urlparse(url)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
    else:
        path = url
    if not path.startswith("/"):
        path = "/" + path
    return f"GET {path}"


def parse_apk(apk_path: str) -> dict:
    """
    Top-level entry: extract every API endpoint reference from an APK.

    Returns:
        {
            "apk":       "<path>",
            "endpoints": ["GET /api/v1/users", "GET /api/v1/orders", ...],
            "hosts":     {"api.example.com", "secure.example.com"},
            "raw_urls":  [...],   # full URLs as found, for evidence
        }
    """
    if not os.path.isfile(apk_path):
        raise FileNotFoundError(apk_path)
    if not apk_path.lower().endswith(".apk"):
        logger.warning("File doesn't end in .apk — proceeding anyway: %s", apk_path)

    logger.info("Parsing APK: %s", apk_path)
    urls_zip = _zip_walk_pass(apk_path)
    logger.info("  zip-walk pass found %d URL-like tokens", len(urls_zip))
    urls_jadx = _jadx_pass(apk_path)
    if urls_jadx:
        logger.info("  jadx pass found %d additional URL-like tokens", len(urls_jadx))

    all_urls = urls_zip | urls_jadx
    endpoints: OrderedDict[str, None] = OrderedDict()
    hosts: set[str] = set()
    for u in sorted(all_urls):
        norm = _normalise(u)
        if norm:
            endpoints[norm] = None
        try:
            h = urlparse(u).hostname
            if h:
                hosts.add(h)
        except Exception:
            pass

    return {
        "apk": apk_path,
        "endpoints": list(endpoints.keys()),
        "hosts": sorted(hosts),
        "raw_urls": sorted(all_urls),
    }


def merge_with_endpoints(apk_data: dict, existing: list[str]) -> list[str]:
    """Combine APK-derived endpoints with the existing endpoint pool, no dupes."""
    out: OrderedDict[str, None] = OrderedDict()
    for ep in existing or []:
        out[ep] = None
    for ep in (apk_data or {}).get("endpoints", []):
        out[ep] = None
    return list(out.keys())
