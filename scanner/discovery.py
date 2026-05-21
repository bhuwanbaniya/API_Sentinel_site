"""
Advanced Discovery Engines
==========================

Surfaces that an attacker would find about your infrastructure but you might
not have documented. These run in the recon phase of a scan to enrich the
endpoint pool with real-world subdomains and historical paths.

Engines implemented here:
  - Certificate Transparency (crt.sh) — every SSL cert ever issued for a
    domain is publicly logged. Subdomains in those certs are essentially
    free reconnaissance.
  - DNS suffix expansion — query crt.sh for the apex and combine.
  - Wayback Machine — already in scan_engine.py; we expose a small wrapper
    here for consistent error handling and de-duplication.

All engines are designed to fail gracefully: if crt.sh is down or rate
limits us, the scan continues with whatever endpoints we have. We never
let recon failures kill the scan itself.
"""
from __future__ import annotations

import re
import logging
from typing import Iterable
from urllib.parse import urlparse

import requests

logger = logging.getLogger(__name__)


# Hosts we *never* enumerate against (would-be footguns for FYP demo runs).
_NEVER_ENUMERATE = {
    "localhost", "127.0.0.1", "0.0.0.0", "::1",
    "example.com", "example.org", "example.net",
    # Common cloud provider apex domains — enumerating these is a denial-of-service
    "amazonaws.com", "azurewebsites.net", "googleusercontent.com",
}


def _extract_apex(host: str) -> str:
    """
    Strip well-known subdomain prefixes to find the apex/registrable domain.
    This is intentionally conservative — we just take the last two labels
    unless the TLD is a known multi-label country code we shouldn't split
    (.co.uk, .com.au, etc.).
    """
    parts = host.split(".")
    if len(parts) < 2:
        return host
    # Expand to include common academic and government TLDs, especially .np for local testing
    two_label_tlds = {
        "co.uk", "ac.uk", "gov.uk", "org.uk",
        "com.au", "edu.au", "gov.au", "org.au",
        "co.jp", "ac.jp", "go.jp",
        "com.br", "edu.br", "gov.br",
        "co.in", "ac.in", "edu.in", "gov.in", "org.in",
        "co.nz", "ac.nz", "school.nz", "govt.nz",
        "com.sg", "edu.sg", "gov.sg",
        "com.np", "edu.np", "gov.np", "org.np", "net.np", "mil.np"
    }
    last_two = ".".join(parts[-2:])
    if last_two in two_label_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def fetch_crtsh_subdomains(target_url: str, timeout: int = 10, max_results: int = 200) -> list[str]:
    """
    Query crt.sh for every certificate ever issued for the target domain and
    return the unique subdomain set. Cap with `max_results` to keep the rest
    of the scan tractable.

    Returns a list of plain host names (no scheme). Empty list on any failure.
    """
    try:
        host = urlparse(target_url).hostname or target_url
        host = host.lower().strip()
        if host in _NEVER_ENUMERATE or host.endswith(tuple("." + n for n in _NEVER_ENUMERATE)):
            logger.debug("crt.sh skipped for excluded host %s", host)
            return []

        apex = _extract_apex(host)
        url = f"https://crt.sh/?q=%25.{apex}&output=json"
        logger.info("Querying crt.sh for *.%s", apex)
        res = requests.get(url, timeout=timeout, headers={"User-Agent": "api-sentinel-discovery/1.0"})
        if res.status_code != 200:
            logger.warning("crt.sh returned %s for %s", res.status_code, apex)
            return []

        # crt.sh occasionally returns trailing comma JSON in older entries; tolerate it
        try:
            data = res.json()
        except ValueError:
            text = re.sub(r",\s*([}\]])", r"\1", res.text)
            import json
            data = json.loads(text)

        subdomains: set[str] = set()
        for entry in data:
            for field in ("name_value", "common_name"):
                name = entry.get(field, "")
                if not name:
                    continue
                # name_value may contain newline-separated SANs
                for candidate in name.split("\n"):
                    candidate = candidate.strip().lower().lstrip("*.")
                    if not candidate or "@" in candidate:
                        continue
                    # Only keep entries that actually belong to the apex
                    if candidate == apex or candidate.endswith("." + apex):
                        subdomains.add(candidate)

        # Always keep the host the user actually pointed us at first
        ordered = sorted(subdomains, key=lambda s: (s != host, len(s), s))[:max_results]
        logger.info("crt.sh: %d unique subdomains for *.%s", len(ordered), apex)
        return ordered
    except requests.RequestException as e:
        logger.warning("crt.sh fetch failed for %s: %s", target_url, e)
    except Exception as e:
        logger.warning("crt.sh unexpected error: %s", e)
    return []


def probe_subdomains_alive(
    subdomains: Iterable[str],
    schemes: tuple[str, ...] = ("https", "http"),
    timeout: int = 4,
    executor=None,
) -> list[str]:
    """
    Given a list of subdomains, check which ones currently serve HTTP(S).
    Returns the live ones as `scheme://host` URLs.

    `executor` is an optional concurrent.futures executor for fan-out.
    """
    import concurrent.futures

    def _check(host: str) -> str | None:
        for scheme in schemes:
            url = f"{scheme}://{host}"
            try:
                r = requests.head(url, timeout=timeout, allow_redirects=True, verify=False)
                if r.status_code < 500:
                    return url
            except requests.RequestException:
                continue
            except Exception:
                continue
        return None

    alive: list[str] = []
    pool = executor or concurrent.futures.ThreadPoolExecutor(max_workers=20)
    own_pool = executor is None
    try:
        futures = [pool.submit(_check, h) for h in subdomains]
        for f in concurrent.futures.as_completed(futures):
            try:
                u = f.result()
                if u:
                    alive.append(u)
            except Exception:
                continue
    finally:
        if own_pool:
            pool.shutdown(wait=True)
    return sorted(set(alive))


def discover_attack_surface(target_url: str, max_subdomains: int = 50, probe: bool = True) -> dict:
    """
    Master discovery entry point. Returns:

        {
            "apex": "ingtech.io",
            "subdomains": ["app.ingtech.io", "auth.ingtech.io", ...],
            "live_urls":  ["https://app.ingtech.io", ...],
        }

    Callers (the scan engine, CLI, view layer) should treat each `live_url`
    as a candidate scan target — the recon engine will then fuzz each for
    documented and shadow APIs.
    """
    host = urlparse(target_url).hostname or target_url
    apex = _extract_apex(host.lower())
    subs = fetch_crtsh_subdomains(target_url, max_results=max_subdomains)
    live = probe_subdomains_alive(subs) if (probe and subs) else []
    return {"apex": apex, "subdomains": subs, "live_urls": live}
