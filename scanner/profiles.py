"""
Scan Profiles
=============

Curated presets for `scan_options`. Each profile bundles a sensible mix of
checks for a specific use-case. Profiles are how a CLI user selects between
"give me a quick recon picture" and "throw every attack we have at this".

Profiles:

  quick    — recon only. Fast, safe-ish, no active exploitation. Good first
             pass to see what's exposed.
  standard — OWASP API Top 10 coverage. The default for CI/CD.
  deep     — everything, including JWT confusion attacks and crt.sh subdomain
             expansion. May be slow and noisy. Use against your own targets.
  passive  — host-level only (TLS, headers, ports). Never sends payloads.
             Safe to run against third-party targets if you have authorization
             but want to minimise footprint.
"""
from __future__ import annotations

from typing import Optional


# Lowered confidence thresholds for "wide" profiles, higher for "strict" ones.
PROFILES: dict[str, dict] = {
    "passive": {
        "description": "Host-level only — no payloads sent.",
        "debug": True, "auth": False, "bola": False, "injection": False,
        "ratelimit": False, "jwt": False, "jwt_attacks": False,
        "ssrf": False, "sensitive_data": True, "hidden_params": False,
        "mass_assignment": False, "xxe": False, "unsafe_methods": True,
        "smart_fuzz": False,
        "confidence_threshold": 80,
    },
    "quick": {
        "description": "Recon + low-risk checks. Fast pass.",
        "debug": True, "auth": True, "bola": False, "injection": False,
        "ratelimit": False, "jwt": True, "jwt_attacks": False,
        "ssrf": False, "sensitive_data": True, "hidden_params": True,
        "mass_assignment": False, "xxe": False, "unsafe_methods": True,
        "smart_fuzz": True,
        "confidence_threshold": 70,
    },
    "standard": {
        "description": "OWASP API Top 10 coverage. CI/CD default.",
        "debug": True, "auth": True, "bola": True, "injection": True,
        "ratelimit": True, "jwt": True, "jwt_attacks": False,
        "ssrf": True, "sensitive_data": True, "hidden_params": True,
        "mass_assignment": True, "xxe": True, "unsafe_methods": True,
        "smart_fuzz": True,
        "confidence_threshold": 70,
    },
    "deep": {
        "description": "Aggressive — every check + JWT confusion + cert-transparency. Slow.",
        "debug": True, "auth": True, "bola": True, "injection": True,
        "ratelimit": True, "jwt": True, "jwt_attacks": True,
        "ssrf": True, "sensitive_data": True, "hidden_params": True,
        "mass_assignment": True, "xxe": True, "unsafe_methods": True,
        "smart_fuzz": True,
        "confidence_threshold": 60,
    },
}


def resolve_profile(name: Optional[str], overrides: Optional[dict] = None) -> dict:
    """
    Return a scan_options dict for the given profile name, layered with any
    caller-supplied overrides. Unknown profile name -> `standard`.
    """
    base = PROFILES.get((name or "standard").lower(), PROFILES["standard"]).copy()
    base.pop("description", None)
    if overrides:
        base.update({k: v for k, v in overrides.items() if v is not None})
    return base


def list_profiles() -> list[tuple[str, str]]:
    """Return (name, description) pairs for CLI --help and the web UI."""
    return [(name, cfg.get("description", "")) for name, cfg in PROFILES.items()]
