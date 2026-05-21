"""
Live Event Bus
==============

Thread-safe in-process pub/sub for streaming scan events to UI clients in
real time. The scan engine `publish()`es structured events; the SSE
endpoint in views.py `subscribe()`s and forwards them to the browser.

Why a tiny in-process bus and not Channels / Redis
---------------------------------------------------
Django Channels + Redis is the industrial-strength answer, but adds a hard
dependency (Redis daemon, ASGI server, daphne/uvicorn) that drowns a
single-VM FYP demo. For the realtime experience we actually want — a few
dozen events per active scan, a handful of dashboard tabs subscribed at
once — a stdlib `queue.Queue`-per-subscriber bus is more than enough.
Each subscriber gets its own bounded queue; if a slow client falls
behind we drop oldest events for that client only, never block the
publisher.

Event shape
-----------
Every event is a dict with:

    {
        "type":       "scan.started" | "finding" | "scan.completed" | ...,
        "timestamp":  ISO 8601 UTC string,
        "report_id":  int or None,
        "target":     str (URL or domain),
        "payload":    {...}  # event-type-specific
    }

Subscribers receive an iterator of these dicts which they can serialize
to JSON for SSE (`data: <json>\\n\\n`).
"""
from __future__ import annotations

import logging
import queue
import threading
import time
from datetime import datetime, timezone
from typing import Iterator, Optional

logger = logging.getLogger(__name__)

# Bounded per-subscriber queue. Big enough that even a 10s slow client
# doesn't lose events on a normal scan; small enough that we don't grow
# unbounded if a client wanders off.
_QUEUE_MAXSIZE = 256

# Recent-events ring buffer so newly-connected clients can backfill the
# last few seconds of activity (gives the dashboard a non-empty first paint).
_RING_SIZE = 64


class _Bus:
    """Singleton-style event bus. Don't instantiate directly — use `bus`."""

    def __init__(self) -> None:
        self._subscribers: list[queue.Queue] = []
        self._lock = threading.RLock()
        self._ring: list[dict] = []

    def publish(self, event_type: str, target: str = "", *,
                report_id: Optional[int] = None, **payload) -> None:
        """Push an event to all live subscribers (and the ring buffer)."""
        event = {
            "type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "report_id": report_id,
            "target": target,
            "payload": payload,
        }
        with self._lock:
            # Drop oldest from ring if full
            self._ring.append(event)
            if len(self._ring) > _RING_SIZE:
                self._ring.pop(0)
            dead: list[queue.Queue] = []
            for q in self._subscribers:
                try:
                    q.put_nowait(event)
                except queue.Full:
                    # Slow client — drop the OLDEST event to make room
                    try:
                        q.get_nowait()
                        q.put_nowait(event)
                    except Exception:
                        dead.append(q)
            for d in dead:
                self._subscribers.remove(d)

    def subscribe(self, replay_recent: bool = True) -> queue.Queue:
        """
        Register a new subscriber and return its private queue. If
        `replay_recent` is True, the ring buffer is replayed first so the
        client sees the last ~64 events immediately upon connect.
        """
        q: queue.Queue = queue.Queue(maxsize=_QUEUE_MAXSIZE)
        with self._lock:
            if replay_recent:
                for e in self._ring:
                    try:
                        q.put_nowait(e)
                    except queue.Full:
                        break
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            try:
                self._subscribers.remove(q)
            except ValueError:
                pass

    def stream(self, q: queue.Queue, heartbeat_seconds: float = 15.0) -> Iterator[dict]:
        """
        Generator that yields events from `q` forever, injecting a synthetic
        `heartbeat` event every `heartbeat_seconds` so the SSE connection
        stays alive through proxies that close idle streams.
        """
        try:
            while True:
                try:
                    event = q.get(timeout=heartbeat_seconds)
                    yield event
                except queue.Empty:
                    yield {
                        "type": "heartbeat",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "report_id": None,
                        "target": "",
                        "payload": {},
                    }
        except GeneratorExit:
            self.unsubscribe(q)
            raise

    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def ring_snapshot(self) -> list[dict]:
        """Return a copy of the recent-events ring (for the dashboard's initial render)."""
        with self._lock:
            return list(self._ring)

    def clear(self) -> None:
        """Test helper: dump subscribers and ring buffer."""
        with self._lock:
            self._subscribers.clear()
            self._ring.clear()


# Module-level singleton — everything publishes / subscribes through this
bus = _Bus()


# ---------------------------------------------------------------------------
# High-level event helpers — every callsite uses these, not raw publish()
# ---------------------------------------------------------------------------
def publish_scan_started(target: str, *, report_id: Optional[int] = None,
                         profile: str = "standard") -> None:
    bus.publish("scan.started", target, report_id=report_id, profile=profile)


def publish_finding(target: str, finding: dict, *, report_id: Optional[int] = None) -> None:
    """Emit a finding-discovered event. The full finding dict is in the payload."""
    bus.publish("finding", target, report_id=report_id,
                name=finding.get("name"),
                severity=finding.get("severity"),
                confidence=finding.get("confidence"),
                owasp=finding.get("owasp"),
                mitre=(finding.get("mitre_attack") or {}).get("id"),
                path=finding.get("path") or (finding.get("evidence") or {}).get("path", ""))


def publish_waf_detected(target: str, waf_name: str, vendor: str,
                         *, report_id: Optional[int] = None) -> None:
    bus.publish("waf.detected", target, report_id=report_id,
                waf=waf_name, vendor=vendor)


def publish_recon(target: str, kind: str, count: int, *,
                  report_id: Optional[int] = None) -> None:
    """Recon-engine result event (cert-transparency, github, wayback, jadx, ...)."""
    bus.publish("recon", target, report_id=report_id, kind=kind, count=count)


def publish_scan_completed(target: str, *, report_id: Optional[int] = None,
                           findings_count: int = 0, status: str = "Completed") -> None:
    bus.publish("scan.completed", target, report_id=report_id,
                findings_count=findings_count, status=status)


def publish_scan_progress(target: str, percent: int, *,
                          report_id: Optional[int] = None,
                          endpoints_scanned: int = 0,
                          total_endpoints: int = 0) -> None:
    bus.publish("scan.progress", target, report_id=report_id, percent=percent,
                endpoints_scanned=endpoints_scanned, total_endpoints=total_endpoints)
