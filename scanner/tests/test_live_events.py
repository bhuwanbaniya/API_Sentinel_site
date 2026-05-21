"""Tests for the live-event pub/sub bus."""
import queue
import threading
import time
import unittest

from scanner.live_events import (
    bus,
    publish_scan_started, publish_finding, publish_scan_completed,
    publish_waf_detected, publish_recon,
)


def _drain(q, max_count=50):
    """Pull every event currently queued, returning them as a list."""
    out = []
    while len(out) < max_count:
        try:
            out.append(q.get_nowait())
        except queue.Empty:
            break
    return out


class BusBasicsTests(unittest.TestCase):
    def setUp(self):
        bus.clear()

    def test_subscribe_returns_queue(self):
        q = bus.subscribe()
        self.assertIsInstance(q, queue.Queue)
        bus.unsubscribe(q)

    def test_publish_reaches_subscriber(self):
        q = bus.subscribe(replay_recent=False)
        publish_scan_started("https://t.test", report_id=1, profile="quick")
        events = _drain(q)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["type"], "scan.started")
        self.assertEqual(events[0]["target"], "https://t.test")
        self.assertEqual(events[0]["payload"]["profile"], "quick")
        bus.unsubscribe(q)

    def test_multiple_subscribers_each_get_event(self):
        q1 = bus.subscribe(replay_recent=False)
        q2 = bus.subscribe(replay_recent=False)
        publish_finding("https://t.test", {"name": "X", "severity": "High", "confidence": 90})
        e1 = _drain(q1)
        e2 = _drain(q2)
        self.assertEqual(len(e1), 1)
        self.assertEqual(len(e2), 1)
        self.assertEqual(e1[0]["payload"]["name"], "X")
        bus.unsubscribe(q1); bus.unsubscribe(q2)

    def test_unsubscribed_does_not_receive(self):
        q = bus.subscribe(replay_recent=False)
        bus.unsubscribe(q)
        publish_scan_started("https://t.test")
        self.assertEqual(_drain(q), [])


class ReplayTests(unittest.TestCase):
    def setUp(self):
        bus.clear()

    def test_subscribe_with_replay(self):
        publish_scan_started("https://t.test", profile="standard")
        publish_finding("https://t.test", {"name": "Y", "severity": "Low"})
        q = bus.subscribe(replay_recent=True)
        events = _drain(q)
        self.assertEqual(len(events), 2)
        bus.unsubscribe(q)

    def test_subscribe_without_replay(self):
        publish_scan_started("https://t.test")
        q = bus.subscribe(replay_recent=False)
        self.assertEqual(_drain(q), [])
        bus.unsubscribe(q)


class HelperShapeTests(unittest.TestCase):
    def setUp(self):
        bus.clear()

    def test_finding_event_carries_mitre_and_path(self):
        q = bus.subscribe(replay_recent=False)
        publish_finding(
            "https://t.test",
            {
                "name": "Reflected XSS",
                "severity": "High",
                "confidence": 92,
                "owasp": "API8:2023",
                "mitre_attack": {"id": "T1059.007"},
                "path": "/api/v1/search",
            },
            report_id=11,
        )
        e = _drain(q)[0]
        self.assertEqual(e["type"], "finding")
        self.assertEqual(e["report_id"], 11)
        self.assertEqual(e["payload"]["mitre"], "T1059.007")
        self.assertEqual(e["payload"]["path"], "/api/v1/search")
        bus.unsubscribe(q)

    def test_waf_detected_event(self):
        q = bus.subscribe(replay_recent=False)
        publish_waf_detected("https://t.test", "Cloudflare", "Cloudflare, Inc.", report_id=2)
        e = _drain(q)[0]
        self.assertEqual(e["type"], "waf.detected")
        self.assertEqual(e["payload"]["waf"], "Cloudflare")
        self.assertEqual(e["payload"]["vendor"], "Cloudflare, Inc.")
        bus.unsubscribe(q)

    def test_recon_event(self):
        q = bus.subscribe(replay_recent=False)
        publish_recon("https://t.test", kind="crt.sh", count=12)
        e = _drain(q)[0]
        self.assertEqual(e["payload"]["kind"], "crt.sh")
        self.assertEqual(e["payload"]["count"], 12)
        bus.unsubscribe(q)

    def test_scan_completed_event(self):
        q = bus.subscribe(replay_recent=False)
        publish_scan_completed("https://t.test", findings_count=4, status="Completed")
        e = _drain(q)[0]
        self.assertEqual(e["payload"]["findings_count"], 4)
        self.assertEqual(e["payload"]["status"], "Completed")
        bus.unsubscribe(q)


class SlowConsumerTests(unittest.TestCase):
    """If a subscriber's queue fills up, the publisher must NOT block."""

    def setUp(self):
        bus.clear()

    def test_slow_subscriber_does_not_block_publisher(self):
        q = bus.subscribe(replay_recent=False)
        # Cap the queue much lower than the publish count to force overflow
        q.maxsize = 5

        start = time.time()
        # Publish 100 events as fast as we can — must complete without hanging
        for i in range(100):
            publish_scan_started("https://t.test")
        elapsed = time.time() - start
        # Should never take more than a few hundred ms even under load
        self.assertLess(elapsed, 2.0)
        # And we should NOT have all 100 events queued — the bus dropped some
        events = _drain(q, max_count=1000)
        self.assertLess(len(events), 100)
        bus.unsubscribe(q)


class HeartbeatStreamTests(unittest.TestCase):
    """Verify the stream() generator emits heartbeats when nothing is published."""

    def setUp(self):
        bus.clear()

    def test_heartbeat_when_idle(self):
        q = bus.subscribe(replay_recent=False)
        # Use a fast heartbeat to keep the test snappy
        gen = bus.stream(q, heartbeat_seconds=0.1)
        events = []
        # Pull a couple of heartbeats then stop
        events.append(next(gen))
        events.append(next(gen))
        gen.close()
        for e in events:
            self.assertEqual(e["type"], "heartbeat")


if __name__ == "__main__":
    unittest.main()
