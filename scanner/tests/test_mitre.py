"""Tests for the MITRE ATT&CK mapping module."""
import unittest

from scanner.mitre import (
    TECHNIQUES, FINDING_NAME_MAP, OWASP_TO_ATTACK,
    map_finding, annotate_findings, build_heatmap,
)


class MappingTests(unittest.TestCase):
    def test_every_finding_map_value_has_technique_entry(self):
        """No mapping should reference a technique that isn't in TECHNIQUES."""
        for tid in FINDING_NAME_MAP.values():
            self.assertIn(tid, TECHNIQUES, f"missing technique catalogue entry: {tid}")
        for tid in OWASP_TO_ATTACK.values():
            self.assertIn(tid, TECHNIQUES, f"missing technique catalogue entry: {tid}")

    def test_finding_name_override_takes_precedence(self):
        f = {"name": "Reflected XSS", "owasp": "API1:2023"}  # OWASP would route to T1078.004
        meta = map_finding(f)
        self.assertEqual(meta["id"], "T1059.007")  # name override wins

    def test_owasp_fallback(self):
        f = {"name": "Some Brand New Check We Did Not Map Yet", "owasp": "API4:2023"}
        self.assertEqual(map_finding(f)["id"], "T1499.003")

    def test_universal_default(self):
        f = {"name": "Unknown", "owasp": ""}
        self.assertEqual(map_finding(f)["id"], "T1190")

    def test_url_format(self):
        f = {"name": "BOLA"}
        meta = map_finding(f)
        self.assertTrue(meta["url"].startswith("https://attack.mitre.org/techniques/T1078/004/"))


class AnnotateTests(unittest.TestCase):
    def test_annotate_adds_field(self):
        findings = [{"name": "Reflected XSS"}, {"name": "BOLA / IDOR"}]
        annotate_findings(findings)
        for f in findings:
            self.assertIn("mitre_attack", f)
            self.assertIn("id", f["mitre_attack"])

    def test_annotate_idempotent(self):
        findings = [{"name": "X", "mitre_attack": {"id": "T9999"}}]
        annotate_findings(findings)
        self.assertEqual(findings[0]["mitre_attack"]["id"], "T9999")


class HeatmapTests(unittest.TestCase):
    def test_heatmap_aggregation(self):
        findings = [
            {"name": "Reflected XSS", "severity": "High"},
            {"name": "Reflected XSS", "severity": "Medium"},
            {"name": "Broken Authentication", "severity": "High"},
        ]
        annotate_findings(findings)
        hm = build_heatmap(findings)
        self.assertEqual(hm["total"], 3)
        ids = [t["id"] for t in hm["by_technique"]]
        self.assertIn("T1059.007", ids)
        self.assertIn("T1078", ids)
        # The XSS technique counts twice and takes max severity
        xss = next(t for t in hm["by_technique"] if t["id"] == "T1059.007")
        self.assertEqual(xss["count"], 2)
        self.assertEqual(xss["severity"], "High")

    def test_empty(self):
        hm = build_heatmap([])
        self.assertEqual(hm["total"], 0)
        self.assertEqual(hm["by_technique"], [])


if __name__ == "__main__":
    unittest.main()
