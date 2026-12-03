import json
import unittest

from antivirus import ENGINE_MESSAGES
from behaviors import SECTION_INDICATOR, observations
from llm_review import evidence_context, make_review_request, validate_review


def review_context(status="clear", alert=None, signature=None, indicator=False, ghidra=None):
    pe = {"bits": 64, "api_names": [], "indicators": [SECTION_INDICATOR] if indicator else []}
    return evidence_context({
        "antivirus": {"status": status, "signature": alert},
        "signature": signature,
        "evidence": [{"id": "AV", "detail": ENGINE_MESSAGES[status]}] + observations(pe, ghidra, signature),
    })


def proposed_review(verdict, sources, malware_type="unknown"):
    return {
        "verdict": verdict,
        "malware_type": malware_type,
        "evidence_ids": sources,
        "assessment": "Nhận định cần đọc cùng các bằng chứng đã thu thập.",
        "missing_information": "Chưa có quan sát về hành vi của chương trình khi chạy.",
    }


class TestReviewGrounding(unittest.TestCase):
    def test_passes_allowlisted_ghidra_observations_and_validates_a_suspicious_review(self):
        ghidra = {"focus_basis": "main", "calls": ["GetSystemMetrics", "untrusted_string"], "imports": []}
        context = review_context(indicator=True, ghidra=ghidra)
        messages, schema = make_review_request(context)
        facts = json.loads(messages[1]["content"])["facts"]
        self.assertIn("GHIDRA", facts)
        self.assertIn("GetSystemMetrics", facts)
        self.assertNotIn("untrusted_string", str(facts))
        self.assertNotIn("SHA", facts)
        self.assertEqual(schema["properties"]["malware_type"]["enum"], ["unknown"])
        proposal = proposed_review("suspicious", ["AV", "FLAG1", "GetSystemMetrics"])
        self.assertEqual(validate_review(proposal, context)["verdict"], "suspicious")
        for sources in (["AV"], ["AV", "FLAG1", "missing_source"]):
            with self.subTest(sources=sources), self.assertRaises(ValueError):
                validate_review(proposed_review("suspicious", sources), context)

    def test_known_trojan_category_requires_explicit_av_label(self):
        for alert, permitted in [("Win.Trojan.Example", True), ("Win.Malware.Generic", False)]:
            context = review_context("detected", alert)
            proposal = proposed_review("malware_likely", ["AV"], "trojan")
            with self.subTest(alert=alert):
                if permitted:
                    self.assertEqual(validate_review(proposal, context)["malware_type"], "trojan")
                else:
                    with self.assertRaises(ValueError):
                        validate_review(proposal, context)

    def test_public_hash_category_requires_sha_evidence(self):
        signature = {"simulated": False, "type": "Ransomware", "description": "Đối chiếu mẫu đã công bố."}
        context = review_context(signature=signature)
        with self.assertRaises(ValueError):
            validate_review(proposed_review("malware_likely", ["AV"], "ransomware"), context)
        report = validate_review(proposed_review("malware_likely", ["AV", "SHA"], "ransomware"), context)
        self.assertEqual(report["malware_type"], "ransomware")

    def test_eicar_and_simulated_trojan_stay_under_test_samples(self):
        signature = {"simulated": True, "type": "Trojan", "description": "Trojan mô phỏng."}
        for context, sources in [(review_context("test"), ["AV"]), (review_context(signature=signature), ["AV", "SHA"])]:
            report = validate_review(proposed_review("test_sample", sources), context)
            self.assertEqual(report["malware_type"], "unknown")
            with self.assertRaises(ValueError):
                validate_review(proposed_review("malware_likely", sources, "trojan"), context)

    def test_incomplete_av_scan_cannot_return_no_signs_without_a_scan(self):
        for status in ("partial", "unavailable"):
            context = review_context(status)
            with self.subTest(status=status), self.assertRaises(ValueError):
                validate_review(proposed_review("no_signs", ["AV"]), context)


if __name__ == "__main__":
    unittest.main()
