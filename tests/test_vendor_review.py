import json
import unittest

from llm_review import evidence_context, validate_review
from scan_outcomes import coverage_notes, scan_rows
from vendor_report import parse_vendor_report, vendor_findings


DIGEST = "a" * 64


def fake_vendor_report(*labels):
    rows = {f"Demo {index}": {"category": "undetected", "result": None} for index in range(60)}
    rows.update({f"Demo alert {index}": {"category": "malicious", "result": label} for index, label in enumerate(labels)})
    rows.update({"Timed out": {"category": "timeout"}, "Unrecognized format": {"category": "type-unsupported"}})
    return json.dumps({"data": {"id": DIGEST, "attributes": {"last_analysis_results": rows}}}).encode()


def scan_result(labels, *, clam_status="clear", indicators=()):
    return {
        "antivirus": {"status": clam_status, "signature": None, "reason": "timeout" if clam_status == "unavailable" else None},
        "evidence": [{"id": "AV", "detail": "Kết quả từ ClamAV."}],
        "signature": None, "indicators": list(indicators), "pe_state": "unsupported",
        "vendor_report": parse_vendor_report(fake_vendor_report(*labels), DIGEST, source="Dữ liệu kiểm thử"),
    }


class VendorReviewTests(unittest.TestCase):
    def test_hash_must_match_and_failed_engines_are_not_undetected(self):
        raw = fake_vendor_report("Trojan.Heur.123")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            parse_vendor_report(raw, "b" * 64, source="JSON")
        report = parse_vendor_report(raw, DIGEST, source="JSON")
        flagged, missing = vendor_findings(report)
        self.assertEqual((len(flagged), missing), (1, 2))
        self.assertEqual(report["counts"]["undetected"], 60)

    def test_low_detection_ratio_alone_does_not_mean_false_positive(self):
        context = evidence_context(scan_result(("Trojan.Heur.123", "Trojan.PSW.Example")))
        self.assertNotIn("possible_false_positive", context.verdicts)
        self.assertIn("inconclusive", context.verdicts)
        self.assertIn("VT", context.finding_sources)

    def test_heuristic_only_disagreement_can_be_reviewed_as_possible_false_positive(self):
        result = scan_result(("Trojan.Heur.123", "Example.Generic"))
        context = evidence_context(result)
        review = validate_review({
            "verdict": "possible_false_positive", "malware_type": "unknown",
            "supporting_evidence": "VT", "secondary_evidence": "none",
            "missing_information": "Cần đối chiếu dấu vân tay từ nguồn tải chính thức.",
        }, context)
        self.assertEqual(review["evidence_ids"], ["AV", "VT"])
        self.assertIn("2 mục thiếu kết quả", review["assessment"])
        self.assertIn("quá thời gian", review["coverage"][0])
        result["antivirus"].update(status="unavailable", reason="timeout")
        self.assertNotIn("possible_false_positive", evidence_context(result).verdicts)
        self.assertEqual(scan_rows(result)[0]["status"], "timeout")
        self.assertTrue(any("ClamAV hết thời gian" in item for item in coverage_notes(result)))


if __name__ == "__main__":
    unittest.main()
