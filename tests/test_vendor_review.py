import json
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from llm_review import evidence_context, validate_review
from sandbox_report import parse_sandbox_report
from scan_outcomes import coverage_notes, scan_rows
from scan_service import check_upload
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
        self.assertIn("2/62 bộ quét có kết quả", review["assessment"])
        self.assertIn("2 mục thiếu kết quả", review["assessment"])
        self.assertIn("quá thời gian", review["coverage"][0])
        result["antivirus"].update(status="unavailable", reason="timeout")
        self.assertNotIn("possible_false_positive", evidence_context(result).verdicts)
        self.assertEqual(scan_rows(result)[0]["status"], "timeout")
        self.assertTrue(any("ClamAV hết thời gian" in item for item in coverage_notes(result)))

    def test_automatic_lookup_sends_a_hash_only_get_and_reaches_the_ai(self):
        data = b"Benign upload fixture"
        digest = sha256(data).hexdigest()
        antivirus = {"status": "partial", "reason": "timeout", "signature": None}
        vendor_response = fake_vendor_report("Example.Generic").replace(DIGEST.encode(), digest.encode())

        def mock_http(request, timeout):
            self.assertEqual(request.get_method(), "GET")
            self.assertIsNone(request.data)
            url = f"https://www.virustotal.com/api/v3/files/{digest}"
            if request.full_url == f"{url}/behaviours?limit=10":
                return BytesIO(json.dumps({"data": [{
                    "id": f"{digest}_Sandbox", "attributes": {"sandbox_name": "Sandbox", "processes_created": ["fixture.exe"]},
                }]}).encode())
            self.assertEqual(request.full_url, url)
            return BytesIO(vendor_response)

        def review_input(result, *_):
            facts = evidence_context(result).facts
            self.assertIn("VirusTotal", facts["VT"])
            self.assertIn("1 báo cáo sandbox", facts["SANDBOX"])
            self.assertNotIn("fixture.exe", facts["SANDBOX"])
            return None, None

        with TemporaryDirectory() as directory, patch("scan_service.scan_antivirus", return_value=antivirus), \
            patch("virustotal_client.urlopen", side_effect=mock_http) as http, \
            patch("scan_service.generate_report", side_effect=review_input):
            result = check_upload(data, db_path=Path(directory) / "scans.sqlite3", vt_api_key="test-key")
        self.assertEqual(http.call_count, 2)
        self.assertEqual(scan_rows(result)[-2]["status"], "suspicious")
        self.assertEqual(scan_rows(result)[-1]["status"], "completed")

    def test_behavior_requires_exact_hash_and_preserves_signals_from_a_sandbox(self):
        def payload(digest):
            return json.dumps({"data": [{
                "id": f"{digest}_Sandbox", "attributes": {
                    "sandbox_name": "Sandbox", "processes_created": ["a.exe"],
                    "sigma_analysis_results": [{"rule_level": "high"}],
                },
            }]}).encode()

        with self.assertRaisesRegex(ValueError, "SHA-256"):
            parse_sandbox_report(payload("b" * 64), DIGEST, {})
        self.assertEqual(parse_sandbox_report(b'{"data": []}', DIGEST, {})["status"], "no_report")
        result = scan_result(("Example.Generic", "Example.Heur"))
        result["sandbox"] = parse_sandbox_report(payload(DIGEST), DIGEST, {})
        context = evidence_context(result)
        self.assertEqual(context.verdicts, ["suspicious"])
        review = validate_review({
            "verdict": "suspicious", "malware_type": "unknown", "supporting_evidence": "SANDBOX", "secondary_evidence": "none",
        }, context)
        self.assertIn("SANDBOX", review["evidence_ids"])
        self.assertIn("cảnh báo mức cao", review["assessment"])

    def test_lookup_skips_completed_scans_and_reports_a_missing_hash_as_missing_data(self):
        antivirus = {"status": "clear", "signature": None}
        not_found = HTTPError("https://www.virustotal.com", 404, "Not found", None, None)
        with TemporaryDirectory() as directory, patch("scan_service.scan_antivirus", return_value=antivirus), \
            patch("virustotal_client.urlopen", side_effect=not_found) as http, \
            patch("scan_service.generate_report", return_value=(None, None)):
            options = {"db_path": Path(directory) / "scans.sqlite3"}
            check_upload(b"Benign fixture", **options, vt_api_key="test-key")
            http.assert_not_called()

            antivirus.update(status="unavailable", reason="timeout")
            unconfigured = check_upload(b"Benign fixture", **options)
            http.assert_not_called()
            self.assertEqual(unconfigured["vendor_lookup"]["status"], "unknown")

            missing = check_upload(b"Benign fixture", **options, vt_api_key="test-key")
        http.assert_called_once()
        self.assertEqual(missing["vendor_lookup"]["status"], "no_report")
        self.assertNotIn("vendor_report", missing)
        self.assertEqual(evidence_context(missing).verdicts, ["inconclusive"])
        self.assertIn("VirusTotal chưa có báo cáo", evidence_context(missing).limit)


if __name__ == "__main__":
    unittest.main()
