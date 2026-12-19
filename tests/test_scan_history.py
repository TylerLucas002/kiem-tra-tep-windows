from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from core.scan_service import generate_report
from database.storage import load_scan, prepare_store, save_scan


class ScanHistoryTests(TestCase):
    def test_legacy_report_citing_external_evidence_is_removed_when_opened(self):
        history = {
            "status": "no_match", "evidence": [{"id": "AV", "detail": "Đã quét tệp."}],
            "vendor_report": {"source": "legacy"}, "vendor_lookup": {}, "vendor_sandbox": {},
            "sandbox": {"runs": [1]},
            "report": {"verdict": "inconclusive", "evidence_ids": ["AV", "VT"]},
        }
        with TemporaryDirectory() as directory:
            db = Path(directory) / "scans.sqlite3"
            prepare_store(db)
            scan_id = save_scan("visitor", "fixture.txt", history, path=db)
            filename, result = load_scan("visitor", scan_id, path=db)
        self.assertEqual(filename, "fixture.txt")
        self.assertEqual(result["evidence"], history["evidence"])
        self.assertIsNone(result["report"])
        self.assertIn("Quét lại", result["report_notice"])
        for field in ("vendor_report", "vendor_lookup", "vendor_sandbox", "sandbox"):
            self.assertNotIn(field, result)

    def test_model_only_uses_local_evidence_with_legacy_data_present(self):
        result = {
            "signature": None, "antivirus": {"status": "partial", "reason": "timeout"},
            "evidence": [{"id": "AV", "detail": "ClamAV hết thời gian."}],
            "sandbox": {"flagged": True, "runs": [1], "detail": "External report"},
            "vendor_lookup": {"detail": "External lookup"}, "vendor_report": {"source": "External lookup"},
        }

        def model(messages, schema, *_):
            self.assertNotIn("External", messages[1]["content"])
            self.assertIn("explanation", schema["required"])
            return {
                "verdict": "inconclusive", "malware_type": "unknown", "supporting_evidence": "AV",
                "secondary_evidence": "none", "explanation": "Bộ quét đã hết thời gian nên chưa đủ dữ liệu.",
            }, "Model test"

        with patch("core.scan_service.request_provider", side_effect=model):
            report, notice = generate_report(result, "test-model-key")
        self.assertIsNone(notice)
        self.assertEqual(report["evidence_ids"], ["AV"])
        self.assertEqual(report["explanation"], "Bộ quét đã hết thời gian nên chưa đủ dữ liệu.")
