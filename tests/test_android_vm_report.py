import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from scanners.android.android_vm_report import ANDROID_SAMPLE_SHA256, load_android_run
from ai.llm_review import evidence_context


class AndroidVmReportTests(TestCase):
    def test_android_run_is_hash_bound_and_keeps_an_unobserved_action_partial(self):
        fixture = {
            "sha256": ANDROID_SAMPLE_SHA256, "network": "disabled", "observed_at": "2026-12-09T00:15:00+00:00",
            "outcome": "inconclusive", "injector_observed": False, "environment": "Android 13, ngắt mạng",
            "startup": "Đã thấy màn hình đầu tiên.", "injector": "Chưa vào được đến nút INJECTOR.",
            "implementation": "Chưa xác định nhánh xóa dữ liệu.",
        }
        with TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps(fixture), encoding="utf-8")
            self.assertIsNone(load_android_run("0" * 64, path))
            android_run = load_android_run(ANDROID_SAMPLE_SHA256, path)
            self.assertEqual(android_run["status"], "partial")
            path.write_text(json.dumps({**fixture, "outcome": "confirmed_reset"}), encoding="utf-8")
            self.assertIsNone(load_android_run(ANDROID_SAMPLE_SHA256, path))

        context = evidence_context({
            "antivirus": {"status": "clear"}, "signature": None,
            "apk": {"status": "completed", "reset_from_button": True}, "android_run": android_run,
            "evidence": [
                {"id": "AV", "detail": "ClamAV chưa phát hiện mã độc."},
                {"id": "ANDROID", "detail": "Đã đọc mã APK."},
                {"id": "ANDROID_RUN", "detail": android_run["injector"]},
            ],
        })
        self.assertEqual(context.verdicts, ["inconclusive"])
        self.assertEqual(context.finding_sources, {"ANDROID_RUN"})
        self.assertIn("Internet chưa được quan sát", context.limit)
