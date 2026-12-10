from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest import TestCase
from unittest.mock import Mock, patch

import sample_review
from scan_service import check_upload, runtime_slot


class SampleReviewTests(TestCase):
    def test_first_visitor_schedules_runtime_preparation_once(self):
        with patch("sample_review.platform.system", return_value="Linux"), \
                patch("sample_review.platform.machine", return_value="x86_64"), \
                patch.object(sample_review, "runtime_preparation_started", False), \
                patch.object(sample_review, "start_clamav_preload") as start_clamav, \
                patch.object(sample_review, "start_forge_preload") as start_forge, \
                patch.object(sample_review.runtime_executor, "submit") as submit:
            sample_review.prepare_demo_runtime(use_cpu_model=True)
            sample_review.prepare_demo_runtime(use_cpu_model=True)
        start_clamav.assert_called_once_with(sample_review.runtime_executor)
        start_forge.assert_called_once_with(sample_review.runtime_executor)
        self.assertEqual([call.args for call in submit.call_args_list], [
            (sample_review.prepare_asset, "Ghidra", sample_review.find_runtime),
            (sample_review.prepare_cpu_models,),
        ])

    def test_demo_bypasses_publisher_lookup_and_still_runs_scan_tools(self):
        antivirus = {"status": "clear", "signature": None}
        ghidra = {"focus_basis": "main", "calls": ["GetSystemMetrics"], "imports": []}
        preload = Mock()
        preload.done.return_value = False

        def await_preload():
            self.assertFalse(runtime_slot.locked())

        preload.result.side_effect = await_preload
        with TemporaryDirectory() as directory, \
                patch("scan_service.clamav_preload", preload), \
                patch("scan_service.lookup_winget_release") as lookup, \
                patch("scan_service.verify_authenticode") as verify, \
                patch("scan_service.scan_antivirus", return_value=antivirus) as scan, \
                patch("scan_service.read_ghidra", return_value=(ghidra, None)) as read_ghidra, \
                patch("scan_service.generate_report", return_value=(None, None)) as review:
            result = check_upload(
                sample_review.FILE.read_bytes(), db_path=Path(directory) / "scans.sqlite3", verify_publisher=False,
            )
        preload.result.assert_called_once_with()
        lookup.assert_not_called()
        verify.assert_not_called()
        scan.assert_called_once()
        read_ghidra.assert_called_once()
        review.assert_called_once()
        self.assertEqual(result["ghidra_state"], "completed")
        self.assertIs(result["ghidra"], ghidra)
        self.assertGreaterEqual(result["timing_seconds"]["ghidra"], 0)

    def test_concurrent_visits_share_running_review_and_can_run_again(self):
        finish = Event()

        def scan(data, *, progress, verify_publisher):
            progress("Reading sample")
            finish.wait(timeout=5)
            return {"status": "finished"}

        with patch.object(sample_review, "check_upload", side_effect=scan) as check, \
                patch.object(sample_review, "current_review", None):
            first = sample_review.start_sample_review({})
            try:
                self.assertIs(sample_review.start_sample_review({}), first)
            finally:
                finish.set()
            self.assertEqual(first.future.result(timeout=5), {"status": "finished"})
            self.assertEqual(first.step, "Reading sample")
            second = sample_review.start_sample_review({})
            self.assertIsNot(second, first)
            second.future.result(timeout=5)
            self.assertEqual(check.call_count, 2)
