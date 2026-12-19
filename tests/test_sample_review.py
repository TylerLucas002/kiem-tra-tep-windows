from concurrent.futures import Future
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest import TestCase
from unittest.mock import Mock, patch

from core import sample_review
from core.scan_service import check_upload, preload_clamav, runtime_slot


class SampleReviewTests(TestCase):
    def test_first_visitor_schedules_runtime_preparation_once(self):
        with patch("core.sample_review.platform.system", return_value="Linux"), \
                patch("core.sample_review.platform.machine", return_value="x86_64"), \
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
        profile = Future()
        antivirus_started = Event()
        ghidra_started = Event()

        def await_preload():
            self.assertFalse(runtime_slot.locked())
            self.assertTrue(profile.result(timeout=1))

        def scan_antivirus(*args, **options):
            antivirus_started.set()
            self.assertTrue(ghidra_started.wait(timeout=3))
            return antivirus

        def analyze(*args, **options):
            self.assertTrue(antivirus_started.wait(timeout=3))
            ghidra_started.set()
            return ghidra, None

        preload.result.side_effect = await_preload
        with TemporaryDirectory() as directory, \
                patch("core.scan_service.clamav_preload", preload), \
                patch("core.scan_service.clamav_preload_profile", profile), \
                patch("core.scan_service.lookup_winget_release") as lookup, \
                patch("core.scan_service.verify_authenticode") as verify, \
                patch("core.scan_service.scan_antivirus", side_effect=scan_antivirus) as scan, \
                patch("core.scan_service.read_ghidra", side_effect=analyze) as read_ghidra, \
                patch("core.scan_service.generate_report", return_value=(None, None)) as review:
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
        self.assertTrue(result["exe_demo_parallel"])
        self.assertIs(result["ghidra"], ghidra)
        self.assertGreaterEqual(result["timing_seconds"]["ghidra"], 0)

    def test_preload_uses_the_first_requested_clamav_profile(self):
        profile = Future()
        profile.set_result(True)
        database = Path("clamav-definitions")
        with (
            patch("core.scan_service.select_database", return_value=(database, None)) as select_database,
            patch("core.scan_service.prepare_clamav", return_value=True) as prepare_clamav,
        ):
            preload_clamav(profile)
        select_database.assert_called_once_with(loading_at_startup=True)
        prepare_clamav.assert_called_once_with(database, detect_pua=True)

    def test_modified_sample_goes_through_antivirus_before_ghidra(self):
        data = sample_review.FILE.read_bytes() + b"changed"
        calls = Mock()
        calls.scan.return_value = {"status": "clear", "signature": None}
        calls.ghidra.return_value = ({"focus_basis": "main", "calls": [], "imports": []}, None)
        with TemporaryDirectory() as directory, \
                patch("core.scan_service.scan_antivirus", calls.scan), \
                patch("core.scan_service.read_ghidra", calls.ghidra), \
                patch("core.scan_service.generate_report", return_value=(None, None)):
            result = check_upload(data, db_path=Path(directory) / "scans.sqlite3", verify_publisher=False)
        self.assertEqual([call[0] for call in calls.mock_calls], ["scan", "ghidra"])
        self.assertNotIn("exe_demo_parallel", result)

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
