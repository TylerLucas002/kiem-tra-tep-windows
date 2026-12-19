"""Smoke tests for entry points that resolve modules and assets at runtime."""

from contextlib import chdir
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from streamlit.testing.v1 import AppTest

from core.paths import PROJECT_ROOT, SAMPLES_DIR
from core.scan_service import inspect_file, read_apk, read_script_source


class EntryPointTests(TestCase):
    def test_workers_can_start_outside_the_project_directory(self):
        with TemporaryDirectory() as directory, chdir(directory):
            self.assertEqual(inspect_file(SAMPLES_DIR / "hello.exe")["bits"], 64)

            apk = Path("example.apk")
            with ZipFile(apk, "w") as archive:
                archive.writestr("classes.dex", b"invalid")
            # A damaged APK should produce a partial report, not a worker import error.
            report = read_apk(apk)
            self.assertEqual(report["status"], "partial")
            self.assertEqual(report["dex_total"], 1)

            script = Path("example.py")
            script.write_bytes(b"print('example')")
            result = {}
            read_script_source(script, script.stat().st_size, script.name, result, None)
            self.assertEqual(result["python"]["status"], "completed")

    def test_streamlit_loads_assets_samples_and_history(self):
        with (
            patch("core.sample_review.prepare_demo_runtime"),
            patch("database.storage.prepare_store"),
            patch("database.storage.list_scans", return_value=[]),
        ):
            app = AppTest.from_file(str(PROJECT_ROOT / "streamlit_app.py"), default_timeout=20).run()
            self.assertFalse(app.exception)
            self.assertIn("Tệp lành", app.selectbox(key="quick_choice").options)
            app.segmented_control(key="page_view").set_value("Lịch sử").run()
            self.assertFalse(app.exception)
            self.assertIn("Lần kiểm tra trước", [item.value for item in app.subheader])
