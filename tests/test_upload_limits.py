from hashlib import sha256
from io import BytesIO
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from antivirus import scan_antivirus
from scan_limits import (
    CLAMAV_EXTENDED_FILES, CLAMAV_EXTENDED_SCAN_MB, CLAMAV_EXTENDED_SCAN_SECONDS,
    MAX_CLAMAV_FILES, MAX_CLAMAV_SCAN_MB, MAX_PE_ANALYSIS_BYTES, MAX_UPLOAD_MB,
)
from scan_outcomes import antivirus_detail, scan_rows
from scan_service import HERE, check_upload, stage_upload


class UploadLimitTests(TestCase):
    def test_stream_is_staged_up_to_the_limit_and_rejected_one_byte_over(self):
        with TemporaryDirectory() as directory, patch("scan_service.MAX_UPLOAD_BYTES", 9), patch("scan_service.MIB", 4):
            sample = Path(directory) / "sample.bin"
            data = b"123456789"
            self.assertEqual(stage_upload(BytesIO(data), sample), (len(data), sha256(data).hexdigest()))
            self.assertEqual(sample.read_bytes(), data)
            with self.assertRaisesRegex(ValueError, "vượt quá"):
                stage_upload(BytesIO(data + b"0"), sample)

    def test_large_pe_header_still_reaches_clamav_and_skips_deep_analysis(self):
        data = (HERE / "samples" / "hello.exe").read_bytes() + bytes(MAX_PE_ANALYSIS_BYTES)
        engine = {"engine": "ClamAV", "status": "clear", "signature": None}
        staged_paths = []

        def inspect_stage(sample, digest, *, extended):
            self.assertFalse(extended)
            self.assertEqual(sample.stat().st_size, len(data))
            self.assertEqual(digest, sha256(data).hexdigest())
            staged_paths.append(sample)
            return engine

        with TemporaryDirectory() as directory, patch("scan_service.scan_antivirus", side_effect=inspect_stage), \
            patch("scan_service.read_ghidra") as ghidra, \
            patch("scan_service.verify_authenticode", return_value={"status": "unsigned"}), \
            patch("scan_service.lookup_winget_release", return_value={"status": "no_match", "package": "OCBase.OCCT.Personal"}), \
            patch("scan_service.generate_report", return_value=(None, None)):
            result = check_upload(BytesIO(data), db_path=Path(directory) / "scans.sqlite3")
        ghidra.assert_not_called()
        self.assertEqual(result["antivirus"]["status"], "clear")
        self.assertEqual(result["pe_state"], "headers")
        self.assertEqual(result["bits"], 64)
        self.assertEqual(result["sha256"], sha256(data).hexdigest())
        rows = {item["source"]: item["status"] for item in scan_rows(result)}
        self.assertEqual(rows["Đọc cấu trúc PE"], "partial")
        self.assertEqual(rows["Ghidra qua MCP"], "limited")
        self.assertIn("10 MB", result["ghidra_notice"])
        self.assertFalse(staged_paths[0].exists())

    def test_clamav_needs_a_scanned_file_to_report_no_detection(self):
        with patch("antivirus.shutil.which", return_value="clamscan"), \
            patch("antivirus.select_database", return_value=(Path("defs"), None)), \
            patch("antivirus.subprocess.run") as run:
            run.return_value = CompletedProcess([], 0, "Scanned files: 0\nData scanned: 0.00 MB\n", "")
            self.assertEqual(scan_antivirus(Path("sample.bin"), "digest")["status"], "partial")
            self.assertIn(f"--max-filesize={MAX_UPLOAD_MB}M", run.call_args.args[0])
            self.assertIn(f"--max-files={MAX_CLAMAV_FILES}", run.call_args.args[0])
            self.assertIn(f"--max-scansize={MAX_CLAMAV_SCAN_MB}M", run.call_args.args[0])

            run.return_value = CompletedProcess([], 0, "Scanned files: 1\nData scanned: 500.00 MB\n", "")
            result = scan_antivirus(Path("sample.bin"), "digest")
            self.assertEqual(result["status"], "clear")
            self.assertEqual(result["data_scanned"], "500.00 MB")

    def test_extended_scan_budget_requires_verified_origin_and_still_uses_virustotal_after_success(self):
        data = (HERE / "samples" / "hello.exe").read_bytes()
        release = {"status": "matched", "publisher": "Publisher", "package": "Demo.Release", "version": "1"}
        certificate = {"status": "valid", "publisher": "Different publisher"}
        engine = {"status": "clear", "signature": None}
        report = {"source": "VirusTotal API", "engines": [], "counts": {}}

        with TemporaryDirectory() as directory, patch("scan_service.CLAMAV_EXTENDED_MIN_BYTES", 1), \
            patch("scan_service.lookup_winget_release", return_value=release), \
            patch("scan_service.verify_authenticode", return_value=certificate), \
            patch("scan_service.scan_antivirus", return_value=engine) as scan, \
            patch("scan_service.read_ghidra", return_value=(None, None)), \
            patch("scan_service.lookup_vendor_report", return_value=report) as lookup, \
            patch("scan_service.lookup_sandbox_report", return_value={"status": "no_report"}) as sandbox, \
            patch("scan_service.generate_report", return_value=(None, None)):
            options = {"db_path": Path(directory) / "scans.sqlite3", "vt_api_key": "test-key"}
            check_upload(data, **options)
            self.assertFalse(scan.call_args.kwargs["extended"])
            lookup.assert_not_called()

            certificate["publisher"] = release["publisher"]
            result = check_upload(data, **options)
            self.assertTrue(scan.call_args.kwargs["extended"])
        lookup.assert_called_once_with(sha256(data).hexdigest(), "test-key")
        sandbox.assert_called_once_with(sha256(data).hexdigest(), "test-key", report)
        self.assertEqual(result["vendor_report"], report)

    def test_extended_scan_passes_bounded_limits_and_preserves_limit_alerts(self):
        with patch("antivirus.shutil.which", return_value="clamscan"), \
            patch("antivirus.select_database", return_value=(Path("defs"), None)), \
            patch("antivirus.subprocess.run", return_value=CompletedProcess([], 1, "sample: Heuristics.Limits.Exceeded.MaxScanSize FOUND\n", "")) as run:
            result = scan_antivirus(Path("sample.exe"), "digest", extended=True)
        self.assertIn(f"--max-scantime={CLAMAV_EXTENDED_SCAN_SECONDS * 1000}", run.call_args.args[0])
        self.assertIn(f"--max-scansize={CLAMAV_EXTENDED_SCAN_MB}M", run.call_args.args[0])
        self.assertIn(f"--max-files={CLAMAV_EXTENDED_FILES}", run.call_args.args[0])
        self.assertIn("--alert-exceeds-max=yes", run.call_args.args[0])
        self.assertGreater(run.call_args.kwargs["timeout"], CLAMAV_EXTENDED_SCAN_SECONDS)
        self.assertEqual(result["status"], "partial")
        self.assertIn(f"{CLAMAV_EXTENDED_SCAN_MB} MB", antivirus_detail(result))

    def test_max_files_reports_an_incomplete_scan_and_the_configured_cap(self):
        result_text = "sample.bin: Heuristics.Limits.Exceeded.MaxFiles FOUND\n"
        with patch("antivirus.shutil.which", return_value="clamscan"), \
            patch("antivirus.select_database", return_value=(Path("defs"), None)), \
            patch("antivirus.subprocess.run", return_value=CompletedProcess([], 1, result_text, "")):
            result = scan_antivirus(Path("sample.bin"), "digest")

        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["reason"], "file_count")
        self.assertIn(f"{MAX_CLAMAV_FILES:,}".replace(",", "."), antivirus_detail(result))
        previous = {**result, "reason": "scan_limit"}
        self.assertIn("giới hạn số mục", antivirus_detail(previous))
        self.assertNotIn(f"{MAX_CLAMAV_FILES:,}".replace(",", "."), antivirus_detail(previous))
