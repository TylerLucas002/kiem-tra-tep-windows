from hashlib import sha256
from io import BytesIO
from pathlib import Path
import platform
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

import pefile

from scanners.antivirus import scan_antivirus, select_database
from scanners.clamd_runtime import daemon_config
from plugins.ghidra_runtime import GhidraImageLimit, stage_pe_image
from core.scan_limits import (
    CLAMAV_EXTENDED_FILES, CLAMAV_EXTENDED_SCAN_MB, CLAMAV_EXTENDED_SCAN_SECONDS,
    MAX_CLAMAV_FILES, MAX_CLAMAV_SCAN_MB, MAX_PE_ANALYSIS_BYTES, MAX_UPLOAD_MB,
)
from core.scan_outcomes import antivirus_detail, scan_rows
from core.paths import SAMPLES_DIR
from core.scan_service import check_upload, stage_upload


class UploadLimitTests(TestCase):
    def test_stream_is_staged_up_to_the_limit_and_rejected_one_byte_over(self):
        with TemporaryDirectory() as directory, patch("core.scan_service.MAX_UPLOAD_BYTES", 9), patch("core.scan_service.MIB", 4):
            sample = Path(directory) / "sample.bin"
            data = b"123456789"
            self.assertEqual(stage_upload(BytesIO(data), sample), (len(data), sha256(data).hexdigest()))
            self.assertEqual(sample.read_bytes(), data)
            with self.assertRaisesRegex(ValueError, "vượt quá"):
                stage_upload(BytesIO(data + b"0"), sample)

    def test_large_pe_reaches_clamav_and_gets_focused_ghidra_evidence(self):
        original = (SAMPLES_DIR / "hello.exe").read_bytes()
        data = original + bytes(MAX_PE_ANALYSIS_BYTES)
        engine = {"engine": "ClamAV", "status": "clear", "signature": None}
        staged_paths = []

        def inspect_stage(sample, digest, *, extended, detect_pua, prefer_resident):
            self.assertFalse(extended)
            self.assertFalse(detect_pua)
            self.assertEqual(prefer_resident, platform.system() == "Linux")
            self.assertEqual(sample.stat().st_size, len(data))
            self.assertEqual(digest, sha256(data).hexdigest())
            staged_paths.append(sample)
            return engine

        def inspect_ghidra(sample):
            self.assertEqual(sample, staged_paths[0])
            return {
                "focus_basis": "entry_point", "calls": [], "imports": [],
                "focused_functions": 1, "image_bytes": len(original), "overlay_bytes": len(data) - len(original),
            }, None

        with TemporaryDirectory() as directory, patch("core.scan_service.scan_antivirus", side_effect=inspect_stage), \
            patch("core.scan_service.read_ghidra", side_effect=inspect_ghidra) as ghidra, \
            patch("core.scan_service.verify_authenticode", return_value={"status": "unsigned"}), \
            patch("core.scan_service.lookup_winget_release", return_value={"status": "no_match", "package": "OCBase.OCCT.Personal"}), \
            patch("core.scan_service.generate_report", return_value=(None, None)):
            result = check_upload(BytesIO(data), db_path=Path(directory) / "scans.sqlite3")
        ghidra.assert_called_once()
        self.assertEqual(result["antivirus"]["status"], "clear")
        self.assertEqual(result["pe_state"], "completed")
        self.assertEqual(result["bits"], 64)
        self.assertGreater(result["import_count"], 0)
        self.assertEqual(result["sha256"], sha256(data).hexdigest())
        rows = {item["source"]: item for item in scan_rows(result)}
        self.assertEqual(rows["Đọc cấu trúc PE"]["status"], "completed")
        self.assertEqual(rows["Ghidra qua MCP"]["status"], "partial")
        self.assertIn("Đọc 1 hàm tại điểm vào", rows["Ghidra qua MCP"]["detail"])
        self.assertFalse(staged_paths[0].exists())

    def test_ghidra_stages_only_the_file_backed_pe_and_enforces_image_budget(self):
        original = (SAMPLES_DIR / "hello.exe").read_bytes()
        with pefile.PE(data=original, fast_load=True) as executable:
            end = max(section.PointerToRawData + section.SizeOfRawData for section in executable.sections)
        with TemporaryDirectory() as directory:
            sample = Path(directory) / "sample.exe"
            staged = Path(directory) / "mapped.exe"
            sample.write_bytes(original + b"overlay")
            size = sample.stat().st_size
            self.assertEqual(stage_pe_image(sample, staged, size), (staged, end))
            self.assertEqual(staged.read_bytes(), original[:end])
            self.assertEqual(sample.stat().st_size, size)
            with patch("plugins.ghidra_runtime.MAX_GHIDRA_IMAGE_BYTES", end - 1):
                with self.assertRaises(GhidraImageLimit):
                    stage_pe_image(sample, staged, size)

    def test_clamav_needs_a_scanned_file_to_report_no_detection(self):
        with patch("scanners.antivirus.shutil.which", return_value="clamscan"), \
            patch("scanners.antivirus.select_database", return_value=(Path("defs"), None)), \
            patch("scanners.antivirus.subprocess.run") as run:
            run.return_value = CompletedProcess([], 0, "Scanned files: 0\nData scanned: 0.00 MB\n", "")
            self.assertEqual(scan_antivirus(Path("sample.bin"), "digest")["status"], "partial")
            self.assertIn(f"--max-filesize={MAX_UPLOAD_MB}M", run.call_args.args[0])
            self.assertIn(f"--max-files={MAX_CLAMAV_FILES}", run.call_args.args[0])
            self.assertIn(f"--max-scansize={MAX_CLAMAV_SCAN_MB}M", run.call_args.args[0])

            run.return_value = CompletedProcess([], 0, "Scanned files: 1\nData scanned: 500.00 MB\n", "")
            result = scan_antivirus(Path("sample.bin"), "digest")
            self.assertEqual(result["status"], "clear")
            self.assertEqual(result["data_scanned"], "500.00 MB")

    def test_verified_origin_gets_the_extended_scan(self):
        data = (SAMPLES_DIR / "hello.exe").read_bytes()
        release = {"status": "matched", "publisher": "Publisher", "package": "Demo.Release", "version": "1"}
        certificate = {"status": "valid", "publisher": "Different publisher"}
        engine = {"status": "clear", "signature": None}

        with TemporaryDirectory() as directory, patch("core.scan_service.CLAMAV_EXTENDED_MIN_BYTES", 1), \
            patch("core.scan_service.lookup_winget_release", return_value=release), \
            patch("core.scan_service.verify_authenticode", return_value=certificate), \
            patch("core.scan_service.scan_antivirus", return_value=engine) as scan, \
            patch("core.scan_service.read_ghidra", return_value=(None, None)), \
            patch("core.scan_service.generate_report", return_value=(None, None)):
            options = {"db_path": Path(directory) / "scans.sqlite3"}
            check_upload(data, **options)
            self.assertFalse(scan.call_args.kwargs["extended"])

            certificate["publisher"] = release["publisher"]
            result = check_upload(data, **options)
            self.assertTrue(scan.call_args.kwargs["extended"])
        self.assertNotIn("vendor_report", result)

    def test_cli_scans_repeated_uploads_without_reusing_a_verdict(self):
        complete = CompletedProcess([], 0, "Scanned files: 1\nData scanned: 2.00 MiB\n", "")
        limited = CompletedProcess([], 1, "sample: Heuristics.Limits.Exceeded.MaxFiles FOUND\n", "")
        with (
            patch("scanners.antivirus.shutil.which", return_value="clamscan"),
            patch("scanners.antivirus.select_database", return_value=(Path("defs"), None)),
            patch("scanners.antivirus.subprocess.run", side_effect=[complete, limited]) as run,
        ):
            results = [scan_antivirus(Path("sample.apk"), "digest") for _ in range(2)]
        self.assertEqual(run.call_count, 2)
        for result, call in zip(results, run.call_args_list):
            self.assertEqual(result["runner"], "clamscan")
            self.assertNotIn("cached", result)
            self.assertIn("--disable-cache", call.args[0])
        self.assertEqual(results[0]["status"], "clear")
        self.assertEqual(results[0]["data_scanned"], "2.00 MiB")
        self.assertEqual(results[1]["status"], "partial")

    def test_startup_only_defers_load_testing_for_an_empty_database_directory(self):
        for preload, existing, defer in ((True, False, True), (True, True, False), (False, False, False)):
            with self.subTest(preload=preload, existing=existing), TemporaryDirectory() as directory:
                home = Path(directory)
                database = home / ".cache" / "pe-review" / "clamav"
                database.mkdir(parents=True)
                if existing:
                    (database / "main.cvd").touch()

                def download_databases(*args, **kwargs):
                    for name in ("main", "daily", "bytecode"):
                        (database / f"{name}.cvd").touch()
                    return CompletedProcess([], 0, "", "")

                with (
                    patch.dict("scanners.antivirus.os.environ", {"PE_CLAM_DB": ""}),
                    patch("scanners.antivirus.Path.home", return_value=home),
                    patch("scanners.antivirus.shutil.which", return_value="freshclam"),
                    patch("scanners.antivirus.subprocess.run", side_effect=download_databases),
                ):
                    selected, _ = select_database(loading_at_startup=preload)
                self.assertEqual(selected, database.resolve())
                self.assertEqual("TestDatabases no" in (database / "freshclam.conf").read_text(), defer)

    def test_fresh_resident_engine_scans_each_time_with_limits_enabled(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "definitions"
            database.mkdir()
            daemon = root / "clamd"
            daemon.touch()
            sample = root / "sample.apk"
            configuration = daemon_config(database, root / "clamd.sock")
            self.assertIn("DisableCache yes\n", configuration)
            self.assertIn("AlertEncrypted yes\n", configuration)
            self.assertIn("DetectPUA no\n", configuration)
            self.assertIn("DetectPUA yes\n", daemon_config(database, root / "clamd.sock", detect_pua=True))
            self.assertIn(f"MaxFiles {MAX_CLAMAV_FILES}\n", configuration)
            with (
                patch("scanners.antivirus.system", return_value="Linux"),
                patch("scanners.antivirus.shutil.which", return_value=str(daemon)),
                patch("scanners.antivirus.select_database", return_value=(database, None)),
                patch("scanners.antivirus.clamd.scan", side_effect=[
                    ("OK", False), ("OK", True), ("Heuristics.Encrypted.Zip FOUND", True),
                    ("PUA.Win.Tool.Test FOUND", False),
                ]) as scans,
                patch("scanners.antivirus.subprocess.run") as cli,
            ):
                results = [
                    scan_antivirus(sample, "digest", prefer_resident=True)
                    for _ in range(3)
                ]
                pua_result = scan_antivirus(sample, "digest", detect_pua=True, prefer_resident=True)
            self.assertEqual(scans.call_count, 4)
            cli.assert_not_called()
            self.assertNotEqual(scans.call_args_list[0].args[2], scans.call_args_list[3].args[2])
            self.assertEqual(pua_result["status"], "pua")
            self.assertEqual([result["status"] for result in results], ["clear", "clear", "partial"])
            self.assertEqual([result["engine_reused"] for result in results], [False, True, True])
            self.assertEqual(results[-1]["reason"], "encrypted")

    def test_extended_scan_passes_bounded_limits_and_preserves_limit_alerts(self):
        with patch("scanners.antivirus.shutil.which", return_value="clamscan"), \
            patch("scanners.antivirus.select_database", return_value=(Path("defs"), None)), \
            patch("scanners.antivirus.subprocess.run", return_value=CompletedProcess([], 1, "sample: Heuristics.Limits.Exceeded.MaxScanSize FOUND\n", "")) as run:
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
        with patch("scanners.antivirus.shutil.which", return_value="clamscan"), \
            patch("scanners.antivirus.select_database", return_value=(Path("defs"), None)), \
            patch("scanners.antivirus.subprocess.run", return_value=CompletedProcess([], 1, result_text, "")):
            result = scan_antivirus(Path("sample.bin"), "digest")

        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["reason"], "file_count")
        self.assertIn(f"{MAX_CLAMAV_FILES:,}".replace(",", "."), antivirus_detail(result))
        previous = {**result, "reason": "scan_limit"}
        self.assertIn("giới hạn số mục", antivirus_detail(previous))
        self.assertNotIn(f"{MAX_CLAMAV_FILES:,}".replace(",", "."), antivirus_detail(previous))

    def test_pua_preserves_limits_and_a_stronger_alert_takes_priority(self):
        pua = "PUA.Win.Tool.Trojan-1"
        incomplete = "Heuristics.Limits.Exceeded.MaxFiles"
        archive = f"sample: {pua} FOUND\nsample: {incomplete} FOUND\n"
        with patch("scanners.antivirus.shutil.which", return_value="clamscan"), \
                patch("scanners.antivirus.select_database", return_value=(Path("defs"), None)), \
                patch("scanners.antivirus.subprocess.run") as run:
            run.return_value = CompletedProcess([], 1, archive, "")
            pua_result = scan_antivirus(Path("sample.exe"), "digest", detect_pua=True)
            self.assertIn("--detect-pua=yes", run.call_args.args[0])
            self.assertIn("--heuristic-scan-precedence=no", run.call_args.args[0])
            self.assertEqual((pua_result["status"], pua_result["signature"]), ("pua", pua))
            self.assertEqual(pua_result["coverage_reason"], "file_count")
            self.assertIn("giới hạn 10.000 mục", antivirus_detail(pua_result))

            run.return_value = CompletedProcess([], 1, archive + "sample: Win.Trojan.Test FOUND\n", "")
            malware = scan_antivirus(Path("sample.exe"), "digest", detect_pua=True)
            self.assertEqual((malware["status"], malware["signature"]), ("detected", "Win.Trojan.Test"))
