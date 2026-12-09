from hashlib import sha256
from io import BytesIO
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from antivirus import scan_antivirus
from clamd_runtime import daemon_config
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

        def inspect_stage(sample, digest, *, extended, detect_pua, cache_public_release, fresh_scan, prefer_resident):
            self.assertFalse(extended)
            self.assertFalse(detect_pua)
            self.assertFalse(cache_public_release)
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

    def test_verified_origin_gets_the_extended_scan(self):
        data = (HERE / "samples" / "hello.exe").read_bytes()
        release = {"status": "matched", "publisher": "Publisher", "package": "Demo.Release", "version": "1"}
        certificate = {"status": "valid", "publisher": "Different publisher"}
        engine = {"status": "clear", "signature": None}

        with TemporaryDirectory() as directory, patch("scan_service.CLAMAV_EXTENDED_MIN_BYTES", 1), \
            patch("scan_service.lookup_winget_release", return_value=release), \
            patch("scan_service.verify_authenticode", return_value=certificate), \
            patch("scan_service.scan_antivirus", return_value=engine) as scan, \
            patch("scan_service.read_ghidra", return_value=(None, None)), \
            patch("scan_service.generate_report", return_value=(None, None)):
            options = {"db_path": Path(directory) / "scans.sqlite3"}
            check_upload(data, **options)
            self.assertFalse(scan.call_args.kwargs["extended"])

            certificate["publisher"] = release["publisher"]
            result = check_upload(data, **options)
            self.assertTrue(scan.call_args.kwargs["extended"])
        self.assertNotIn("vendor_report", result)

    def test_public_release_scan_is_reused_only_for_matching_recent_engine_evidence(self):
        complete = CompletedProcess([], 0, "Scanned files: 1\nData scanned: 2.00 MiB\n", "")
        current = [0.0]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "definitions"
            database.mkdir()
            daily = database / "daily.cvd"
            daily.write_bytes(b"database-v1")
            scanner = root / "clamscan.exe"
            scanner.write_bytes(b"engine-v1")
            sample = root / "sample.apk"
            key = sha256(b"example").hexdigest()
            with (
                patch("antivirus.shutil.which", return_value=str(scanner)),
                patch("antivirus.select_database", return_value=(database, None)),
                patch("antivirus.time.monotonic", side_effect=lambda: current[0]),
                patch("antivirus.subprocess.run", return_value=complete) as run,
            ):
                fresh = scan_antivirus(sample, key, cache_public_release=True)
                cached = scan_antivirus(sample, key, cache_public_release=True)
                self.assertFalse(fresh.get("cached"))
                self.assertTrue(cached.get("cached"))
                self.assertEqual(cached["data_scanned"], "2.00 MiB")
                self.assertEqual(cached["scanned_at"], fresh["scanned_at"])
                self.assertIn("dùng lại kết quả", antivirus_detail(cached))
                run.assert_called_once()

                self.assertFalse(scan_antivirus(sample, key).get("cached"))
                self.assertFalse(scan_antivirus(sample, key, cache_public_release=True, detect_pua=True).get("cached"))
                self.assertFalse(scan_antivirus(sample, "other hash", cache_public_release=True).get("cached"))
                self.assertEqual(run.call_count, 4)

                daily.write_bytes(b"updated database signatures")
                self.assertFalse(scan_antivirus(sample, key, cache_public_release=True).get("cached"))
                scanner.write_bytes(b"updated scanning engine")
                self.assertFalse(scan_antivirus(sample, key, cache_public_release=True).get("cached"))
                current[0] += 601
                self.assertFalse(scan_antivirus(sample, key, cache_public_release=True).get("cached"))
                self.assertEqual(run.call_count, 7)

                forced = scan_antivirus(sample, key, cache_public_release=True, fresh_scan=True)
                self.assertEqual(forced["runner"], "clamscan")
                self.assertFalse(forced.get("cached"))
                self.assertIn("--disable-cache", run.call_args.args[0])
                self.assertEqual(run.call_count, 8)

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
            self.assertIn(f"MaxFiles {MAX_CLAMAV_FILES}\n", configuration)
            with (
                patch("antivirus.system", return_value="Linux"),
                patch("antivirus.shutil.which", return_value=str(daemon)),
                patch("antivirus.select_database", return_value=(database, None)),
                patch("antivirus.clamd.scan", side_effect=[
                    ("OK", False), ("OK", True), ("Heuristics.Encrypted.Zip FOUND", True),
                ]) as scans,
                patch("antivirus.subprocess.run") as cli,
            ):
                results = [
                    scan_antivirus(sample, "digest", fresh_scan=True, prefer_resident=True)
                    for _ in range(3)
                ]
            self.assertEqual(scans.call_count, 3)
            cli.assert_not_called()
            self.assertEqual([result["status"] for result in results], ["clear", "clear", "partial"])
            self.assertEqual([result["engine_reused"] for result in results], [False, True, True])
            self.assertEqual(results[-1]["reason"], "encrypted")

    def test_public_release_incomplete_scan_is_never_reused(self):
        limited = CompletedProcess([], 1, "sample: Heuristics.Limits.Exceeded.MaxFiles FOUND\n", "")
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scanner = root / "clamscan.exe"
            scanner.write_bytes(b"fixture")
            (root / "main.cvd").write_bytes(b"fixture")
            with (
                patch("antivirus.shutil.which", return_value=str(scanner)),
                patch("antivirus.select_database", return_value=(root, None)),
                patch("antivirus.subprocess.run", return_value=limited) as run,
            ):
                for _ in range(2):
                    result = scan_antivirus(root / "sample.apk", "digest", cache_public_release=True)
                    self.assertEqual(result["status"], "partial")
                    self.assertFalse(result.get("cached"))
            self.assertEqual(run.call_count, 2)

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

    def test_pua_preserves_limits_and_a_stronger_alert_takes_priority(self):
        pua = "PUA.Win.Tool.Trojan-1"
        incomplete = "Heuristics.Limits.Exceeded.MaxFiles"
        archive = f"sample: {pua} FOUND\nsample: {incomplete} FOUND\n"
        with patch("antivirus.shutil.which", return_value="clamscan"), \
                patch("antivirus.select_database", return_value=(Path("defs"), None)), \
                patch("antivirus.subprocess.run") as run:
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
