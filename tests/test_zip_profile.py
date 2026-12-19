from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import platform
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

from ai.llm_review import evidence_context, make_review_request, validate_review
from core.scan_outcomes import scan_rows
from core.scan_service import check_upload, recommended_action, scan_staged_file
from database.signatures import MALWARE_FAMILIES
from database.storage import lookup_signature
from scanners.archives.zip_profile import inspect_zip_profile


class ZipProfileTests(TestCase):
    def test_normal_zip_is_read_without_extracting(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sample.zip"
            with ZipFile(path, "w") as archive:
                archive.writestr("hello.txt", "hello")
            with patch.object(ZipFile, "open", side_effect=AssertionError("no payload may be opened")):
                self.assertEqual(inspect_zip_profile(path, path.stat().st_size)["status"], "completed")

    def test_archive_size_does_not_prevent_reading_a_small_directory(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sample.zip"
            with ZipFile(path, "w") as archive:
                archive.writestr("sample.bin", bytes(3 * 1024 * 1024))
            self.assertEqual(inspect_zip_profile(path, path.stat().st_size)["status"], "completed")

    def test_encrypted_nested_archives_warn_using_metadata(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sample.zip"
            with ZipFile(path, "w") as archive:
                archive.writestr("hello.txt", "hello")
            entries = [ZipInfo("first.zip"), ZipInfo("second.zip")]
            for entry in entries:
                entry.flag_bits = 1
            with patch.object(ZipFile, "infolist", return_value=entries):
                profile = inspect_zip_profile(path, path.stat().st_size)
            self.assertEqual(profile["status"], "suspicious")
            self.assertIn("chưa đọc được", profile["detail"])

    def test_upload_short_circuits_on_a_known_zip_bomb_hash(self):
        data = BytesIO()
        with ZipFile(data, "w") as archive:
            archive.writestr("hello.txt", "hello")
        digest = sha256(data.getvalue()).hexdigest()
        fixture = replace(MALWARE_FAMILIES["Zip bomb"], hashes=(digest,))

        with TemporaryDirectory() as directory, patch.dict(MALWARE_FAMILIES, {"Zip bomb": fixture}), \
            patch("core.scan_service.scan_antivirus") as antivirus, patch("core.scan_service.inspect_zip_profile") as archive_reader, \
            patch("core.scan_service.generate_report", return_value=(None, None)) as model:
            result = check_upload(data, db_path=Path(directory) / "scans.sqlite3")
        antivirus.assert_not_called()
        archive_reader.assert_not_called()
        model.assert_called_once()
        self.assertEqual(result["sha256"], digest)
        rows = {item["source"]: item["status"] for item in scan_rows(result)}
        self.assertEqual(rows["ClamAV"], "skipped")
        self.assertEqual(rows["Thông tin ZIP"], "skipped")
        self.assertEqual(rows["Chữ ký SHA-256"], "detected")

        context = evidence_context(result)
        self.assertEqual(context.type_sources, {"zipbomb": "SHA"})
        schema = make_review_request(context)[1]["properties"]
        self.assertEqual(schema["malware_type"]["enum"], ["zipbomb"])
        proposal = {
            "verdict": "known_zip_bomb", "malware_type": "zipbomb", "supporting_evidence": "SHA", "secondary_evidence": "none",
        }
        report = validate_review(proposal, context)
        self.assertEqual(report["evidence_ids"], ["SHA"])
        self.assertIn("trùng hoàn toàn", report["assessment"])
        self.assertIn("ClamAV chưa chạy", report["missing_information"])
        self.assertIn("không giải nén", recommended_action(result))
        with self.assertRaises(ValueError):
            validate_review({**proposal, "malware_type": "unknown"}, context)

    def test_shipped_zip_bomb_hash_skips_readers_even_when_sqlite_is_unavailable(self):
        digest = MALWARE_FAMILIES["Zip bomb"].hashes[0]
        with patch("core.scan_service.prepare_store", side_effect=sqlite3.OperationalError("unavailable")), \
            patch("core.scan_service.scan_antivirus") as antivirus, patch("core.scan_service.inspect_zip_profile") as archive_reader, \
            patch("core.scan_service.generate_report", return_value=(None, None)), self.assertLogs("core.scan_service", level="ERROR"):
            result = scan_staged_file(Path("unused.bin"), 42838, digest, False)
        antivirus.assert_not_called()
        archive_reader.assert_not_called()
        self.assertEqual(result["antivirus"]["status"], "skipped")
        self.assertEqual(result["signature"]["label"], "Zip bomb")

    def test_unmatched_zip_still_reaches_clamav_after_lookup(self):
        data = BytesIO()
        with ZipFile(data, "w") as archive:
            archive.writestr("hello.txt", "hello")
        calls = []

        def track_lookup(digest, db_path):
            calls.append("sha")
            return lookup_signature(digest, db_path)

        def track_antivirus(sample, digest, *, extended, detect_pua, prefer_resident):
            self.assertFalse(extended)
            self.assertFalse(detect_pua)
            self.assertEqual(prefer_resident, platform.system() == "Linux")
            calls.append("av")
            return {"status": "clear", "signature": None}

        with TemporaryDirectory() as directory, patch("core.scan_service.lookup_signature", side_effect=track_lookup), \
            patch("core.scan_service.scan_antivirus", side_effect=track_antivirus), \
            patch("core.scan_service.generate_report", return_value=(None, None)):
            result = check_upload(data, db_path=Path(directory) / "scans.sqlite3")
        self.assertEqual(calls, ["sha", "av"])
        self.assertIsNone(result["signature"])
        self.assertEqual(result["zip_profile"]["status"], "completed")
