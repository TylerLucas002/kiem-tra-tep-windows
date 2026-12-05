from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

from llm_review import evidence_context, validate_review
from scan_outcomes import scan_rows
from scan_service import check_upload, recommended_action
from signatures import MALWARE_FAMILIES
from zip_profile import inspect_zip_profile


class ZipProfileTests(TestCase):
    def test_normal_zip_is_read_without_extracting(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sample.zip"
            with ZipFile(path, "w") as archive:
                archive.writestr("hello.txt", "hello")
            with patch.object(ZipFile, "open", side_effect=AssertionError("no payload may be opened")):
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

    def test_zip_bomb_hash_can_be_identified_with_an_incomplete_scan(self):
        digest = MALWARE_FAMILIES["Zip bomb"].hashes[0]
        data = BytesIO()
        with ZipFile(data, "w") as archive:
            archive.writestr("hello.txt", "hello")

        def fake_stage(source, path):
            path.write_bytes(source.read())
            return path.stat().st_size, digest

        engine = {"status": "partial", "reason": "encrypted", "signature": "Heuristics.Encrypted.Zip"}
        with TemporaryDirectory() as directory, patch("scan_service.stage_upload", side_effect=fake_stage), \
            patch("scan_service.scan_antivirus", return_value=engine), patch("scan_service.generate_report", return_value=(None, None)):
            result = check_upload(data, db_path=Path(directory) / "scans.sqlite3")
        rows = {item["source"]: item["status"] for item in scan_rows(result)}
        self.assertEqual(rows["ClamAV"], "partial")
        self.assertEqual(rows["Chữ ký SHA-256"], "detected")
        context = evidence_context(result)
        self.assertEqual(context.type_sources, {"zipbomb": "SHA"})
        report = validate_review({
            "verdict": "suspicious", "malware_type": "zipbomb", "supporting_evidence": "SHA", "secondary_evidence": "none",
        }, context)
        self.assertIn("SHA", report["evidence_ids"])
        self.assertIn("không giải nén", recommended_action(result))
